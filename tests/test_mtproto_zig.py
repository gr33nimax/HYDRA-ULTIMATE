from hydra.core.state import AppState, PluginState, User
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from hydra.plugins.mtproto_zig import configuration, plugin as mtproto_plugin, runtime
from hydra.plugins.mtproto_zig.configuration import derive_username
from hydra.plugins.mtproto_zig.plugin import MtprotoZigPlugin


def state(*, shadow=False):
    result = AppState(users=[User(email="a@example", uuid="user-a")])
    result.network.server_ip = "203.0.113.10"
    result.protocols["mtproto_zig"] = PluginState(
        enabled=True, config={"domain": "cover.example", "_tls_passthrough_route": configuration.route_metadata()}
    )
    if shadow:
        result.protocols["shadowtls"] = PluginState(enabled=True, config={"handshake_sni": "shadow.example"})
    return result


def test_config_uses_direct_then_sni_loopback_and_public_link():
    plugin = MtprotoZigPlugin()
    direct = state()
    plugin.configure(direct)
    assert plugin._pending_config is not None
    assert 'bind_address = "::"' in plugin._pending_config
    assert "port = 443" in plugin._pending_config
    mux = state(shadow=True)
    plugin.configure(mux)
    assert plugin._pending_config is not None
    assert 'bind_address = "127.0.0.1"' in plugin._pending_config
    assert "port = 20449" in plugin._pending_config
    assert "&port=443&secret=ee" in plugin.client_link(mux.users[0], mux)


def test_base64_user_keys_are_quoted_for_toml():
    """A derived username may contain +, / or =; an unquoted key is invalid TOML."""
    toml = configuration.build_toml(
        address="127.0.0.1",
        port=20449,
        domain="cover.example",
        users={"u+ab/cd=": "b" * 32},
    )

    assert '"u+ab/cd=" = "' + "b" * 32 + '"' in toml

    tomllib = pytest.importorskip("tomllib", reason="stdlib TOML parser needs Python 3.11+")
    assert tomllib.loads(toml)["access"]["users"]["u+ab/cd="] == "b" * 32


def test_lifecycle_uses_hydra_paths_and_least_privilege_unit(tmp_path):
    class Host:
        def __init__(self):
            self.commands = []

        def run(self, args, **_kwargs):
            self.commands.append(args)
            return CompletedProcess(args, 0, "active", "")

        def atomic_write(self, path, content, **_kwargs):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

        def ensure_directory(self, path, **_kwargs):
            path.mkdir(parents=True, exist_ok=True)

    host = Host()
    service = tmp_path / "mtproto-zig.service"
    config = tmp_path / "config.toml"
    binary = tmp_path / "mtproto-zig"
    binary.write_bytes(b"\\x7fELF")
    assert runtime.write_service(
        host=host, service_file=service, binary=binary, config=config, work_dir=tmp_path / "work", service="mtproto-zig"
    )
    unit = service.read_text(encoding="utf-8")
    assert "User=mtproto-zig" in unit
    assert "CAP_NET_ADMIN" not in unit
    assert runtime.apply(
        "[server]\\nport = 443\\n",
        host=host,
        config_file=config,
        work_dir=tmp_path / "work",
        service="mtproto-zig",
        binary=binary,
    )
    assert ["chown", "root:mtproto-zig", str(config)] in host.commands
    # A root-owned work directory makes systemd fail with status=200/CHDIR.
    assert ["chown", "mtproto-zig:mtproto-zig", str(tmp_path / "work")] in host.commands
    # daemon-reload accepts no unit name; passing one fails with "Too many arguments."
    reloads = [command for command in host.commands if command[1] == "daemon-reload"]
    assert reloads
    assert all(len(command) == 2 for command in reloads)


def test_metrics_accumulate_across_counter_reset(tmp_path):
    app_state = state()
    username = derive_username("user-a")
    samples = iter(
        (
            f'mtproto_user_client_to_upstream_bytes_total{{user="{username}"}} 10\nmtproto_user_upstream_to_client_bytes_total{{user="{username}"}} 5\n',
            f'mtproto_user_client_to_upstream_bytes_total{{user="{username}"}} 3\nmtproto_user_upstream_to_client_bytes_total{{user="{username}"}} 2\n',
        )
    )
    first, _ = mtproto_plugin.observe_traffic(app_state, totals_file=tmp_path / "totals.json", metrics=lambda: next(samples))
    second, _ = mtproto_plugin.observe_traffic(app_state, totals_file=tmp_path / "totals.json", metrics=lambda: next(samples))
    assert first is not None
    assert second is not None
    assert first["a@example"] == 15
    assert second["a@example"] == 20


def _two_user_state():
    result = AppState(
        users=[User(email="a@example", uuid="user-a"), User(email="b@example", uuid="user-b")],
        protocols={"mtproto_zig": PluginState(enabled=True)},
    )
    return result


def _upstream_sample(user_a: str, user_b: str) -> str:
    """A real upstream-shaped exposition: HELP/TYPE headers plus both counters."""
    return (
        "# HELP mtproto_user_client_to_upstream_bytes_total Bytes successfully written upstream by configured user\n"
        "# TYPE mtproto_user_client_to_upstream_bytes_total counter\n"
        f'mtproto_user_client_to_upstream_bytes_total{{user="{user_a}"}} 120\n'
        f'mtproto_user_upstream_to_client_bytes_total{{user="{user_a}"}} 880\n'
        "# HELP mtproto_user_upstream_to_client_bytes_total Bytes successfully written to client by configured user\n"
        "# TYPE mtproto_user_upstream_to_client_bytes_total counter\n"
        f'mtproto_user_client_to_upstream_bytes_total{{user="{user_b}"}} 7\n'
        f'mtproto_user_upstream_to_client_bytes_total{{user="{user_b}"}} 3\n'
    )


def test_upstream_metrics_sample_maps_each_user_to_its_counter(tmp_path):
    app_state = _two_user_state()
    payload = _upstream_sample(derive_username("user-a"), derive_username("user-b"))

    totals, reason = mtproto_plugin.observe_traffic(
        app_state, totals_file=tmp_path / "totals.json", metrics=lambda: payload
    )

    assert reason == ""
    assert totals == {"a@example": 1000, "b@example": 10}


def test_http_200_without_user_series_is_unavailable(tmp_path):
    app_state = _two_user_state()
    totals_file = tmp_path / "totals.json"
    payload = _upstream_sample(derive_username("user-a"), derive_username("user-b"))
    good, _ = mtproto_plugin.observe_traffic(app_state, totals_file=totals_file, metrics=lambda: payload)
    headers_only = (
        "# HELP mtproto_user_client_to_upstream_bytes_total Bytes successfully written upstream by configured user\n"
        "# TYPE mtproto_user_client_to_upstream_bytes_total counter\n"
    )

    totals, reason = mtproto_plugin.observe_traffic(app_state, totals_file=totals_file, metrics=lambda: headers_only)

    assert good == {"a@example": 1000, "b@example": 10}
    assert totals is None
    assert "серий" in reason
    # The last good totals survive the failure and the next scrape.
    again, _ = mtproto_plugin.observe_traffic(app_state, totals_file=totals_file, metrics=lambda: payload)
    assert again == good


def test_metrics_label_mismatch_is_unavailable(tmp_path):
    app_state = _two_user_state()
    payload = _upstream_sample(derive_username("ghost-a"), derive_username("ghost-b"))

    totals, reason = mtproto_plugin.observe_traffic(
        app_state, totals_file=tmp_path / "totals.json", metrics=lambda: payload
    )

    assert totals is None
    assert "метки" in reason


def test_plugin_scrape_failure_is_observable_in_status_and_health():
    plugin = MtprotoZigPlugin()
    app_state = _two_user_state()
    failure = (None, "metrics недоступны (ConnectionRefusedError)")

    with (
        patch.object(MtprotoZigPlugin, "_installed", return_value=True),
        patch("hydra.plugins.mtproto_zig.plugin.HOST.run") as run,
        patch("hydra.plugins.mtproto_zig.plugin.observe_traffic", return_value=failure),
    ):
        run.return_value = CompletedProcess(["systemctl"], 0, "active\n", "")
        assert plugin.traffic_snapshot(app_state) is None
        assert plugin.traffic(app_state) == {}
        assert plugin.traffic_source_reason(app_state) == failure[1]
        status = plugin.status(app_state)
        health = plugin.healthcheck_for_state(app_state)

    assert status.info["traffic_source"] == failure[1]
    assert health.healthy is True
    assert "источник трафика недоступен" in health.detail


def test_node_preparation_runs_the_cover_and_relay_owners():
    """The FakeTLS cover and the WEB relay are command-owned, not values a node may store."""
    plugin = MtprotoZigPlugin()
    state = AppState(protocols={"mtproto_zig": PluginState(installed=True, config={})})

    assert plugin.prepare_node_config(state, {"domain": "cover.modxair.com"}) is True
    assert state.protocols["mtproto_zig"].config["domain"] == "cover.modxair.com"

    with pytest.raises(ValueError, match="WEB"):
        plugin.prepare_node_config(
            state,
            {"domain": "cover.modxair.com", "web_mode": "hybrid", "web_domain": ""},
        )

    assert (
        plugin.prepare_node_config(
            state,
            {"domain": "cover.modxair.com", "web_mode": "hybrid", "web_domain": "web.modxair.com"},
        )
        is True
    )
    assert state.protocols["mtproto_zig"].config["web_domain"] == "web.modxair.com"


def test_mtproto_zig_status_respects_disabled_state_and_apply_plans_without_configure(tmp_path):
    plugin = MtprotoZigPlugin()
    state = AppState(
        protocols={"mtproto_zig": PluginState(installed=True, enabled=False, config={"domain": "cover.example.com"})},
    )
    cfg = tmp_path / "mtproto.toml"
    cfg.write_text("secret = 'x'", encoding="utf-8")

    with (
        patch.object(MtprotoZigPlugin, "_installed", return_value=True),
        patch("hydra.plugins.mtproto_zig.plugin.CONFIG_FILE", cfg),
        patch("hydra.plugins.mtproto_zig.plugin.HOST.run", return_value=CompletedProcess(["systemctl"], 3, "inactive\n", "")),
    ):
        assert plugin.status(state).enabled is False

    captured: list[str | None] = []
    with (
        patch("hydra.plugins.mtproto_zig.plugin.runtime.apply", side_effect=lambda pending, **_kw: captured.append(pending) or True),
        patch("hydra.plugins.mtproto_zig.plugin.web_runtime.stop", return_value=True),
    ):
        assert plugin.apply(state) is True

    assert len(captured) == 1
    assert isinstance(captured[0], str) and captured[0] != ""


def test_metrics_parser_handles_scientific_notation_and_active_connections():
    username = derive_username("user-a")
    user_b = derive_username("user-b")
    payload = (
        f'mtproto_user_connections_active{{user="{username}"}} 2\n'
        f'mtproto_user_client_to_upstream_bytes_total{{user="{username}"}} 5.0e+02\n'
        f'mtproto_user_upstream_to_client_bytes_total{{user="{username}"}} 1.5e+06\n'
        f'mtproto_user_connections_active{{user="{user_b}"}} 0\n'
        f'mtproto_user_client_to_upstream_bytes_total{{user="{user_b}"}} 100\n'
    )

    assert mtproto_plugin.parse_metrics(payload) == {
        username: 1_500_500,
        user_b: 100,
    }

    app_state = _two_user_state()
    rows = mtproto_plugin.observe_connections(app_state, metrics=lambda: payload)
    assert rows == [
        {
            "email": "a@example",
            "online": True,
            "rx": 1_500_000,
            "tx": 500,
            "connections": 2,
            "last_handshake": 0,
        }
    ]

    plugin = MtprotoZigPlugin()
    assert plugin.meta.capabilities.connection_source == "plugin"
    with patch("hydra.plugins.mtproto_zig.plugin.fetch_metrics", return_value=payload):
        assert plugin.connected_clients(app_state) == rows
    with patch("hydra.plugins.mtproto_zig.plugin.fetch_metrics", side_effect=OSError("down")):
        assert plugin.connected_clients(app_state) == []


def test_mtproto_zig_traffic_reads_stored_credentials_after_reset():
    plugin = MtprotoZigPlugin()
    app_state = _two_user_state()
    app_state.users[0].credentials["mtproto_zig"] = {"traffic_used_bytes": 0}
    app_state.users[1].credentials["mtproto_zig"] = {"traffic_used_bytes": 4096}

    with patch("hydra.plugins.mtproto_zig.plugin.observe_traffic") as scrape:
        result = plugin.traffic(app_state)

    scrape.assert_not_called()
    assert result == {"b@example": 4096}


def test_metrics_parser_strips_upstream_toml_quoted_user_labels(tmp_path):
    """sleep3r/mtproto.zig keeps outer quotes from quoted TOML keys and escapes them in Prometheus."""
    app_state = _two_user_state()
    user_a = derive_username("user-a")
    user_b = derive_username("user-b")
    payload = (
        f'mtproto_user_connections_active{{user="\\"{user_a}\\""}} 3\n'
        f'mtproto_user_client_to_upstream_bytes_total{{user="\\"{user_a}\\""}} 1200\n'
        f'mtproto_user_upstream_to_client_bytes_total{{user="\\"{user_a}\\""}} 8800\n'
        f'mtproto_user_client_to_upstream_bytes_total{{user="\\"{user_b}\\""}} 10\n'
        f'mtproto_user_upstream_to_client_bytes_total{{user="\\"{user_b}\\""}} 90\n'
    )

    totals, reason = mtproto_plugin.observe_traffic(
        app_state, totals_file=tmp_path / "totals.json", metrics=lambda: payload
    )
    assert reason == ""
    assert totals == {"a@example": 10000, "b@example": 100}

    rows = mtproto_plugin.observe_connections(app_state, metrics=lambda: payload)
    assert rows == [
        {
            "email": "a@example",
            "online": True,
            "rx": 8800,
            "tx": 1200,
            "connections": 3,
            "last_handshake": 0,
        }
    ]

