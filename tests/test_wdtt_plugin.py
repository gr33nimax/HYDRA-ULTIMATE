"""tests/test_wdtt_plugin.py — Тесты для qWDTT plugin v2."""
import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import patch, MagicMock
import sys
import pytest
sys.path.insert(0, str(Path(__file__).parent.parent))

from hydra.plugins.wdtt.plugin import (
    WdttPlugin, CONFIG_DIR, DEFAULT_DTLS_PORT, DEFAULT_WG_PORT, WG_INTERFACE, SOURCE_EXTRACT_TIMEOUT, GO_MODULE_TIMEOUT, GO_BUILD_TIMEOUT,
)
from hydra.plugins.base import PluginCategory, ConfigFragment
from hydra.core.state import AppState, User, PluginState


def _make_state(users: list | None = None, server_ip: str = "1.2.3.4",
                dtls_port: int = DEFAULT_DTLS_PORT, wg_port: int = DEFAULT_WG_PORT) -> AppState:
    state = AppState()
    state.network.server_ip = server_ip
    state.protocols["wdtt"] = PluginState(
        enabled=True,
        port=dtls_port,
        config={"dtls_port": dtls_port, "wg_port": wg_port},
    )
    if users:
        state.users = users
    return state


def _make_user(email: str, uuid: str = "u1", blocked: bool = False) -> User:
    return User(email=email, uuid=uuid, blocked=blocked)


def test_plugin_meta():
    p = WdttPlugin()
    assert p.meta.name == "wdtt"
    assert p.meta.category == PluginCategory.TRANSPORT
    assert p.meta.needs_domain is False
    assert p.meta.capabilities.config_defaults == (
        ("dtls_port", DEFAULT_DTLS_PORT),
        ("wg_port", DEFAULT_WG_PORT),
    )
    assert p.meta.capabilities.actions == (
        "hot_reload",
        "save_client_link",
        "save_password_registry",
        "update_call_pool_artifact",
        "clear_call_pool_artifact",
    )
    assert p.meta.capabilities.commands == ()
    assert p.meta.capabilities.persist_only_commands == ()
    assert p.meta.capabilities.queries == (
        "observe_runtime",
        "password_registry",
        "public_server_ip",
        "qwdtt_call_pool_link",
        "manual_client_artifacts",
    )
    assert p.meta.capabilities.manual_artifacts_query == (
        "manual_client_artifacts"
    )
    assert p.meta.capabilities.subscription_enabled is False
    assert p.meta.capabilities.hydra_v2_subscription_enabled is False
    assert p.meta.capabilities.maintenance_tasks == ()


def test_password_registry_and_link_io_are_plugin_owned(tmp_path):
    password_file = tmp_path / "passwords.json"
    password_file.write_text(
        json.dumps({"passwords": {"secret": {"max_devices": 1}}}),
        encoding="utf-8",
    )
    host = MagicMock()

    with (
        patch("hydra.plugins.wdtt.plugin.CONFIG_DIR", tmp_path),
        patch("hydra.plugins.wdtt.plugin.PASSWORDS_FILE", password_file),
        patch("hydra.plugins.wdtt.plugin.HOST", host),
    ):
        assert WdttPlugin.password_registry()["passwords"] == {
            "secret": {"max_devices": 1},
        }
        assert WdttPlugin.save_password_registry(
            data={"passwords": {}},
        ) is True
        link_path = WdttPlugin.save_client_link(
            link="qwdtt://config",
            filename="qwdtt_link.txt",
        )

    assert host.atomic_write.call_args_list[0].args[0] == password_file
    assert host.atomic_write.call_args_list[0].kwargs["mode"] == 0o600
    assert link_path == str(tmp_path / "qwdtt_link.txt")


def test_hot_reload_signals_every_running_wdtt_pid():
    host = MagicMock()
    host.run.side_effect = [
        MagicMock(stdout="101 202\n", returncode=0),
        MagicMock(returncode=0),
    ]

    with patch("hydra.plugins.wdtt.plugin.HOST", host):
        assert WdttPlugin.hot_reload() is True

    assert host.run.call_args_list[1].args[0] == [
        "kill",
        "-HUP",
        "101",
        "202",
    ]


def test_public_server_ip_uses_public_fallback():
    with (
        patch("hydra.plugins.wdtt.plugin.local_ip", return_value="127.0.0.1"),
        patch(
            "hydra.plugins.wdtt.plugin.public_ip",
            return_value="203.0.113.10",
        ),
    ):
        assert WdttPlugin.public_server_ip() == "203.0.113.10"


def test_source_build_targets_whole_go_package_and_allows_empty_go_cache(tmp_path):
    p = WdttPlugin()
    work_dir = tmp_path / "work"
    src_dir = work_dir / "proxy-turn-vk-android-master"
    src_dir.mkdir(parents=True)
    (src_dir / "go.mod").write_text("go 1.25\n")
    (src_dir / "server").mkdir()
    (src_dir / "server" / "main.go").write_text("package main\n")
    installed_binary = tmp_path / "installed" / "wdtt-server"

    def fake_run(command, **kwargs):
        result = MagicMock(returncode=0, stdout="", stderr="")
        if len(command) > 1 and command[1] == "build":
            output = Path(command[command.index("-o") + 1])
            output.write_bytes(b"wdtt")
        return result

    with (
        patch("hydra.plugins.wdtt.plugin.tempfile.mkdtemp", return_value=str(work_dir)),
        patch("hydra.plugins.wdtt.plugin.urllib.request.urlretrieve"),
        patch("hydra.plugins.wdtt.plugin.HOST.run", side_effect=fake_run) as run,
        patch("hydra.plugins.wdtt.plugin.BIN_PATH", installed_binary),
        patch.object(p, "_ensure_go", return_value="/usr/local/bin/go"),
    ):
        assert p._build_wdtt_server() is True

    tar_call, mod_call, build_call = run.call_args_list
    assert tar_call.kwargs["timeout"] == SOURCE_EXTRACT_TIMEOUT
    assert mod_call.kwargs["timeout"] == GO_MODULE_TIMEOUT
    assert build_call.kwargs["timeout"] == GO_BUILD_TIMEOUT
    assert build_call.args[0][-1] == "./server"
    assert not any(arg.endswith(".go") for arg in build_call.args[0])
    assert GO_MODULE_TIMEOUT >= 600
    assert GO_BUILD_TIMEOUT >= 600


def test_configure_connects_wdtt_interface_to_common_tproxy():
    p = WdttPlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state([user])
    frag = p.configure(state)

    assert isinstance(frag, ConfigFragment)
    assert frag.nft_tproxy_ports == []
    assert frag.nft_tproxy_ifaces == [WG_INTERFACE]
    assert frag.inbounds == []
    assert frag.outbounds == []


def test_configure_uses_defaults_without_state():
    p = WdttPlugin()
    state = AppState()
    state.network.server_ip = "1.2.3.4"
    frag = p.configure(state)
    assert frag.nft_tproxy_ports == []
    assert frag.nft_tproxy_ifaces == [WG_INTERFACE]


def test_configure_with_custom_ports():
    p = WdttPlugin()
    state = _make_state(dtls_port=56001, wg_port=56002)
    p.configure(state)
    assert p._pending_cfg["dtls_port"] == 56001
    assert p._pending_cfg["wg_port"] == 56002


def test_configure_does_not_generate_passwords_from_users():
    p = WdttPlugin()
    users = [
        _make_user("a@x.com", uuid="uuid-a"),
        _make_user("b@x.com", uuid="uuid-b"),
    ]
    state = _make_state(users)
    p.configure(state)
    assert p._pending_cfg["passwords"] == {}


def test_apply_writes_configs_and_restarts():
    p = WdttPlugin()
    state = _make_state()
    p.configure(state)

    with (
        patch.object(Path, "mkdir"),
        patch.object(Path, "write_text") as mock_write,
        patch.object(Path, "chmod"),
        patch.object(WdttPlugin, "_install_service") as mock_svc,
        patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")) as mock_run,
    ):
        result = p.apply(state)

    assert result is True

    write_calls = [c for c in mock_write.call_args_list if c.args]
    passwords_text = write_calls[0].args[0]
    pw_data = json.loads(passwords_text)
    assert pw_data["main_password"] and pw_data["main_password"] != "hydra-system-wdtt"
    assert pw_data["passwords"] == {}
    assert pw_data["admin_id"] == ""
    assert pw_data["bot_token"] == ""

    config_text = write_calls[1].args[0]
    cfg_data = json.loads(config_text)
    assert cfg_data["dtls_port"] == DEFAULT_DTLS_PORT
    assert cfg_data["wg_port"] == DEFAULT_WG_PORT

    assert mock_svc.called
    reload_calls = [c for c in mock_run.call_args_list
                    if "reload-or-restart" in str(c.args)]
    assert len(reload_calls) >= 1


def test_apply_returns_false_without_pending():
    p = WdttPlugin()
    assert p.apply(_make_state()) is False


def test_on_user_add_does_nothing():
    p = WdttPlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state([user])

    with patch.object(p, "apply", return_value=True) as mock_apply:
        p.on_user_add(user, state)
        assert not mock_apply.called


def test_on_user_remove_does_nothing():
    p = WdttPlugin()
    state = _make_state([])
    with patch.object(p, "configure") as mock_cfg, \
         patch.object(p, "apply", return_value=True) as mock_apply:
        p.on_user_remove(_make_user("a@x.com"), state)
        assert not mock_cfg.called
        assert not mock_apply.called


def test_on_user_block_does_nothing():
    p = WdttPlugin()
    state = _make_state([])
    with patch.object(p, "configure") as mock_cfg, \
         patch.object(p, "apply", return_value=True) as mock_apply:
        p.on_user_block(_make_user("a@x.com"), state)
        assert not mock_cfg.called
        assert not mock_apply.called


def test_deterministic_password():
    uuid = "same-uuid-123"
    p1 = WdttPlugin._derive_password(uuid)
    p2 = WdttPlugin._derive_password(uuid)
    assert p1 == p2

    p3 = WdttPlugin._derive_password("different-uuid")
    assert p1 != p3


def test_client_link_returns_empty():
    p = WdttPlugin()
    state = _make_state()
    user = _make_user("a@x.com", uuid="uuid-a")
    link = p.client_link(user, state)
    assert link == ""


def test_generate_client_config_returns_empty():
    p = WdttPlugin()
    state = _make_state()
    user = _make_user("a@x.com", uuid="uuid-a")
    cfg = p.generate_client_config(user, state)
    assert cfg == ""


def test_status_returns_plugin_status():
    p = WdttPlugin()
    with (
        patch.object(WdttPlugin, "_installed", return_value=True),
        patch("hydra.plugins.wdtt.plugin.CONFIG_FILE") as mock_cfg,
        patch("subprocess.run") as mock_run,
    ):
        mock_cfg.exists.return_value = True
        mock_cfg.read_text.return_value = json.dumps({"dtls_port": 56000})
        mock_run.return_value = MagicMock(stdout="active\n", returncode=0)
        s = p.status()
        assert s.installed is True
        assert s.running is True
        assert s.port == 56000


def test_runtime_observation_is_immutable_and_does_not_accept_desired_state(
    tmp_path,
):
    config_file = tmp_path / "config.json"
    passwords_file = tmp_path / "passwords.json"
    config_file.write_text(
        json.dumps({"dtls_port": 56100, "wg_port": 56101}),
        encoding="utf-8",
    )
    passwords_file.write_text(
        json.dumps({
            "main_password": "runtime-secret",
            "admin_id": "42",
            "bot_token": "token",
        }),
        encoding="utf-8",
    )
    plugin = WdttPlugin()

    with (
        patch.object(plugin, "_installed", return_value=True),
        patch("hydra.plugins.wdtt.plugin.CONFIG_FILE", config_file),
        patch("hydra.plugins.wdtt.plugin.PASSWORDS_FILE", passwords_file),
        patch(
            "hydra.plugins.wdtt.plugin.HOST.run",
            return_value=MagicMock(stdout="active\n", returncode=0),
        ),
    ):
        observation = plugin.observe_runtime()

    assert observation.installed is True
    assert observation.running is True
    assert observation.dtls_port == 56100
    assert observation.wg_port == 56101
    assert observation.main_password == "runtime-secret"
    with pytest.raises(FrozenInstanceError):
        observation.running = False


def test_status_returns_not_installed():
    p = WdttPlugin()
    s = p.status()
    assert s.installed is False


def test_traffic_returns_empty():
    p = WdttPlugin()
    state = _make_state()
    assert p.traffic(state) == {}


def test_total_traffic_reads_wdtt_interface_counters():
    p = WdttPlugin()
    with patch.object(Path, "read_text", side_effect=["120\n", "30\n"]):
        assert p.total_traffic() == 150


def test_total_traffic_is_unavailable_when_interface_cannot_be_read():
    p = WdttPlugin()
    with patch.object(Path, "read_text", side_effect=OSError("missing")):
        assert p.total_traffic() is None


def test_connected_clients_returns_empty():
    p = WdttPlugin()
    assert p.connected_clients() == []


def test_install_service_generates_correct_unit():
    mock_path = MagicMock(spec=Path)
    with patch("hydra.plugins.wdtt.plugin.SERVICE_FILE", mock_path), \
         patch("subprocess.run"):
        WdttPlugin._install_service(DEFAULT_DTLS_PORT, DEFAULT_WG_PORT, "generated-secret-pass")
        written = mock_path.write_text.call_args[0][0]
        assert f"-listen 0.0.0.0:{DEFAULT_DTLS_PORT}" in written
        assert f"-wg-port {DEFAULT_WG_PORT}" in written
        assert "-password generated-secret-pass" in written
        assert f"-config-dir {CONFIG_DIR}" in written
        assert "ExecStart=" in written
        assert "Restart=always" in written


def test_install_service_with_custom_ports():
    mock_path = MagicMock(spec=Path)
    with patch("hydra.plugins.wdtt.plugin.SERVICE_FILE", mock_path), \
         patch("subprocess.run"):
        WdttPlugin._install_service(56001, 56002)
        written = mock_path.write_text.call_args[0][0]
        assert "-listen 0.0.0.0:56001" in written
        assert "-wg-port 56002" in written


def test_on_enable_defers_runtime_start_to_central_apply():
    p = WdttPlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    with patch("hydra.plugins.wdtt.plugin.HOST.run") as run:
        p.on_enable(state)

    run.assert_not_called()


def test_on_disable_stops_service():
    p = WdttPlugin()
    with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")) as mock_run:
        p.on_disable(_make_state())
        stop_calls = [c for c in mock_run.call_args_list if "stop" in str(c.args)]
        assert len(stop_calls) >= 1


def test_uninstall_removes_service_and_binary():
    p = WdttPlugin()
    mock_svc = MagicMock(spec=Path)
    mock_svc.exists.return_value = True
    mock_bin = MagicMock(spec=Path)
    mock_bin.exists.return_value = True
    mock_cfg_dir = MagicMock(spec=Path)
    mock_cfg_dir.exists.return_value = True
    with (
        patch("subprocess.run"),
        patch("hydra.plugins.wdtt.plugin.SERVICE_FILE", mock_svc),
        patch("hydra.plugins.wdtt.plugin.BIN_PATH", mock_bin),
        patch("hydra.plugins.wdtt.plugin.CONFIG_DIR", mock_cfg_dir),
        patch("shutil.rmtree") as mock_rmtree,
    ):
        result = p.uninstall()
        assert result is True
        assert mock_svc.unlink.called
        assert mock_bin.unlink.called
        assert mock_rmtree.called


def test_wdtt_status_respects_state_and_rollback_removes_created_files(tmp_path):
    p = WdttPlugin()
    svc = tmp_path / "wdtt.service"
    svc.write_text("unit", encoding="utf-8")
    pw = tmp_path / "passwords.json"
    cfg = tmp_path / "config.json"
    state = AppState(protocols={"wdtt": PluginState(enabled=False)})

    with patch("hydra.plugins.wdtt.plugin.SERVICE_FILE", svc), \
         patch("hydra.plugins.wdtt.plugin.PASSWORDS_FILE", pw), \
         patch("hydra.plugins.wdtt.plugin.CONFIG_FILE", cfg), \
         patch("hydra.plugins.wdtt.plugin.BIN_PATH", tmp_path / "missing-bin"):
        assert p.status(state).enabled is False
        snap = p.snapshot(state)
        pw.write_text("{}", encoding="utf-8")
        cfg.write_text('{"dtls_port": 56000}', encoding="utf-8")
        with patch("subprocess.run", return_value=MagicMock(returncode=0)):
            assert p.rollback(state, snap) is True
        assert not pw.exists() and not cfg.exists()


def test_install_go_toolchain_verifies_sha256_and_keeps_gosumdb(tmp_path):
    p = WdttPlugin()

    class _Resp:
        def __init__(self, data: bytes):
            self._data = data
            self._pos = 0

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def read(self, n=-1):
            if n == -1:
                out = self._data[self._pos :]
                self._pos = len(self._data)
                return out
            out = self._data[self._pos : self._pos + n]
            self._pos += len(out)
            return out

    meta = b'[{"files":[{"filename":"go1.25.0.linux-amd64.tar.gz","sha256":"' + b"a" * 64 + b'"}]}]'
    responses = [_Resp(b"go1.25.0\n"), _Resp(meta), _Resp(b"bad-tarball")]
    with (
        patch("hydra.plugins.wdtt.plugin.platform.machine", return_value="x86_64"),
        patch("hydra.plugins.wdtt.plugin.tempfile.mkdtemp", return_value=str(tmp_path / "go")),
        patch("hydra.plugins.wdtt.plugin.urllib.request.urlopen", side_effect=responses),
        patch("hydra.plugins.wdtt.plugin.HOST.run") as run,
    ):
        (tmp_path / "go").mkdir()
        assert p._install_go_toolchain("1.25") is None
        assert not any("tar" in str(call.args[0]) for call in run.call_args_list)


def test_wdtt_preserves_generic_and_aggregate_traffic_hooks() -> None:
    from hydra.plugins.base import BasePlugin

    assert WdttPlugin.traffic_snapshot is BasePlugin.traffic_snapshot
    assert WdttPlugin.ingest_traffic is BasePlugin.ingest_traffic
    assert (
        WdttPlugin.aggregate_traffic_snapshot
        is not BasePlugin.aggregate_traffic_snapshot
    )

