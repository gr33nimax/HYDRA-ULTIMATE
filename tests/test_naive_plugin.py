"""tests/test_naive_plugin.py — Тесты для NaiveProxy plugin v2."""

import json
import time
from pathlib import Path
from unittest.mock import patch, MagicMock
import sys

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from hydra.plugins.naive.access_logs import ingest_access_logs
from hydra.plugins.naive.configuration import derive_username
from hydra.plugins.naive.plugin import NaivePlugin
from hydra.plugins.base import PluginCategory, ConfigFragment
from hydra.core.state import AppState, User, PluginState


def _make_state(users: list | None = None, domain: str = "example.com") -> AppState:
    state = AppState()
    state.network.domain = domain
    state.protocols["naive"] = PluginState(enabled=True, port=443, config={})
    if users:
        state.users = users
    return state


def _make_user(email: str, uuid: str = "u1", blocked: bool = False) -> User:
    return User(email=email, uuid=uuid, blocked=blocked)


def _ingest_naive_access_logs(state: AppState, log_dir: Path) -> None:
    cursors = state.install.setdefault(
        "traffic_log_cursors",
        {},
    ).setdefault("naive", {})
    ingest_access_logs(
        state,
        log_dir,
        derive_username,
        cursors,
    )


def test_plugin_meta():
    p = NaivePlugin()
    assert p.meta.name == "naive"
    assert p.meta.category == PluginCategory.TRANSPORT
    assert p.meta.needs_domain is True


@patch.object(
    NaivePlugin,
    "_resolve_certs",
    return_value=("/cert.pem", "/key.pem"),
)
def test_configure_returns_fragment_empty_tproxy(_resolve_certs):
    """configure() возвращает ConfigFragment с nft_tproxy_ports=[] (TPROXY не используется)."""
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    frag = p.configure(state)

    assert isinstance(frag, ConfigFragment)
    assert frag.nft_tproxy_ports == []
    assert frag.inbounds == []
    assert frag.outbounds == []


@patch.object(
    NaivePlugin,
    "_resolve_certs",
    return_value=("/cert.pem", "/key.pem"),
)
def test_configure_returns_fragment_even_without_users(_resolve_certs):
    """Без юзеров configure всё равно возвращает пустой nft_tproxy_ports."""
    p = NaivePlugin()
    state = _make_state([])
    frag = p.configure(state)
    assert frag.nft_tproxy_ports == []


@patch.object(NaivePlugin, "_resolve_certs", return_value=("/path/to/cert.pem", "/path/to/key.pem"))
def test_configure_skips_blocked_users(mock_resolve):
    """Заблокированные юзеры не попадают в Caddyfile."""
    p = NaivePlugin()
    state = _make_state(
        [
            _make_user("active@x.com", uuid="uuid-a"),
            _make_user("blocked@x.com", uuid="uuid-b", blocked=True),
        ]
    )
    frag = p.configure(state)
    assert frag.nft_tproxy_ports == []
    # В Caddyfile только один пользователь
    assert p._pending_cfg is not None
    lines = p._pending_cfg.splitlines()
    basic_auth_lines = [l for l in lines if "basic_auth" in l]
    assert len(basic_auth_lines) == 1


def test_configure_rejects_enabled_naive_without_domain():
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")], domain="")

    with pytest.raises(ValueError, match="TLS-сертификат"):
        p.configure(state)


def test_configure_rejects_enabled_naive_without_tls_material():
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])

    with (
        patch.object(p, "_resolve_certs", return_value=("", "")),
        pytest.raises(ValueError, match="TLS-сертификат"),
    ):
        p.configure(state)


def test_client_link_valid_uri():
    """client_link() начинается с naive+https://."""
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    link = p.client_link(_make_user("a@x.com", uuid="uuid-a"), state)

    assert link.startswith("naive+https://")
    assert "example.com:443" in link
    assert "security=tls" in link
    assert "sni=example.com" in link
    assert "uot=1" in link
    assert "uuid-a" not in link
    assert "%20NaiveProxy" in link


def test_on_user_add_sets_credentials():
    """После on_user_add в user.credentials['naive'] есть username/password."""
    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state([user])

    with patch.object(p, "apply", return_value=True):
        p.on_user_add(user, state)

    assert "naive" in user.credentials
    assert "username" in user.credentials["naive"]
    assert "password" in user.credentials["naive"]
    assert user.credentials["naive"]["username"] == p._derive_username(user)


def test_deterministic_creds():
    """Одинаковый email/uuid → одинаковые креды."""
    p = NaivePlugin()
    uuid = "same-uuid-123"

    u1 = _make_user("a@x.com", uuid=uuid)
    u2 = _make_user("a@x.com", uuid=uuid)

    uname1 = p._derive_username(u1)
    uname2 = p._derive_username(u2)
    assert uname1 == uname2

    pass1 = p._derive_password(u1.uuid)
    pass2 = p._derive_password(u2.uuid)
    assert pass1 == pass2


def test_generate_client_config_contains_server():
    """generate_client_config возвращает JSON с server = domain."""
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    user = _make_user("a@x.com", uuid="uuid-a")

    cfg = p.generate_client_config(user, state)
    parsed = json.loads(cfg)
    outbounds = parsed["outbounds"]
    naive_out = [o for o in outbounds if o["type"] == "naive"]
    assert len(naive_out) == 1
    assert naive_out[0]["server"] == "example.com"
    assert naive_out[0]["server_port"] == 443
    assert naive_out[0]["tls"]["server_name"] == "example.com"
    assert "alpn" not in naive_out[0]["tls"]
    assert naive_out[0]["tag"] == "naive-tcp-a"
    assert "network" not in naive_out[0]
    assert naive_out[0]["quic"] is False
    assert naive_out[0]["udp_over_tcp"] == {"enabled": True, "version": 2}


def test_generate_client_config_empty_without_domain():
    """Без домена generate_client_config возвращает пустую строку."""
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")], domain="")
    user = _make_user("a@x.com", uuid="uuid-a")
    assert p.generate_client_config(user, state) == ""


def test_client_link_empty_without_domain():
    """Без домена client_link возвращает пустую строку."""
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")], domain="")
    user = _make_user("a@x.com", uuid="uuid-a")
    assert p.client_link(user, state) == ""


def test_status_returns_plugin_status():
    """status() возвращает PluginStatus без ошибок."""
    p = NaivePlugin()
    with (
        patch.object(NaivePlugin, "_installed", return_value=True),
        patch("hydra.plugins.naive.plugin.CADDYFILE") as mock_cfg,
        patch("subprocess.run") as mock_run,
    ):
        mock_cfg.exists.return_value = True
        mock_run.return_value = MagicMock(stdout="active\n", returncode=0)
        s = p.status()
        assert s.installed is True
        assert s.port == 443


def test_build_caddyfile_basic():
    """_build_caddyfile генерирует валидный Caddyfile с file_server decoy."""
    p = NaivePlugin()
    caddyfile = p._build_caddyfile(
        domain="vpn.example.com",
        port=443,
        users=[{"username": "testuser", "password": "testpass"}],
        probe_secret="mysecret123",
        decoy_url="https://www.google.com",
    )

    assert ":443, vpn.example.com:443 {" in caddyfile
    assert "basic_auth testuser testpass" in caddyfile
    assert "probe_resistance" in caddyfile
    assert "forward_proxy" in caddyfile
    assert "file_server" in caddyfile
    assert "root /var/www/decoy-a" in caddyfile
    assert "auto_https disable_redirects" in caddyfile
    assert "protocols h1 h2 h3" in caddyfile
    assert "upstream socks5://127.0.0.1:1080" in caddyfile
    assert "passthrough_uot" in caddyfile


def test_build_caddyfile_fake_site():
    """_build_caddyfile генерирует Caddyfile с file_server (HTML-заглушкой)."""
    p = NaivePlugin()
    caddyfile = p._build_caddyfile(
        domain="vpn.example.com",
        port=443,
        users=[{"username": "testuser", "password": "testpass"}],
        probe_secret="mysecret123",
        fake_site_dir="/var/www/naive-fake",
    )
    assert "file_server" in caddyfile
    assert "root /var/www/decoy-a" in caddyfile


def test_build_caddyfile_accepts_proxy_protocol_only_behind_mux():
    p = NaivePlugin()
    direct = p._build_caddyfile("vpn.example.com", 443, [])
    behind_mux = p._build_caddyfile(
        "vpn.example.com",
        10443,
        [],
        accept_proxy_protocol=True,
    )
    assert "proxy_protocol" not in direct
    assert "proxy_protocol" in behind_mux
    assert "allow 127.0.0.0/8 ::1/128" in behind_mux
    assert "fallback_policy require" in behind_mux


def test_build_caddyfile_multiple_users():
    """Несколько пользователей = несколько basic_auth строк."""
    p = NaivePlugin()
    caddyfile = p._build_caddyfile(
        domain="vpn.example.com",
        port=443,
        users=[
            {"username": "u1", "password": "p1"},
            {"username": "u2", "password": "p2"},
            {"username": "u3", "password": "p3"},
        ],
        probe_secret="s",
    )
    lines = caddyfile.splitlines()
    auth_lines = [l for l in lines if "basic_auth" in l]
    assert len(auth_lines) == 3


def test_on_enable_only_validates_prepared_tls():
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    with patch.object(p, "_resolve_certs", return_value=("/cert", "/key")):
        p.on_enable(state)


def test_on_enable_raises_error_without_domain():
    """on_enable() бросает ValueError, если домен не указан."""
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")], domain="")
    with patch("hydra.ui.tui.prompt", return_value=""), patch("hydra.ui.tui.confirm", return_value=False):
        try:
            p.on_enable(state)
            assert False, "Должно было выброситься ValueError"
        except ValueError:
            pass


def test_on_disable_closes_firewall():
    """on_disable() закрывает порт 443."""
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    with patch("hydra.utils.firewall.close_tcp") as mock_close, patch("subprocess.run"):
        p.on_disable(state)
        mock_close.assert_called_once_with(443, "naive")


def test_connected_clients_parses_ss():
    """connected_clients() парсит ss output и группирует по IP."""
    p = NaivePlugin()
    mock_ss = (
        "0      0      10.0.0.1:443    203.0.113.5:58291\n"
        "0      0      10.0.0.1:443    203.0.113.5:58292\n"
        "0      0      10.0.0.1:443    198.51.100.1:59001\n"
    )
    with patch("shutil.which", return_value="/usr/bin/ss"), patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(stdout=mock_ss, returncode=0)
        clients = p.connected_clients()
        assert len(clients) == 2
        ips = {c["email"].split(" ")[0] for c in clients}
        assert "203.0.113.5" in ips
        assert "198.51.100.1" in ips


def test_status_shows_traffic():
    """status() показывает Общий трафик в info."""
    p = NaivePlugin()
    with (
        patch.object(NaivePlugin, "_installed", return_value=True),
        patch("subprocess.run") as mock_run,
        patch.object(NaivePlugin, "_get_total_traffic", return_value=1048576),
    ):
        mock_run.return_value = MagicMock(stdout="active\n", returncode=0)
        with patch("hydra.plugins.naive.plugin.CADDYFILE") as mock_cfg:
            mock_cfg.exists.return_value = True
            s = p.status()
            assert "Общий трафик" in s.info
            assert "1.00 MB" in s.info["Общий трафик"]


def test_tls_config_uses_central_resolver_and_builds_caddyfile():
    p = NaivePlugin()
    with patch("pathlib.Path.exists", return_value=True):
        cert, key = p._resolve_certs("my.example.com", PluginState())
        assert cert == "/etc/letsencrypt/live/my.example.com/fullchain.pem"
        assert key == "/etc/letsencrypt/live/my.example.com/privkey.pem"

    caddyfile = p._build_caddyfile(
        domain="my.example.com",
        port=443,
        users=[],
        probe_secret="",
        cert_file="/path/to/cert.pem",
        key_file="/path/to/key.pem",
    )
    assert "tls /path/to/cert.pem /path/to/key.pem" in caddyfile
    assert "on_demand" not in caddyfile


def test_traffic_parses_caddy_access_logs(tmp_path):
    p = NaivePlugin()
    user = _make_user("user_email@example.com", uuid="uuid-a")
    state = _make_state([user])

    caddy_username = p._derive_username(user)

    log_content = (
        f'{{"ts":1698246377,"user_id":"{caddy_username}","size":1000,"bytes_read":200}}\n'
        f'{{"ts":1698246378,"user_id":"{caddy_username}","size":1500}}\n'
        f'{{"ts":1698246379,"user_id":"other_user","size":5000}}\n'
        f'{{"ts":1698246380,"user":"{caddy_username}","size":500}}\n'
        f"invalid json\n"
    )

    log_file = tmp_path / "access.log"
    log_file.write_text(log_content, encoding="utf-8")

    with patch.object(p, "_installed", return_value=True), patch("hydra.plugins.naive.plugin.LOG_DIR", tmp_path):
        traffic_data = p.traffic(state)
        assert traffic_data == {"user_email@example.com": 3200}


def test_traffic_service_uses_log_cursor_without_double_counting(tmp_path):
    p = NaivePlugin()
    user = _make_user("user_email@example.com", uuid="uuid-a")
    state = _make_state([user])
    username = p._derive_username(user)
    log_file = tmp_path / "access.log"
    log_file.write_text(
        f'{{"user_id":"{username}","size":1000,"bytes_read":250}}\n',
        encoding="utf-8",
    )

    _ingest_naive_access_logs(state, tmp_path)
    _ingest_naive_access_logs(state, tmp_path)
    with log_file.open("a", encoding="utf-8") as handle:
        handle.write(
            f'{{"user_id":"{username}","size":500,"bytes_read":100}}\n',
        )
    _ingest_naive_access_logs(state, tmp_path)

    assert user.credentials["naive"]["traffic_used_bytes"] == 1850
    assert user.credentials["naive"]["traffic_rx_bytes"] == 1500
    assert user.credentials["naive"]["traffic_tx_bytes"] == 350


def test_recent_connections_uses_completed_caddy_connect_records(tmp_path):
    p = NaivePlugin()
    user = _make_user("user_email@example.com", uuid="uuid-a")
    state = _make_state([user])
    username = p._derive_username(user)
    now = time.time()
    records = [
        {"ts": now - 30, "user_id": username, "size": 1000, "bytes_read": 200, "request": {"method": "CONNECT"}},
        {"ts": now - 10, "user_id": username, "size": 500, "bytes_read": 100, "request": {"method": "CONNECT"}},
        {"ts": now - 600, "user_id": username, "size": 9999, "bytes_read": 9999, "request": {"method": "CONNECT"}},
        {"ts": now - 5, "user_id": username, "size": 9999, "bytes_read": 9999, "request": {"method": "GET"}},
    ]
    (tmp_path / "access.log").write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    with patch("hydra.plugins.naive.plugin.LOG_DIR", tmp_path):
        rows = p.recent_connections(state)

    assert len(rows) == 1
    assert rows[0]["email"] == user.email
    assert rows[0]["online"] is False
    assert rows[0]["connections"] == 2
    assert rows[0]["rx"] == 1500
    assert rows[0]["tx"] == 300


# === QUIC tests ===


def _make_state_with_network(users, domain="example.com", network="tcp"):
    state = _make_state(users, domain)
    state.protocols["naive"].config["network"] = network
    return state


def test_client_link_quic_mode():
    """При network=quic ссылка начинается с naive+quic://."""
    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state_with_network([user], network="quic")
    link = p.client_link(user, state)
    assert link.startswith("naive+quic://")
    assert "example.com:443" in link
    assert "uot=1" in link


def test_client_links_both_mode():
    """client_links() возвращает 2 ссылки при network=both."""
    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state_with_network([user], network="both")
    links = p.client_links(user, state)
    assert len(links) == 2
    schemes = [l.split("://")[0] for l in links]
    assert "naive+https" in schemes
    assert "naive+quic" in schemes
    assert all("uot=1" in l for l in links)


def test_client_links_tcp_mode():
    """client_links() возвращает 1 ссылку при network=tcp."""
    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state_with_network([user], network="tcp")
    links = p.client_links(user, state)
    assert len(links) == 1
    assert links[0].startswith("naive+https://")
    assert "uot=1" in links[0]


def test_client_links_omit_uot_when_disabled():
    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state_with_network([user], network="both")
    state.protocols["naive"].config["uot"] = False
    assert "uot=" not in p.client_link(user, state)
    links = p.client_links(user, state)
    assert len(links) == 2
    assert all("uot=" not in l for l in links)


def test_generate_client_config_quic():
    """Конфиг с network=quic содержит quic outbound без alpn."""
    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state_with_network([user], network="quic")
    cfg = json.loads(p.generate_client_config(user, state))
    naive_outs = [o for o in cfg["outbounds"] if o["type"] == "naive"]
    assert len(naive_outs) == 1
    assert "network" not in naive_outs[0]
    assert naive_outs[0]["quic"] is True
    assert "alpn" not in naive_outs[0].get("tls", {})
    assert naive_outs[0]["udp_over_tcp"] == {"enabled": True, "version": 2}


def test_generate_client_config_both():
    """Конфиг с network=both содержит 2 outbound-а."""
    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state_with_network([user], network="both")
    cfg = json.loads(p.generate_client_config(user, state))
    naive_outs = [o for o in cfg["outbounds"] if o["type"] == "naive"]
    assert len(naive_outs) == 2
    assert {o["quic"] for o in naive_outs} == {False, True}
    assert all(o["udp_over_tcp"] == {"enabled": True, "version": 2} for o in naive_outs)


def test_generate_client_config_omits_udp_over_tcp_when_disabled():
    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state_with_network([user], network="both")
    state.protocols["naive"].config["uot"] = False
    cfg = json.loads(p.generate_client_config(user, state))
    naive_outs = [o for o in cfg["outbounds"] if o["type"] == "naive"]
    assert len(naive_outs) == 2
    assert all("udp_over_tcp" not in o for o in naive_outs)


def test_set_transport_rejects_trusttunnel_quic_conflict_without_mutation():
    """Конфликт UDP/443 отклоняется до apply/save и не меняет режим в TUI."""
    p = NaivePlugin()
    state = _make_state_with_network([], network="tcp")
    state.protocols["trusttunnel"] = PluginState(
        enabled=True,
        config={"transport": "quic", "domain": "tt.example.com"},
    )

    assert p.set_transport(state, "quic") is False

    assert state.protocols["naive"].config["network"] == "tcp"


def test_set_transport_only_updates_desired_state():
    p = NaivePlugin()
    state = _make_state_with_network([], network="tcp")

    assert p.set_transport(state, "quic") is True
    assert state.protocols["naive"].config["network"] == "quic"


def test_set_domain_normalizes_network_domain_without_runtime_side_effects():
    plugin = NaivePlugin()
    state = _make_state_with_network([], domain="old.example.com")

    assert plugin.set_domain(state, "  VPN.Example.COM. ") is True
    assert state.network.domain == "vpn.example.com"


def test_set_domain_rejects_invalid_value_without_mutation():
    plugin = NaivePlugin()
    state = _make_state_with_network([], domain="old.example.com")

    try:
        plugin.set_domain(state, "https://bad domain")
        assert False, "invalid domain must be rejected"
    except ValueError:
        pass

    assert state.network.domain == "old.example.com"


def test_apply_reconciles_quic_firewall(tmp_path):
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    state.protocols["naive"].config["network"] = "quic"
    p._pending_cfg = "test"
    config_dir = tmp_path / "config"
    log_dir = tmp_path / "logs"
    data_dir = tmp_path / "data"
    with (
        patch("hydra.plugins.naive.plugin.CFG_DIR", config_dir),
        patch("hydra.plugins.naive.plugin.LOG_DIR", log_dir),
        patch(
            "hydra.plugins.naive.plugin.CADDYFILE",
            config_dir / "Caddyfile",
        ),
        patch("hydra.plugins.naive.plugin.DATA_DIR", data_dir),
        patch.object(p, "_create_fake_site"),
        patch.object(p, "_validate_caddy", return_value=""),
        patch("hydra.plugins.naive.plugin.HOST.run", return_value=MagicMock(returncode=0)),
        patch("hydra.plugins.naive.plugin.time.sleep"),
        patch.object(p, "_sync_transport_firewall") as reconcile,
    ):
        assert p.apply(state)
    assert data_dir.is_dir()
    reconcile.assert_called_once_with("quic")


def test_build_caddyfile_without_uot_keeps_the_rest_of_the_proxy_surface():
    p = NaivePlugin()
    caddyfile = p._build_caddyfile(
        domain="vpn.example.com",
        port=443,
        users=[{"username": "testuser", "password": "testpass"}],
        uot=False,
    )

    assert "passthrough_uot" not in caddyfile
    assert "upstream socks5://127.0.0.1:1080" in caddyfile
    assert "probe_resistance" in caddyfile
    assert "basic_auth testuser testpass" in caddyfile


def test_set_uot_validates_and_persists():
    p = NaivePlugin()
    state = AppState(
        protocols={"naive": PluginState(enabled=True, config={})},
    )

    assert p.set_uot(state, False) is True
    assert state.protocols["naive"].config["uot"] is False
    assert p.set_uot(state, False) is False
    assert p.set_uot(state, "on") is True
    assert state.protocols["naive"].config["uot"] is True
    with pytest.raises(ValueError):
        p.set_uot(state, "maybe")


def test_apply_rebuilds_the_binary_when_the_setting_and_the_build_disagree(tmp_path):
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    state.protocols["naive"].config["uot"] = False
    p._pending_cfg = "test"
    config_dir = tmp_path / "config"
    log_dir = tmp_path / "logs"
    data_dir = tmp_path / "data"

    with (
        patch("hydra.plugins.naive.plugin.CFG_DIR", config_dir),
        patch("hydra.plugins.naive.plugin.LOG_DIR", log_dir),
        patch("hydra.plugins.naive.plugin.CADDYFILE", config_dir / "Caddyfile"),
        patch("hydra.plugins.naive.plugin.DATA_DIR", data_dir),
        patch.object(p, "_create_fake_site"),
        patch.object(p, "_built_for_uot", return_value=True),
        patch.object(p, "_validate_caddy", return_value=""),
        patch.object(p, "_download_binary", return_value=True) as rebuild,
        patch("hydra.plugins.naive.plugin.HOST.run", return_value=MagicMock(returncode=0)),
        patch("hydra.plugins.naive.plugin.time.sleep"),
        patch.object(p, "_sync_transport_firewall"),
    ):
        assert p.apply(state)

    # The fork is installed but UoT is off: only a rebuild removes that path.
    assert rebuild.call_args.kwargs == {"uot": False}


def test_naive_status_respects_disabled_state_and_apply_skips_rebuild_on_syntax_error(tmp_path):
    p = NaivePlugin()
    state = _make_state([_make_user("a@x.com", uuid="uuid-a")])
    state.protocols["naive"].enabled = False
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text("existing", encoding="utf-8")

    with (
        patch.object(NaivePlugin, "_installed", return_value=True),
        patch("hydra.plugins.naive.plugin.CADDYFILE", caddyfile),
        patch("subprocess.run", return_value=MagicMock(stdout="inactive\n", returncode=3)),
    ):
        assert p.status(state).enabled is False

    config_dir = tmp_path / "config"
    log_dir = tmp_path / "logs"
    data_dir = tmp_path / "data"
    fake_bin = tmp_path / "caddy-naive"
    fake_bin.write_text("bin", encoding="utf-8")
    p._pending_cfg = ""
    with (
        patch("hydra.plugins.naive.plugin.CFG_DIR", config_dir),
        patch("hydra.plugins.naive.plugin.LOG_DIR", log_dir),
        patch("hydra.plugins.naive.plugin.CADDYFILE", config_dir / "Caddyfile"),
        patch("hydra.plugins.naive.plugin.DATA_DIR", data_dir),
        patch("hydra.plugins.naive.plugin.BIN_PATH", fake_bin),
        patch.object(p, "_resolve_certs", return_value=("/cert.pem", "/key.pem")),
        patch.object(p, "_create_fake_site"),
        patch.object(p, "_built_for_uot", return_value=True),
        patch.object(p, "_validate_caddy", return_value="syntax error on line 3"),
        patch.object(p, "_download_binary") as rebuild,
    ):
        assert p.apply(state) is False

    rebuild.assert_not_called()


def test_naive_traffic_prefers_stored_credentials_after_refresh():
    p = NaivePlugin()
    user_a = _make_user("a@x.com", uuid="uuid-a")
    user_b = _make_user("b@x.com", uuid="uuid-b")
    user_a.credentials["naive"] = {"traffic_used_bytes": 0}
    user_b.credentials["naive"] = {"traffic_used_bytes": 2048}
    state = _make_state([user_a, user_b])

    with patch("hydra.plugins.naive.access_logs.read_traffic") as legacy_reader:
        assert p.traffic(state) == {"b@x.com": 2048}

    legacy_reader.assert_not_called()


def test_recent_connections_skips_stale_gz_archives_by_mtime(tmp_path):
    import os
    from hydra.plugins.naive.access_logs import recent_connections

    p = NaivePlugin()
    user = _make_user("a@x.com", uuid="uuid-a")
    state = _make_state([user])
    stale_gz = tmp_path / "access.log.1.gz"
    stale_gz.write_bytes(b"not-even-valid-gzip")
    old_ts = 1_000_000.0
    os.utime(stale_gz, (old_ts, old_ts))

    rows = recent_connections(
        state,
        log_dir=tmp_path,
        derive_username=p._derive_username,
        now=old_ts + 1000,
        window_seconds=300,
    )
    assert rows == []

