"""tests/test_shadowtls_plugin.py — Tests for ShadowTLS plugin."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from hydra.plugins.shadowtls.plugin import ShadowTLSPlugin, SHADOWTLS_SNI_PRESETS
from hydra.ui._menus.plugin_settings import choose_shadowtls_sni
from hydra.plugins.base import PluginCategory, ConfigFragment
from hydra.contracts.plugin_config import validate_fragment
from hydra.core.state import AppState, User, PluginState


def _state(users=None, handshake_sni="google.com", naive_enabled=False, naive_domain="naive.example.com"):
    s = AppState()
    s.network.domain = naive_domain
    s.network.server_ip = "203.0.113.10"
    s.protocols["naive"] = PluginState(enabled=naive_enabled)
    s.protocols["shadowtls"] = PluginState(enabled=True, config={"handshake_sni": handshake_sni})
    if users:
        s.users = users
    return s


def _user(email, uuid="u1", blocked=False):
    return User(email=email, uuid=uuid, blocked=blocked)


def test_meta():
    p = ShadowTLSPlugin()
    assert p.meta.name == "shadowtls"
    assert p.meta.category == PluginCategory.TRANSPORT
    assert p.meta.needs_domain is False


def test_sni_presets_are_unique_hostnames():
    domains = [domain for domain, _label in SHADOWTLS_SNI_PRESETS]
    labels = [label for _domain, label in SHADOWTLS_SNI_PRESETS]
    assert len(domains) == len(set(domains))
    assert all("." in domain and "://" not in domain for domain in domains)
    assert domains[0] == "www.google.com"
    assert labels[0].startswith("Проверенный")
    assert any(label.startswith("Россия") for label in labels)
    assert "vk.ru" in domains
    assert {"www.apple.com", "www.cloudflare.com", "www.amazon.com", "vk.com"}.isdisjoint(domains)


def test_choose_handshake_sni_supports_preset_and_custom_domain():
    mock_prompt = MagicMock()
    assert choose_shadowtls_sni(
        choose=lambda options, title: "1",
        ask=mock_prompt,
    ) == SHADOWTLS_SNI_PRESETS[0][0]
    mock_prompt.assert_not_called()

    custom_key = str(len(SHADOWTLS_SNI_PRESETS) + 1)
    assert choose_shadowtls_sni(
        choose=lambda options, title: custom_key,
        ask=lambda message: " custom.example.com ",
    ) == "custom.example.com"


def test_configure_returns_inbound():
    """configure() generates ConfigFragment with shadowtls and trojan inbounds."""
    p = ShadowTLSPlugin()
    state = _state([_user("a@x.com", uuid="uuid-a")], naive_enabled=True)

    frag = p.configure(state)

    assert isinstance(frag, ConfigFragment)
    assert len(frag.inbounds) == 2
    
    stls = [i for i in frag.inbounds if i["type"] == "shadowtls"][0]
    trojan = [i for i in frag.inbounds if i["type"] == "trojan"][0]

    assert stls["tag"] == "shadowtls-in"
    assert stls["listen"] == "127.0.0.1"
    assert stls["listen_port"] == 20446
    assert stls["version"] == 3
    assert stls["detour"] == "shadowtls-trojan-in"
    assert stls["strict_mode"] is True
    assert stls["handshake"]["server"] == "google.com"

    assert trojan["tag"] == "shadowtls-trojan-in"
    assert "listen" not in trojan
    assert "listen_port" not in trojan
    validate_fragment(frag)


def test_configure_users_in_inbounds():
    """All active users are in shadowtls and trojan users list."""
    p = ShadowTLSPlugin()
    state = _state([
        _user("a@x.com", uuid="u1"),
        _user("b@x.com", uuid="u2"),
    ])

    frag = p.configure(state)
    stls = [i for i in frag.inbounds if i["type"] == "shadowtls"][0]
    trojan = [i for i in frag.inbounds if i["type"] == "trojan"][0]

    names_stls = [u["name"] for u in stls["users"]]
    names_trojan = [u["name"] for u in trojan["users"]]

    assert "a@x.com" in names_stls
    assert "b@x.com" in names_stls
    assert "a@x.com" in names_trojan
    assert "b@x.com" in names_trojan


def test_shadowtls_and_trojan_credentials_stay_server_compatible():
    """Client credentials must not rotate independently of applied config."""
    p = ShadowTLSPlugin()
    user = _user("a@x.com", uuid="uuid-a")
    state = _state([user])

    frag = p.configure(state)
    stls = next(i for i in frag.inbounds if i["type"] == "shadowtls")
    trojan = next(i for i in frag.inbounds if i["type"] == "trojan")
    client = json.loads(p.generate_client_config(user, state))
    stls_out = next(o for o in client["outbounds"] if o["type"] == "shadowtls")
    trojan_out = next(o for o in client["outbounds"] if o["type"] == "trojan")

    assert stls["users"][0]["password"] == trojan["users"][0]["password"]
    assert stls_out["password"] == stls["users"][0]["password"]
    assert trojan_out["password"] == trojan["users"][0]["password"]


def test_configure_skips_blocked():
    """Blocked users do not get included in the configure output."""
    p = ShadowTLSPlugin()
    state = _state([
        _user("a@x.com", uuid="u1"),
        _user("b@x.com", uuid="u2", blocked=True),
    ])

    frag = p.configure(state)
    stls = [i for i in frag.inbounds if i["type"] == "shadowtls"][0]
    assert len(stls["users"]) == 1
    assert stls["users"][0]["name"] == "a@x.com"


def test_configure_empty_no_sni():
    """Empty config fragment returned when no handshake_sni is configured."""
    p = ShadowTLSPlugin()
    state = _state([_user("a@x.com")])
    state.protocols["shadowtls"].config["handshake_sni"] = ""

    frag = p.configure(state)
    assert frag.inbounds == []


def test_configure_empty_no_users():
    """Empty config fragment returned when there are no users."""
    p = ShadowTLSPlugin()
    state = _state([])

    frag = p.configure(state)
    assert frag.inbounds == []


def test_install_checks_singbox():
    """install() checks if sing-box is installed."""
    p = ShadowTLSPlugin()
    with patch("hydra.core.singbox.is_installed", return_value=True):
        assert p.install() is True
    with patch("hydra.core.singbox.is_installed", return_value=False):
        assert p.install() is False


def test_on_user_add_sets_credentials():
    """on_user_add sets stls_password and trojan_password in user credentials."""
    p = ShadowTLSPlugin()
    user = _user("a@x.com", uuid="uuid-a")
    state = _state([user])
    p.on_user_add(user, state)

    assert "shadowtls" in user.credentials
    assert user.credentials["shadowtls"]["username"] == "a@x.com"
    assert len(user.credentials["shadowtls"]["stls_password"]) > 0
    assert len(user.credentials["shadowtls"]["trojan_password"]) > 0


def test_client_link_valid():
    """client_link() returns a valid trojan:// link with shadow-tls plugin."""
    p = ShadowTLSPlugin()
    state = _state()
    user = _user("a@x.com", uuid="uuid-a")
    link = p.client_link(user, state)

    assert link.startswith("trojan://")
    assert "@203.0.113.10:443" in link
    assert "naive.example.com" not in link
    assert "plugin=shadow-tls" in link
    assert "plugin-opts=" in link


def test_generate_client_config_json():
    """generate_client_config() returns valid client sing-box JSON configuration."""
    p = ShadowTLSPlugin()
    state = _state()
    user = _user("a@x.com", uuid="uuid-a")
    cfg = p.generate_client_config(user, state)

    parsed = json.loads(cfg)
    trojan_out = [o for o in parsed["outbounds"] if o["type"] == "trojan"][0]
    stls_out = [o for o in parsed["outbounds"] if o["type"] == "shadowtls"][0]

    assert trojan_out["server_port"] == 443
    assert trojan_out["server"] == "203.0.113.10"
    assert trojan_out["detour"] == stls_out["tag"]
    assert stls_out["tls"]["server_name"] == "google.com"
    assert stls_out["version"] == 3


def test_domain_conflict_check():
    """A local handshake SNI is rejected before firewall changes."""
    p = ShadowTLSPlugin()
    state = _state(naive_enabled=False, naive_domain="conflict.com")
    state.protocols["shadowtls"].config["handshake_sni"] = "conflict.com"

    with patch("hydra.utils.firewall.open_tcp") as mock_open, \
         patch("subprocess.run"):
        with pytest.raises(ValueError) as excinfo:
            p.on_enable(state)
        assert "принадлежит этому серверу" in str(excinfo.value)
        mock_open.assert_not_called()


def test_set_handshake_sni_only_updates_desired_state():
    p = ShadowTLSPlugin()
    state = _state(handshake_sni="old.example.com")
    state.protocols["shadowtls"].enabled = False

    with patch.object(p, "_probe_handshake_sni") as mock_probe:
        assert p.set_handshake_sni(state, "YA.RU.") is True

    assert state.protocols["shadowtls"].config["handshake_sni"] == "ya.ru"
    mock_probe.assert_called_once_with("ya.ru")


def test_invalid_handshake_sni_does_not_mutate_state():
    p = ShadowTLSPlugin()
    state = _state(handshake_sni="old.example.com")

    with pytest.raises(ValueError):
        p.set_handshake_sni(state, state.network.domain)
    assert state.protocols["shadowtls"].config["handshake_sni"] == "old.example.com"


def test_probe_handshake_sni_rejects_non_tls13_target():
    p = ShadowTLSPlugin()
    raw = MagicMock()
    raw.__enter__.return_value = raw
    tls = MagicMock()
    tls.__enter__.return_value = tls
    tls.version.return_value = "TLSv1.2"
    context = MagicMock()
    context.wrap_socket.return_value = tls

    with patch("socket.create_connection", return_value=raw), \
         patch("ssl.create_default_context", return_value=context):
        with pytest.raises(ValueError, match="не согласовал TLS 1.3"):
            p._probe_handshake_sni("legacy.example.com")


def test_existing_local_handshake_sni_is_rejected():
    p = ShadowTLSPlugin()
    state = _state(handshake_sni="NAIVE.EXAMPLE.COM.")

    with patch("hydra.utils.firewall.open_tcp") as mock_open, \
         patch("subprocess.run"):
        with pytest.raises(ValueError, match="циклическое подключение"):
            p.on_enable(state)
        mock_open.assert_not_called()


def test_client_link_formats_ipv6_server_ip():
    p = ShadowTLSPlugin()
    state = _state()
    state.network.server_ip = "2001:db8::10"

    link = p.client_link(_user("a@x.com", uuid="uuid-a"), state)

    assert "@[2001:db8::10]:443" in link


def test_on_enable_opens_firewall():
    """on_enable() opens tcp port 443 and sets enable flag."""
    p = ShadowTLSPlugin()
    state = _state()

    with patch("hydra.utils.firewall.open_tcp") as mock_open, \
         patch("subprocess.run"):
        p.on_enable(state)
        mock_open.assert_called_once_with(443, "shadowtls")
        assert state.protocols["shadowtls"].enabled is True


def test_on_disable_defers_rebuild():
    """on_disable() sets enabled flag to False and removes rules."""
    p = ShadowTLSPlugin()
    state = _state()

    with patch("subprocess.run"):
        p.on_disable(state)
        assert state.protocols["shadowtls"].enabled is True


def test_status_delegates_to_singbox():
    """status() returns accurate runtime status of the plugin."""
    p = ShadowTLSPlugin()
    with patch("hydra.core.singbox.is_installed", return_value=True), \
         patch("hydra.core.singbox.is_running", return_value=True), \
         patch.object(p, "_get_total_traffic", return_value=1024):
        state = _state(naive_enabled=True)

        status = p.status(state)
        assert status.installed is True
        assert status.running is True
        assert status.enabled is True
        assert status.port == 20446
        assert status.info["Общий трафик"] == "1.00 KB"


def test_on_disable_closes_tcp_443_and_muxed_clients_ignore_443():
    p = ShadowTLSPlugin()
    state = _state(naive_enabled=True)

    with patch("hydra.utils.firewall.close_tcp") as mock_close:
        p.on_disable(state)
    mock_close.assert_called_once_with(443, "shadowtls")

    ss_output = (
        "0 0 10.0.0.1:443 198.51.100.1:50000\n"
        "0 0 127.0.0.1:20446 198.51.100.2:50001\n"
    )
    with (
        patch("shutil.which", return_value="/usr/bin/ss"),
        patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=ss_output)),
    ):
        clients = p.connected_clients(state)

    assert len(clients) == 1
    assert "198.51.100.2" in clients[0]["email"]
    assert clients[0]["rx"] == 0
    assert clients[0]["tx"] == 0


def test_status_without_state_is_runtime_only(monkeypatch) -> None:
    from hydra.core import singbox, state as state_storage

    def fail_persistence():
        raise AssertionError("plugin attempted persistence I/O")

    monkeypatch.setattr(state_storage, "load_state", fail_persistence)
    monkeypatch.setattr(singbox, "is_installed", lambda: True)
    monkeypatch.setattr(singbox, "is_running", lambda: True)

    result = ShadowTLSPlugin().status()
    assert result.installed is True
    assert result.enabled is False
    assert result.running is False
    assert result.port == 443
    assert result.info == {}


def test_status_uses_explicit_state_access(monkeypatch) -> None:
    from hydra.core import singbox

    monkeypatch.setattr(singbox, "is_installed", lambda: True)
    monkeypatch.setattr(singbox, "is_running", lambda: True)
    shadow_state = AppState(
        protocols={
            "shadowtls": PluginState(
                enabled=True,
                config={"handshake_sni": "www.google.com"},
            )
        }
    )
    shadow_plugin = ShadowTLSPlugin()
    monkeypatch.setattr(
        shadow_plugin,
        "_get_total_traffic",
        lambda: 1024,
    )

    result = shadow_plugin.status(shadow_state)
    assert result.enabled is True
    assert result.running is True
    assert result.info["Общий трафик"] == "1.00 KB"


class _ShadowRuntimeHost:
    def run(self, command, **_kwargs):
        from types import SimpleNamespace

        if command[:2] == ["ss", "-t"]:
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "ESTAB 0 127.0.0.1:443 "
                    "198.51.100.8:54321\n"
                ),
            )
        if command[0] == "iptables":
            return SimpleNamespace(returncode=0, stdout="")
        raise AssertionError(command)


def test_connected_clients_without_state_is_runtime_only(
    monkeypatch,
) -> None:
    from hydra.core import state as state_storage
    from hydra.plugins.shadowtls import plugin as shadowtls_plugin

    def fail_persistence():
        raise AssertionError("plugin attempted persistence I/O")

    monkeypatch.setattr(state_storage, "load_state", fail_persistence)
    monkeypatch.setattr(
        shadowtls_plugin.shutil,
        "which",
        lambda _name: "/usr/bin/ss",
    )
    monkeypatch.setattr(
        shadowtls_plugin,
        "HOST",
        _ShadowRuntimeHost(),
    )

    shadow = ShadowTLSPlugin().connected_clients()
    assert shadow[0]["email"] == "198.51.100.8 (1 TCP)"

