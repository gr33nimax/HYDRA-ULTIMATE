"""TSK-001: каркас протокола VLESS через внешний CDN."""

from unittest.mock import patch

import pytest

from hydra.core.state import AppState
from hydra.core.state_models import PluginState
from hydra.plugins.defaults import default_plugins
from hydra.contracts.vless_cdn import (
    DEFAULT_MEDIA_MODE,
    DEFAULT_XHTTP_PATH,
    MIN_PATH_SEGMENTS,
    normalize_hostname,
    normalize_path,
)
from hydra.plugins.vless_cdn.plugin import PROTOCOL_NAME, VlessCdnPlugin
from hydra.services.protocol_setup import normalize_protocol_config


def _state() -> AppState:
    """Состояние с нашим протоколом и соседним, который не должен меняться.

    Framework подставляет значения по умолчанию при подготовке включения
    (`normalize_protocol_config`, отдельно покрыт тестом ниже); здесь те же
    значения кладутся напрямую, чтобы тест плагина не зависел от сервисов.
    """
    state = AppState()
    state.protocols[PROTOCOL_NAME] = PluginState(
        config={key: value for key, value in VlessCdnPlugin.meta.config_defaults},
    )
    state.protocols["snell"] = PluginState(enabled=True, config={"mode": "v5"})
    return state


def test_plugin_is_registered_with_unique_defaults():
    plugins = list(default_plugins())
    ours = [plugin for plugin in plugins if plugin.meta.name == PROTOCOL_NAME]

    assert len(ours) == 1
    assert isinstance(ours[0], VlessCdnPlugin)
    keys = [key for key, _value in ours[0].meta.config_defaults]
    assert len(keys) == len(set(keys))
    for expected in ("cdn_domain", "origin_host", "xhttp_path", "core_port"):
        assert expected in keys


def test_defaults_are_seeded_by_the_framework_path():
    seeded = normalize_protocol_config({}, VlessCdnPlugin.meta.config_defaults)

    assert seeded["xhttp_path"] == DEFAULT_XHTTP_PATH
    assert seeded["core_port"] == 0
    assert seeded["cdn_domain"] == ""

    # Значения по умолчанию не должны делиться между состояниями.
    seeded["region_country_code"] = "FI"
    fresh = normalize_protocol_config({}, VlessCdnPlugin.meta.config_defaults)
    assert fresh["region_country_code"] == ""


def test_configure_contributes_nothing_before_the_route_exists():
    fragment = VlessCdnPlugin().configure(_state())

    assert fragment.is_empty()
    assert fragment.inbounds == []


@pytest.mark.parametrize("value", ["/api/media/session", "/api/media/session/"])
def test_path_is_normalized_to_one_canonical_form(value):
    assert normalize_path(value) == DEFAULT_XHTTP_PATH


@pytest.mark.parametrize(
    "value",
    ["", "api/media/session", "/api/session", "/assets/logo.png", "/api/ media/session", "/"],
)
def test_path_rejects_what_would_break_the_route(value):
    with pytest.raises(ValueError):
        normalize_path(value)


def test_path_needs_at_least_three_segments():
    assert MIN_PATH_SEGMENTS == 3
    with pytest.raises(ValueError):
        normalize_path("/api/session")


@pytest.mark.parametrize(
    "value",
    ["", "https://cdn.example.com", "cdn.example.com/path", "localhost", "a..b", "cdn example.com"],
)
def test_hostname_rejects_what_acme_could_not_validate(value):
    with pytest.raises(ValueError):
        normalize_hostname(value, field="CDN-домен")


def test_hostname_is_lowercased_and_keeps_its_dots():
    assert normalize_hostname("CDN.Example.COM.", field="CDN-домен") == "cdn.example.com"


def test_commands_write_only_their_own_protocol():
    state = _state()
    plugin = VlessCdnPlugin()

    assert plugin.set_cdn_domain(state, "cdn.example.com") is True
    assert plugin.set_origin_host(state, "Origin.Example.com") is True
    assert plugin.set_path(state, "/api/media/session/") is True

    config = state.protocols[PROTOCOL_NAME].config
    assert config["cdn_domain"] == "cdn.example.com"
    assert config["origin_host"] == "origin.example.com"
    assert config["xhttp_path"] == DEFAULT_XHTTP_PATH
    assert state.protocols["snell"].config == {"mode": "v5"}
    assert state.protocols["snell"].enabled is True


def test_refused_command_leaves_state_untouched():
    state = _state()
    plugin = VlessCdnPlugin()

    assert plugin.set_origin_host(state, "not a host") is False
    assert plugin.set_path(state, "/vless") is False

    config = state.protocols[PROTOCOL_NAME].config
    assert config.get("origin_host", "") == ""
    assert config["xhttp_path"] == DEFAULT_XHTTP_PATH


def test_command_without_a_state_entry_is_refused():
    assert VlessCdnPlugin().set_cdn_domain(AppState(), "cdn.example.com") is False


def test_install_requires_the_kernel():
    plugin = VlessCdnPlugin()

    with patch("hydra.core.singbox.is_installed", return_value=False):
        assert plugin.install() is False
    with patch("hydra.core.singbox.is_installed", return_value=True):
        assert plugin.install() is True


def test_the_fingerprint_command_accepts_a_known_value_and_refuses_the_rest():
    state = _state()
    plugin = VlessCdnPlugin()

    assert plugin.set_utls_fingerprint(state, "FireFox") is True
    assert state.protocols[PROTOCOL_NAME].config["utls_fingerprint"] == "firefox"
    assert state.protocols["snell"].config == {"mode": "v5"}, "команда пишет только своё"

    assert plugin.set_utls_fingerprint(state, "quantum") is False
    assert state.protocols[PROTOCOL_NAME].config["utls_fingerprint"] == "firefox", "отказ не меняет state"

    assert plugin.set_utls_fingerprint(state, "none") is True
    assert state.protocols[PROTOCOL_NAME].config["utls_fingerprint"] == "none"


def test_summary_and_status_report_what_the_operator_set():
    state = _state()
    plugin = VlessCdnPlugin()
    plugin.set_cdn_domain(state, "cdn.example.com")
    plugin.set_origin_host(state, "origin.example.com")
    state.protocols[PROTOCOL_NAME].enabled = True

    assert plugin.get_summary(state) == {
        "cdn_domain": "cdn.example.com",
        "origin_host": "origin.example.com",
        "xhttp_path": DEFAULT_XHTTP_PATH,
        "core_port": 0,
        "media_mode": DEFAULT_MEDIA_MODE,
        "ready": True,
    }

    with (
        patch("hydra.core.singbox.is_installed", return_value=True),
        patch("hydra.core.singbox.is_running", return_value=True),
        patch("hydra.core.sni_router.is_active", return_value=True),
    ):
        status = plugin.status(state)
    assert status.enabled is True
    assert status.running is True
    assert status.port == 0, "без выбранного порта строка порта в обзоре пустая"
    assert status.info["origin_host"] == "origin.example.com"

    with (
        patch("hydra.core.singbox.is_installed", return_value=True),
        patch("hydra.core.singbox.is_running", return_value=False),
        patch("hydra.core.sni_router.is_active", return_value=True),
    ):
        assert plugin.status(state).running is False
        assert plugin.healthcheck_for_state(state).healthy is False

    state.protocols[PROTOCOL_NAME].config["core_port"] = 34123
    assert plugin.status(state).port == 34123, "обзор показывает порт ядра из состояния"


def test_status_is_not_running_until_both_names_are_set():
    state = _state()
    plugin = VlessCdnPlugin()
    state.protocols[PROTOCOL_NAME].enabled = True

    with (
        patch("hydra.core.singbox.is_installed", return_value=True),
        patch("hydra.core.singbox.is_running", return_value=True),
        patch("hydra.core.sni_router.is_active", return_value=True),
    ):
        assert plugin.status(state).running is False
    assert plugin.get_summary(state)["ready"] is False


def test_status_installed_follows_the_kernel_not_a_stale_flag():
    # Regression: an enabled protocol whose persisted installed flag went stale
    # must still report installed from the kernel, or drift=missing sticks and
    # `apply` cannot clear it (reconcile does not install dependencies).
    state = _state()
    plugin = VlessCdnPlugin()
    state.protocols[PROTOCOL_NAME].enabled = True
    state.protocols[PROTOCOL_NAME].installed = False

    with patch("hydra.core.singbox.is_installed", return_value=True):
        assert plugin.status(state).installed is True
    with patch("hydra.core.singbox.is_installed", return_value=False):
        assert plugin.status(state).installed is False


# ── cam_source_url (TSK-07) ───────────────────────────────────────────────


def test_camera_source_defaults_to_empty_and_is_listed():
    keys = [key for key, _value in VlessCdnPlugin.meta.config_defaults]
    assert "cam_source_url" in keys
    assert dict(VlessCdnPlugin.meta.config_defaults)["cam_source_url"] == ""


def test_an_empty_camera_source_clears_it():
    state = _state()
    plugin = VlessCdnPlugin()

    assert plugin.set_cam_source_url(state, "https://1.1.1.1/cam.m3u8") is True
    assert plugin.set_cam_source_url(state, "   ") is True
    assert state.protocols[PROTOCOL_NAME].config["cam_source_url"] == ""


@pytest.mark.parametrize(
    "url",
    ["https://1.1.1.1/live/stream.m3u8", "rtsp://1.1.1.1:554/stream"],
)
def test_a_public_source_is_accepted(url):
    # Поток умеет HLS и RTSP; проверяем только форму и SSRF — разбор входа забота ffmpeg.
    state = _state()
    plugin = VlessCdnPlugin()

    assert plugin.set_cam_source_url(state, url) is True
    assert state.protocols[PROTOCOL_NAME].config["cam_source_url"] == url


@pytest.mark.parametrize(
    "url",
    ["http://1.1.1.1/mjpg/video.mjpg", "https://www.youtube.com/watch?v=abc"],
)
def test_a_source_the_browser_cannot_play_is_refused(url):
    # MJPEG и YouTube сохранились бы и молча дали пустой плеер: ни HLS, ни MSE их не несут.
    # Отказ обязан быть на входе, а не обнаруживаться зрителем.
    state = _state()
    plugin = VlessCdnPlugin()

    assert plugin.set_cam_source_url(state, url) is False
    assert state.protocols[PROTOCOL_NAME].config.get("cam_source_url", "") == ""


def test_a_hostname_source_is_accepted_when_it_resolves_publicly():
    state = _state()
    plugin = VlessCdnPlugin()
    resolve = lambda _host: ["93.184.216.34"]  # noqa: E731

    assert plugin.set_cam_source_url(state, "https://cam.example/live/stream.m3u8", resolve=resolve) is True


def test_a_hostname_source_that_resolves_privately_is_refused():
    state = _state()
    plugin = VlessCdnPlugin()
    resolve = lambda _host: ["10.0.0.5"]  # noqa: E731

    assert plugin.set_cam_source_url(state, "https://cam.example/live/stream.m3u8", resolve=resolve) is False
    assert state.protocols[PROTOCOL_NAME].config["cam_source_url"] == ""


@pytest.mark.parametrize(
    "url",
    [
        "ftp://cam.example/x.m3u8",
        "file:///etc/passwd",
        "http://10.0.0.1/x.m3u8",
        "https://127.0.0.1/x.m3u8",
        "https://192.168.0.10/x.m3u8",
        "not a url",
    ],
)
def test_a_refused_camera_source_leaves_the_config_untouched(url):
    state = _state()
    plugin = VlessCdnPlugin()

    assert plugin.set_cam_source_url(state, url) is False
    assert state.protocols[PROTOCOL_NAME].config["cam_source_url"] == ""


def test_camera_source_command_without_a_state_entry_is_refused():
    assert VlessCdnPlugin().set_cam_source_url(AppState(), "https://1.1.1.1/x.m3u8") is False


def test_prepare_enable_provisions_keys_port_and_origin_cert_and_node_preserves_them():
    from hydra.core.state_models import User
    from hydra.services.managed_nodes.apply import _is_private_material_key
    from hydra.services.protocol_setup import ProtocolSetupService
    from hydra.ui._menus.node_protocol_fields import PROTOCOL_FIELDS, preflight_protocol

    plugin = VlessCdnPlugin()
    state = AppState(
        users=[User(email="alice@example.com", uuid="11111111-1111-4111-8111-111111111111")],
        protocols={
            PROTOCOL_NAME: PluginState(
                enabled=True,
                installed=True,
                config={"cdn_domain": "cdn.example.com", "origin_host": "origin.example.com"},
            )
        },
    )
    ensured_domains: list[str] = []

    class FakeCerts:
        def ensure(self, domain: str, _config: dict) -> tuple[str, str]:
            ensured_domains.append(domain)
            return f"/etc/letsencrypt/live/{domain}/fullchain.pem", f"/etc/letsencrypt/live/{domain}/privkey.pem"

    ProtocolSetupService(certificates=FakeCerts(), get_plugin=lambda n: plugin if n == PROTOCOL_NAME else None).prepare_enable(
        state, PROTOCOL_NAME
    )

    cfg = state.protocols[PROTOCOL_NAME].config
    assert ensured_domains == ["origin.example.com"]
    assert cfg["xhttp_path"] == DEFAULT_XHTTP_PATH
    assert int(cfg["core_port"]) > 0
    assert cfg["encryption_private_key"] and cfg["encryption_public_key"]
    assert cfg["uplink_data_key"]
    assert not plugin.configure(state).is_empty()

    # Invalid uplink_data_key must degrade safely in configure() just like client.py
    cfg["uplink_data_key"] = "bad header\nkey"
    fragment = plugin.configure(state)
    assert fragment.inbounds[0]["transport"]["uplink_data_key"] == "X-Data"

    # Node wizard defaults & preflight validation
    fields = {item.key: item for item in PROTOCOL_FIELDS[PROTOCOL_NAME]}
    assert fields["xhttp_path"].default == DEFAULT_XHTTP_PATH
    assert fields["origin_host"].required is True
    assert "разными" in preflight_protocol(PROTOCOL_NAME, {"cdn_domain": "a.example.com", "origin_host": "a.example.com"})
    assert "/api/media/" in preflight_protocol(
        PROTOCOL_NAME, {"cdn_domain": "cdn.example.com", "origin_host": "origin.example.com", "xhttp_path": "/xhttp"}
    )
    assert preflight_protocol(
        PROTOCOL_NAME, {"cdn_domain": "cdn.example.com", "origin_host": "origin.example.com", "xhttp_path": DEFAULT_XHTTP_PATH}
    ) == ""

    # Node re-sync must preserve generated public keys, certs, port, and uplink header
    for key in ("encryption_private_key", "encryption_public_key", "cert_file", "key_file", "uplink_data_key", "core_port"):
        assert _is_private_material_key(key) is True

