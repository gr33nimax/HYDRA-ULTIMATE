"""Generation switching for a host the core serves.

The installer-era migration commands are gone: a mode change is desired state plus the material the
endpoint carries, and the observed value is read back from the core's own configuration.
"""

import base64
import json
import struct
import zlib

from typing import Any, cast

from unittest.mock import patch

from hydra.core.state import AppState, PluginState, User
from hydra.plugins.amneziawg.constants import DEFAULT_OBFUSCATION
from hydra.plugins.amneziawg.keys import generate_private_key
from hydra.plugins.amneziawg.plugin import AmneziaWGPlugin
from hydra.plugins.amneziawg.protocol_mode import served_generation


def _state(mode="2.0", *, with_profile=True):
    profiles = (
        {
            "desktop": {
                "port": 51820,
                "network": "10.67.67.0/24",
                "server_private_key": "cHJpdmF0ZS1rZXk=",
                "obfuscation": {"Jc": "5"},
            }
        }
        if with_profile
        else {}
    )
    return AppState(
        protocols={
            "amneziawg": PluginState(
                installed=True,
                config=cast(Any, {"protocol_mode": mode, "profiles": profiles}),
            )
        }
    )


def test_protocol_mode_status_reports_the_served_generation():
    plugin = AmneziaWGPlugin()
    state = _state("3.1")

    with patch("hydra.plugins.amneziawg.protocol_mode.served_generation", return_value="3.1"):
        status = plugin.protocol_mode_status(state)

    assert status["desired"] == "3.1"
    assert status["observed"] == "3.1"
    assert status["exports"]["native_conf"] == "ready"


def test_protocol_mode_status_keeps_awg31_exports_closed_on_an_old_core():
    plugin = AmneziaWGPlugin()
    state = _state("3.1")

    with (
        patch("hydra.plugins.amneziawg.protocol_mode.served_generation", return_value="3.1"),
        patch("hydra.plugins.amneziawg.client_links.kernel_supports_awg31", return_value=False),
    ):
        exports = plugin.protocol_mode_status(state)["exports"]

    assert exports["native_conf"] == "ready"
    for key in ("singbox", "hydrabox_subscription"):
        assert exports[key].startswith("unsupported: AWG 3.1 requires a HydraCore")


def test_protocol_mode_status_allows_only_source_proven_awg30_sbe_exports():
    plugin = AmneziaWGPlugin()
    state = _state("3.0")

    with patch("hydra.plugins.amneziawg.protocol_mode.served_generation", return_value="3.0"):
        exports = plugin.protocol_mode_status(state)["exports"]

    assert exports["singbox"] == "ready"
    assert exports["hydrabox_subscription"] == "ready"
    assert exports["sn_awg"] == "unsupported: AWG 3.0 importer compatibility is unverified"


def test_awg31_core_gate_compares_real_version_strings():
    from hydra.plugins.amneziawg.client_links import kernel_supports_awg31

    def with_version(version):
        with patch("hydra.core.singbox.get_version", return_value=version):
            return kernel_supports_awg31()

    assert with_version("v1.14.0-extended-2.7.1-hydracore.12") is True
    assert with_version("v1.14.0-extended-2.7.1-hydracore.12-debug.2") is True
    # get_version() strips the leading `v`, so the gate must rank that spelling too.
    assert with_version("1.14.0-extended-2.7.1-hydracore.12-debug.11") is True
    assert with_version("v1.14.0-extended-2.7.1-hydracore.11") is False
    # The readable contract names the baseline instead of a HydraCore cycle.
    assert with_version("hydracore-sbe-1.14.0") is True
    assert with_version("hydracore-sbe-1.13.16-debug-4") is False
    assert with_version(None) is False


def _desktop_config(state: AppState) -> dict:
    """The AmneziaWG configuration block of a state built by these tests.

    Desired state is a loose mapping, so the read is narrowed once here instead of chaining
    subscripts at every assertion site.
    """
    protocol = state.protocols.get("amneziawg")
    config = protocol.config if protocol is not None else None
    assert isinstance(config, dict), "the protocol has no configuration block"
    return config


def _desktop_profile(state: AppState) -> dict:
    """The desktop profile as desired state stores it, ready to be read or mutated."""
    profiles = _desktop_config(state).get("profiles")
    profile = profiles.get("desktop") if isinstance(profiles, dict) else None
    assert isinstance(profile, dict), "the desktop profile is missing"
    return profile


def test_served_generation_reads_the_core_configuration(tmp_path):
    """The observed generation is what the core actually runs, not what state wishes for."""
    config = tmp_path / "config.json"

    def write(amnezia):
        config.write_text(
            json.dumps({"endpoints": [{"type": "wireguard", "tag": "awg-desktop", "amnezia": amnezia}]}),
            encoding="utf-8",
        )
        return served_generation(config)

    assert write({"jc": 5, "jmin": 50}) == "2.0"
    assert write({"header_protection_key": "k"}) == "3.0"
    # The pair *is* the generation, so a lone ``random_trailers`` is the mixed shape an earlier
    # release could leave behind, not a served 3.1. Reading it as 3.1 is exactly what kept a
    # cookies-enabled endpoint looking correctly configured.
    assert write({"header_protection_key": "k", "random_trailers": True}) == "3.0"
    assert (
        write(
            {
                "header_protection_key": "k",
                "random_trailers": True,
                "disable_cookies": True,
            }
        )
        == "3.1"
    )
    assert write({}) == "unavailable"
    config.unlink()
    assert served_generation(config) == "unavailable"


def test_set_protocol_mode_switches_the_served_generation_without_the_installer():
    """Entering 3.x fills the material a profile lacks; leaving it back keeps that material."""
    plugin = AmneziaWGPlugin()
    state = _state("2.0")
    assert plugin.set_protocol_mode(state, "3.1") is True
    generation = _desktop_profile(state)["generation"]
    assert "HeaderProtectionKey" in generation
    assert generation["RandomTrailers"] is True
    assert _desktop_config(state)["protocol_mode"] == "3.1"

    operator_value = generation["HeaderProtectionKey"]
    assert plugin.set_protocol_mode(state, "3.1") is False
    assert _desktop_profile(state)["generation"]["HeaderProtectionKey"] == operator_value

    assert plugin.set_protocol_mode(state, "2.0") is True
    assert _desktop_profile(state)["generation"] == generation


def test_a_31_profile_with_cookies_on_is_repaired_not_called_already_active():
    """The live case: the stored generation says 3.1 while the pair is not the one 3.1 means."""
    plugin = AmneziaWGPlugin()
    state = _state("3.1")
    profile = _desktop_profile(state)
    profile["obfuscation"] = dict(DEFAULT_OBFUSCATION)
    profile["server_private_key"] = generate_private_key()
    profile["generation"] = {"RandomTrailers": True, "DisableCookies": False}
    state.users = [_user_with_keys("a@example.com", "u1", octet="3")]

    assert plugin.set_protocol_mode(state, "3.1") is True

    material = profile["generation"]
    assert material["RandomTrailers"] is True and material["DisableCookies"] is True
    # И ссылка говорит то же самое, что сервер: концы сходятся по построению.
    assert "disable_cookies=true" in plugin.client_link(state.users[0], state)


def test_set_protocol_mode_refuses_a_profile_less_protocol():
    plugin = AmneziaWGPlugin()
    state = _state("2.0", with_profile=False)

    try:
        plugin.set_protocol_mode(state, "3.0")
    except RuntimeError as exc:
        assert "no profile" in str(exc)
    else:
        raise AssertionError("switching without a profile must be refused")


def _user_with_keys(email, uuid, octet=None):
    user = User(email=email, uuid=uuid)
    credentials = {"private_key": "private-x", "public_key": "public-x", "preshared_key": "psk-x"}
    if octet:
        credentials["address_octet"] = octet
    user.credentials["amneziawg"] = credentials
    return user


def test_switching_to_31_lifts_paddings_the_third_generation_cannot_use():
    """A profile drawn under 2.0 may carry S3=0: the switch raises it instead of failing."""
    plugin = AmneziaWGPlugin()
    state = _state("2.0")
    profile = _desktop_profile(state)
    profile["obfuscation"] = {**DEFAULT_OBFUSCATION, "S1": "14", "S2": "9", "S3": "0", "S4": "20"}
    user = _user_with_keys("a@example.com", "u1", octet="3")
    state.users = [user]

    assert plugin.set_protocol_mode(state, "3.1") is True

    obfuscation = profile["obfuscation"]
    assert obfuscation["S2"] == "12" and obfuscation["S3"] == "12"
    assert obfuscation["S1"] == "14" and obfuscation["S4"] == "20"
    # И конфигурация собирается: именно этот шаг и падал на сервере.
    endpoint = plugin.server_endpoints(state)[0]
    assert endpoint["amnezia"]["s3"] == 12
    assert "header_protection_key" in endpoint["amnezia"]


def test_second_generation_keeps_its_own_paddings():
    plugin = AmneziaWGPlugin()
    state = _state("2.0")
    profile = _desktop_profile(state)
    profile["obfuscation"] = {**DEFAULT_OBFUSCATION, "S3": "0"}

    assert plugin.set_protocol_mode(state, "3.1") is True
    assert plugin.set_protocol_mode(state, "2.0") is True

    assert profile["obfuscation"]["S3"] == "12"


def test_enabling_creates_the_profile_and_gives_users_addresses():
    """«Включено» означает «обслуживает»: без профиля и адресов сервер ничего не отдаёт."""
    plugin = AmneziaWGPlugin()
    state = AppState(
        protocols={"amneziawg": PluginState(installed=True, enabled=True, config={})},
        users=[_user_with_keys("a@example.com", "u1")],
    )
    state.network.server_ip = "203.0.113.10"

    with patch("hydra.utils.firewall.open_udp"):
        plugin.on_enable(state)

    config = _desktop_config(state)
    assert "desktop" in config["profiles"]
    assert state.users[0].credentials["amneziawg"]["address_octet"]
    # Клиентский артефакт существует — до выдачи адреса он был пустым, и подписка молчала.
    assert plugin.client_link(state.users[0], state)
    assert plugin.server_endpoints(state)[0]["peers"]


def test_the_amnezia_link_carries_the_generation_as_tokens():
    """The client reads every AWG parameter as a string: a boolean reaches it as an empty value."""
    plugin = AmneziaWGPlugin()
    state = _state("3.1")
    profile = _desktop_profile(state)
    profile["obfuscation"] = dict(DEFAULT_OBFUSCATION)
    profile["server_private_key"] = generate_private_key()
    profile["generation"] = {
        "HeaderProtectionKey": "k" * 44,
        "RandomTrailers": True,
        "DisableCookies": True,
    }
    state.users = [_user_with_keys("a@example.com", "u1", octet="3")]

    link = plugin.amnezia_link(state.users[0], state)
    assert link.startswith("vpn://")

    encoded = link[len("vpn://") :]
    raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    body = zlib.decompress(raw[4:])
    assert struct.unpack(">I", raw[:4])[0] == len(body)
    container = json.loads(body.decode("utf-8"))["containers"][0]["awg"]
    # Ни прибитой константы: поколение клиент выводит из самой конфигурации.
    assert "protocol_version" not in container
    assert isinstance(container["port"], str)

    inner = json.loads(container["last_config"])
    assert inner["RandomTrailers"] == "on"
    assert inner["DisableCookies"] == "on"
    assert isinstance(inner["RandomTrailers"], str)


def test_switching_a_mode_a_profile_already_claims_still_repairs_its_paddings():
    """The stored label is not evidence: header protection reads the paddings as its nonce.

    This is the shape a node received: the desired state said 3.1, so the mode was stored,
    while the profile kept a 2.0-era ``S3=0``. Trusting the label made the next apply fail.
    """
    plugin = AmneziaWGPlugin()
    state = _state("3.1")
    profile = _desktop_profile(state)
    profile["obfuscation"] = {
        "Jc": "5", "Jmin": "10", "Jmax": "50",
        "S1": "105", "S2": "96", "S3": "0", "S4": "12",
        "H1": "1", "H2": "2", "H3": "3", "H4": "4", "I1": "",
    }
    profile["generation"] = {"RandomTrailers": True, "DisableCookies": True}

    assert plugin.set_protocol_mode(state, "3.1") is True

    assert profile["obfuscation"]["S3"] == "12"
    assert profile["obfuscation"]["S1"] == "105"
    assert plugin.mode_readiness(state, "3.1") == (True, "")


def test_mode_readiness_names_what_a_profile_cannot_serve():
    plugin = AmneziaWGPlugin()
    state = _state("3.1", with_profile=False)

    ready, reason = plugin.mode_readiness(state, "3.1")

    assert ready is False
    assert "profile" in reason
