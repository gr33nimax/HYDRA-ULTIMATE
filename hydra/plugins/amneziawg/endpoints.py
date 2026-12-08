"""AmneziaWG constants, keys, endpoint projection, and pure desired-state helpers."""

from __future__ import annotations

import base64
import ipaddress
import json
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hydra.core.singbox import SINGBOX_CONFIG
from hydra.core.state_models import User
from hydra.plugins.context import PluginStateAccess

from .presets import validate_params

AWG_PROTOCOL_MODES = ("2.0", "3.0", "3.1")
# The fields the installer-era configuration carried. Kept so an old value stays recognisable when
# HYDRA reads back what it generated, and so nothing silently reinterprets one.
LEGACY_DIRECTIVE_KEYS = (
    "Jc",
    "Jmin",
    "Jmax",
    "S1",
    "S2",
    "S3",
    "S4",
    "H1",
    "H2",
    "H3",
    "H4",
    "I1",
)
AWG3_DIRECTIVE_KEYS = (
    "HeaderProtectionKey",
    "ContentPaddingAddition",
    "RekeyAfterTime",
    "RekeyTimeout",
    "RejectAfterTime",
    "KeepaliveTimeout",
)
AWG3_OPTIONAL_DIRECTIVE_KEYS = ("MaxHandshakeAttempts",)
AWG31_DIRECTIVE_KEYS = ("RandomTrailers", "DisableCookies")
GENERATION_DIRECTIVE_KEYS = (
    *AWG3_DIRECTIVE_KEYS,
    *AWG3_OPTIONAL_DIRECTIVE_KEYS,
    *AWG31_DIRECTIVE_KEYS,
)

AWG_INSTALL_DIR = Path("/opt/awg-install")
AWG_CONF_DIR = Path("/etc/amnezia/amneziawg")
AWG_CONF = AWG_CONF_DIR / "awg0.conf"
AWG_CONF_1 = AWG_CONF_DIR / "awg1.conf"
AWG_PARAMS = AWG_CONF_DIR / "params"

DEFAULT_PORT = 51820
DEFAULT_PORT_1 = 51821
DEFAULT_NETWORK = "10.67.67.0/24"
MOBILE_NETWORK = "10.68.68.0/24"
DEFAULT_MTU = "1376"
# One place that says which network a profile defaults to: the endpoint and every client artifact
# read it from here, so a profile cannot be served one subnet and handed another.
PROFILE_NETWORKS = {"desktop": DEFAULT_NETWORK, "mobile": MOBILE_NETWORK}
KNOWN_SUBNETS = ("10.66.66.0/16", "172.17.0.0/16")
PREFERRED_SUBNETS = (DEFAULT_NETWORK,)

# The tag each profile carries in the core configuration; the same label reaches the
# operator and the client artifacts.
ENDPOINT_TAG_DESKTOP = "awg-desktop"
ENDPOINT_TAG_MOBILE = "awg-mobile"

DEFAULT_OBFUSCATION = {
    "Jc": "5",
    "Jmin": "50",
    "Jmax": "150",
    "S1": "40",
    "S2": "120",
    "S3": "0",
    "S4": "4",
    "H1": "1847293",
    "H2": "839102847",
    "H3": "49182736",
    "H4": "129384756",
}
OBFUSCATION_KEYS = LEGACY_DIRECTIVE_KEYS[:-1]
OBFUSCATION_KEYS_EXTENDED = LEGACY_DIRECTIVE_KEYS

# Stored material keeps the interface vocabulary (the names a config file and the directive parser
# use); only this projection speaks the core's snake_case.
GENERATION_FIELDS_30: tuple[tuple[str, str], ...] = (
    ("HeaderProtectionKey", "header_protection_key"),
    ("ContentPaddingAddition", "content_padding_addition"),
    ("RekeyAfterTime", "rekey_after_time"),
    ("RekeyTimeout", "rekey_timeout"),
    ("RejectAfterTime", "reject_after_time"),
    ("KeepaliveTimeout", "keepalive_timeout"),
)
GENERATION_FIELD_MAX_HANDSHAKE: tuple[str, str] = (
    "MaxHandshakeAttempts",
    "max_handshake_attempts",
)
GENERATION_FIELDS_31: tuple[tuple[str, str], ...] = (
    ("RandomTrailers", "random_trailers"),
    ("DisableCookies", "disable_cookies"),
)

_NUMERIC_KEYS = ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4")
_HEADER_KEYS = ("H1", "H2", "H3", "H4")
_LEGACY_INJECTION_KEY = "I1"

# The ranges the reference implementation documents for a 3.x profile. HYDRA generates them for a host it
# serves itself; a value the operator already has is never replaced.
GENERATION_RANGES_30: tuple[tuple[str, str], ...] = (
    ("ContentPaddingAddition", "10-100"),
    ("RekeyAfterTime", "100-120"),
    ("RekeyTimeout", "3-7"),
    ("RejectAfterTime", "150-180"),
    ("KeepaliveTimeout", "5-15"),
)


class AwgDirectiveError(ValueError):
    """An AmneziaWG mode or generation value cannot be represented."""


def canonical_mode(value: object) -> str:
    """Normalize a persisted mode to one of 2.0, 3.0 or 3.1."""
    text = str(value).strip()
    if text not in AWG_PROTOCOL_MODES:
        raise AwgDirectiveError(f"unsupported AmneziaWG protocol mode: {text!r}")
    return text


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def generate_private_key() -> str:
    """A clamped Curve25519 private key, in the form WireGuard hands it out."""
    raw = bytearray(secrets.token_bytes(32))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    return _b64(bytes(raw))


def public_key(private_key: str) -> str:
    """The public key belonging to a base64 private key."""
    key = X25519PrivateKey.from_private_bytes(base64.b64decode(private_key))
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return _b64(raw)


def generate_preshared_key() -> str:
    """A pre-shared key: thirty-two random bytes, nothing derived from them."""
    return _b64(secrets.token_bytes(32))


def _number(value: Any, *, field: str) -> int:
    """Read one stored number, naming the field when the value is not a number."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"AmneziaWG {field} is not a number: {value!r}") from exc


def _header(value: Any, *, field: str) -> int | str:
    """A header is a single value or a range; the core accepts both, so keep the shape."""
    text = str(value).strip()
    return text if "-" in text else _number(text, field=field)


def _is_plain_mode(protocol_mode: object) -> bool:
    return str(protocol_mode).strip() in ("", "2.0")


def generate_generation_material(protocol_mode: str, rng: Any | None = None) -> dict[str, Any]:
    """Material HYDRA owns for a generation it serves: a fresh header-protection key and the ranges."""
    if _is_plain_mode(protocol_mode):
        return {}
    source = rng or secrets
    material: dict[str, Any] = {
        "HeaderProtectionKey": base64.b64encode(source.token_bytes(32)).decode(),
    }
    material.update(dict(GENERATION_RANGES_30))
    if str(protocol_mode).strip() == "3.1":
        material["RandomTrailers"] = True
        material["DisableCookies"] = True
    return material


def canonical_generation(
    generation: Mapping[str, Any] | None,
    protocol_mode: str,
) -> dict[str, Any]:
    """Return the generation material a mode actually serves."""
    material = dict(generation) if isinstance(generation, Mapping) else {}
    mode = str(protocol_mode).strip()
    if mode == "3.1":
        material["RandomTrailers"] = True
        material["DisableCookies"] = True
    elif not _is_plain_mode(mode):
        material.pop("RandomTrailers", None)
        material.pop("DisableCookies", None)
    return material


def obfuscation_block(obfuscation: dict[str, Any], *, include_i1: bool) -> dict[str, Any]:
    """Project stored obfuscation onto the core's field names."""
    block: dict[str, Any] = {}
    for key in _NUMERIC_KEYS:
        value = obfuscation.get(key)
        if value not in (None, ""):
            block[key.lower()] = _number(value, field=key)
    for key in _HEADER_KEYS:
        value = obfuscation.get(key)
        if value not in (None, ""):
            block[key.lower()] = _header(value, field=key)
    if include_i1:
        value = obfuscation.get(_LEGACY_INJECTION_KEY)
        if value not in (None, ""):
            block[_LEGACY_INJECTION_KEY.lower()] = str(value)
    return block


def generation_block(generation: Mapping[str, Any], protocol_mode: str) -> dict[str, Any]:
    """Return the 3.x fields for one generation, or refuse naming what is missing."""
    if _is_plain_mode(protocol_mode):
        return {}
    generation = canonical_generation(generation, protocol_mode)
    block: dict[str, Any] = {}
    for source, target in GENERATION_FIELDS_30:
        value = generation.get(source)
        if value in (None, ""):
            raise ValueError(
                f"AmneziaWG generation material is missing {source} for mode {protocol_mode}",
            )
        block[target] = value
    optional_source, optional_target = GENERATION_FIELD_MAX_HANDSHAKE
    optional_value = generation.get(optional_source)
    if optional_value not in (None, ""):
        block[optional_target] = optional_value
    if str(protocol_mode).strip() == "3.1":
        for source, target in GENERATION_FIELDS_31:
            block[target] = bool(generation[source])
    return block


def amnezia_block(
    obfuscation: dict[str, Any],
    generation: Mapping[str, Any] | None,
    protocol_mode: str,
) -> dict[str, Any]:
    """Build the whole ``amnezia`` object the core expects for one generation."""
    valid, reason = validate_params(obfuscation, protocol_mode=protocol_mode)
    if not valid:
        raise ValueError(reason)
    block = obfuscation_block(obfuscation, include_i1=_is_plain_mode(protocol_mode))
    block.update(generation_block(generation or {}, protocol_mode))
    return block


def build_peer(
    *,
    public_key: str,
    preshared_key: str | None,
    address: str,
) -> dict[str, Any]:
    """One peer: identity, optional pre-shared key, and the address it may use."""
    peer: dict[str, Any] = {
        "public_key": public_key,
        "allowed_ips": [address],
    }
    if preshared_key:
        peer["pre_shared_key"] = preshared_key
    return peer


def build_endpoint(
    *,
    tag: str,
    address: str,
    private_key: str,
    port: int | str,
    mtu: int | str,
    peers: list[dict[str, Any]],
    amnezia: dict[str, Any],
) -> dict[str, Any]:
    """One served endpoint: the server side of a profile's tunnel."""
    return {
        "type": "wireguard",
        "tag": tag,
        "address": [address],
        "private_key": private_key,
        "listen_port": _number(port, field="listen_port"),
        "mtu": _number(mtu, field="mtu"),
        "peers": peers,
        "amnezia": amnezia,
    }


def _generation_of_amnezia(amnezia: object) -> str | None:
    """Read one served amnezia block's generation, or None when it carries no material."""
    if not isinstance(amnezia, dict) or not amnezia:
        return None
    if "random_trailers" in amnezia and "disable_cookies" in amnezia:
        return "3.1"
    if "header_protection_key" in amnezia:
        return "3.0"
    return "2.0"


def served_generation(config_path: Path | None = None) -> str:
    """The generation the core is actually configured with, read back from its configuration."""
    path = config_path or SINGBOX_CONFIG
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "unavailable"
    endpoints = payload.get("endpoints") if isinstance(payload, dict) else None
    if not isinstance(endpoints, list):
        return "unavailable"
    for endpoint in endpoints:
        if not isinstance(endpoint, dict) or endpoint.get("type") != "wireguard":
            continue
        generation = _generation_of_amnezia(endpoint.get("amnezia"))
        if generation is not None:
            return generation
    return "unavailable"


def desired_protocol_mode(state: PluginStateAccess) -> str:
    protocol = state.protocols.get("amneziawg")
    raw = protocol.config.get("protocol_mode", "2.0") if protocol else "2.0"
    return canonical_mode(raw)


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_interface(value)
    except (TypeError, ValueError):
        return False
    return True


def profile_config(state: PluginStateAccess, profile_name: str) -> dict | None:
    protocol = state.protocols.get("amneziawg")
    if protocol is None:
        return None
    profiles = protocol.config.get("profiles")
    if not isinstance(profiles, dict):
        return None
    profile = profiles.get(profile_name)
    return profile if isinstance(profile, dict) else None


def copied_profiles(raw_profiles: object) -> dict[str, Any]:
    if not isinstance(raw_profiles, dict):
        return {}
    return {key: dict(value) for key, value in raw_profiles.items() if isinstance(value, dict)}


def normalize_profile_network(network: object) -> str | None:
    try:
        parsed = ipaddress.ip_network(str(network), strict=False)
    except (TypeError, ValueError):
        return None
    if parsed.version != 4 or parsed.prefixlen != 24:
        return None
    return str(parsed)


def normalize_port(port: object, default: int) -> int:
    try:
        parsed = int(str(port))
    except (TypeError, ValueError):
        return default
    return parsed if 1 <= parsed <= 65535 else default


def is_network_free(network: object, used: list[str]) -> bool:
    try:
        candidate = ipaddress.ip_network(str(network), strict=False)
    except (TypeError, ValueError):
        return False
    for raw_network in used:
        try:
            occupied = ipaddress.ip_network(str(raw_network), strict=False)
        except (TypeError, ValueError):
            continue
        if candidate.overlaps(occupied):
            return False
    return True


def used_networks(state: PluginStateAccess) -> list[str]:
    candidates: list[object] = list(KNOWN_SUBNETS)
    for name, protocol in state.protocols.items():
        if name != "amneziawg" and protocol.config.get("network"):
            candidates.append(protocol.config["network"])
    used: list[str] = []
    for raw_network in candidates:
        try:
            network = ipaddress.ip_network(str(raw_network), strict=False)
        except (TypeError, ValueError):
            continue
        normalized = str(network)
        if normalized not in used:
            used.append(normalized)
    return used


def resolve_network(state: PluginStateAccess) -> str:
    """Select an unused /24 without mutating desired state."""
    protocol = state.protocols.get("amneziawg")
    used = used_networks(state)
    if protocol:
        configured = normalize_profile_network(protocol.config.get("network"))
        if configured and is_network_free(configured, used):
            return configured
    for network in PREFERRED_SUBNETS:
        if is_network_free(network, used):
            return network
    for second_octet in range(100, 256):
        for third_octet in range(256):
            candidate = ipaddress.ip_network(
                f"10.{second_octet}.{third_octet}.0/24",
                strict=False,
            )
            if is_network_free(str(candidate), used):
                return str(candidate)
    return "10.100.0.0/24"


def network_for_profile(
    state: PluginStateAccess,
    profile_name: str,
    default_network: str,
) -> tuple[str, str, str]:
    """Return the profile's base, server octet and network, all from desired state."""
    network = None
    profile = profile_config(state, profile_name)
    if profile is not None:
        network = normalize_profile_network(profile.get("network"))
    if not network:
        protocol = state.protocols.get("amneziawg")
        if profile_name == "desktop" and protocol is not None:
            network = normalize_profile_network(protocol.config.get("network"))
    if not network:
        network = default_network

    base = network.rsplit(".", 1)[0]
    server_octet = "1"
    if profile is not None:
        address = str(profile.get("address") or "").strip()
        match = ipaddress.ip_interface(address).ip if _is_address(address) else None
        if match is not None and ".".join(str(match).split(".")[:3]) == base:
            server_octet = str(match).split(".")[3]
    return base, server_octet, network


def profile_port(state: PluginStateAccess, profile_name: str) -> int:
    """The port the core listens on for this profile."""
    default = DEFAULT_PORT_1 if profile_name == "mobile" else DEFAULT_PORT
    profile = profile_config(state, profile_name)
    return normalize_port((profile or {}).get("port"), default)


def obfuscation_for_profile(
    state: PluginStateAccess,
    profile_name: str = "desktop",
) -> dict[str, str]:
    """The obfuscation the core serves for this profile, as it is stored."""
    profile = profile_config(state, profile_name) or {}
    obfuscation = profile.get("obfuscation")
    if not isinstance(obfuscation, dict):
        return {}
    return {str(key): str(value) for key, value in obfuscation.items() if value not in (None, "")}


def profile_mtu(profile: dict) -> str:
    """The MTU this profile serves, or what HYDRA hands out by default."""
    return str(profile.get("mtu") or "").strip() or DEFAULT_MTU


def first_free(used: set[str]) -> str:
    """The first tunnel octet that is not taken: an address, not a hash, so it stays readable."""
    for octet in range(2, 255):
        if str(octet) not in used:
            return str(octet)
    raise ValueError("В подсети AmneziaWG закончились свободные адреса (достигнут предел 253 клиента)")


def existing_keys(user: User, profile: str = "desktop") -> dict | None:
    """Read fully provisioned credentials without mutating query state."""
    credential_name = "amneziawg" if profile == "desktop" else f"amneziawg_{profile}"
    credentials = user.credentials.get(credential_name)
    required = {"private_key", "public_key", "preshared_key"}
    if not isinstance(credentials, dict) or not required <= credentials.keys():
        return None
    return credentials


def server_endpoints(state: PluginStateAccess) -> list[dict]:
    """One endpoint per profile that carries a server key, peers from the users' credentials."""
    protocol = state.protocols.get("amneziawg")
    mode = canonical_mode(protocol.config.get("protocol_mode", "2.0") if protocol else "2.0")
    endpoints: list[dict] = []
    for profile_name, default_network in PROFILE_NETWORKS.items():
        profile = profile_config(state, profile_name)
        if not isinstance(profile, dict):
            continue
        private_key = str(profile.get("server_private_key") or "").strip()
        if not private_key:
            continue
        base, server_octet, _ = network_for_profile(
            state,
            profile_name,
            default_network,
        )
        stored_generation = profile.get("generation")
        generation = dict(stored_generation) if isinstance(stored_generation, dict) else {}
        used = {server_octet}
        peers: list[dict] = []
        for user in state.users:
            if user.blocked:
                continue
            keys = existing_keys(user, profile_name)
            if keys is None:
                continue
            octet = str(keys.get("address_octet") or "").strip()
            if not octet or octet in used:
                continue
            used.add(octet)
            peers.append(
                build_peer(
                    public_key=keys["public_key"],
                    preshared_key=keys.get("preshared_key"),
                    address=f"{base}.{octet}/32",
                ),
            )
        endpoints.append(
            build_endpoint(
                tag=f"awg-{profile_name}",
                address=f"{base}.{server_octet}/24",
                private_key=private_key,
                port=profile_port(state, profile_name),
                mtu=profile_mtu(profile),
                peers=peers,
                amnezia=amnezia_block(
                    obfuscation_for_profile(state, profile_name),
                    generation,
                    mode,
                ),
            ),
        )
    return endpoints
