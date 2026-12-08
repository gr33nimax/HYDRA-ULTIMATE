"""AmneziaWG credentials, desired-state profile mutations, and generation commands."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from hydra.core.state_models import User
from hydra.plugins.context import PluginStateAccess

from .endpoints import (
    DEFAULT_NETWORK,
    DEFAULT_OBFUSCATION,
    DEFAULT_PORT,
    DEFAULT_PORT_1,
    ENDPOINT_TAG_DESKTOP,
    ENDPOINT_TAG_MOBILE,
    MOBILE_NETWORK,
    canonical_mode,
    copied_profiles,
    desired_protocol_mode,
    existing_keys,
    first_free,
    generate_generation_material,
    generate_preshared_key,
    generate_private_key,
    is_network_free,
    network_for_profile,
    normalize_port,
    normalize_profile_network,
    obfuscation_for_profile,
    profile_config,
    profile_port,
    public_key,
    resolve_network,
    used_networks,
)
from .presets import (
    AWG3_PADDING_MIN,
    LEGACY_PRESET_MAP,
    STRATEGIES,
    generate_params,
    lift_paddings_for_mode,
    validate_params,
)


def generate_keys() -> dict[str, str]:
    """Generate one complete key bundle without mutating desired state."""
    private_key = generate_private_key()
    return {
        "private_key": private_key,
        "public_key": public_key(private_key),
        "preshared_key": generate_preshared_key(),
    }


def provision_user_keys(
    user: User,
    profile: str = "desktop",
    *,
    generate_keys_fn: Callable[[], dict[str, str]] | None = None,
) -> dict[str, str]:
    """Provision credentials during an explicit mutation lifecycle."""
    existing = existing_keys(user, profile)
    if existing is not None:
        return existing
    make_keys = generate_keys_fn or generate_keys
    credentials = make_keys()
    credential_name = "amneziawg" if profile == "desktop" else f"amneziawg_{profile}"
    user.credentials[credential_name] = credentials
    return credentials


def generate_obfuscation(
    preset: str,
    *,
    default_strategy: str,
    protocol_mode: str = "2.0",
) -> dict[str, str]:
    strategy = default_strategy
    carrier = None
    if ":" in preset:
        strategy, carrier = preset.split(":", 1)
        if carrier == "generic":
            carrier = None
    elif preset in STRATEGIES:
        strategy = preset
    elif preset in LEGACY_PRESET_MAP:
        strategy, carrier = LEGACY_PRESET_MAP[preset]
    else:
        strategy = preset
    return generate_params(strategy=strategy, carrier=carrier, protocol_mode=protocol_mode)


def materialize_desktop_profile(
    state: PluginStateAccess,
    *,
    generate_private_key_fn: Callable[[], str] | None = None,
) -> dict:
    """Create a desired desktop snapshot during an explicit command."""
    protocol = state.protocols["amneziawg"]
    desired = profile_config(state, "desktop") or {}
    configured_network = normalize_profile_network(desired.get("network") or protocol.config.get("network"))
    configured_obfuscation = (
        desired.get("obfuscation")
        if isinstance(desired.get("obfuscation"), dict)
        else protocol.config.get("obfuscation")
    )
    obfuscation = (
        dict(configured_obfuscation)
        if isinstance(configured_obfuscation, dict) and configured_obfuscation
        else dict(DEFAULT_OBFUSCATION)
    )
    private_key = str(desired.get("server_private_key") or protocol.config.get("server_private_key") or "").strip()
    if not private_key:
        make_priv = generate_private_key_fn or generate_private_key
        private_key = make_priv()
    materialized = {
        "interface": str(desired.get("interface") or ENDPOINT_TAG_DESKTOP),
        "port": normalize_port(desired.get("port") or protocol.port, DEFAULT_PORT),
        "preset": str(desired.get("preset") or protocol.config.get("preset") or "default"),
        "network": configured_network or resolve_network(state),
        "server_private_key": private_key,
        "obfuscation": obfuscation,
    }
    if desired.get("mtu") is not None:
        materialized["mtu"] = desired["mtu"]
    if isinstance(desired.get("generation"), dict):
        materialized["generation"] = dict(desired["generation"])
    return materialized


def get_profiles(state: PluginStateAccess) -> list[dict]:
    """Return normalized desktop/mobile desired profiles."""
    protocol = state.protocols.get("amneziawg")
    profiles = protocol.config.get("profiles") if protocol else None
    if isinstance(profiles, dict) and profiles:
        result = []
        for name, profile in profiles.items():
            if name not in {"desktop", "mobile"} or not isinstance(profile, dict):
                continue
            mobile = name == "mobile"
            default_interface = ENDPOINT_TAG_MOBILE if mobile else ENDPOINT_TAG_DESKTOP
            default_port = DEFAULT_PORT_1 if mobile else DEFAULT_PORT
            default_network = MOBILE_NETWORK if mobile else DEFAULT_NETWORK
            obfuscation = profile.get("obfuscation")
            result.append(
                {
                    "name": name,
                    "label": "Mobile" if mobile else "Desktop",
                    "interface": str(profile.get("interface") or default_interface),
                    "port": normalize_port(profile.get("port"), default_port),
                    "preset": str(profile.get("preset") or "default"),
                    "network": normalize_profile_network(profile.get("network")) or default_network,
                    "obfuscation": dict(obfuscation) if isinstance(obfuscation, dict) else {},
                }
            )
        if result:
            return result

    return [
        {
            "name": "desktop",
            "label": "Desktop",
            "interface": ENDPOINT_TAG_DESKTOP,
            "port": profile_port(state, "desktop"),
            "preset": "default",
            "network": network_for_profile(state, "desktop", DEFAULT_NETWORK)[2],
            "obfuscation": obfuscation_for_profile(state, "desktop"),
        }
    ]


def get_issued_profiles(state: PluginStateAccess) -> list[dict]:
    """Return only profiles with a server key and an issued user peer."""
    issued = []
    for profile in get_profiles(state):
        name = str(profile["name"])
        desired = profile_config(state, name) or {}
        if not str(desired.get("server_private_key") or "").strip():
            continue
        if any(
            (credentials := existing_keys(user, name)) is not None
            and str(credentials.get("address_octet") or "").strip()
            for user in state.users
            if not user.blocked
        ):
            issued.append(profile)
    return issued


def mobile_network(state: PluginStateAccess, desktop: dict) -> str:
    used = used_networks(state)
    desktop_network = normalize_profile_network(desktop.get("network"))
    if desktop_network and desktop_network not in used:
        used.append(desktop_network)
    preferred = "10.68.68.0/24"
    if is_network_free(preferred, used):
        return preferred
    for second_octet in range(100, 256):
        for third_octet in range(256):
            candidate = f"10.{second_octet}.{third_octet}.0/24"
            if is_network_free(candidate, used):
                return candidate
    return preferred


def missing_profile_credentials(
    state: PluginStateAccess,
    *,
    generate_keys_fn: Callable[[], dict[str, str]] | None = None,
) -> list[tuple[User, str, dict[str, str]]]:
    make_keys = generate_keys_fn or generate_keys
    pending: list[tuple[User, str, dict[str, str]]] = []
    for user in state.users:
        if user.blocked:
            continue
        if existing_keys(user, "desktop") is None:
            pending.append((user, "amneziawg", make_keys()))
        if existing_keys(user, "mobile") is None:
            pending.append((user, "amneziawg_mobile", make_keys()))
    return pending


def provision_missing_octets(state: PluginStateAccess) -> int:
    """Give every user of every served profile a tunnel address."""
    protocol = state.protocols.get("amneziawg")
    if protocol is None:
        return 0
    profiles = protocol.config.get("profiles")
    if not isinstance(profiles, dict):
        return 0
    assigned = 0
    for profile_name, default_network in (
        ("desktop", DEFAULT_NETWORK),
        ("mobile", MOBILE_NETWORK),
    ):
        if profile_name not in profiles:
            continue
        _, server_octet, _ = network_for_profile(state, profile_name, default_network)
        credential_name = "amneziawg" if profile_name == "desktop" else f"amneziawg_{profile_name}"
        used = {server_octet}
        pending: list[dict] = []
        for user in state.users:
            credentials = user.credentials.get(credential_name)
            if not isinstance(credentials, dict):
                continue
            octet = str(credentials.get("address_octet") or "").strip()
            if octet:
                used.add(octet)
            else:
                pending.append(credentials)
        for credentials in pending:
            octet = first_free(used)
            credentials["address_octet"] = octet
            used.add(octet)
            assigned += 1
    return assigned


def add_profile(
    name: str,
    preset: str,
    state: PluginStateAccess,
    *,
    generate_keys_fn: Callable[[], dict[str, str]] | None = None,
    generate_private_key_fn: Callable[[], str] | None = None,
    generate_obfuscation_fn: Callable[..., dict[str, str]] | None = None,
) -> bool:
    """Add a mobile profile to desired state without touching runtime."""
    if name != "mobile":
        return False
    protocol = state.protocols.get("amneziawg")
    if protocol is None:
        return False
    profiles = copied_profiles(protocol.config.get("profiles"))
    if "mobile" in profiles:
        return True

    make_priv = generate_private_key_fn or generate_private_key
    make_obfs = generate_obfuscation_fn or generate_obfuscation
    desktop = materialize_desktop_profile(state, generate_private_key_fn=make_priv)
    profiles["desktop"] = desktop
    network = mobile_network(state, desktop)
    server_private_key = make_priv()
    obfuscation = make_obfs(
        preset,
        default_strategy="mobile",
        protocol_mode=str(protocol.config.get("protocol_mode", "2.0")),
    )
    pending_credentials = missing_profile_credentials(state, generate_keys_fn=generate_keys_fn)
    profiles["mobile"] = {
        "interface": ENDPOINT_TAG_MOBILE,
        "port": DEFAULT_PORT_1,
        "preset": preset,
        "network": network,
        "server_private_key": server_private_key,
        "obfuscation": obfuscation,
        "mtu": 1280,
    }
    protocol.config["profiles"] = profiles
    for user, credential_name, credentials in pending_credentials:
        user.credentials[credential_name] = credentials
    return True


def remove_profile(name: str, state: PluginStateAccess) -> bool:
    """Remove the mobile profile from desired state only."""
    if name != "mobile":
        return False
    protocol = state.protocols.get("amneziawg")
    if protocol is None:
        return False
    profiles = protocol.config.get("profiles")
    if not isinstance(profiles, dict) or "mobile" not in profiles:
        return False
    del profiles["mobile"]
    for user in state.users:
        user.credentials.pop("amneziawg_mobile", None)
    return True


def rotate_obfuscation(
    state: PluginStateAccess,
    profile: str | None = None,
    preset: str | None = None,
    *,
    generate_keys_fn: Callable[[], dict[str, str]] | None = None,
    generate_private_key_fn: Callable[[], str] | None = None,
    generate_obfuscation_fn: Callable[..., dict[str, str]] | None = None,
) -> bool:
    """Rotate desired obfuscation; runtime changes happen in ``apply``."""
    profile_name = profile or "desktop"
    if profile_name not in {"desktop", "mobile"}:
        return False
    protocol = state.protocols.get("amneziawg")
    if protocol is None:
        return False
    make_keys = generate_keys_fn or generate_keys
    make_obfs = generate_obfuscation_fn or generate_obfuscation
    profiles = copied_profiles(protocol.config.get("profiles"))
    current = profiles.get(profile_name)
    if not isinstance(current, dict):
        if profile_name == "mobile":
            return False
        current = materialize_desktop_profile(state, generate_private_key_fn=generate_private_key_fn)
    elif profile_name == "desktop":
        current = materialize_desktop_profile(state, generate_private_key_fn=generate_private_key_fn)

    selected_preset = preset or str(current.get("preset") or "default")
    new_params = make_obfs(
        selected_preset,
        default_strategy="wired" if profile_name == "desktop" else "mobile",
        protocol_mode=str(protocol.config.get("protocol_mode", "2.0")),
    )
    pending_credentials = [
        (user, make_keys())
        for user in state.users
        if not user.blocked and existing_keys(user, profile_name) is None
    ]
    current["preset"] = selected_preset
    current["obfuscation"] = new_params
    profiles[profile_name] = current
    protocol.config["profiles"] = profiles
    credential_name = "amneziawg" if profile_name == "desktop" else f"amneziawg_{profile_name}"
    for user, credentials in pending_credentials:
        user.credentials[credential_name] = credentials
    provision_missing_octets(state)
    return True


def ensure_desktop_profile(
    state: PluginStateAccess,
    *,
    generate_keys_fn: Callable[[], dict[str, str]] | None = None,
    generate_private_key_fn: Callable[[], str] | None = None,
) -> None:
    protocol = state.protocols.get("amneziawg")
    if protocol is None:
        return
    make_keys = generate_keys_fn or generate_keys
    profile = profile_config(state, "desktop")
    if not isinstance(profile, dict) or not str(profile.get("server_private_key") or "").strip():
        profiles = copied_profiles(protocol.config.get("profiles"))
        profiles["desktop"] = materialize_desktop_profile(state, generate_private_key_fn=generate_private_key_fn)
        protocol.config["profiles"] = profiles
    for user in state.users:
        if not user.blocked and existing_keys(user, "desktop") is None:
            user.credentials["amneziawg"] = make_keys()
    provision_missing_octets(state)


def provision_user_profiles(
    user: User,
    state: PluginStateAccess,
    *,
    generate_keys_fn: Callable[[], dict[str, str]] | None = None,
) -> None:
    provision_user_keys(user, "desktop", generate_keys_fn=generate_keys_fn)
    if profile_config(state, "mobile") is not None:
        provision_user_keys(user, "mobile", generate_keys_fn=generate_keys_fn)


def stored_generation(state: PluginStateAccess) -> str:
    """The generation the material HYDRA keeps describes, which is what the projection emits."""
    protocol = state.protocols.get("amneziawg")
    profiles = protocol.config.get("profiles") if protocol else None
    if not isinstance(profiles, dict):
        return "2.0"
    for profile in profiles.values():
        if not isinstance(profile, dict):
            continue
        material = profile.get("generation")
        if not isinstance(material, dict) or not material:
            continue
        if "RandomTrailers" in material:
            return "3.1"
        if "HeaderProtectionKey" in material:
            return "3.0"
    return "2.0"


def generation_flags_are(state: PluginStateAccess, target: str) -> bool:
    """Whether every profile carries the flags the target generation means."""
    protocol = state.protocols.get("amneziawg")
    profiles = protocol.config.get("profiles") if protocol else None
    if not isinstance(profiles, dict):
        return True
    for profile in profiles.values():
        if not isinstance(profile, dict):
            continue
        stored = profile.get("generation")
        material = stored if isinstance(stored, dict) else {}
        if target == "3.1":
            if not material.get("RandomTrailers") or not material.get("DisableCookies"):
                return False
        elif target == "3.0":
            if "RandomTrailers" in material or "DisableCookies" in material:
                return False
    return True


def paddings_below_floor(state: PluginStateAccess, target: str) -> bool:
    """Whether a served profile carries a padding the generation cannot use."""
    protocol = state.protocols.get("amneziawg")
    profiles = protocol.config.get("profiles") if protocol else None
    if not isinstance(profiles, dict) or str(target).strip() in ("", "2.0"):
        return False
    for profile in profiles.values():
        if not isinstance(profile, dict):
            continue
        obfuscation = profile.get("obfuscation")
        if not isinstance(obfuscation, dict):
            continue
        for field in ("S1", "S2", "S3", "S4"):
            raw = obfuscation.get(field)
            if raw is None:
                continue
            try:
                value = int(str(raw).strip())
            except (TypeError, ValueError):
                return True
            if value < AWG3_PADDING_MIN:
                return True
    return False


def set_served_generation(state: PluginStateAccess, target: str) -> bool:
    """Switch the generation of the host the core serves."""
    protocol = state.protocols.get("amneziawg")
    if protocol is None:
        raise RuntimeError("AmneziaWG configuration is missing")
    if (
        desired_protocol_mode(state) == target
        and stored_generation(state) == target
        and generation_flags_are(state, target)
        and not paddings_below_floor(state, target)
    ):
        return False
    profiles = protocol.config.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise RuntimeError("AmneziaWG has no profile to switch")
    for profile in profiles.values():
        if not isinstance(profile, dict):
            continue
        stored = profile.get("generation")
        material = dict(stored) if isinstance(stored, dict) else {}
        if target != "2.0":
            obfuscation = profile.get("obfuscation")
            if isinstance(obfuscation, dict):
                profile["obfuscation"] = lift_paddings_for_mode(obfuscation, target)
            for key, value in generate_generation_material(target).items():
                material.setdefault(key, value)
            if target == "3.1":
                material["RandomTrailers"] = True
                material["DisableCookies"] = True
            elif target == "3.0":
                material.pop("RandomTrailers", None)
                material.pop("DisableCookies", None)
        if material:
            profile["generation"] = material
    protocol.config["protocol_mode"] = target
    return True


def set_protocol_mode(state: PluginStateAccess, mode: object) -> bool:
    """Persist the desired generation; the command service applies and verifies it."""
    protocol = state.protocols.get("amneziawg")
    if protocol is None or not protocol.installed:
        raise RuntimeError("AmneziaWG is not installed")
    return set_served_generation(state, canonical_mode(mode))


def mode_readiness(state: PluginStateAccess, target: str) -> tuple[bool, str]:
    """Whether local material can actually serve ``target``, with the reason it cannot."""
    protocol = state.protocols.get("amneziawg")
    if protocol is None:
        return False, "AmneziaWG configuration is missing"
    profiles = protocol.config.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        return False, "no profile is defined"
    if desired_protocol_mode(state) != target:
        return False, "the desired mode was not stored"
    if stored_generation(state) != target:
        return False, "profiles carry no generation material for this mode"
    if not generation_flags_are(state, target):
        return False, "profile generation flags do not match this mode"
    for name, profile in sorted(profiles.items()):
        if not isinstance(profile, dict):
            return False, f"profile {name} is invalid"
        obfuscation = profile.get("obfuscation")
        if not isinstance(obfuscation, dict):
            return False, f"profile {name} has no obfuscation"
        valid, reason = validate_params(obfuscation, target)
        if not valid:
            return False, f"profile {name}: {reason}"
    return True, ""


def prepare_node_config(state: PluginStateAccess, config: dict[str, Any]) -> bool:
    """Make the local generation match the mode a node was told to serve."""
    protocol = state.protocols.get("amneziawg")
    if protocol is None or not protocol.installed:
        raise ValueError("AmneziaWG is not installed")
    target = canonical_mode(config.get("protocol_mode", desired_protocol_mode(state)))
    profiles = protocol.config.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        copied = copied_profiles(protocol.config.get("profiles"))
        copied["desktop"] = materialize_desktop_profile(state)
        protocol.config["profiles"] = copied
        provision_missing_octets(state)
    set_served_generation(state, target)
    ready, reason = mode_readiness(state, target)
    if not ready:
        raise ValueError(f"AmneziaWG cannot serve {target}: {reason}")
    return True


def prepare_configuration(state: PluginStateAccess) -> None:
    """Materialize a fresh node's local keys before the pure config render."""
    protocol = state.protocols.get("amneziawg")
    if protocol is not None:
        if not protocol.config.get("profiles"):
            ensure_desktop_profile(state)
        prepare_node_config(state, protocol.config)
