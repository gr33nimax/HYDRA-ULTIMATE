"""Client-specific subscription and sing-box configuration assembly."""
from __future__ import annotations

import base64
import json
import socket
import urllib.parse
from collections.abc import Iterator
from typing import Any

from hydra.core.configuration_names import resolve_configuration_name
from hydra.core.state_models import AppState, User
from hydra.services.subscriptions.access import SubscriptionPluginAccess
from hydra.services.subscriptions.links import generate_base64_sub
from hydra.services.subscriptions.node_exports import (
    ManagedNodeProfileReader,
    NodeSubscriptionProfile,
    node_profiles_for_user,
)
from hydra.services.subscriptions.serialization import serialize_nekobox_config
from hydra.services.subscriptions.singbox_config import (
    generate_singbox_config as generate_singbox_config,
)


def _links_without_custom_configs(
    user: User,
    state: AppState,
    plugins: SubscriptionPluginAccess,
    node_exports: ManagedNodeProfileReader | None = None,
) -> list[str]:
    payload = base64.b64decode(
        generate_base64_sub(
            user,
            state,
            plugins=plugins,
            node_exports=node_exports,
        ),
    ).decode()
    links: list[str] = []
    for link in payload.splitlines():
        parsed = urllib.parse.urlparse(link)
        query = urllib.parse.parse_qs(parsed.query)
        shadowtls_trojan = (
            parsed.scheme == "trojan"
            and "shadow-tls" in query.get("plugin", [])
        )
        trusttunnel_quic = (
            parsed.scheme in ("tt", "trusttunnel")
            and query.get("alpn", ["h2"])[0] == "h3"
        )
        if link and not shadowtls_trojan and not trusttunnel_quic:
            links.append(link)
    return links


def _node_custom_documents(
    user: User,
    state: AppState,
    node_exports: ManagedNodeProfileReader | None,
) -> Iterator[tuple[NodeSubscriptionProfile, dict[str, Any], str]]:
    for profile in node_profiles_for_user(user, state, node_exports=node_exports):
        if not profile.singbox:
            continue
        if profile.protocol == "shadowtls":
            link_type = "shadowtls"
        elif profile.protocol == "trusttunnel" and _is_trusttunnel_quic(profile):
            link_type = "trusttunnel-quic"
        elif not profile.links:
            link_type = profile.protocol
        else:
            continue
        for document in profile.singbox:
            yield profile, document, link_type


def _is_trusttunnel_quic(profile: NodeSubscriptionProfile) -> bool:
    for link in profile.links:
        try:
            parsed = urllib.parse.urlsplit(link)
        except ValueError:
            continue
        query = urllib.parse.parse_qs(parsed.query)
        if (
            parsed.scheme.casefold() in {"tt", "trusttunnel"}
            and query.get("alpn", ["h2"])[0] == "h3"
        ):
            return True
    return False


def _transport_config(
    name: str,
    user: User,
    state: AppState,
    plugins: SubscriptionPluginAccess,
) -> dict | None:
    plugin = next(
        (
            item
            for item in plugins.enabled_transports(state)
            if item.meta.name == name
        ),
        None,
    )
    if plugin is None:
        return None
    return json.loads(plugins.client_config(plugin, user, state))


def _shadowtls_client_config(
    user: User,
    state: AppState,
    plugins: SubscriptionPluginAccess,
) -> dict | None:
    return _transport_config("shadowtls", user, state, plugins)


def _trusttunnel_quic_client_config(
    user: User,
    state: AppState,
    plugins: SubscriptionPluginAccess,
) -> dict | None:
    source = _transport_config("trusttunnel", user, state, plugins)
    if source is None:
        return None
    quic_outbound = next(
        (
            outbound
            for outbound in source.get("outbounds", [])
            if outbound.get("type") == "trusttunnel"
            and outbound.get("quic") is True
        ),
        None,
    )
    if quic_outbound is None:
        return None
    direct = next(
        (
            outbound
            for outbound in source.get("outbounds", [])
            if outbound.get("tag") == "direct"
        ),
        {"type": "direct", "tag": "direct"},
    )
    source["outbounds"] = [quic_outbound, direct]
    source["route"] = {
        "final": quic_outbound["tag"],
        "auto_detect_interface": True,
        "default_domain_resolver": "local",
    }
    return source


def _add_mixed_inbound(config: dict) -> None:
    config["inbounds"] = [
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": 2080,
        },
    ]


def _pin_trusttunnel_quic_endpoint(
    config: dict,
    state: AppState,
) -> None:
    outbound = next(
        (
            item
            for item in config.get("outbounds", [])
            if item.get("type") == "trusttunnel"
            and item.get("quic") is True
        ),
        None,
    )
    if outbound is None:
        return
    endpoint = (state.network.server_ip or "").strip().strip("[]")
    if not endpoint:
        try:
            endpoint = socket.gethostbyname(outbound.get("server", ""))
        except (OSError, TypeError):
            return
    outbound["server"] = endpoint


def _add_nekobox_inbounds(config: dict) -> None:
    config.setdefault("route", {})["auto_detect_interface"] = True
    config["inbounds"] = [
        {
            "type": "tun",
            "tag": "tun-in",
            "stack": "mixed",
            "mtu": 9000,
            "address": ["172.19.0.1/30"],
            "endpoint_independent_nat": True,
        },
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": 2080,
        },
    ]


def _throne_custom_link(config: dict, name: str, link_type: str) -> str:
    wrapper = {
        "type": "custom",
        "name": name,
        "subtype": "fullconfig",
        "config": json.dumps(
            config,
            ensure_ascii=False,
            separators=(",", ":"),
        ),
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(
            wrapper,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode(),
    ).decode("ascii").rstrip("=")
    return f"json://{link_type}#{encoded}"


def _profile_name(user: User, state: AppState, key: str, default: str) -> str:
    return resolve_configuration_name(
        key=key, default=default, global_names=state.configuration_names,
        user_names=user.configuration_name_overrides,
    )


def _quic_profile_name(config: dict, user: User, state: AppState) -> str:
    keys = {"trusttunnel", "trusttunnel:quic"}
    if keys.intersection(state.configuration_names) or keys.intersection(user.configuration_name_overrides):
        return config["route"]["final"]
    return f"{user.email} TrustTunnel QUIC"


def generate_throne_sub(
    user: User,
    state: AppState,
    *,
    plugins: SubscriptionPluginAccess,
    node_exports: ManagedNodeProfileReader | None = None,
) -> str:
    """Build a Throne subscription with complex transports kept atomic."""
    links = _links_without_custom_configs(user, state, plugins, node_exports)
    try:
        config = _shadowtls_client_config(user, state, plugins)
        if config:
            _add_mixed_inbound(config)
            links.append(
                _throne_custom_link(
                    config,
                    _profile_name(user, state, "shadowtls", f"{user.email} ShadowTLS"),
                    "shadowtls",
                ),
            )
    except Exception:
        pass

    try:
        config = _trusttunnel_quic_client_config(user, state, plugins)
        if config:
            _pin_trusttunnel_quic_endpoint(config, state)
            _add_mixed_inbound(config)
            links.append(
                _throne_custom_link(
                    config,
                    _quic_profile_name(config, user, state),
                    "trusttunnel-quic",
                ),
            )
    except Exception:
        pass

    for profile, config, link_type in _node_custom_documents(
        user,
        state,
        node_exports,
    ):
        try:
            _add_mixed_inbound(config)
            links.append(_throne_custom_link(config, profile.name, link_type))
        except Exception:
            continue
    payload = "\n".join(links) + "\n"
    return base64.b64encode(payload.encode()).decode("ascii")


def generate_nekobox_sub(
    user: User,
    state: AppState,
    *,
    plugins: SubscriptionPluginAccess,
    node_exports: ManagedNodeProfileReader | None = None,
) -> str:
    """Build a NekoBox subscription with complex transports kept atomic."""
    links = _links_without_custom_configs(user, state, plugins, node_exports)
    for name, label in (
        ("shadowtls", "ShadowTLS"),
        ("trusttunnel", "TrustTunnel QUIC"),
    ):
        try:
            config = (
                _shadowtls_client_config(user, state, plugins)
                if name == "shadowtls"
                else _trusttunnel_quic_client_config(user, state, plugins)
            )
            if config:
                _add_nekobox_inbounds(config)
                compact = json.dumps(
                    config,
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                links.append(
                    serialize_nekobox_config(
                        compact,
                        _profile_name(user, state, name, f"{user.email} {label}")
                        if name == "shadowtls" else _quic_profile_name(config, user, state),
                    ),
                )
        except Exception:
            continue

    for profile, config, _ in _node_custom_documents(
        user,
        state,
        node_exports,
    ):
        try:
            _add_nekobox_inbounds(config)
            compact = json.dumps(config, ensure_ascii=False, separators=(",", ":"))
            links.append(serialize_nekobox_config(compact, profile.name))
        except Exception:
            continue
    payload = "\n".join(links) + "\n"
    return base64.b64encode(payload.encode()).decode("ascii")


def generate_client_config(
    user: User,
    state: AppState,
    protocol: str,
    *,
    plugins: SubscriptionPluginAccess,
) -> str:
    """Generate one protocol-specific client configuration."""
    plugin = plugins.get(protocol)
    if plugin is None or not plugins.status(plugin, state).enabled:
        return ""
    try:
        return plugins.client_config(plugin, user, state)
    except Exception:
        return ""
