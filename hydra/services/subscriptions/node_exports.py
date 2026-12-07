"""Read locally confirmed managed-node and cascade profiles for ordinary subscriptions."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import struct
import urllib.parse
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from hydra.contracts.managed_node_observations import ConfirmedProfile, ConfirmedProfiles
from hydra.core.configuration_names import (
    apply_json_configuration_name,
    resolve_configuration_name,
)
from hydra.core.state_managed_nodes import ManagedNodesState, managed_nodes_from_extensions
from hydra.core.state_models import AppState, User
from hydra.services.managed_nodes.cascade_overlay import CascadeOverlayStore, build_entry_profiles
from hydra.services.managed_nodes.profile_store import ManagedNodeProfileStore
from hydra.services.security_intel import cached_country_flag
from hydra.services.user_access import access_status


@dataclass(frozen=True)
class NodeSubscriptionProfile:
    node_id: str
    protocol: str
    profile: str
    name: str
    name_key: str
    links: tuple[str, ...]
    singbox: tuple[dict[str, Any], ...]


class ManagedNodeProfileReader(Protocol):
    def profiles_for_user(self, user: User, state: AppState) -> tuple[NodeSubscriptionProfile, ...]: ...


class ManagedNodeSubscriptionReader:
    """Verify protected local node and cascade bundles for subscriptions."""

    def __init__(
        self,
        *,
        profile_store: ManagedNodeProfileStore,
        base_overlay: CascadeOverlayStore | None = None,
        protocols: Any | None = None,
    ) -> None:
        self._profile_store = profile_store
        self._base_overlay = base_overlay
        self._protocols = protocols

    def profiles_for_user(self, user: User, state: AppState) -> tuple[NodeSubscriptionProfile, ...]:
        if not access_status(user)[0]:
            return ()
        namespace = managed_nodes_from_extensions(state.feature_extensions)
        committed = {
            operation.id: operation.receipt
            for operation in namespace.operations
            if operation.state == "succeeded" and operation.receipt is not None
        }
        removal_pending = {
            operation.target_id
            for operation in namespace.operations
            if operation.kind in {"remove", "forget"}
            and operation.state != "succeeded"
            and not (operation.error and operation.error.get("stage") == "removal")
        }
        profiles: list[NodeSubscriptionProfile] = []
        for definition in namespace.definitions:
            if definition.id in removal_pending:
                continue
            bundle = self._profile_store.read(
                definition.id,
                receipt_is_committed=lambda candidate: committed.get(candidate.receipt.operation_id) == candidate.receipt,
            )
            if bundle is None:
                continue
            profiles.extend(_profiles_for_bundle(user, state, definition, bundle, namespace))
        if self._base_overlay is not None and self._protocols is not None:
            profiles.extend(_base_cascade_profiles(user, state, namespace, self._base_overlay, self._protocols))
        return tuple(profiles)


def node_profile_name_key(node_id: str, protocol: str, profile: str) -> str:
    identity = f"{node_id}\0{protocol}\0{profile}".encode("utf-8")
    return f"node:{hashlib.sha256(identity).hexdigest()}"


def cascade_profile_name_key(cascade_id: str, protocol: str) -> str:
    return f"cascade:{cascade_id}:{protocol}"


def node_profiles_for_user(
    user: User,
    state: AppState,
    *,
    node_exports: ManagedNodeProfileReader | None,
    on_error: Callable[[str, str], None] | None = None,
) -> tuple[NodeSubscriptionProfile, ...]:
    """Merge only current-user entries from verified immutable local bundles."""
    if node_exports is None:
        return ()
    try:
        return node_exports.profiles_for_user(user, state)
    except Exception as exc:
        if on_error is not None:
            on_error("managed_nodes", type(exc).__name__)
        return ()


def _profiles_for_bundle(
    user: User,
    state: AppState,
    definition: object,
    bundle: ConfirmedProfiles,
    namespace: ManagedNodesState | None = None,
) -> list[NodeSubscriptionProfile]:
    from hydra.contracts.managed_node_models import NodeDefinition

    if not isinstance(definition, NodeDefinition) or bundle.node_id != definition.id:
        return []
    resolved = namespace if namespace is not None else managed_nodes_from_extensions(state.feature_extensions)
    cascades = {item.id: item for item in resolved.cascades}
    result: list[NodeSubscriptionProfile] = []
    for profile in bundle.profiles:
        if profile.user_uuid != user.uuid or profile.protocol in user.disabled_protocols:
            continue
        if profile.route_id.startswith("cascade-"):
            cascade_id = profile.route_id.removeprefix("cascade-")
            cascade = cascades.get(cascade_id)
            if cascade is None or cascade.entry_id != definition.id:
                continue
            result.append(_build_cascade_export(user, state, cascade, profile))
            continue
        key = node_profile_name_key(definition.id, profile.protocol, profile.route_id)
        default = node_profile_default_name(definition, profile.protocol, profile.route_id)
        name = resolve_configuration_name(
            key=key,
            default=default,
            global_names=state.configuration_names,
            user_names=user.configuration_name_overrides,
        )
        singbox = tuple(_named_config(document, key=key, name=name, user=user, state=state) for document in profile.client_configs)
        links = tuple(_tag_link(link, name) for link in profile.links)
        result.append(NodeSubscriptionProfile(definition.id, profile.protocol, profile.route_id, name, key, links, singbox))
    return result


def _base_cascade_profiles(
    user: User,
    state: AppState,
    namespace: ManagedNodesState,
    base_overlay: CascadeOverlayStore,
    protocols: Any,
) -> list[NodeSubscriptionProfile]:
    overlay = base_overlay.read()
    if not overlay.entry_routes:
        return []
    cascades = {item.id: item for item in namespace.cascades}
    generated = build_entry_profiles(state, overlay, protocols)
    result: list[NodeSubscriptionProfile] = []
    for profile in generated:
        if profile.user_uuid != user.uuid or profile.protocol in user.disabled_protocols:
            continue
        cascade_id = profile.route_id.removeprefix("cascade-")
        cascade = cascades.get(cascade_id)
        if cascade is None or cascade.entry_id != "base":
            continue
        result.append(_build_cascade_export(user, state, cascade, profile))
    return result


def _build_cascade_export(
    user: User, state: AppState, cascade: Any, profile: ConfirmedProfile
) -> NodeSubscriptionProfile:
    key = cascade_profile_name_key(cascade.id, profile.protocol)
    default = f"{cascade.name} · {profile.protocol}"
    name = resolve_configuration_name(
        key=key,
        default=default,
        global_names=state.configuration_names,
        user_names=user.configuration_name_overrides,
    )
    singbox = tuple(
        _named_config(document, key=key, name=name, user=user, state=state) for document in profile.client_configs
    )
    links = tuple(_tag_link(link, name) for link in profile.links)
    return NodeSubscriptionProfile(f"cascade-{cascade.id}", profile.protocol, profile.route_id, name, key, links, singbox)


def _named_config(document: dict[str, Any], *, key: str, name: str, user: User, state: AppState) -> dict[str, Any]:
    copied = copy.deepcopy(document)
    payload = apply_json_configuration_name(
        json.dumps(copied, ensure_ascii=False),
        key=key,
        global_names={key: name},
        user_names=user.configuration_name_overrides,
    )
    try:
        result = json.loads(payload)
    except (TypeError, ValueError):
        return copied
    return result if isinstance(result, dict) else copied


def _tag_link(link: str, name: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(link)
        if parsed.scheme.casefold() == "vpn":
            return _named_amnezia_link(link, name)
        if parsed.scheme.casefold() in {"tt", "trusttunnel"}:
            return link
        return urllib.parse.urlunsplit(parsed._replace(fragment=urllib.parse.quote(name, safe="")))
    except ValueError:
        return link


def node_profile_default_name(definition, protocol: str, profile: str) -> str:
    """Use the node's geography, never the base server's flag."""
    flag = cached_country_flag(definition.address)
    node_name = definition.name
    if any("\U0001f1e6" <= character <= "\U0001f1ff" for character in node_name):
        flag = ""
    label = "AWG" if protocol == "amneziawg" else protocol
    suffix = f" · {profile.title()}" if profile != "direct" else ""
    return f"{flag} {node_name} · {label}{suffix}".strip()


def _named_amnezia_link(link: str, name: str) -> str:
    """Amnezia reads the compressed description, not the URI fragment."""
    try:
        encoded = urllib.parse.urlsplit(link).netloc
        if len(encoded) > 131072:
            return link
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        decoder = zlib.decompressobj()
        payload = decoder.decompress(raw[4:], 262145)
        if len(payload) > 262144 or not decoder.eof or decoder.unused_data:
            return link
        if len(raw) < 4 or struct.unpack(">I", raw[:4])[0] != len(payload):
            return link
        document = json.loads(payload)
        if not isinstance(document, dict):
            return link
        document["description"] = name
        payload = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()
        packed = struct.pack(">I", len(payload)) + zlib.compress(payload, level=8)
        return "vpn://" + base64.urlsafe_b64encode(packed).rstrip(b"=").decode("ascii")
    except (ValueError, TypeError, zlib.error, struct.error):
        return link


__all__ = [
    "ManagedNodeProfileReader",
    "ManagedNodeSubscriptionReader",
    "NodeSubscriptionProfile",
    "cascade_profile_name_key",
    "node_profile_name_key",
    "node_profiles_for_user",
]
