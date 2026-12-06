"""Clean cascade overlay store, secret store, Sing-Box rendering and profile helpers."""

from __future__ import annotations

import copy
import json
import os
import re
import secrets
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from hydra.contracts import ConfigFragment, RuntimeRenderContributions, RuntimeSubject
from hydra.contracts.managed_node_cascade import (
    CascadeEntryRoute,
    CascadeOverlay,
    CascadeTransitRule,
)
from hydra.contracts.managed_node_models import CascadeDefinition, canonical_digest
from hydra.contracts.managed_node_observations import ConfirmedProfile
from hydra.core.host import HostBackend
from hydra.core.state_managed_nodes import ManagedNodesState
from hydra.core.state_models import AppState, User
from hydra.services.user_access import access_status

_CASCADE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_UUID_NAMESPACE = uuid.UUID("7f4c9a2e-6d1b-4c5a-9b8e-3a2c1d0e4f5a")
_MAX_OVERLAY_BYTES = 2 * 1024 * 1024


def derive_entry_uuid(seed: str, protocol: str, user_uuid: str) -> str:
    return str(uuid.uuid5(_UUID_NAMESPACE, f"{seed}:{protocol}:{user_uuid}"))


def transit_email(cascade_id: str, protocol: str) -> str:
    return f"cascade-transit-{cascade_id}-{protocol}@invalid.hydra"


def probe_email(cascade_id: str, protocol: str) -> str:
    return f"cascade-probe-{cascade_id}-{protocol}@invalid.hydra"


def entry_user_email(cascade_id: str, protocol: str, user_uuid: str) -> str:
    return f"cascade-{cascade_id}-{protocol}-{user_uuid}@invalid.hydra"


def cascade_outbound_tag(cascade_id: str, protocol: str) -> str:
    return f"cascade-{cascade_id}-{protocol}-out"


class CascadeSecretStore:
    """Keep per-cascade random UUIDs and entry seeds on base outside state.json."""

    def __init__(self, *, host: HostBackend, root: Path) -> None:
        if not root.is_absolute():
            raise ValueError("cascade secret store root must be absolute")
        self._host = host
        self._root = root

    def _path(self, cascade_id: str) -> Path:
        if not isinstance(cascade_id, str) or not _CASCADE_ID.fullmatch(cascade_id):
            raise ValueError("invalid cascade identifier")
        for parent in (self._root, *self._root.parents):
            if parent.is_symlink():
                raise ValueError("unsafe cascade secret directory")
        path = self._root / f"{cascade_id}.json"
        if path.is_symlink():
            raise ValueError("unsafe cascade secret file")
        return path

    def ensure(self, cascade_id: str) -> dict[str, str]:
        existing = self.read(cascade_id)
        if existing is not None:
            return existing
        secrets_doc = {
            "transit_uuid": str(uuid.uuid4()),
            "probe_uuid": str(uuid.uuid4()),
            "entry_seed": secrets.token_hex(32),
        }
        self._host.ensure_directory(self._root, mode=0o700)
        self._host.atomic_write(
            self._path(cascade_id),
            json.dumps(secrets_doc, sort_keys=True, separators=(",", ":")),
            mode=0o600,
            durable=True,
        )
        return secrets_doc

    def read(self, cascade_id: str) -> dict[str, str] | None:
        path = self._path(cascade_id)
        if not path.exists():
            return None
        if not path.is_file() or (os.name != "nt" and path.stat().st_mode & 0o077):
            raise ValueError("unsafe cascade secret permissions")
        raw = json.loads(self._host.read_bytes(path, max_bytes=4096).decode("utf-8"))
        if not isinstance(raw, dict) or set(raw) != {"transit_uuid", "probe_uuid", "entry_seed"}:
            raise ValueError("invalid cascade secret document")
        return {key: str(value) for key, value in raw.items()}

    def remove(self, cascade_id: str) -> None:
        self._host.remove_file(self._path(cascade_id), missing_ok=True)


class CascadeOverlayStore:
    """Persist and render the active cascade overlay for one host participant."""

    def __init__(self, *, host: HostBackend, root: Path, participant_id: str) -> None:
        if not root.is_absolute():
            raise ValueError("cascade overlay root must be absolute")
        self._host = host
        self._root = root
        self.participant_id = participant_id
        self._path = root / "cascade-overlay.json"

    def read(self) -> CascadeOverlay:
        for parent in (self._root, *self._root.parents):
            if parent.is_symlink():
                raise ValueError("unsafe cascade overlay directory")
        if self._path.is_symlink():
            raise ValueError("unsafe cascade overlay file")
        if not self._path.exists():
            return CascadeOverlay.empty(self.participant_id)
        if not self._path.is_file() or (os.name != "nt" and self._path.stat().st_mode & 0o077):
            raise ValueError("unsafe cascade overlay permissions")
        raw = json.loads(self._host.read_bytes(self._path, max_bytes=_MAX_OVERLAY_BYTES).decode("utf-8"))
        overlay = CascadeOverlay.from_document(raw)
        if overlay.participant_id != self.participant_id:
            raise ValueError("cascade overlay belongs to another participant")
        return overlay

    def write(self, overlay: CascadeOverlay) -> None:
        overlay.validate()
        if overlay.participant_id != self.participant_id:
            raise ValueError("cascade overlay belongs to another participant")
        self._host.ensure_directory(self._root, mode=0o700)
        self._host.atomic_write(
            self._path,
            json.dumps(overlay.to_document(), sort_keys=True, separators=(",", ":")),
            mode=0o600,
            durable=True,
        )

    def digest(self) -> str:
        return self.read().digest

    def _staged_path(self, operation_id: str) -> Path:
        if not isinstance(operation_id, str) or not _CASCADE_ID.fullmatch(operation_id):
            raise ValueError("invalid staged operation identifier")
        path = self._root / f"staged-overlay-{operation_id}.json"
        if path.is_symlink():
            raise ValueError("unsafe staged cascade overlay path")
        return path

    def stage(self, operation_id: str, overlay: CascadeOverlay) -> None:
        overlay.validate()
        if overlay.participant_id != self.participant_id:
            raise ValueError("cascade overlay belongs to another participant")
        self._host.ensure_directory(self._root, mode=0o700)
        self._host.atomic_write(
            self._staged_path(operation_id),
            json.dumps(overlay.to_document(), sort_keys=True, separators=(",", ":")),
            mode=0o600,
            durable=True,
        )

    def read_staged(self, operation_id: str) -> CascadeOverlay | None:
        path = self._staged_path(operation_id)
        if not path.exists():
            return None
        if not path.is_file() or (os.name != "nt" and path.stat().st_mode & 0o077):
            raise ValueError("unsafe staged cascade overlay permissions")
        raw = json.loads(self._host.read_bytes(path, max_bytes=_MAX_OVERLAY_BYTES).decode("utf-8"))
        overlay = CascadeOverlay.from_document(raw)
        if overlay.participant_id != self.participant_id:
            raise ValueError("staged cascade overlay belongs to another participant")
        return overlay

    def clear_staged(self, operation_id: str) -> None:
        self._host.remove_file(self._staged_path(operation_id), missing_ok=True)

    def render(self, state: AppState) -> RuntimeRenderContributions:
        overlay = self.read()
        users: list[RuntimeSubject] = []
        fragment = ConfigFragment()

        for rule in overlay.transit_rules:
            desired = state.protocols.get(rule.protocol)
            if desired is None or not desired.enabled:
                continue
            users.append(RuntimeSubject(rule.transit_email, rule.transit_uuid, (rule.protocol,)))

        for route in overlay.entry_routes:
            desired = state.protocols.get(route.protocol)
            if desired is None or not desired.enabled:
                continue
            entry_emails: list[str] = []
            for business in state.users:
                if not access_status(business)[0] or route.protocol in business.disabled_protocols:
                    continue
                email = entry_user_email(route.cascade_id, route.protocol, business.uuid)
                user_uuid = derive_entry_uuid(route.entry_seed, route.protocol, business.uuid)
                users.append(RuntimeSubject(email, user_uuid, (route.protocol,)))
                entry_emails.append(email)
            users.append(RuntimeSubject(route.probe_email, route.probe_uuid, (route.protocol,)))
            entry_emails.append(route.probe_email)

            outbound = copy.deepcopy(route.outbound)
            tag = cascade_outbound_tag(route.cascade_id, route.protocol)
            outbound["tag"] = tag
            fragment.outbounds.append(outbound)
            fragment.route_rules.extend([
                {"auth_user": list(entry_emails), "outbound": tag},
                {"auth_user": list(entry_emails), "action": "reject"},
            ])

        fragments = {"cascades": fragment} if fragment.outbounds or fragment.route_rules else {}
        return RuntimeRenderContributions(tuple(users), fragments)

    def exported_outbounds(self, state: AppState, protocols: Any) -> dict[str, dict[str, Any]]:
        """Build ready-to-dial client outbounds for transit and probe credentials owned by this host."""
        overlay = self.read()
        result: dict[str, dict[str, Any]] = {}
        for rule in overlay.transit_rules:
            desired = state.protocols.get(rule.protocol)
            if desired is None or not desired.enabled:
                continue
            outbound = extract_client_outbound(
                protocols, state, rule.protocol, User(email=rule.transit_email, uuid=rule.transit_uuid)
            )
            if outbound is not None:
                result[f"transit:{rule.cascade_id}:{rule.protocol}"] = outbound
        for route in overlay.entry_routes:
            desired = state.protocols.get(route.protocol)
            if desired is None or not desired.enabled:
                continue
            outbound = extract_client_outbound(
                protocols, state, route.protocol, User(email=route.probe_email, uuid=route.probe_uuid)
            )
            if outbound is not None:
                result[f"probe:{route.cascade_id}:{route.protocol}"] = outbound
        return result


def extract_client_outbound(
    protocols: Any, state: AppState, protocol: str, user: User
) -> dict[str, Any] | None:
    try:
        raw = protocols.singbox_client_config(state, protocol, user)
        document = json.loads(raw)
        outbound = next(
            item
            for item in document.get("outbounds", [])
            if isinstance(item, dict) and item.get("type") == protocol
        )
        return copy.deepcopy(outbound)
    except (AttributeError, KeyError, StopIteration, TypeError, ValueError):
        return None


def build_entry_profiles(
    state: AppState,
    overlay: CascadeOverlay,
    protocols: Any,
) -> list[ConfirmedProfile]:
    """Build ConfirmedProfile items for every active user on each cascade entry route."""
    from hydra.services.managed_nodes.profiles import ManagedNodeProfileBuilder

    builder = ManagedNodeProfileBuilder(protocols=protocols)
    profiles: list[ConfirmedProfile] = []
    for route in overlay.entry_routes:
        desired = state.protocols.get(route.protocol)
        plugin = protocols.get(route.protocol) if protocols is not None else None
        if (
            desired is None
            or not desired.enabled
            or plugin is None
            or not plugin.meta.capabilities.subscription_enabled
        ):
            continue
        for business in state.users:
            if not access_status(business)[0] or route.protocol in business.disabled_protocols:
                continue
            derived_uuid = derive_entry_uuid(route.entry_seed, route.protocol, business.uuid)
            synthetic = User(email=route.cascade_name, uuid=derived_uuid)
            try:
                generated = builder._plugin_profiles(state, overlay.participant_id, synthetic, route.protocol)
            except Exception:
                continue
            for item in generated:
                profiles.append(
                    ConfirmedProfile(
                        stable_id=canonical_digest({
                            "cascade_id": route.cascade_id,
                            "user_uuid": business.uuid,
                            "protocol": route.protocol,
                            "route": item.route_id,
                        }),
                        user_uuid=business.uuid,
                        protocol=route.protocol,
                        route_id=f"cascade-{route.cascade_id}",
                        links=list(item.links),
                        client_configs=list(item.client_configs),
                    )
                )
    return profiles


def build_participant_overlay(
    participant_id: str,
    namespace: ManagedNodesState,
    *,
    secrets_store: CascadeSecretStore,
    outbound_resolver: Callable[[CascadeDefinition, str], dict[str, Any]],
) -> CascadeOverlay:
    """Build the complete CascadeOverlay for 'base' or one managed node."""
    transit_rules: list[CascadeTransitRule] = []
    entry_routes: list[CascadeEntryRoute] = []
    for cascade in namespace.cascades:
        if cascade.exit_id != participant_id and cascade.entry_id != participant_id:
            continue
        secret = secrets_store.ensure(cascade.id)
        for protocol in cascade.protocols:
            if cascade.exit_id == participant_id:
                transit_rules.append(
                    CascadeTransitRule(
                        cascade_id=cascade.id,
                        protocol=protocol,
                        transit_email=transit_email(cascade.id, protocol),
                        transit_uuid=secret["transit_uuid"],
                    )
                )
            if cascade.entry_id == participant_id:
                outbound = outbound_resolver(cascade, protocol)
                entry_routes.append(
                    CascadeEntryRoute(
                        cascade_id=cascade.id,
                        cascade_name=cascade.name,
                        protocol=protocol,
                        outbound=outbound,
                        entry_seed=secret["entry_seed"],
                        probe_email=probe_email(cascade.id, protocol),
                        probe_uuid=secret["probe_uuid"],
                    )
                )
    overlay = CascadeOverlay(
        participant_id=participant_id,
        transit_rules=transit_rules,
        entry_routes=entry_routes,
    )
    overlay.validate()
    return overlay


__all__ = [
    "CascadeOverlayStore",
    "CascadeSecretStore",
    "build_entry_profiles",
    "build_participant_overlay",
    "cascade_outbound_tag",
    "derive_entry_uuid",
    "entry_user_email",
    "extract_client_outbound",
    "probe_email",
    "transit_email",
]
