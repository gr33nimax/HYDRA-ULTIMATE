"""Clean, direct two-hop cascade orchestration (Entry -> Exit) over Sing-Box."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Mapping
from typing import Any

from hydra.contracts.managed_node_cascade import CASCADE_PROTOCOLS, CascadeOverlay
from hydra.contracts.managed_node_models import CascadeDefinition, Operation, canonical_digest
from hydra.contracts.managed_node_observations import CheckResult, ProtocolOption
from hydra.contracts.managed_node_probe import ProbeMaterial
from hydra.core.state_managed_nodes import managed_nodes_from_extensions
from hydra.core.state_models import AppState, User
from hydra.services.managed_nodes.cascade_overlay import (
    CascadeOverlayStore,
    CascadeSecretStore,
    build_participant_overlay,
    extract_client_outbound,
)
from hydra.services.managed_nodes.diagnostics import safe_reason
from hydra.services.managed_nodes.records import ManagedNodeRecords


class ManagedNodeCascadeService:
    """Manage VLESS/AnyTLS cascades across base and enrolled managed nodes."""

    def __init__(
        self,
        *,
        records: ManagedNodeRecords,
        state_reader: Callable[[], AppState] | None = None,
        secrets_store: CascadeSecretStore | None = None,
        base_overlay: CascadeOverlayStore | None = None,
        protocols: Any | None = None,
        apply_base_config: Callable[[AppState], bool] | None = None,
        sync_node: Callable[[str], Any] | None = None,
        client_factory: Callable[[Any], Any] | None = None,
        probe_client: Any | None = None,
        operation_id_factory: Callable[[], str] = lambda: secrets.token_hex(16),
    ) -> None:
        self._records = records
        self._state_reader = state_reader
        self._secrets = secrets_store
        self._base_overlay = base_overlay
        self._protocols = protocols
        self._apply_base_config = apply_base_config
        self._sync_node = sync_node
        self._client_factory = client_factory
        self._probe_client = probe_client
        self._new_operation_id = operation_id_factory

    @staticmethod
    def validate_node_id(node_id: str) -> None:
        if not isinstance(node_id, str) or not node_id or node_id == "base":
            raise ValueError("node id is invalid or reserved for the base server")

    @staticmethod
    def validate_protocol_pair(entry_protocol: str, exit_protocol: str) -> None:
        if not isinstance(entry_protocol, str) or not isinstance(exit_protocol, str):
            raise ValueError("cascade protocol names are invalid")
        if entry_protocol != exit_protocol:
            raise ValueError("cascade participants must use the same protocol")
        if entry_protocol not in CASCADE_PROTOCOLS:
            raise ValueError("cascade protocol is not supported")

    @classmethod
    def validate_definition(cls, definition: CascadeDefinition) -> None:
        definition.validate()
        if definition.id == "base":
            raise ValueError("cascade id 'base' is reserved")
        if definition.entry_id != "base":
            cls.validate_node_id(definition.entry_id)
        if definition.exit_id != "base":
            cls.validate_node_id(definition.exit_id)
        if not definition.protocols:
            raise ValueError("cascade must select at least one protocol")
        for protocol in definition.protocols:
            cls.validate_protocol_pair(protocol, protocol)

    def cascade_options(self, entry_id: str, exit_id: str) -> list[ProtocolOption]:
        self._validate_participants(entry_id, exit_id)
        entry_enabled = self._enabled_protocols(entry_id)
        exit_enabled = self._enabled_protocols(exit_id)
        options: list[ProtocolOption] = []
        for name in sorted(CASCADE_PROTOCOLS):
            on_entry = name in entry_enabled
            on_exit = name in exit_enabled
            if on_entry and on_exit:
                options.append(ProtocolOption(name, True, ""))
            elif not on_entry and not on_exit:
                options.append(ProtocolOption(name, False, "протокол не включён ни на входе, ни на выходе"))
            elif not on_entry:
                options.append(ProtocolOption(name, False, "протокол не включён на входном сервере"))
            else:
                options.append(ProtocolOption(name, False, "протокол не включён на выходном сервере"))
        return options

    def overlay_for_participant(self, participant_id: str, state: AppState) -> CascadeOverlay:
        if self._secrets is None:
            return CascadeOverlay.empty(participant_id)
        namespace = managed_nodes_from_extensions(state.feature_extensions)
        return build_participant_overlay(
            participant_id,
            namespace,
            secrets_store=self._secrets,
            outbound_resolver=lambda cascade, protocol: self._resolve_exit_outbound(state, cascade, protocol),
        )

    def sync_base_overlay(self) -> bool:
        """Rebuild and apply the base server's cascade overlay if base participates in any cascade."""
        if self._base_overlay is None or self._state_reader is None or self._apply_base_config is None:
            return True
        state = self._state_reader()
        overlay = self.overlay_for_participant("base", state)
        previous = self._base_overlay.read()
        if overlay == previous:
            return True
        self._base_overlay.write(overlay)
        if not self._apply_base_config(state):
            self._base_overlay.write(previous)
            return False
        return True

    def save_cascade(
        self,
        definition: CascadeDefinition,
        *,
        confirmed: bool,
        progress: Callable[[dict[str, str]], None] | None = None,
    ) -> Operation:
        self.validate_definition(definition)
        if type(confirmed) is not bool or not confirmed:
            raise ValueError("cascade changes require explicit confirmation")
        self._validate_participants(definition.entry_id, definition.exit_id)
        self._require_supported(definition)
        previous = self._records.find_cascade(definition.id)
        plan = {
            "cascade_id": definition.id,
            "previous": previous.to_document() if previous else None,
            "cascade": definition.to_document(),
        }
        operation = self._records.begin_operation(
            Operation(
                self._new_operation_id(),
                "cascade_save",
                definition.id,
                canonical_digest(plan),
                "pending",
                plan=plan,
            )
        )
        created_secret = bool(self._secrets is not None and self._secrets.read(definition.id) is None)
        if self._secrets is not None:
            self._secrets.ensure(definition.id)
        self._records.put_cascade(definition)
        try:
            self._sync_participant(definition.exit_id, progress=progress, operation_id=operation.id, step="exit")
            self._sync_participant(definition.entry_id, progress=progress, operation_id=operation.id, step="entry")
            return self._succeed(operation)
        except Exception as exc:
            if previous is None:
                self._records.remove_cascade(definition.id)
                if created_secret and self._secrets is not None:
                    self._secrets.remove(definition.id)
            else:
                self._records.put_cascade(previous)
            for participant in (definition.entry_id, definition.exit_id):
                try:
                    self._sync_participant(participant)
                except Exception:
                    pass
            return self._records.fail_operation(
                operation.id, stage="cascade", reason=safe_reason(str(exc)), recovery_required=False
            )

    def rename_cascade(self, cascade_id: str, name: str) -> None:
        self._records.rename_cascade(cascade_id, name)

    def remove_cascade(
        self,
        cascade_id: str,
        *,
        confirmed: bool,
        force: bool = False,
        progress: Callable[[dict[str, str]], None] | None = None,
    ) -> Operation:
        if type(confirmed) is not bool or not confirmed:
            raise ValueError("cascade removal requires explicit confirmation")
        previous = self._records.find_cascade(cascade_id)
        if previous is None:
            raise KeyError(f"unknown managed-node cascade {cascade_id}")
        plan = {
            "cascade_id": cascade_id,
            "previous": previous.to_document(),
            "cascade": None,
        }
        operation = self._records.begin_operation(
            Operation(
                self._new_operation_id(),
                "cascade_remove",
                cascade_id,
                canonical_digest(plan),
                "pending",
                plan=plan,
            )
        )
        self._records.remove_cascade(cascade_id)
        errors: list[str] = []
        for step, participant in (("entry", previous.entry_id), ("exit", previous.exit_id)):
            try:
                self._sync_participant(participant, progress=progress, operation_id=operation.id, step=step)
            except Exception as exc:
                errors.append(f"{participant}: {safe_reason(str(exc))}")
        if errors and not force:
            self._records.put_cascade(previous)
            for participant in (previous.entry_id, previous.exit_id):
                try:
                    self._sync_participant(participant)
                except Exception:
                    pass
            return self._records.fail_operation(
                operation.id,
                stage="remove",
                reason="; ".join(errors),
                recovery_required=False,
            )
        if self._secrets is not None:
            self._secrets.remove(cascade_id)
        return self._succeed(operation)

    def check_cascade(self, cascade_id: str) -> dict[str, Any]:
        cascade = self._records.find_cascade(cascade_id)
        if cascade is None:
            raise KeyError(f"unknown managed-node cascade {cascade_id}")
        if self._probe_client is None or self._state_reader is None:
            raise RuntimeError("cascade probe client is unavailable")
        state = self._state_reader()
        outbounds = self._entry_probe_outbounds(state, cascade.entry_id)
        results: dict[str, dict[str, Any]] = {}
        all_ok = True
        deadline = time.monotonic() + 20.0
        for protocol in cascade.protocols:
            key = f"probe:{cascade.id}:{protocol}"
            outbound = outbounds.get(key)
            if outbound is None:
                all_ok = False
                results[protocol] = CheckResult(
                    "connection",
                    cascade.id,
                    "error",
                    stage="probe_material",
                    reason="cascade probe outbound is unavailable; sync entry node first",
                ).to_document()
                continue
            material = ProbeMaterial(protocol, outbound)
            check = self._probe_client.probe_client(material, node_id=cascade.id, deadline=deadline)
            if check.outcome != "ok":
                all_ok = False
            results[protocol] = check.to_document()
        return {"ok": all_ok, "cascade_id": cascade.id, "name": cascade.name, "protocols": results}

    def _entry_probe_outbounds(self, state: AppState, entry_id: str) -> dict[str, dict[str, Any]]:
        if entry_id == "base":
            if self._base_overlay is None or self._protocols is None:
                return {}
            return self._base_overlay.exported_outbounds(state, self._protocols)
        if self._client_factory is None:
            return {}
        definition = self._records.find_definition(entry_id)
        if definition is None:
            return {}
        return self._client_factory(definition).cascade_outbounds(time.monotonic() + 10.0)

    def _resolve_exit_outbound(self, state: AppState, cascade: CascadeDefinition, protocol: str) -> dict[str, Any]:
        if self._secrets is None:
            raise RuntimeError("cascade secret store is unavailable")
        secret = self._secrets.ensure(cascade.id)
        if cascade.exit_id == "base":
            if self._protocols is None:
                raise RuntimeError("protocol service is unavailable")
            email = f"cascade-transit-{cascade.id}-{protocol}@invalid.hydra"
            outbound = extract_client_outbound(
                self._protocols, state, protocol, User(email=email, uuid=secret["transit_uuid"])
            )
            if outbound is None:
                raise RuntimeError(f"base protocol {protocol} did not produce a client outbound")
            return outbound
        if self._client_factory is None:
            raise RuntimeError("managed-node client factory is unavailable")
        definition = self._records.find_definition(cascade.exit_id)
        if definition is None:
            raise RuntimeError(f"cascade exit node {cascade.exit_id!r} is not enrolled")
        outbounds = self._client_factory(definition).cascade_outbounds(time.monotonic() + 10.0)
        outbound = outbounds.get(f"transit:{cascade.id}:{protocol}")
        if outbound is None:
            raise RuntimeError(f"exit node {cascade.exit_id} has not exported {protocol} transit outbound yet")
        return outbound

    def _sync_participant(
        self,
        participant_id: str,
        *,
        progress: Callable[[dict[str, str]], None] | None = None,
        operation_id: str = "",
        step: str = "",
    ) -> None:
        if progress and operation_id and step:
            try:
                progress({"operation_id": operation_id, "step": step, "state": "started"})
            except Exception:
                pass
        if participant_id == "base":
            if not self.sync_base_overlay():
                raise RuntimeError("base server apply failed while updating cascade")
        else:
            if self._sync_node is None:
                raise RuntimeError("managed-node sync is unavailable")
            report = self._sync_node(participant_id)
            node_status = getattr(report, "nodes", {}).get(participant_id, {})
            if node_status.get("status") != "ok":
                raise RuntimeError(str(node_status.get("error") or f"node {participant_id} sync did not complete"))
        if progress and operation_id and step:
            try:
                progress({"operation_id": operation_id, "step": step, "state": "succeeded"})
            except Exception:
                pass

    def _succeed(self, operation: Operation) -> Operation:
        self._records.begin_step(operation.id, "apply")
        current = self._records.complete_step(operation.id, "apply")
        finished = Operation(
            current.id,
            current.kind,
            current.target_id,
            current.desired_digest,
            "succeeded",
            list(current.completed_steps),
            None,
            current.receipt,
            current.plan,
            current.remote_removal_confirmed,
            None,
            current.existing_reinstall_confirmed,
        )
        return self._records.update_operation(finished)

    def _validate_participants(self, entry_id: str, exit_id: str) -> None:
        if entry_id == exit_id:
            raise ValueError("cascade participants must be different")
        for node_id in (entry_id, exit_id):
            if node_id != "base" and self._records.find_definition(node_id) is None:
                raise ValueError(f"cascade participant {node_id!r} is not enrolled")

    def _enabled_protocols(self, participant_id: str) -> set[str]:
        if participant_id == "base":
            if self._state_reader is None:
                return set()
            state = self._state_reader()
            return {
                name
                for name in CASCADE_PROTOCOLS
                if state.protocols.get(name) is not None and state.protocols[name].enabled
            }
        definition = self._records.find_definition(participant_id)
        if definition is None:
            return set()
        return {item.name for item in definition.protocols if item.name in CASCADE_PROTOCOLS}

    def _require_supported(self, definition: CascadeDefinition) -> None:
        options = {item.name: item for item in self.cascade_options(definition.entry_id, definition.exit_id)}
        for protocol in definition.protocols:
            option = options.get(protocol)
            if option is None or not option.supported:
                raise ValueError(option.reason if option is not None else f"unsupported cascade protocol: {protocol}")


__all__ = ["ManagedNodeCascadeService"]
