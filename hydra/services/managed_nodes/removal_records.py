"""Atomic takeover and completion of online and local-only managed-node removal."""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import replace

from hydra.contracts.managed_node_installation import InstallPlan
from hydra.contracts.managed_node_models import NodeDefinition, Operation, canonical_digest
from hydra.core.state_managed_nodes import (
    ManagedNodesState,
    managed_nodes_from_extensions,
    store_managed_nodes,
)
from hydra.core.state_models import AppState
from hydra.services.managed_nodes.accounting import retire_node_traffic

StateUpdater = Callable[[Callable[[AppState], object]], tuple[AppState, object]]


def forget_definition(operation: Operation) -> NodeDefinition:
    """Validate a local-only removal intent without claiming remote cleanup."""
    if (
        operation.kind != "forget"
        or not isinstance(operation.plan, dict)
        or set(operation.plan) != {"definition"}
        or operation.desired_digest != canonical_digest(operation.plan)
        or operation.remote_removal_confirmed
    ):
        raise ValueError("invalid local node removal intent")
    definition = NodeDefinition.from_document(operation.plan["definition"])
    if definition.id != operation.target_id:
        raise ValueError("local removal target differs from its definition")
    return definition


def begin_forget(
    state_updater: Callable[[Callable[[AppState], Operation]], tuple[AppState, Operation]],
    operation: Operation,
    *,
    remove_cascades: bool = False,
) -> Operation:
    operation.validate()
    definition = forget_definition(operation)
    if operation.state != "pending":
        raise ValueError("local node removal must start pending")

    def mutate(state: AppState) -> Operation:
        namespace = managed_nodes_from_extensions(state.feature_extensions)
        current = next((item for item in namespace.definitions if item.id == definition.id), None)
        if current != definition:
            raise ValueError("node changed while preparing local removal; retry with current state")
        if not remove_cascades and any(definition.id in {item.entry_id, item.exit_id} for item in namespace.cascades):
            raise ValueError("managed-node cascades must be removed before deleting a participant")
        for index, existing in enumerate(namespace.operations):
            if existing.target_id != definition.id or existing.state == "succeeded":
                continue
            if existing.kind not in {"install", "apply", "remove"}:
                raise ValueError("managed-node target already has another operation; resume it first")
            namespace.operations[index] = replace(
                existing,
                state="failed",
                active_step=None,
                error={"stage": "removal", "reason": f"superseded by local removal {operation.id}"},
            )
        if any(item.id == operation.id for item in namespace.operations):
            raise ValueError("removal operation id is already in use")
        namespace.operations.append(copy.deepcopy(operation))
        store_managed_nodes(state.feature_extensions, namespace)
        return copy.deepcopy(operation)

    _, result = state_updater(mutate)
    return result


def complete_forget(
    state_updater: Callable[[Callable[[AppState], tuple[Operation, list[str]]]], tuple[AppState, tuple[Operation, list[str]]]],
    operation_id: str,
    *,
    remove_cascades: bool = False,
) -> tuple[Operation, list[str]]:
    def mutate(state: AppState) -> tuple[Operation, list[str]]:
        namespace = managed_nodes_from_extensions(state.feature_extensions)
        operation = next((item for item in namespace.operations if item.id == operation_id), None)
        if operation is None:
            raise KeyError(operation_id)
        definition = forget_definition(operation)
        if operation.state == "succeeded":
            return copy.deepcopy(operation), []
        if "credential_cleanup" not in operation.completed_steps or operation.active_step is not None:
            raise ValueError("local credential cleanup must complete before forgetting a node")
        current = next((item for item in namespace.definitions if item.id == definition.id), None)
        if current != definition:
            raise ValueError("node changed during local removal")
        affected = [item for item in namespace.cascades if definition.id in {item.entry_id, item.exit_id}]
        if affected and not remove_cascades:
            raise ValueError("managed-node cascades must be removed before deleting a participant")
        removed_cascade_ids = [item.id for item in affected]
        if affected:
            namespace.cascades[:] = [item for item in namespace.cascades if item.id not in set(removed_cascade_ids)]
        namespace.definitions.remove(current)
        for key, desired in list(namespace.apply_intents.items()):
            if desired.node_id == definition.id:
                del namespace.apply_intents[key]
        result = replace(operation, state="succeeded", error=None)
        namespace.operations[namespace.operations.index(operation)] = result
        store_managed_nodes(state.feature_extensions, namespace)
        retire_node_traffic(state, definition.id)
        return copy.deepcopy(result), removed_cascade_ids

    _, outcome = state_updater(mutate)
    return outcome


def begin_removal(
    state_updater: Callable[[Callable[[AppState], Operation]], tuple[AppState, Operation]],
    operation: Operation,
    *,
    installation: Operation,
) -> Operation:
    """Atomically replace unfinished install/apply work with confirmed removal."""
    operation.validate()
    plan = InstallPlan.from_document(installation.plan)
    if (
        operation.kind != "remove"
        or operation.state != "pending"
        or installation.kind != "install"
        or installation.target_id != operation.target_id
        or plan.definition.id != operation.target_id
        or operation.plan != {"installation": plan.to_document()}
        or installation.desired_digest != canonical_digest(plan.to_document())
        or operation.desired_digest != installation.desired_digest
        or not plan.host_key_fingerprint
    ):
        raise ValueError("removal must use the node's pinned installation plan")

    def mutate(state: AppState) -> Operation:
        namespace = managed_nodes_from_extensions(state.feature_extensions)
        definition = next((item for item in namespace.definitions if item.id == operation.target_id), None)
        if definition is None:
            raise KeyError(f"unknown managed node {operation.target_id}")
        if any(operation.target_id in {item.entry_id, item.exit_id} for item in namespace.cascades):
            raise ValueError("managed-node cascades must be removed before deleting a participant")
        latest_install = next(
            (
                item
                for item in reversed(namespace.operations)
                if item.kind == "install" and item.target_id == operation.target_id
            ),
            None,
        )
        if latest_install != installation:
            raise ValueError("installation changed while preparing removal; retry with current state")
        for name in ("id", "address", "ssh_user", "ssh_port", "identity_ref"):
            if getattr(definition, name) != getattr(plan.definition, name):
                raise ValueError("removal plan does not match the registered node identity")
        if any(item.id == operation.id for item in namespace.operations):
            raise ValueError("removal operation id is already in use")
        for index, current in enumerate(namespace.operations):
            if current.target_id != operation.target_id or current.state == "succeeded":
                continue
            if current.kind not in {"install", "apply"}:
                raise ValueError("managed-node target already has another operation; resume it first")
            namespace.operations[index] = replace(
                current,
                state="failed",
                active_step=None,
                error={"stage": "removal", "reason": f"superseded by removal {operation.id}"},
            )
        namespace.operations.append(copy.deepcopy(operation))
        store_managed_nodes(state.feature_extensions, namespace)
        return copy.deepcopy(operation)

    _, result = state_updater(mutate)
    return result


def complete_removal(
    state_updater: Callable[[Callable[[AppState], bool]], tuple[AppState, bool]],
    operation_id: str,
) -> bool:
    """Finish local deletion only after a durable remote-uninstall receipt."""

    def mutate(state: AppState) -> bool:
        namespace = managed_nodes_from_extensions(state.feature_extensions)
        operation = next((item for item in namespace.operations if item.id == operation_id), None)
        if operation is None or operation.kind != "remove" or not operation.remote_removal_confirmed:
            return False
        if operation.state == "succeeded":
            return not any(item.id == operation.target_id for item in namespace.definitions)
        if any(operation.target_id in {item.entry_id, item.exit_id} for item in namespace.cascades):
            raise ValueError("managed-node cascade cleanup must complete before local removal")
        updated = ManagedNodesState(
            definitions=[item for item in namespace.definitions if item.id != operation.target_id],
            cascades=namespace.cascades,
            operations=list(namespace.operations),
            apply_intents=dict(namespace.apply_intents),
        )
        updated.operations[updated.operations.index(operation)] = replace(
            operation,
            state="succeeded",
            active_step=None,
        )
        store_managed_nodes(state.feature_extensions, updated)
        retire_node_traffic(state, operation.target_id)
        return True

    _, result = state_updater(mutate)
    return result


__all__ = ["begin_forget", "begin_removal", "complete_forget", "complete_removal", "forget_definition"]
