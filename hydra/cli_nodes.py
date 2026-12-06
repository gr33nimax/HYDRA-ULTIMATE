"""CLI command handlers for managed nodes and cascades."""

from __future__ import annotations

import argparse
import secrets
from typing import Any, Callable

from hydra.contracts.managed_node_models import CascadeDefinition
from hydra.services.application import ApplicationService


def node_command(
    args: argparse.Namespace,
    app: ApplicationService,
    require_root: Callable[[], None],
) -> dict[str, Any]:
    action = args.node_action
    if action == "list":
        views = app.nodes.list()
        return {
            "ok": True,
            "nodes": [
                {
                    "id": view.definition.id,
                    "name": view.definition.name,
                    "address": view.definition.address,
                    "branch": view.definition.branch,
                    "revision": view.definition.revision,
                    "sub_state": view.sub_state,
                    "protocols": [item.name for item in view.definition.protocols],
                    "users_applied": view.users_applied,
                    "users_total": view.users_total,
                    "management": view.management_check.outcome if view.management_check else "unknown",
                    "operation": (
                        {"id": view.operation.id, "kind": view.operation.kind, "state": view.operation.state}
                        if view.operation
                        else None
                    ),
                }
                for view in views
            ],
        }
    require_root()
    if action == "sync":
        report = app.nodes.sync(args.node_id or None)
        return {
            "ok": not report.errors and not report.pending_operations,
            "nodes": report.nodes,
            "local": report.local,
            "errors": report.errors,
            "pending_operations": report.pending_operations,
        }
    if action == "check":
        report = app.nodes.check(args.node_id, deep=args.deep)
        return {
            "ok": report.management.outcome == "ok" and report.runtime.outcome == "ok",
            "report": report.to_document(),
        }
    if action == "upgrade":
        if not args.yes:
            raise ValueError("node upgrade requires --yes")
        return {"ok": True, **app.nodes.upgrade(args.node_id, None)}
    if action == "remove":
        if not args.yes:
            raise ValueError("node removal requires --yes")
        operation = app.nodes.remove(args.node_id, True, None)
        return {
            "ok": operation.state == "succeeded",
            "operation": operation.to_document(),
            "error": operation.error.get("reason", "") if operation.error else "",
        }
    if action == "forget":
        if not args.yes:
            raise ValueError("local node removal requires --yes")
        operation = app.nodes.forget(args.node_id, True, remove_cascades=args.remove_cascades)
        return {
            "ok": operation.state == "succeeded",
            "operation": operation.to_document(),
            "error": operation.error.get("reason", "") if operation.error else "",
        }
    raise ValueError(f"unsupported node action: {action}")


def cascade_command(
    args: argparse.Namespace,
    app: ApplicationService,
    require_root: Callable[[], None],
) -> dict[str, Any]:
    action = args.cascade_action
    if action == "list":
        cascades = app.nodes.list_cascades()
        return {
            "ok": True,
            "cascades": [item.to_document() for item in cascades],
        }
    if action == "check":
        return app.nodes.check_cascade(args.cascade_id)
    require_root()
    if action == "create":
        if not args.yes:
            raise ValueError("cascade creation requires --yes")
        definition = CascadeDefinition(
            id=args.id or secrets.token_hex(12),
            name=args.name,
            entry_id=args.entry,
            exit_id=args.exit,
            protocols=list(args.protocol),
        )
        operation = app.nodes.save_cascade(definition, confirmed=True)
        return {
            "ok": operation.state == "succeeded",
            "cascade": definition.to_document(),
            "operation": operation.to_document(),
            "error": operation.error.get("reason", "") if operation.error else "",
        }
    if action == "rename":
        app.nodes.rename_cascade(args.cascade_id, args.name)
        return {"ok": True, "cascade_id": args.cascade_id, "name": args.name}
    if action == "remove":
        if not args.yes:
            raise ValueError("cascade removal requires --yes")
        operation = app.nodes.remove_cascade(args.cascade_id, confirmed=True, force=args.force)
        return {
            "ok": operation.state == "succeeded",
            "operation": operation.to_document(),
            "error": operation.error.get("reason", "") if operation.error else "",
        }
    raise ValueError(f"unsupported cascade action: {action}")


__all__ = ["cascade_command", "node_command"]
