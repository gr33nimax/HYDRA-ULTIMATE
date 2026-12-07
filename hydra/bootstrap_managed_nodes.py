"""Managed-node and plugin assembly helpers used only by the production root."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Callable

from hydra.core.host import HostBackend
from hydra.core.state_models import AppState
from hydra.plugins.container import PluginContainer
from hydra.plugins.defaults import PluginFactory, default_plugins
from hydra.services.managed_nodes.cascade_overlay import CascadeOverlayStore
from hydra.services.managed_nodes.probe_clients import ManagedNodeProbeIdentityStore
from hydra.services.managed_nodes.records import ManagedNodeRecords
from hydra.services.managed_nodes.rendering import production_runtime_contributions
from hydra.services.security_intel import notification_fields
from hydra.services.security_notifications import notify_security_event


def production_managed_node_runtime(
    *,
    host: HostBackend,
    root: Path,
    state_reader: Callable[[], AppState],
    state_updater: Callable,
    participant_id: str,
    calls_runtime: Any,
    extra_plugin_factories: Iterable[PluginFactory],
    probe_identity: ManagedNodeProbeIdentityStore | None,
    log_error: Callable[[str], None],
) -> tuple[PluginContainer, ManagedNodeRecords, CascadeOverlayStore]:
    records = ManagedNodeRecords(state_reader=state_reader, state_updater=state_updater)
    cascade_overlay = CascadeOverlayStore(host=host, root=root, participant_id=participant_id)
    plugins = PluginContainer(
        default_plugins(
            notifier=notify_security_event,
            security_context=notification_fields,
            extra_factories=extra_plugin_factories,
            call_config_source=calls_runtime,
        ),
        host=host,
        log_error=log_error,
        runtime_contributions=production_runtime_contributions(
            host=host,
            root=root,
            probe_identity=probe_identity,
            cascade_overlay=cascade_overlay,
        ),
    )
    return plugins, records, cascade_overlay


__all__ = ["production_managed_node_runtime"]
