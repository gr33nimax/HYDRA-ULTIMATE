"""Production adapters for ephemeral managed-node and cascade render contributions."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from hydra.contracts import ConfigFragment, RuntimeRenderContributions, RuntimeSubject
from hydra.core.host import HostBackend
from hydra.core.state_models import AppState
from hydra.services.managed_nodes.cascade_overlay import CascadeOverlayStore
from hydra.services.managed_nodes.probe_clients import ManagedNodeProbeIdentityStore

_PROBE_PROTOCOLS = ("vless", "anytls")


@dataclass(frozen=True)
class ProductionRuntimeContributions:
    """Transient probe subjects and active cascade overlays for Sing-Box rendering."""

    cascade_overlay: CascadeOverlayStore
    probe_identity: ManagedNodeProbeIdentityStore | None = None

    def __call__(self, state: AppState) -> RuntimeRenderContributions:
        cascade = self.cascade_overlay.render(state)
        probes = tuple(
            RuntimeSubject(user.email, user.uuid, _PROBE_PROTOCOLS)
            for user in (self.probe_identity.runtime_users() if self.probe_identity is not None else ())
        )
        fragments: dict[str, ConfigFragment] = dict(cascade.fragments)
        return RuntimeRenderContributions(probes + cascade.users, fragments)


def production_runtime_contributions(
    *,
    host: HostBackend,
    root: Path,
    probe_identity: ManagedNodeProbeIdentityStore | None = None,
    cascade_overlay: CascadeOverlayStore | None = None,
) -> Callable[[AppState], RuntimeRenderContributions]:
    """Wire cascade overlay rendering and technical probes into production."""
    participant_id = probe_identity.node_id if probe_identity is not None else "base"
    overlay = cascade_overlay or CascadeOverlayStore(host=host, root=root, participant_id=participant_id)
    return ProductionRuntimeContributions(overlay, probe_identity)


__all__ = ["ProductionRuntimeContributions", "production_runtime_contributions"]
