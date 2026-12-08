"""Public entrypoint for the HYDRA TUI menus."""
from __future__ import annotations

from hydra.bootstrap import production_application
from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.ui._menus.core import menu_core
from hydra.ui._menus.managed_nodes import menu_nodes
from hydra.ui._menus.monitoring import menu_monitoring
from hydra.ui._menus.protocols import menu_network_services, menu_protocols
from hydra.ui._menus.root import RootMenuDependencies, run_main_menu
from hydra.ui._menus.security import menu_security
from hydra.ui._menus.telegram import menu_telegram
from hydra.ui._menus.users import menu_users


def _open_diagnostics(state: AppState, app: ApplicationService) -> None:
    from hydra.ui.diagnostics import menu_diagnostics

    menu_diagnostics(state, app)


def main_menu(
    state: AppState,
    app: ApplicationService | None = None,
) -> None:
    """Compose production once, then delegate to the dependency-clean root."""
    application = app if app is not None else production_application()
    run_main_menu(
        state,
        application,
        RootMenuDependencies(
            core=menu_core,
            protocols=menu_protocols,
            users=menu_users,
            telegram=menu_telegram,
            monitoring=menu_monitoring,
            security=menu_security,
            network_services=menu_network_services,
            diagnostics=_open_diagnostics,
            nodes=menu_nodes,
        ),
    )


__all__ = ["main_menu"]
