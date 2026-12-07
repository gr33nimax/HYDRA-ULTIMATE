"""hydra/ui/plugin_managers/warp.py — TUI-консоль управления Cloudflare WARP."""
from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.ui.plugin_managers._warp_local_lists import (
    _menu_manage_local_list_items as _menu_manage_local_list_items,
    _menu_rules_lists as _menu_rules_lists,
)
from hydra.ui.plugin_managers._warp_masque import (
    _menu_masque as _menu_masque,
)
from hydra.ui.plugin_managers._warp_menu import run as _run_warp_menu
from hydra.ui.plugin_managers._warp_profiles import (
    _menu_geo_profiles as _menu_geo_profiles,
)
from hydra.ui.plugin_managers._warp_routing import (
    _menu_external_sources_toggle as _menu_external_sources_toggle,
    _menu_routing_rules as _menu_routing_rules,
)
from hydra.ui.plugin_managers._warp_shared import (
    _commit_route_target as _commit_route_target,
    _commit_route_targets as _commit_route_targets,
    _external_sources as _external_sources,
    _get_last_install_error as _get_last_install_error,
    _menu_number as _menu_number,
    _restore_route_targets as _restore_route_targets,
    _show_diagnostic_info as _show_diagnostic_info,
    _valid_domain as _valid_domain,
    _valid_ip_or_cidr as _valid_ip_or_cidr,
    _warp_catalog as _warp_catalog,
    _warp_observation as _warp_observation,
)


def menu_warp(
    state: AppState,
    app: ApplicationService,
) -> None:
    """Интерактивное меню управления Cloudflare WARP."""
    _run_warp_menu(state, app)
