"""Shared helper functions for the WARP plugin TUI."""
from __future__ import annotations

import ipaddress
import json
import re

from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.ui.tui import (
    BOLD,
    DIM,
    NC,
    RED,
    YELLOW,
    warn,
)


def _menu_number(value: str) -> int | None:
    """Parse a typed menu number, tolerating anything the operator types."""
    try:
        return int(value)
    except ValueError:
        return None


def _warp_catalog(
    app: ApplicationService,
    *,
    list_targets: dict,
    local_lists: dict,
) -> list[dict]:
    """Return the catalogue grouped into menu categories with their targets."""
    return app.plugin_query(
        "warp",
        "routing_catalog",
        list_targets=list_targets,
        local_lists=local_lists,
    )


def _warp_observation(app: ApplicationService) -> dict[str, object]:
    return app.plugin_query("warp", "manager_observation")


def _external_sources(app: ApplicationService) -> dict[str, dict[str, str]]:
    return app.plugin_query("warp", "external_sources")


def _get_last_install_error(app: ApplicationService) -> str:
    result = app.logs.read("file", "/var/log/hydra/install.log", 200)
    for line in reversed(result.lines):
        upper = line.upper()
        if "[ERROR]" in upper or "CONFIG INVALID" in upper or "FAILED" in upper:
            return line
    return ""


def _show_diagnostic_info(app: ApplicationService) -> None:
    print(f"\n  {YELLOW}═══════════════ ДИАГНОСТИКА ОШИБКИ ═══════════════{NC}")

    install_err = _get_last_install_error(app)
    if install_err:
        warn("Последняя ошибка из /var/log/hydra/install.log:")
        print(f"  {RED}{install_err}{NC}")

    debug_path = "/var/log/hydra/warp_debug_config.json"
    if app.diagnostics.path_exists(debug_path):
        warn("Секции outbounds и route из сгенерированного конфига:")
        try:
            cfg = app.diagnostics.read_json_file(debug_path)
            print(f"  {BOLD}outbounds:{NC}")
            print(f"  {DIM}{json.dumps(cfg.get('outbounds', []), indent=2)}{NC}")
            print(f"  {BOLD}route:{NC}")
            print(f"  {DIM}{json.dumps(cfg.get('route', {}), indent=2)}{NC}")
        except Exception as e:
            print(f"  Ошибка чтения конфига: {e}")

    r = app.admin.run_command(
        ["systemctl", "status", "sing-box"],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        warn("Служба sing-box неактивна или сообщает об ошибке.")

    journal = app.logs.read("journal", "sing-box", 10)
    if journal.lines:
        warn("Последние 10 строк логов sing-box из journalctl:")
        for line in journal.lines:
            print(f"  {DIM}{line}{NC}")

    print(f"  {YELLOW}══════════════════════════════════════════════════{NC}\n")


def _restore_route_targets(
    list_targets: dict,
    previous: dict[str, str | None],
) -> None:
    for key, value in previous.items():
        if value is None:
            list_targets.pop(key, None)
        else:
            list_targets[key] = value


def _commit_route_targets(
    state: AppState,
    ps,
    keys: list[str],
    target: str,
    app: ApplicationService,
) -> tuple[bool, str]:
    """Persist and apply one mapping per key, restoring all if it is rejected."""
    list_targets = ps.config.setdefault("list_targets", {})
    previous = {key: list_targets.get(key) for key in keys}
    for key in keys:
        list_targets[key] = target
    app.admin.save_state(state)

    if any(key.startswith("ext:") for key in keys) and target != "none":
        ok, message = app.plugin_action(
            "warp",
            "update_external_rules",
            state=state,
        )
        if not ok:
            _restore_route_targets(list_targets, previous)
            app.admin.save_state(state)
            return False, message

    if ps.enabled and not app.apply(state):
        apply_error = app.apply_error() or "неизвестная ошибка применения"
        _restore_route_targets(list_targets, previous)
        state.protocols["warp"] = ps
        app.admin.save_state(state)
        return False, f"Sing-Box отклонил маршрут; изменение отменено: {apply_error}"

    return True, ""


def _commit_route_target(
    state: AppState,
    ps,
    key: str,
    target: str,
    app: ApplicationService,
) -> tuple[bool, str]:
    """Persist and apply a single mapping, restoring it if it is rejected."""
    return _commit_route_targets(state, ps, [key], target, app)


def _valid_domain(value: str) -> bool:
    return bool(
        re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            value,
        ),
    )


def _valid_ip_or_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True
