"""Shared application and client-status helpers for protocol screens."""
from __future__ import annotations

from hydra.core.state_models import AppState, PluginState
from hydra.services.application import ApplicationService
from hydra.ui.tui import (
    BOLD,
    CYAN,
    DIM,
    NC,
    PANEL_W,
    WHITE,
    YELLOW,
    _bytes_auto,
    clear,
    error,
    panel,
    prompt,
)


def _application(app: ApplicationService | None = None) -> ApplicationService:
    if app is None:
        raise RuntimeError("extended protocol controller requires an application")
    return app


def _apply_error_text(
    default: str = "Ошибка применения конфигурации",
    app: ApplicationService | None = None,
) -> str:
    return _application(app).apply_error() or default


def _desired_state(state: AppState, name: str) -> PluginState:
    return state.protocols.get(name) or PluginState()


def show_plugin_traffic(
    state: AppState,
    plugin,
    app: ApplicationService,
) -> None:
    """Show what each user has moved through this protocol."""
    clear()
    name = plugin.meta.name
    try:
        traffic = app.protocols.traffic(state, name)
        aggregate_stats = state.install.get("protocol_traffic_totals", {}).get(name, {})
        aggregate_bytes = (
            int(aggregate_stats.get("traffic_used_bytes", 0) or 0)
            if isinstance(aggregate_stats, dict)
            else 0
        )
        lines: list[str] = []
        if not traffic and aggregate_bytes > 0:
            lines.extend(
                [
                    f"  Всего (общий учёт):  {CYAN}{_bytes_auto(aggregate_bytes)}{NC}",
                    f"  {DIM}Учёт без разбивки по пользователям{NC}",
                ],
            )
        elif not traffic:
            lines.append(f"{YELLOW}Трафик по протоколу ещё не учтён{NC}")
        else:
            lines.append(f"{BOLD}{WHITE}Трафик по пользователям:{NC}")
            lines.extend(
                f"  {BOLD}{email:<24}{NC}  {_bytes_auto(total)}"
                for email, total in sorted(
                    traffic.items(),
                    key=lambda item: int(item[1]),
                    reverse=True,
                )
            )
            lines.extend(
                [
                    f"{DIM}{'─' * (PANEL_W - 4)}{NC}",
                    f"  Пользователей:  {len(traffic)}",
                    "  Всего:          "
                    f"{CYAN}{_bytes_auto(sum(int(value) for value in traffic.values()))}{NC}",
                ],
            )
        panel(f"📊  ТРАФИК: {name.upper()}", lines)
    except Exception as exc:
        error(f"Ошибка получения трафика: {exc}")
    print()
    prompt("Нажмите Enter")


# Historical aliases kept for sibling extended protocol modules and adapters.
show_plugin_clients = show_plugin_traffic
_show_plugin_traffic = show_plugin_traffic
_show_plugin_clients = show_plugin_traffic


__all__ = [
    "_application",
    "_apply_error_text",
    "_desired_state",
    "_show_plugin_clients",
    "_show_plugin_traffic",
    "show_plugin_clients",
    "show_plugin_traffic",
]
