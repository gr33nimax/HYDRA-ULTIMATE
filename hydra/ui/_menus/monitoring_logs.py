"""System log navigation and compatibility helpers."""
from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.ui import log_viewer
from hydra.ui._menus.monitoring_support import (
    _is_enter_pressed,
    _unit_active,
)
from hydra.ui.tui import (
    _bytes_auto,
    clear,
    menu,
    prompt,
    title,
    warn,
)


def _proto_present(state: AppState, name: str) -> bool:
    ps = state.protocols.get(name)
    return bool(ps and (ps.enabled or ps.installed))


def _zig_web_enabled(state: AppState) -> bool:
    ps = state.protocols.get("mtproto_zig")
    cfg = ps.config if ps and isinstance(ps.config, dict) else {}
    mode = str(cfg.get("web_mode", "off") or "off").strip().lower()
    return mode not in {"", "off"}


def _resolve_log_sources(
    state: AppState,
    app: ApplicationService,
) -> list[tuple[str, str, str, str]]:
    """Return active/installed core operational logs as (label, type, source, status)."""
    sources: list[tuple[str, str, str, str]] = []

    def append_if(
        label: str,
        source_type: str,
        source: str,
        condition,
    ) -> None:
        info = app.logs.source_info(source_type, source)
        if not condition(info):
            return
        status = log_viewer.format_source_status(
            source_type,
            info,
            bytes_auto=_bytes_auto,
        )
        sources.append((label, source_type, source, status))

    append_if("📋 Sing-Box", "journal", "sing-box", lambda _info: True)
    append_if("🌐 Caddy L4", "journal", "caddy-l4", lambda info: info.loaded or info.active)
    append_if(
        "📡 MTProto Zig",
        "journal",
        "mtproto-zig",
        lambda info: _proto_present(state, "mtproto_zig") or info.loaded or info.active,
    )
    append_if(
        "🌐 MTProto Zig WEB",
        "journal",
        "mtproto-zig-web",
        lambda info: _zig_web_enabled(state) or info.active,
    )
    append_if(
        "🌐 NaiveProxy",
        "journal",
        "caddy-naive",
        lambda info: _proto_present(state, "naive") or info.loaded or info.active,
    )
    append_if(
        "📊 Traffic Daemon",
        "journal",
        "hydra-traffic-daemon",
        lambda info: bool(getattr(state.network, "clash_api_enabled", False)) or info.active,
    )
    sync_log_path = str(app.monitoring.sync_agent_log_path())
    append_if(
        "🔄 Sync Agent",
        "file",
        sync_log_path,
        lambda info: info.available or _unit_active("hydra-sync-agent.timer", app),
    )
    return sources


def _menu_logs(state: AppState, app: ApplicationService):
    lines_count = 30
    while True:
        state = app.admin.load_state()
        clear()
        title("📋 Системные логи")
        resolved = _resolve_log_sources(state, app)
        keyed = {
            str(index): item
            for index, item in enumerate(resolved, start=1)
        }
        options = [
            (key, name, status)
            for key, (name, _source_type, _source, status) in keyed.items()
        ]
        options += [
            ("-", "", ""),
            ("L", f"📝 Строк на экране: {lines_count}", ""),
            ("0", "↩ Назад", ""),
        ]
        choice = menu(options, "ВЫБОР ЛОГА")
        if choice == "0":
            break
        if choice.upper() == "L":
            try:
                new_limit = int(prompt(
                    "Введите количество строк",
                    str(lines_count),
                ))
                if new_limit > 0:
                    lines_count = new_limit
            except ValueError:
                warn("Введите корректное число.")
                prompt("Нажмите Enter")
            continue
        selected = keyed.get(choice)
        if selected:
            name, source_type, source, _status = selected
            _show_log_source(
                name,
                source_type,
                source,
                lines_count,
                app,
            )


def _log_source_status(
    source_type: str,
    source: str,
    app: ApplicationService,
) -> str:
    return log_viewer.source_status(
        app.logs,
        source_type,
        source,
        bytes_auto=_bytes_auto,
    )


def _read_log_source(
    source_type: str,
    source: str,
    num_lines: int,
    app: ApplicationService,
) -> tuple[list[str], str]:
    return log_viewer.read_source(
        app.logs,
        source_type,
        source,
        num_lines,
    )


def _show_log_source(
    title_text: str,
    source_type: str,
    source: str,
    num_lines: int,
    app: ApplicationService,
):
    log_viewer.show_source(
        title_text,
        source_type,
        source,
        num_lines,
        logs=app.logs,
        enter_pressed=_is_enter_pressed,
        sleep=app.monitoring.sleep,
    )


def _show_log_file(
    title_text: str,
    path_str: str,
    num_lines: int,
    app: ApplicationService,
):
    """Обратная совместимость для внутренних меню с файловыми логами."""
    log_viewer.show_file(
        title_text,
        path_str,
        num_lines,
        logs=app.logs,
        enter_pressed=_is_enter_pressed,
        sleep=app.monitoring.sleep,
    )


def _watch_log_file(
    title_text: str,
    path_str: str,
    app: ApplicationService,
):
    log_viewer.watch_file(
        title_text,
        path_str,
        app.logs,
        _is_enter_pressed,
    )


def _watch_journal(
    title_text: str,
    unit: str,
    app: ApplicationService,
):
    log_viewer.watch_journal(
        title_text,
        unit,
        app.logs,
        _is_enter_pressed,
        sleep=app.monitoring.sleep,
    )


def _sync_agent_log_snapshot(
    log_path: object,
    app: ApplicationService,
    now_timestamp: float | None = None,
) -> tuple[str, str, bool]:
    return log_viewer.sync_snapshot(
        app.logs,
        str(log_path),
        now_timestamp,
    )
