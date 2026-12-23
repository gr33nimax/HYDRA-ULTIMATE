"""Reusable log and journal viewing primitives for TUI menus."""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Callable

from hydra.services.logs import LogOperations, LogSourceInfo
from hydra.ui.tui import (
    DIM,
    NC,
    PANEL_W,
    RED,
    YELLOW,
    clear,
    error,
    menu,
    prompt,
    title,
    warn,
)

_ERROR_RE = re.compile(r"\b(error|fatal|critical|panic|traceback|exception|failed)\b", re.IGNORECASE)
_WARN_RE = re.compile(r"\b(warn|warning)\b", re.IGNORECASE)
_HTTP_5XX_RE = re.compile(r"(?:^|\s|status=)5\d{2}(?:\s|$)")


def _is_error_line(line: str) -> bool:
    return bool(_ERROR_RE.search(line) or _HTTP_5XX_RE.search(line))


def _is_warn_line(line: str) -> bool:
    return bool(_WARN_RE.search(line)) or "⚠" in line


def _format_timestamp(raw: object) -> str:
    if isinstance(raw, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw)).strftime("%Y-%m-%d %H:%M:%S")
        except (OSError, OverflowError, ValueError):
            return str(raw)
    if isinstance(raw, str) and raw:
        return raw[:19].replace("T", " ")
    return ""


def _format_json_line(line: str) -> str | None:
    stripped = line.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        data = json.loads(stripped)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None

    stamp = _format_timestamp(data.get("ts") or data.get("timestamp") or data.get("time"))
    request = data.get("request")
    if isinstance(request, dict):
        status = data.get("status", "-")
        user = data.get("user_id") or data.get("user") or "—"
        remote = request.get("remote_ip", "") or request.get("client_ip", "")
        method = request.get("method", "")
        size = data.get("size", 0)
        parts = [p for p in (stamp, str(status), str(user), str(remote), str(method), f"{size}B") if p]
        return "  ".join(parts)

    level = str(data.get("level") or "").upper()
    msg = str(data.get("msg") or data.get("message") or "").strip()
    reason = str(data.get("error") or data.get("reason") or "").strip()
    if not (level or msg or reason):
        return None
    parts = [p for p in (stamp, f"[{level}]" if level else "", msg, reason) if p]
    return "  ".join(parts)


def _render_log_line(line: str) -> str:
    rendered = _format_json_line(line) or line
    if _is_error_line(rendered) or _is_error_line(line):
        return f"{RED}{rendered}{NC}"
    if _is_warn_line(rendered) or _is_warn_line(line):
        return f"{YELLOW}{rendered}{NC}"
    return rendered


def format_source_status(
    source_type: str,
    info: LogSourceInfo,
    *,
    bytes_auto: Callable[[int], str],
) -> str:
    """Format an already-fetched LogSourceInfo without extra host lookups."""
    if source_type == "file":
        if not info.available:
            return "ещё не создан"
        if info.size_bytes is None:
            return "недоступен"
        return bytes_auto(info.size_bytes)
    if info.active:
        return "активно"
    return "остановлено" if info.loaded else "не установлено"


def read_source(
    logs: LogOperations,
    source_type: str,
    source: str,
    num_lines: int,
) -> tuple[list[str], str]:
    result = logs.read(source_type, source, num_lines)
    return list(result.lines), result.message


def source_status(
    logs: LogOperations,
    source_type: str,
    source: str,
    *,
    bytes_auto: Callable[[int], str],
) -> str:
    info = logs.source_info(source_type, source)
    return format_source_status(source_type, info, bytes_auto=bytes_auto)


def sync_snapshot(
    logs: LogOperations,
    log_path: str,
    now_timestamp: float | None = None,
) -> tuple[str, str, bool]:
    lines, message = read_source(logs, "file", log_path, 5)
    last_line = next((line for line in reversed(lines) if line.strip()), "")
    if not last_line:
        return message or "нет логов", "нет данных", True

    source_info = logs.source_info("file", log_path)
    if source_info.modified_at is None:
        return last_line, "время неизвестно", True
    current = datetime.now().timestamp() if now_timestamp is None else now_timestamp
    age_seconds = max(0, int(current - source_info.modified_at))

    if age_seconds < 60:
        freshness = "только что"
    elif age_seconds < 3600:
        freshness = f"{age_seconds // 60} мин назад"
    elif age_seconds < 86400:
        freshness = f"{age_seconds // 3600} ч назад"
    else:
        freshness = f"{age_seconds // 86400} дн назад"
    return last_line, freshness, age_seconds > 600


def _filter_lines(
    lines: list[str],
    *,
    errors_only: bool,
    keyword: str,
    limit: int,
) -> list[str]:
    result: list[str] = []
    needle = keyword.lower().strip()
    for line in lines:
        formatted = _format_json_line(line) or line
        if errors_only and not (_is_error_line(formatted) or _is_error_line(line)):
            continue
        if needle and needle not in formatted.lower() and needle not in line.lower():
            continue
        result.append(line)
    return result[-limit:]


def show_source(
    title_text: str,
    source_type: str,
    source: str,
    num_lines: int,
    *,
    logs: LogOperations,
    enter_pressed: Callable[[], bool],
    sleep: Callable[[float], None] | None = None,
) -> None:
    source_label = source if source_type == "file" else f"journalctl -u {source}"
    errors_only = False
    keyword = ""
    while True:
        clear()
        title(f"{title_text} ({num_lines} строк)")
        print(f"  {DIM}Источник: {source_label}{NC}")
        if errors_only or keyword:
            tags = []
            if errors_only:
                tags.append("только ошибки")
            if keyword:
                tags.append(f"поиск: {keyword}")
            print(f"  {YELLOW}Фильтр: {', '.join(tags)}{NC}")
        print()

        fetch_count = max(num_lines * 5, 200) if (errors_only or keyword) else num_lines
        lines, message = read_source(logs, source_type, source, fetch_count)
        if errors_only or keyword:
            lines = _filter_lines(
                lines,
                errors_only=errors_only,
                keyword=keyword,
                limit=num_lines,
            )
            if not lines and not message:
                message = "Совпадений по фильтру не найдено."

        for line in lines:
            print(f"  {_render_log_line(line)}")
        if message:
            warn(message)
        print()

        choice = menu(
            [
                ("R", "🔄 Обновить", ""),
                ("W", "👀 Следить в реальном времени", ""),
                ("E", "📋 Показать все строки" if errors_only else "🔴 Только ошибки", ""),
                ("F", f"🔎 Сбросить поиск ({keyword})" if keyword else "🔎 Поиск по слову", ""),
                ("0", "↩ Назад", ""),
            ],
            "ПРОСМОТР ЛОГА",
        )
        upper = choice.upper()
        if choice == "0":
            return
        if upper == "E":
            errors_only = not errors_only
        elif upper == "F":
            if keyword:
                keyword = ""
            else:
                keyword = prompt("Строка для поиска (пусто — отмена)")
        elif upper == "W":
            if source_type == "file":
                watch_file(title_text, source, logs, enter_pressed)
            else:
                watch_journal(
                    title_text,
                    source,
                    logs,
                    enter_pressed,
                    sleep=sleep,
                )


def show_file(
    title_text: str,
    path_str: str,
    num_lines: int,
    *,
    logs: LogOperations,
    enter_pressed: Callable[[], bool],
    sleep: Callable[[float], None] | None = None,
) -> None:
    show_source(
        title_text,
        "file",
        path_str,
        num_lines,
        logs=logs,
        enter_pressed=enter_pressed,
        sleep=sleep,
    )


def watch_file(
    title_text: str,
    path_str: str,
    logs: LogOperations,
    enter_pressed: Callable[[], bool],
) -> None:
    clear()
    title(f"👀 Слежение: {title_text}")
    print(f"  {DIM}Файл: {path_str}{NC}")
    print(f"  {DIM}Нажмите [Enter] для выхода из режима слежения.{NC}")
    print(f"  {DIM}{'─' * PANEL_W}{NC}\n")

    if not logs.source_info("file", path_str).available:
        error("Файл лога не найден.")
        prompt("Нажмите Enter")
        return

    try:
        stream = logs.open_stream("file", path_str)
    except OSError as exc:
        error(f"Не удалось следить за файлом: {exc}")
        prompt("Нажмите Enter")
        return

    try:
        while stream.running():
            if enter_pressed():
                return
            if line := stream.read_line():
                print(f"  {_render_log_line(line)}")
    except KeyboardInterrupt:
        return
    finally:
        stream.close()


def watch_journal(
    title_text: str,
    unit: str,
    logs: LogOperations,
    enter_pressed: Callable[[], bool],
    *,
    sleep: Callable[[float], None] | None = None,
) -> None:
    clear()
    title(f"👀 Слежение: {title_text}")
    print(f"  {DIM}Источник: journalctl -u {unit}{NC}")
    print(f"  {DIM}Нажмите [Enter] для выхода из режима слежения.{NC}")
    print(f"  {DIM}{'─' * PANEL_W}{NC}\n")

    try:
        stream = logs.open_stream("journal", unit)
    except OSError as exc:
        error(f"Не удалось запустить journalctl: {exc}")
        prompt("Нажмите Enter")
        return

    try:
        while stream.running():
            if enter_pressed():
                break
            if line := stream.read_line():
                print(f"  {_render_log_line(line)}")
        if not stream.running():
            warn("journalctl завершил работу.")
            if sleep is not None:
                sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        stream.close()
