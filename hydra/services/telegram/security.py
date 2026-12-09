"""Telegram notifications, core keyboards, guard/system actions, and log monitors."""

from __future__ import annotations

import html
import ipaddress
import re
import threading
from collections.abc import Callable

from hydra.core.state import load_state, update_state
from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.services.security_notifications import (
    format_security_event,
    send_admin_notification,
)
from hydra.services.telegram import guards, navigation, users
from hydra.services.telegram.guards import (
    _antidpi_keyboard,
    _back_keyboard,
    _fail2ban_keyboard,
    _honeypot_keyboard,
    address_keyboard,
    antidpi_list_keyboard,
)
from hydra.services.telegram.navigation import navigation_rows
from hydra.services.telegram.sdk import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
)
from hydra.services.telegram.users import (
    user_card_keyboard as _user_card_keyboard,
    user_links_keyboard as _user_links_keyboard,
    users_list_keyboard as _users_list_keyboard,
)

NotificationSender = Callable[..., bool]

IDLE_BACKOFF = (2.0, 5.0, 15.0)
BUSY_INTERVAL = 2.0
IDLE_CYCLES_BEFORE_BACKOFF = 5


def _flag(value: object) -> str:
    return "✅" if value else "❌"


def _btn(text: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text, callback_data=data)


# --- main, server, and notification keyboards ------------------------------


def _main_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [_btn("👥 Пользователи", "view:users"), _btn("🖥️ Сервер", "view:system")],
            [_btn("🛡️ Защита", "view:security"), _btn("🔔 Уведомления", "view:notifications")],
            [_btn("🔄 Обновить", "view:home")],
        ],
    )


def _system_keyboard(app: ApplicationService) -> InlineKeyboardMarkup:
    del app
    return _back_keyboard(
        refresh="system",
        extra=[[_btn("🔄 Перезапустить sing-box", "ask:singbox_restart")]],
    )


def _notification_keyboard(telegram: object | None = None) -> InlineKeyboardMarkup:
    cfg = load_state().telegram if telegram is None else telegram
    return InlineKeyboardMarkup(
        [
            [_btn(f"{_flag(getattr(cfg, 'notifications_enabled', True))} Все", "notify:notifications_enabled"), _btn(f"{_flag(getattr(cfg, 'notify_antidpi', True))} AntiDPI", "notify:notify_antidpi")],
            [_btn(f"{_flag(getattr(cfg, 'notify_fail2ban', True))} Fail2ban", "notify:notify_fail2ban"), _btn(f"{_flag(getattr(cfg, 'notify_honeypot', True))} Honeypot", "notify:notify_honeypot")],
            [_btn(f"{_flag(getattr(cfg, 'notify_unbans', False))} Разбаны", "notify:notify_unbans"), _btn(f"{_flag(getattr(cfg, 'notify_system', True))} Система", "notify:notify_system")],
            [_btn("🌙 Тихие часы", navigation.view_callback("quiet")), _btn(f"{_flag(getattr(cfg, 'notify_only_blocks', False))} Только баны", "notify:notify_only_blocks")],
            *navigation_rows("notifications"),
        ],
    )


def quiet_hours_keyboard(name: str = "quiet", telegram: object | None = None) -> InlineKeyboardMarkup:
    """Build the quiet-hours editor keyboard without duplicating text flags."""
    cfg = load_state().telegram if telegram is None else telegram
    enabled = bool(getattr(cfg, "quiet_hours_enabled", False))
    only_blocks = bool(getattr(cfg, "notify_only_blocks", False))
    rows = [
        [_btn(f"{_flag(enabled)} Тихие часы", "notify:quiet_hours_enabled"), _btn(f"{_flag(only_blocks)} Только баны", "notify:notify_only_blocks")],
        [_btn("⏪ Начало −1ч", "quiet:quiet_hours_start:-1"), _btn("⏩ Начало +1ч", "quiet:quiet_hours_start:1")],
        [_btn("⏪ Конец −1ч", "quiet:quiet_hours_end:-1"), _btn("⏩ Конец +1ч", "quiet:quiet_hours_end:1")],
        *navigation_rows(name),
    ]
    return InlineKeyboardMarkup(rows)


# --- guard & system mutations ----------------------------------------------


def _set_plugin_running(
    state: AppState,
    name: str,
    *,
    running: bool,
    app: ApplicationService,
) -> bool:
    return app.protocols.disable(state, name) if running else app.protocols.enable(state, name)


def toggle_plugin(app: ApplicationService, name: str) -> tuple[bool, str]:
    state = app.admin.load_state()
    st = app.protocols.status(name)
    if st.running:
        ok = bool(app.protocols.disable(state, name))
        return ok, "остановлен"
    if not st.installed and not app.protocols.install(state, name):
        return False, "не установлен"
    ok = bool(app.protocols.enable(state, name))
    return ok, "запущен"


def _toggle_antidpi(app: ApplicationService) -> tuple[bool, str]:
    return toggle_plugin(app, "antidpi")


def _toggle_honeypot(app: ApplicationService) -> tuple[bool, str]:
    return toggle_plugin(app, "honeypot")


def _toggle_fail2ban(app: ApplicationService) -> tuple[bool, str]:
    return toggle_plugin(app, "fail2ban")


def _toggle_ipban(app: ApplicationService) -> tuple[bool, str]:
    return toggle_plugin(app, "ipban")


def _restart_singbox(app: ApplicationService) -> tuple[bool, str]:
    ok = bool(app.admin.restart_unit("sing-box"))
    return ok, "перезапущен" if ok else "ошибка перезапуска"


def _toggle_user_blocked(app: ApplicationService, key: str) -> tuple[bool, str]:
    return users.toggle_user_blocked(app, key)


def _reset_user_traffic(app: ApplicationService, key: str) -> tuple[bool, str]:
    return users.reset_user_traffic(app, key)


def sync_antidpi(app: ApplicationService) -> tuple[bool, str]:
    state = app.admin.load_state()
    ok = bool(app.plugin_action("antidpi", "sync_runtime", state=state))
    return ok, "Firewall синхронизирован" if ok else "Ошибка синхронизации"


def ban_ip_antidpi(ip: str, app: ApplicationService) -> dict:
    return guards._mapping(app.plugin_action("antidpi", "manual_ban", raw=ip, source="telegram-admin"))


def unban_ip_everywhere(ip: str, app: ApplicationService) -> str:
    raw = str(ip or "").strip().strip("[]")
    try:
        safe_ip = ipaddress.ip_address(raw).compressed
    except ValueError:
        return "❌ <b>Ошибка</b>\n\n<i>Некорректный IP-адрес</i>"

    results = []
    for key, label in (("antidpi", "AntiDPI"), ("honeypot", "Honeypot")):
        try:
            removed = bool(app.plugin_action(key, "unban", raw=safe_ip))
            results.append(f"• {label}: {'✅ Разблокирован' if removed else '—'}")
        except Exception as exc:
            results.append(f"• {label}: ❌ {html.escape(str(exc))}")

    try:
        result = app.admin.run_command(["fail2ban-client", "unban", safe_ip], timeout=10, text=True)
        if result.returncode == 0 and str(result.stdout or "").strip():
            results.append(f"• Fail2ban: ✅ Разблокирован ({html.escape(result.stdout.strip())})")
        else:
            results.append("• Fail2ban: —")
    except Exception as exc:
        results.append(f"• Fail2ban: ❌ {html.escape(str(exc))}")

    if guards._ipban_match(app, safe_ip) == safe_ip:
        try:
            state = app.admin.load_state()
            removed = bool(app.plugin_command(state, "ipban", "remove_ban", display=safe_ip))
            results.append(f"• IPBan: {'✅ Разблокирован' if removed else '—'}")
        except Exception as exc:
            results.append(f"• IPBan: ❌ {html.escape(str(exc))}")

    return f"🔓 <b>Разблокировка <code>{safe_ip}</code></b>\n\n{navigation.card(results)}"


def _normalize_network(raw: str) -> str:
    cleaned = str(raw or "").strip().strip("[]")
    return (
        str(ipaddress.ip_network(cleaned, strict=False))
        if "/" in cleaned
        else str(ipaddress.ip_address(cleaned).compressed)
    )


def add_whitelist(app: ApplicationService, plugin: str, raw: str) -> tuple[bool, str]:
    try:
        net = _normalize_network(raw)
    except ValueError:
        return False, "Некорректный IP или CIDR"
    state = app.admin.load_state()
    changed = bool(app.plugin_command(state, plugin, "add_whitelist", network=net))
    return changed, f"Добавлен: {net}" if changed else f"Уже в списке: {net}"


def remove_whitelist_by_token(app: ApplicationService, plugin: str, token: str) -> tuple[bool, str]:
    if plugin == "fail2ban":
        entries = guards._fail2ban_custom_whitelist(app)
    else:
        entries = [str(item) for item in (guards._snapshot(app, plugin) or {}).get("whitelist", []) or []]
    match = next((item for item in entries if navigation.item_token(item) == token), "")
    if not match:
        return False, "Запись не найдена"
    state = app.admin.load_state()
    ok = bool(app.plugin_command(state, plugin, "remove_whitelist", network=match))
    return ok, f"Удалён: {match}" if ok else "Не удалось удалить"


def whitelist_ip_everywhere(app: ApplicationService, raw: str) -> tuple[bool, str]:
    try:
        ip = ipaddress.ip_address(str(raw or "").strip().strip("[]")).compressed
    except ValueError:
        return False, "Некорректный IP"
    state = app.admin.load_state()
    added = []
    for plugin, label in (("antidpi", "AntiDPI"), ("fail2ban", "Fail2ban"), ("honeypot", "Honeypot")):
        try:
            if app.plugin_command(state, plugin, "add_whitelist", network=ip):
                added.append(label)
        except Exception:
            pass
    unban_ip_everywhere(ip, app)
    return True, f"{ip} в whitelist ({', '.join(added)})" if added else f"{ip} уже в whitelist"


def apply_fail2ban(app: ApplicationService) -> tuple[bool, str]:
    ok = bool(app.protocols.apply_runtime(app.admin.load_state(), "fail2ban"))
    return ok, "Конфигурация применена" if ok else "Ошибка применения конфигурации"


def clear_fail2ban_logs(app: ApplicationService) -> tuple[bool, str]:
    result = app.plugin_action("fail2ban", "clear_logs")
    if isinstance(result, tuple) and len(result) == 2:
        ok, msg = result
        return bool(ok), str(msg or ("Лог очищен" if ok else "Ошибка очистки"))
    ok = bool(result)
    return ok, "Лог очищен" if ok else "Ошибка очистки"


def toggle_fail2ban_jail(app: ApplicationService, jail: str) -> tuple[bool, str]:
    options = guards._fail2ban_jail_options(app)
    if jail not in options:
        return False, "Джейл не найден"
    enabled = str(options[jail].get("enabled", "true")).lower() == "true"
    ok = bool(app.plugin_command(app.admin.load_state(), "fail2ban", "set_jail_enabled", jail=jail, enabled=not enabled))
    return ok, f"{jail}: {'выключен' if enabled else 'включён'}" if ok else "Не удалось применить"


def set_fail2ban_jail_options(app: ApplicationService, jail: str, raw: str) -> tuple[bool, str]:
    parts = str(raw or "").strip().split()
    if len(parts) != 3 or not all(p.isdigit() and int(p) >= 1 for p in parts):
        return False, "Формат: maxretry findtime bantime (числа >= 1)"
    maxretry, findtime, bantime = parts
    ok = bool(app.plugin_command(app.admin.load_state(), "fail2ban", "set_jail_options", jail=jail, maxretry=maxretry, findtime=findtime, bantime=bantime))
    return ok, f"{jail}: {maxretry} / {findtime}с / {bantime}с" if ok else "Изменений нет или ошибка"


def reset_fail2ban_jails(app: ApplicationService) -> tuple[bool, str]:
    ok = bool(app.plugin_command(app.admin.load_state(), "fail2ban", "reset_jails"))
    return ok, "Джейлы сброшены" if ok else "Ошибка сброса"


def manual_ban_fail2ban(app: ApplicationService, raw: str) -> tuple[bool, str]:
    tokens = str(raw or "").strip().split()
    if not tokens:
        return False, "Формат: IP [jail]"
    try:
        ip = ipaddress.ip_address(tokens[0].strip("[]")).compressed
    except ValueError:
        return False, "Некорректный IP"
    jails, _, available = guards._collect_fail2ban_jails(app)
    if not available or not jails:
        return False, "Нет активных джейлов"
    active_names = [str(item["jail"]) for item in jails]
    jail = tokens[1] if len(tokens) > 1 and tokens[1] in active_names else active_names[0]
    res = app.admin.run_command(["fail2ban-client", "set", jail, "banip", ip], timeout=10, text=True)
    return (True, f"Забанен {ip} в {jail}") if getattr(res, "returncode", 1) == 0 else (False, f"Не удалось забанить {ip} в {jail}")


def set_honeypot_port(app: ApplicationService, raw: str) -> tuple[bool, str]:
    cleaned = str(raw or "").strip()
    if not cleaned.isdigit() or not 1 <= int(cleaned) <= 65535:
        return False, "Порт должен быть от 1 до 65535"
    ok = bool(app.plugin_command(app.admin.load_state(), "honeypot", "set_port", port=int(cleaned)))
    return ok, f"Порт: {cleaned}/TCP" if ok else "Порт занят или не изменился"


def add_ipban(app: ApplicationService, raw: str) -> tuple[bool, str]:
    tokens = str(raw or "").strip().split(None, 1)
    if not tokens:
        return False, "Формат: IP|CIDR|диапазон|AS12345 [комментарий]"
    target, comment = tokens[0].strip(), (tokens[1].strip() if len(tokens) > 1 else "")
    ok = bool(app.plugin_command(app.admin.load_state(), "ipban", "add_ban", raw=target, comment=comment))
    return ok, f"Забанен: {target}" if ok else f"Не удалось забанить: {target}"


def remove_ipban_by_token(app: ApplicationService, token: str) -> tuple[bool, str]:
    match = next((str(e.get("display", "")) for e in guards._ipban_entries(app) if navigation.item_token(e.get("display", "")) == token), "")
    if not match:
        return False, "Запись не найдена"
    ok = bool(app.plugin_command(app.admin.load_state(), "ipban", "remove_ban", display=match))
    return ok, f"Удалён: {match}" if ok else "Не удалось удалить"


def restore_ipban(app: ApplicationService) -> tuple[bool, str]:
    ok = bool(app.plugin_command(app.admin.load_state(), "ipban", "restore_bans"))
    return ok, "Баны восстановлены" if ok else "Ошибка восстановления"


def reset_ipban(app: ApplicationService) -> tuple[bool, str]:
    ok = bool(app.plugin_command(app.admin.load_state(), "ipban", "reset_bans"))
    return ok, "Все записи удалены" if ok else "Ошибка сброса"


# --- notification settings -------------------------------------------------


def _notification_settings_text() -> str:
    telegram = load_state().telegram
    start = int(getattr(telegram, "quiet_hours_start", 23)) % 24
    end = int(getattr(telegram, "quiet_hours_end", 8)) % 24
    quiet_state = "вкл" if getattr(telegram, "quiet_hours_enabled", False) else "выкл"
    filter_mode = "только блокировки" if getattr(telegram, "notify_only_blocks", False) else "все события"
    card = navigation.card(
        [
            f"🌙 Тихие часы: <code>{start:02d}:00–{end:02d}:00</code> ({quiet_state})",
            f"🎯 Фильтр: {filter_mode}",
        ],
    )
    return f"🔔 <b>Уведомления</b>\n\n{card}"


def quiet_hours_text() -> str:
    telegram = load_state().telegram
    start = int(getattr(telegram, "quiet_hours_start", 23)) % 24
    end = int(getattr(telegram, "quiet_hours_end", 8)) % 24
    card = navigation.card([f"⏰ Окно: <code>{start:02d}:00–{end:02d}:00</code> (время сервера)"])
    return f"🌙 <b>Уведомления › Тихие часы</b>\n\n{card}"


def shift_quiet_hour(field: str, delta: int) -> int:
    if field not in {"quiet_hours_start", "quiet_hours_end"}:
        raise ValueError("unknown quiet hours setting")

    def mutate(state: AppState) -> int:
        value = (int(getattr(state.telegram, field, 0) or 0) + int(delta)) % 24
        setattr(state.telegram, field, value)
        return value

    _, value = update_state(mutate)
    return value


def _toggle_notification(field: str) -> bool:
    allowed = {
        "notifications_enabled",
        "notify_antidpi",
        "notify_honeypot",
        "notify_fail2ban",
        "notify_unbans",
        "notify_system",
        "notify_only_blocks",
        "quiet_hours_enabled",
    }
    if field not in allowed:
        raise ValueError("unknown notification setting")

    def mutate(state: AppState) -> bool:
        value = not bool(getattr(state.telegram, field, True))
        setattr(state.telegram, field, value)
        return value

    _, value = update_state(mutate)
    return value


# --- security monitors -----------------------------------------------------


def _alert_reply_markup(address: str, origin: str, *, include_unban: bool = True) -> dict:
    row = [{"text": "🔎 Карточка", "callback_data": navigation.address_callback(address, origin)}]
    if include_unban:
        row.append({"text": "🔓 Разбанить", "callback_data": f"ask-unban:{address}"})
    return {"inline_keyboard": [row]}


def _process_fail2ban_log_line(line: str, *, notify: NotificationSender | None = None) -> None:
    match = re.search(r"NOTICE\s+\[(?P<jail>[^\]]+)\]\s+(?P<action>Ban|Unban)\s+(?P<ip>\S+)", line)
    if not match:
        return
    jail, action, address = match.group("jail"), match.group("action"), match.group("ip")
    fields = [("IP", address)]
    if action == "Ban":
        from hydra.services.security_intel import notification_fields

        fields.extend(notification_fields(address))
    fields.append(("Джейл", jail))
    category = "fail2ban" if action == "Ban" else "fail2ban_unban"
    sender = send_admin_notification if notify is None else notify
    kwargs: dict[str, object] = {"category": category, "action": action}
    if action == "Ban":
        kwargs["reply_markup"] = _alert_reply_markup(address, "fail2ban_bans")
    sender(format_security_event("Fail2ban", action, fields), **kwargs)


def _process_honeypot_log_line(line: str, app: ApplicationService, *, notify: NotificationSender | None = None) -> None:
    match = re.search(
        r"^\[(?P<when>[^]]+)]\s+BAN\s+(?P<ip>\S+)\s+backend=(?P<backend>\S+)\s+result=OK",
        str(line).strip(),
    )
    if not match:
        return
    try:
        address = ipaddress.ip_address(match.group("ip").strip("[]")).compressed
    except ValueError:
        return
    try:
        trap_port = guards._mapping(app.plugin_query("honeypot", "management_snapshot")).get("port", "—")
    except Exception:
        trap_port = "—"
    from hydra.services.security_intel import notification_fields

    sender = send_admin_notification if notify is None else notify
    sender(
        format_security_event(
            "Honeypot",
            "BAN",
            [
                ("IP", address),
                *notification_fields(address),
                ("Порт", f"{trap_port}/TCP"),
                ("Фильтр", match.group("backend")),
                ("Время", match.group("when")),
            ],
        ),
        category="honeypot",
        action="BAN",
        reply_markup=_alert_reply_markup(address, "honeypot_bans"),
    )


def _projected_lines(value: object) -> list[str]:
    if not isinstance(value, list):
        raise TypeError("plugin log projection must be a list")
    return [str(line) for line in value]


def _log_overlap(previous: list[str], current: list[str]) -> int:
    for size in range(min(len(previous), len(current)), 0, -1):
        if previous[-size:] == current[:size]:
            return size
    return 0


def _poll_interval(idle_cycles: int) -> float:
    step = min(len(IDLE_BACKOFF) - 1, max(0, idle_cycles // IDLE_CYCLES_BEFORE_BACKOFF))
    return IDLE_BACKOFF[step]


def _follow_plugin_log(stop_event: threading.Event, fetch: Callable[[], object], process: Callable[[str], None]) -> None:
    previous: list[str] | None = None
    idle_cycles = 0
    while not stop_event.is_set():
        try:
            current = _projected_lines(fetch())
        except Exception:
            stop_event.wait(_poll_interval(idle_cycles))
            idle_cycles += 1
            continue
        if previous is None:
            previous = current
        elif current != previous:
            for line in current[_log_overlap(previous, current) :]:
                process(line)
            previous = current
            idle_cycles = 0
            stop_event.wait(BUSY_INTERVAL)
            continue
        idle_cycles += 1
        stop_event.wait(_poll_interval(idle_cycles))


def _fail2ban_monitor_worker(stop_event: threading.Event, app: ApplicationService, *, notify: NotificationSender | None = None) -> None:
    sender = send_admin_notification if notify is None else notify
    _follow_plugin_log(
        stop_event,
        lambda: app.plugin_query("fail2ban", "recent_logs", limit=500),
        lambda line: _process_fail2ban_log_line(line, notify=sender),
    )


def _honeypot_monitor_worker(stop_event: threading.Event, app: ApplicationService, *, notify: NotificationSender | None = None) -> None:
    sender = send_admin_notification if notify is None else notify
    _follow_plugin_log(
        stop_event,
        lambda: app.plugin_query("honeypot", "recent_logs", limit=200),
        lambda line: _process_honeypot_log_line(line, app, notify=sender),
    )


__all__ = [
    "BUSY_INTERVAL",
    "IDLE_BACKOFF",
    "IDLE_CYCLES_BEFORE_BACKOFF",
    "_antidpi_keyboard",
    "_back_keyboard",
    "_fail2ban_keyboard",
    "_fail2ban_monitor_worker",
    "_follow_plugin_log",
    "_honeypot_keyboard",
    "_honeypot_monitor_worker",
    "_log_overlap",
    "_main_keyboard",
    "_notification_keyboard",
    "_notification_settings_text",
    "_poll_interval",
    "_process_fail2ban_log_line",
    "_process_honeypot_log_line",
    "_projected_lines",
    "_reset_user_traffic",
    "_restart_singbox",
    "_set_plugin_running",
    "_system_keyboard",
    "_toggle_antidpi",
    "_toggle_fail2ban",
    "_toggle_honeypot",
    "_toggle_ipban",
    "_toggle_notification",
    "_toggle_user_blocked",
    "_user_card_keyboard",
    "_user_links_keyboard",
    "_users_list_keyboard",
    "add_ipban",
    "add_whitelist",
    "address_keyboard",
    "antidpi_list_keyboard",
    "apply_fail2ban",
    "ban_ip_antidpi",
    "clear_fail2ban_logs",
    "manual_ban_fail2ban",
    "navigation_rows",
    "quiet_hours_keyboard",
    "quiet_hours_text",
    "remove_ipban_by_token",
    "remove_whitelist_by_token",
    "reset_fail2ban_jails",
    "reset_ipban",
    "restore_ipban",
    "send_admin_notification",
    "set_fail2ban_jail_options",
    "set_honeypot_port",
    "shift_quiet_hour",
    "sync_antidpi",
    "toggle_fail2ban_jail",
    "toggle_plugin",
    "unban_ip_everywhere",
    "whitelist_ip_everywhere",
]
