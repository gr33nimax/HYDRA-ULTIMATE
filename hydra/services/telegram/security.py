"""Telegram security actions, keyboards, settings, and log monitors."""
from __future__ import annotations

import html
import ipaddress
import re
import threading
from collections.abc import Callable, Mapping

from hydra.core.state import load_state, update_state
from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.services.security_notifications import (
    format_security_event,
    send_admin_notification,
)
from hydra.services.telegram import navigation
from hydra.services.telegram.sdk import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
)

NotificationSender = Callable[..., bool]

IDLE_BACKOFF = (2.0, 5.0, 15.0)
BUSY_INTERVAL = 2.0
IDLE_CYCLES_BEFORE_BACKOFF = 5


def _mapping_projection(value: object) -> dict:
    return dict(value) if isinstance(value, Mapping) else {}


# --- navigation chrome and keyboards --------------------------------------


def _paging_row(name: str, *, page: int, pages: int) -> list:
    previous = page - 1 if page > 1 else pages
    following = page + 1 if page < pages else 1
    return [
        InlineKeyboardButton(
            "◀️",
            callback_data=navigation.view_callback(name, previous),
        ),
        InlineKeyboardButton(
            navigation.page_label(page, pages),
            callback_data=navigation.view_callback(name, page),
        ),
        InlineKeyboardButton(
            "▶️",
            callback_data=navigation.view_callback(name, following),
        ),
    ]


def navigation_rows(
    name: str,
    *,
    page: int = 1,
    pages: int = 1,
) -> list[list]:
    """Build paging and parent navigation for one screen."""
    rows: list[list] = []
    if pages > 1:
        rows.append(_paging_row(name, page=page, pages=pages))
    parent = navigation.parent_name(name)
    controls = [
        InlineKeyboardButton(
            "🔄 Обновить",
            callback_data=navigation.view_callback(name, page),
        ),
    ]
    if parent:
        controls.append(
            InlineKeyboardButton(
                f"⬅️ {navigation.screen(parent).title}",
                callback_data=navigation.view_callback(parent),
            ),
        )
    if parent and parent != navigation.HOME.name:
        controls.append(
            InlineKeyboardButton(
                "🏠 Меню",
                callback_data=navigation.view_callback(navigation.HOME.name),
            ),
        )
    rows.append(controls)
    return rows


def _back_keyboard(*, refresh: str = "home", extra: list | None = None):
    rows = list(extra or [])
    rows.extend(navigation_rows(refresh))
    return InlineKeyboardMarkup(rows)


def address_keyboard(
    address: str,
    *,
    origin: str = "antidpi",
    antidpi_banned: bool = False,
    any_banned: bool = False,
):
    """Build the contextual action keyboard of one address card."""
    safe = str(address).strip()
    parent = navigation.screen(origin)
    action_row = []
    if not antidpi_banned:
        action_row.append(
            InlineKeyboardButton(
                "🚫 Заблокировать",
                callback_data=f"antidpi-ban:{safe}",
            ),
        )
    if antidpi_banned or any_banned:
        action_row.append(
            InlineKeyboardButton(
                "🔓 Разблокировать",
                callback_data=f"ask-unban:{safe}",
            ),
        )
    nav_row = [
        InlineKeyboardButton(
            "🔄 Обновить",
            callback_data=navigation.address_callback(safe, origin),
        ),
        InlineKeyboardButton(
            f"⬅️ {parent.title}",
            callback_data=navigation.view_callback(parent.name),
        ),
    ]
    if parent.name != navigation.HOME.name:
        nav_row.append(
            InlineKeyboardButton(
                "🏠 Меню",
                callback_data=navigation.view_callback(navigation.HOME.name),
            ),
        )
    rows = [action_row, nav_row] if action_row else [nav_row]
    return InlineKeyboardMarkup(rows)


def antidpi_list_keyboard(
    app: ApplicationService,
    *,
    screen: str,
    page: int,
    pages: int,
    addresses: list[str],
):
    """Build a paged list keyboard whose rows open one address card."""
    del app
    rows = [
        [
            InlineKeyboardButton(
                f"🔎 {address}"[:56],
                callback_data=navigation.address_callback(address, screen),
            ),
        ]
        for address in addresses
    ]
    rows.extend(navigation_rows(screen, page=page, pages=pages))
    return InlineKeyboardMarkup(rows)


def _flag_mark(value: object) -> str:
    return "✅" if value else "❌"


def quiet_hours_keyboard(name: str = "quiet", telegram: object | None = None):
    """Build the quiet-hours editor keyboard with live state indicators."""
    cfg = load_state().telegram if telegram is None else telegram
    enabled = bool(getattr(cfg, "quiet_hours_enabled", False))
    only_blocks = bool(getattr(cfg, "notify_only_blocks", False))
    rows = [
        [
            InlineKeyboardButton(
                f"🌙 Тихие часы: {_flag_mark(enabled)}",
                callback_data="notify:quiet_hours_enabled",
            ),
            InlineKeyboardButton(
                f"🔕 Только блокировки: {_flag_mark(only_blocks)}",
                callback_data="notify:notify_only_blocks",
            ),
        ],
        [
            InlineKeyboardButton(
                "⏪ Начало −1ч",
                callback_data="quiet:quiet_hours_start:-1",
            ),
            InlineKeyboardButton(
                "Начало +1ч ⏩",
                callback_data="quiet:quiet_hours_start:1",
            ),
        ],
        [
            InlineKeyboardButton(
                "⏪ Конец −1ч",
                callback_data="quiet:quiet_hours_end:-1",
            ),
            InlineKeyboardButton(
                "Конец +1ч ⏩",
                callback_data="quiet:quiet_hours_end:1",
            ),
        ],
    ]
    rows.extend(navigation_rows(name))
    return InlineKeyboardMarkup(rows)


def _main_keyboard():
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    "🖥 Система",
                    callback_data="view:system",
                ),
                InlineKeyboardButton(
                    "👥 Пользователи",
                    callback_data="view:users",
                ),
            ],
            [
                InlineKeyboardButton(
                    "🛡 AntiDPI",
                    callback_data="view:antidpi",
                ),
                InlineKeyboardButton(
                    "🚫 Fail2ban",
                    callback_data="view:fail2ban",
                ),
            ],
            [
                InlineKeyboardButton(
                    "🍯 Honeypot",
                    callback_data="view:honeypot",
                ),
                InlineKeyboardButton(
                    "🔔 Уведомления",
                    callback_data="view:notifications",
                ),
            ],
            [
                InlineKeyboardButton(
                    "🔄 Обновить",
                    callback_data="view:home",
                ),
            ],
        ],
    )


def _system_keyboard(app: ApplicationService):
    del app
    return _back_keyboard(
        refresh="system",
        extra=[
            [
                InlineKeyboardButton(
                    "🔄 Перезапустить sing-box",
                    callback_data="ask:singbox_restart",
                ),
            ],
        ],
    )


def _users_list_keyboard(
    users: list[tuple[str, str, bool]],
    *,
    page: int,
    pages: int,
):
    rows = [
        [
            InlineKeyboardButton(
                f"{'🟢' if active else '🔴'} {email}"[:48],
                callback_data=navigation.user_callback(key, page),
            ),
        ]
        for key, email, active in users
    ]
    rows.extend(navigation_rows("users", page=page, pages=pages))
    return InlineKeyboardMarkup(rows)


def _user_card_keyboard(key: str, *, page: int = 1, blocked: bool = False):
    toggle_label = "✅ Разблокировать" if blocked else "⛔ Заблокировать"
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    "🔗 Ссылки",
                    callback_data=navigation.user_action_callback("links", key, page),
                ),
                InlineKeyboardButton(
                    toggle_label,
                    callback_data=navigation.user_action_callback("toggle", key, page),
                ),
            ],
            [
                InlineKeyboardButton(
                    "🧹 Сбросить трафик",
                    callback_data=navigation.user_action_callback("ask_reset", key, page),
                ),
                InlineKeyboardButton(
                    "🔄 Обновить",
                    callback_data=navigation.user_callback(key, page),
                ),
            ],
            [
                InlineKeyboardButton(
                    "⬅️ Пользователи",
                    callback_data=navigation.view_callback("users", page),
                ),
                InlineKeyboardButton(
                    "🏠 Меню",
                    callback_data=navigation.view_callback(navigation.HOME.name),
                ),
            ],
        ],
    )


def _user_links_keyboard(key: str, *, page: int = 1):
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    "⬅️ К пользователю",
                    callback_data=navigation.user_callback(key, page),
                ),
                InlineKeyboardButton(
                    "🏠 Меню",
                    callback_data=navigation.view_callback(navigation.HOME.name),
                ),
            ],
        ],
    )


def _notification_keyboard(telegram: object | None = None):
    cfg = load_state().telegram if telegram is None else telegram
    quiet_state = "вкл" if getattr(cfg, "quiet_hours_enabled", False) else "выкл"
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    f"{_flag_mark(getattr(cfg, 'notifications_enabled', True))} Все",
                    callback_data="notify:notifications_enabled",
                ),
                InlineKeyboardButton(
                    f"{_flag_mark(getattr(cfg, 'notify_antidpi', True))} AntiDPI",
                    callback_data="notify:notify_antidpi",
                ),
            ],
            [
                InlineKeyboardButton(
                    f"{_flag_mark(getattr(cfg, 'notify_honeypot', True))} Honeypot",
                    callback_data="notify:notify_honeypot",
                ),
                InlineKeyboardButton(
                    f"{_flag_mark(getattr(cfg, 'notify_fail2ban', True))} Fail2ban",
                    callback_data="notify:notify_fail2ban",
                ),
            ],
            [
                InlineKeyboardButton(
                    f"{_flag_mark(getattr(cfg, 'notify_unbans', False))} UNBAN",
                    callback_data="notify:notify_unbans",
                ),
                InlineKeyboardButton(
                    f"{_flag_mark(getattr(cfg, 'notify_system', True))} Системные",
                    callback_data="notify:notify_system",
                ),
            ],
            [
                InlineKeyboardButton(
                    f"🌙 Тихие часы ({quiet_state})",
                    callback_data=navigation.view_callback("quiet"),
                ),
                InlineKeyboardButton(
                    f"{_flag_mark(getattr(cfg, 'notify_only_blocks', False))} Только блокировки",
                    callback_data="notify:notify_only_blocks",
                ),
            ],
            *navigation_rows("notifications"),
        ],
    )


def _antidpi_keyboard(app: ApplicationService):
    status = app.protocols.status("antidpi")
    action = "⏸ Остановить" if status.running else "▶️ Запустить"
    rows = [
        [
            InlineKeyboardButton(
                action,
                callback_data="ask:antidpi_toggle",
            ),
            InlineKeyboardButton(
                "🧾 Подробнее",
                callback_data=navigation.view_callback("antidpi_details"),
            ),
        ],
        [
            InlineKeyboardButton(
                "🚫 Блокировки",
                callback_data=navigation.view_callback("antidpi_bans"),
            ),
        ],
    ]
    return _back_keyboard(refresh="antidpi", extra=rows)


def _honeypot_keyboard(app: ApplicationService):
    status = app.protocols.status("honeypot")
    rows = [
        [
            InlineKeyboardButton(
                "⏸ Остановить" if status.running else "▶️ Запустить",
                callback_data="ask:honeypot_toggle",
            ),
            InlineKeyboardButton(
                "🚫 Блокировки",
                callback_data=navigation.view_callback("honeypot_bans"),
            ),
        ],
    ]
    return _back_keyboard(refresh="honeypot", extra=rows)


def _fail2ban_keyboard(app: ApplicationService):
    running = app.protocols.status("fail2ban").running
    action = "⏸ Остановить" if running else "▶️ Запустить"
    return _back_keyboard(
        refresh="fail2ban",
        extra=[
            [
                InlineKeyboardButton(
                    action,
                    callback_data="ask:fail2ban_toggle",
                ),
                InlineKeyboardButton(
                    "🚫 Блокировки",
                    callback_data=navigation.view_callback("fail2ban_bans"),
                ),
            ],
        ],
    )


# --- lifecycle & IP actions ------------------------------------------------


def _set_plugin_running(
    state: AppState,
    name: str,
    *,
    running: bool,
    app: ApplicationService,
) -> bool:
    """Route lifecycle changes through the injected application service."""
    if running:
        return app.protocols.disable(state, name)
    return app.protocols.enable(state, name)


def _toggle_antidpi(app: ApplicationService) -> tuple[bool, str]:
    state = app.admin.load_state()
    running = app.protocols.status("antidpi").running
    ok = _set_plugin_running(
        state,
        "antidpi",
        running=running,
        app=app,
    )
    return ok, "остановлен" if running else "запущен"


def _toggle_honeypot(app: ApplicationService) -> tuple[bool, str]:
    state = app.admin.load_state()
    running = app.protocols.status("honeypot").running
    ok = _set_plugin_running(
        state,
        "honeypot",
        running=running,
        app=app,
    )
    return ok, "остановлен" if running else "запущен"


def _toggle_fail2ban(app: ApplicationService) -> tuple[bool, str]:
    state = app.admin.load_state()
    running = app.protocols.status("fail2ban").running
    ok = _set_plugin_running(
        state,
        "fail2ban",
        running=running,
        app=app,
    )
    return ok, "остановлен" if running else "запущен"


def unban_ip_everywhere(ip: str, app: ApplicationService) -> str:
    """Remove an address from AntiDPI, Honeypot and Fail2ban."""
    results = []
    try:
        target_ip = ipaddress.ip_address(
            str(ip).strip().strip("[]"),
        ).compressed
    except ValueError:
        return "<b>❌ Некорректный IP-адрес.</b>"
    safe_ip = html.escape(target_ip)

    try:
        antidpi_ok = bool(
            app.plugin_action("antidpi", "unban", raw=target_ip),
        )
        results.append(
            "• AntiDPI: "
            + (
                "✅ Разблокирован"
                if antidpi_ok
                else "ℹ️ Не найден в бане"
            ),
        )
    except Exception as exc:
        results.append(f"• AntiDPI: ❌ Ошибка ({html.escape(str(exc))})")

    try:
        honeypot_ok = bool(
            app.plugin_action("honeypot", "unban", raw=target_ip),
        )
        results.append(
            "• Honeypot: "
            + (
                "✅ Разблокирован"
                if honeypot_ok
                else "ℹ️ Не найден в бане"
            ),
        )
    except Exception as exc:
        results.append(f"• Honeypot: ❌ Ошибка ({html.escape(str(exc))})")

    try:
        result = app.admin.run_command(
            ["fail2ban-client", "unban", target_ip],
            timeout=10,
            text=True,
        )
        if result.returncode == 0:
            results.append(
                "• Fail2ban: ✅ Разблокирован "
                f"({html.escape(result.stdout.strip())})",
            )
        else:
            results.append("• Fail2ban: ℹ️ Не найден в джейлах")
    except Exception as exc:
        results.append(f"• Fail2ban: ❌ Ошибка ({html.escape(str(exc))})")

    return (
        f"<b>🔓 Результат разблокировки IP "
        f"<code>{safe_ip}</code>:</b>\n\n"
        + "\n".join(results)
    )


def _restart_singbox(app: ApplicationService) -> tuple[bool, str]:
    ok = bool(app.admin.restart_unit("sing-box"))
    return ok, "перезапущен" if ok else "не удалось перезапустить"


def _toggle_user_blocked(app: ApplicationService, key: str) -> tuple[bool, str]:
    from hydra.services.telegram.dashboards import find_user_by_key

    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Пользователь не найден"
    operation = "unblock" if getattr(user, "blocked", False) else "block"
    result = app.user_result(operation, state, user.email)
    if not getattr(result, "ok", False):
        return False, "Не удалось изменить статус"
    return True, "Пользователь разблокирован" if operation == "unblock" else "Пользователь заблокирован"


def _reset_user_traffic(app: ApplicationService, key: str) -> tuple[bool, str]:
    from hydra.services.telegram.dashboards import find_user_by_key

    _, user = find_user_by_key(app, key)
    if user is None:
        return False, "Пользователь не найден"
    app.traffic.reset_user_traffic_state(user.email)
    return True, "Трафик сброшен"


def ban_ip_antidpi(ip: str, app: ApplicationService) -> dict:
    """Apply a validated manual AntiDPI ban."""
    result = app.plugin_action(
        "antidpi",
        "manual_ban",
        raw=ip,
        source="telegram-admin",
    )
    return _mapping_projection(result)


# --- notification settings -------------------------------------------------


def _notification_settings_text() -> str:
    telegram = load_state().telegram

    def mark(value: object) -> str:
        return "✅" if value else "❌"

    return (
        "<b>🔔 Уведомления</b>\n\n"
        "<blockquote><b>Каналы событий</b>\n"
        "Все уведомления: "
        f"{mark(getattr(telegram, 'notifications_enabled', True))}\n"
        f"AntiDPI: {mark(getattr(telegram, 'notify_antidpi', True))}\n"
        f"Honeypot: {mark(getattr(telegram, 'notify_honeypot', True))}\n"
        "Fail2ban (блокировки): "
        f"{mark(getattr(telegram, 'notify_fail2ban', True))}\n"
        f"Разблокировки: {mark(getattr(telegram, 'notify_unbans', False))}\n"
        f"Системные: {mark(getattr(telegram, 'notify_system', True))}</blockquote>\n\n"
        "<blockquote><b>Фильтр шума</b>\n"
        "Только блокировки: "
        f"{mark(getattr(telegram, 'notify_only_blocks', False))}\n"
        "Тихие часы: "
        f"{mark(getattr(telegram, 'quiet_hours_enabled', False))} "
        f"<code>{int(getattr(telegram, 'quiet_hours_start', 23)) % 24:02d}:00"
        f"—{int(getattr(telegram, 'quiet_hours_end', 8)) % 24:02d}:00</code></blockquote>"
    )


def quiet_hours_text() -> str:
    """Describe when the panel stays silent and what still gets through."""
    telegram = load_state().telegram
    enabled = bool(getattr(telegram, "quiet_hours_enabled", False))
    start = int(getattr(telegram, "quiet_hours_start", 23)) % 24
    end = int(getattr(telegram, "quiet_hours_end", 8)) % 24
    only_blocks = bool(getattr(telegram, "notify_only_blocks", False))
    return (
        "<b>🌙 Тихие часы и уровень шума</b>\n\n"
        "<blockquote>"
        f"Тихие часы: {'✅ включены' if enabled else '❌ выключены'}\n"
        f"Окно: <code>{start:02d}:00 — {end:02d}:00</code> "
        "(время сервера)\n"
        f"Только блокировки: {'✅ включено' if only_blocks else '❌ выключено'}"
        "</blockquote>\n\n"
        "<i>Блокировки, разблокировки и отказы защиты приходят всегда — "
        "тихие часы и фильтр шума задерживают только предупреждения "
        "и оповещения о наблюдении.</i>"
    )


def shift_quiet_hour(field: str, delta: int) -> int:
    """Move one edge of the quiet window and return the stored hour."""
    if field not in {"quiet_hours_start", "quiet_hours_end"}:
        raise ValueError("unknown quiet hours setting")

    def mutate(state: AppState) -> int:
        current = int(getattr(state.telegram, field, 0) or 0)
        value = (current + int(delta)) % 24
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
    row = [
        {
            "text": "🔎 Карточка IP",
            "callback_data": navigation.address_callback(address, origin),
        },
    ]
    if include_unban:
        row.append(
            {
                "text": "🔓 Разблокировать",
                "callback_data": f"ask-unban:{address}",
            },
        )
    return {"inline_keyboard": [row]}


def _process_fail2ban_log_line(
    line: str,
    *,
    notify: NotificationSender | None = None,
) -> None:
    match = re.search(
        r"NOTICE\s+\[(?P<jail>[^\]]+)\]\s+"
        r"(?P<action>Ban|Unban)\s+(?P<ip>\S+)",
        line,
    )
    if not match:
        return
    jail = match.group("jail")
    action = match.group("action")
    address = match.group("ip")

    fields = [("IP", address)]
    if action == "Ban":
        from hydra.services.security_intel import notification_fields

        fields.extend(notification_fields(address))
    fields.append(("Политика", jail))
    category = "fail2ban" if action == "Ban" else "fail2ban_unban"
    sender = send_admin_notification if notify is None else notify
    kwargs: dict[str, object] = {"category": category, "action": action}
    if action == "Ban":
        kwargs["reply_markup"] = _alert_reply_markup(address, "fail2ban_bans")
    sender(
        format_security_event("Fail2ban", action, fields),
        **kwargs,
    )


def _process_honeypot_log_line(
    line: str,
    app: ApplicationService,
    *,
    notify: NotificationSender | None = None,
) -> None:
    match = re.search(
        r"^\[(?P<when>[^]]+)]\s+BAN\s+(?P<ip>\S+)\s+"
        r"backend=(?P<backend>\S+)\s+result=OK",
        str(line).strip(),
    )
    if not match:
        return
    try:
        address = ipaddress.ip_address(
            match.group("ip").strip("[]"),
        ).compressed
    except ValueError:
        return
    try:
        trap_port = _mapping_projection(
            app.plugin_query("honeypot", "management_snapshot"),
        ).get("port", "—")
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
    """Find the retained suffix after a bounded log window advances."""
    for size in range(min(len(previous), len(current)), 0, -1):
        if previous[-size:] == current[:size]:
            return size
    return 0


def _poll_interval(idle_cycles: int) -> float:
    """Return how long to sleep after ``idle_cycles`` quiet polls."""
    step = min(
        len(IDLE_BACKOFF) - 1,
        max(0, idle_cycles // IDLE_CYCLES_BEFORE_BACKOFF),
    )
    return IDLE_BACKOFF[step]


def _follow_plugin_log(
    stop_event: threading.Event,
    fetch: Callable[[], object],
    process: Callable[[str], None],
) -> None:
    """Poll an allowlisted plugin projection without exposing its log path."""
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
            overlap = _log_overlap(previous, current)
            for line in current[overlap:]:
                process(line)
            previous = current
            idle_cycles = 0
            stop_event.wait(BUSY_INTERVAL)
            continue
        idle_cycles += 1
        stop_event.wait(_poll_interval(idle_cycles))


def _fail2ban_monitor_worker(
    stop_event: threading.Event,
    app: ApplicationService,
    *,
    notify: NotificationSender | None = None,
) -> None:
    sender = send_admin_notification if notify is None else notify
    _follow_plugin_log(
        stop_event,
        lambda: app.plugin_query("fail2ban", "recent_logs", limit=500),
        lambda line: _process_fail2ban_log_line(line, notify=sender),
    )


def _honeypot_monitor_worker(
    stop_event: threading.Event,
    app: ApplicationService,
    *,
    notify: NotificationSender | None = None,
) -> None:
    sender = send_admin_notification if notify is None else notify
    _follow_plugin_log(
        stop_event,
        lambda: app.plugin_query("honeypot", "recent_logs", limit=200),
        lambda line: _process_honeypot_log_line(
            line,
            app,
            notify=sender,
        ),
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
    "_toggle_notification",
    "_toggle_user_blocked",
    "_user_card_keyboard",
    "_user_links_keyboard",
    "_users_list_keyboard",
    "address_keyboard",
    "antidpi_list_keyboard",
    "ban_ip_antidpi",
    "navigation_rows",
    "quiet_hours_keyboard",
    "quiet_hours_text",
    "send_admin_notification",
    "shift_quiet_hour",
    "unban_ip_everywhere",
]
