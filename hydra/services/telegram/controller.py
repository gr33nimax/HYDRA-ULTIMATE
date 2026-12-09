"""Telegram AdminBot screen registry, transport runtime, and controller."""

from __future__ import annotations

import asyncio
import html
import ipaddress
import threading
from collections.abc import Callable
from typing import Any

from hydra.services.application import ApplicationService
from hydra.services.security_notifications import send_admin_notification
from hydra.services.telegram import dashboards, guards, navigation, security, users
from hydra.services.telegram.sdk import (
    Application,
    BotCommand,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    MessageHandler,
    TELEGRAM_AVAILABLE,
    Update,
    filters,
)

Rendered = tuple[str, object]
Renderer = Callable[[ApplicationService, str, int], Rendered]

_COMMAND_HINT = (
    "💡 <b>Команды:</b> /system, /users, /user &lt;имя&gt;, /security, /antidpi, "
    "/fail2ban, /honeypot, /ipban, /notifications, /unban &lt;ip&gt;\n"
    "🔎 Или просто отправьте IPv4/IPv6 адрес."
)

_BOT_COMMANDS = (
    ("start", "Сводка"),
    ("users", "Пользователи"),
    ("system", "Сервер"),
    ("security", "Защита"),
    ("antidpi", "AntiDPI"),
    ("fail2ban", "Fail2ban"),
    ("honeypot", "Honeypot"),
    ("ipban", "IPBan"),
    ("notifications", "Уведомления"),
    ("unban", "Разбанить IP"),
)


def _home(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (dashboards.get_home_summary_text(app), security._main_keyboard())


def _system(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (dashboards.get_system_info_text(app), security._system_keyboard(app))


def _users(app: ApplicationService, name: str, page: int) -> Rendered:
    del name
    view = dashboards.users_view(app, page)
    meta = list(view.extra.get("users", []))
    return (view.text, users.users_list_keyboard(meta, page=view.page, pages=view.pages))


def _security(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (dashboards.security_hub_text(app), guards.security_hub_keyboard(app))


def _security_bans(app: ApplicationService, name: str, page: int) -> Rendered:
    del name
    view = dashboards.all_bans_view(app, page)
    return (view.text, guards.all_bans_keyboard(view))


def _antidpi(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (dashboards.get_antidpi_dashboard_text(app), security._antidpi_keyboard(app))


def _antidpi_details(app: ApplicationService, name: str, page: int) -> Rendered:
    del page
    return (dashboards.get_antidpi_status_text(app), security._back_keyboard(refresh=name))


def _paged_ips(view: dashboards.PagedView, *, name: str, app: ApplicationService) -> Rendered:
    return (
        view.text,
        security.antidpi_list_keyboard(
            app,
            screen=name,
            page=view.page,
            pages=view.pages,
            addresses=[address for address in view.addresses if address],
        ),
    )


def _antidpi_bans(app: ApplicationService, name: str, page: int) -> Rendered:
    return _paged_ips(dashboards.antidpi_bans_view(app, page), name=name, app=app)


def _antidpi_wl(app: ApplicationService, name: str, page: int) -> Rendered:
    del name
    view = dashboards.antidpi_wl_view(app, page)
    return (view.text, guards.whitelist_keyboard(view))


def _antidpi_logs(app: ApplicationService, name: str, page: int) -> Rendered:
    del page
    return (dashboards.antidpi_logs_text(app), security._back_keyboard(refresh=name))


def _honeypot(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (dashboards.get_honeypot_status_text(app), security._honeypot_keyboard(app))


def _honeypot_bans(app: ApplicationService, name: str, page: int) -> Rendered:
    return _paged_ips(dashboards.honeypot_bans_view(app, page), name=name, app=app)


def _honeypot_wl(app: ApplicationService, name: str, page: int) -> Rendered:
    del name
    view = dashboards.honeypot_wl_view(app, page)
    return (view.text, guards.whitelist_keyboard(view))


def _honeypot_logs(app: ApplicationService, name: str, page: int) -> Rendered:
    del page
    return (dashboards.honeypot_logs_text(app), security._back_keyboard(refresh=name))


def _fail2ban(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (dashboards.get_fail2ban_dashboard_text(app), security._fail2ban_keyboard(app))


def _fail2ban_bans(app: ApplicationService, name: str, page: int) -> Rendered:
    return _paged_ips(dashboards.fail2ban_bans_view(app, page), name=name, app=app)


def _fail2ban_jails(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return dashboards.fail2ban_jails_view(app)


def _fail2ban_wl(app: ApplicationService, name: str, page: int) -> Rendered:
    del name
    view = dashboards.fail2ban_wl_view(app, page)
    return (view.text, guards.whitelist_keyboard(view))


def _fail2ban_logs(app: ApplicationService, name: str, page: int) -> Rendered:
    del page
    return (dashboards.fail2ban_logs_text(app), security._back_keyboard(refresh=name))


def _ipban(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (dashboards.get_ipban_dashboard_text(app), guards.ipban_keyboard(app))


def _ipban_bans(app: ApplicationService, name: str, page: int) -> Rendered:
    del name
    view = dashboards.ipban_bans_view(app, page)
    return (view.text, guards.ipban_bans_keyboard(view))


def _notifications(app: ApplicationService, name: str, page: int) -> Rendered:
    del app, name, page
    return (security._notification_settings_text(), security._notification_keyboard())


def _quiet(app: ApplicationService, name: str, page: int) -> Rendered:
    del app, page
    return (security.quiet_hours_text(), security.quiet_hours_keyboard(name))


SCREEN_RENDERERS: dict[str, Renderer] = {
    "home": _home,
    "system": _system,
    "users": _users,
    "security": _security,
    "security_bans": _security_bans,
    "antidpi": _antidpi,
    "antidpi_details": _antidpi_details,
    "antidpi_bans": _antidpi_bans,
    "antidpi_wl": _antidpi_wl,
    "antidpi_logs": _antidpi_logs,
    "fail2ban": _fail2ban,
    "fail2ban_bans": _fail2ban_bans,
    "fail2ban_jails": _fail2ban_jails,
    "fail2ban_wl": _fail2ban_wl,
    "fail2ban_logs": _fail2ban_logs,
    "honeypot": _honeypot,
    "honeypot_bans": _honeypot_bans,
    "honeypot_wl": _honeypot_wl,
    "honeypot_logs": _honeypot_logs,
    "ipban": _ipban,
    "ipban_bans": _ipban_bans,
    "notifications": _notifications,
    "quiet": _quiet,
}


def render_address_card(
    app: ApplicationService,
    address: str,
    origin: str = "antidpi",
) -> Rendered:
    """Render one address card with contextual 4-module actions."""
    text = dashboards.address_card_text(app, address, lookup_intel=dashboards._lookup_security_intel)
    antidpi_banned, any_banned = dashboards.address_card_ban_state(app, address)
    return (
        text,
        security.address_keyboard(
            address,
            origin=origin,
            antidpi_banned=antidpi_banned,
            any_banned=any_banned,
        ),
    )


def render_user_card(
    app: ApplicationService,
    key: str,
    page: int = 1,
) -> Rendered:
    """Render one user card with lifecycle and parameter actions."""
    _, user = users.find_user_by_key(app, key)
    text = users.user_card_text(app, key)
    if user is None:
        return (text, security._back_keyboard(refresh="users"))
    return (
        text,
        users.user_card_keyboard(
            users.user_key(user),
            page=page,
            blocked=bool(getattr(user, "blocked", False)),
        ),
    )


def screen_names() -> tuple[str, ...]:
    """Return every renderable screen, for routing and tests."""
    return tuple(sorted(SCREEN_RENDERERS))


def is_known(name: object) -> bool:
    return str(name or "") in SCREEN_RENDERERS


def _parse_address(text: str) -> str:
    candidate = text.split()[-1].strip("[]") if text.split() else ""
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        return ""


async def _register_bot_commands(telegram_app: Any) -> None:
    if BotCommand is None:
        return
    try:
        commands = [BotCommand(cmd, desc) for cmd, desc in _BOT_COMMANDS]
        await telegram_app.bot.set_my_commands(commands)
    except Exception:
        pass


def run_admin_bot_transport(
    bot,
    *,
    application_type,
    callback_handler,
    command_handler,
    message_handler,
    filters_object,
) -> None:
    bot.stop_event.clear()
    bot.monitor_threads = [
        threading.Thread(
            target=security._fail2ban_monitor_worker,
            args=(bot.stop_event, bot.application),
            kwargs={"notify": bot.notifier},
            daemon=True,
        ),
        threading.Thread(
            target=security._honeypot_monitor_worker,
            args=(bot.stop_event, bot.application),
            kwargs={"notify": bot.notifier},
            daemon=True,
        ),
    ]
    try:
        for monitor in bot.monitor_threads:
            monitor.start()
        if application_type is None:
            raise RuntimeError("python-telegram-bot не установлен")
        builder = application_type.builder().token(bot.token)
        if hasattr(builder, "post_init"):
            builder = builder.post_init(_register_bot_commands)
        bot.telegram_app = builder.build()
        bot.telegram_app.add_handler(command_handler(["start", "help", "menu"], bot.cmd_start))
        bot.telegram_app.add_handler(command_handler(["system", "status"], bot.cmd_system))
        bot.telegram_app.add_handler(command_handler("users", bot.cmd_users))
        bot.telegram_app.add_handler(command_handler("user", bot.cmd_user_lookup))
        bot.telegram_app.add_handler(command_handler("security", bot.cmd_security))
        bot.telegram_app.add_handler(command_handler("antidpi", bot.cmd_antidpi))
        bot.telegram_app.add_handler(command_handler("honeypot", bot.cmd_honeypot))
        bot.telegram_app.add_handler(command_handler("fail2ban", bot.cmd_fail2ban))
        bot.telegram_app.add_handler(command_handler("ipban", bot.cmd_ipban))
        bot.telegram_app.add_handler(command_handler(["notifications", "notify"], bot.cmd_notifications))
        bot.telegram_app.add_handler(command_handler("unban", bot.cmd_unban))
        bot.telegram_app.add_handler(callback_handler(bot.handle_callback))
        bot.telegram_app.add_handler(
            message_handler(filters_object.COMMAND | filters_object.TEXT, bot.handle_message),
        )
        bot.telegram_app.run_polling()
    finally:
        bot.stop_event.set()
        for monitor in bot.monitor_threads:
            if monitor.is_alive():
                monitor.join(timeout=2)


class AdminBot:
    """Telegram command/callback adapter over an injected application service."""

    def __init__(
        self,
        token: str,
        admin_chat_id: str,
        application: ApplicationService,
        *,
        notifier=send_admin_notification,
    ) -> None:
        if not TELEGRAM_AVAILABLE:
            raise RuntimeError("python-telegram-bot не установлен")
        self.token = str(token or "").strip()
        self.admin_chat_id = str(admin_chat_id or "").strip()
        if not self.token:
            raise ValueError("Admin Bot token пуст")
        if not self.admin_chat_id:
            raise ValueError("Admin Chat ID пуст")
        self.application = application
        self.notifier = notifier
        self.telegram_app: Any | None = None
        self.stop_event = threading.Event()
        self.monitor_threads: list[threading.Thread] = []
        self._pending: dict[str, dict[str, Any]] = {}

    def run(self) -> None:
        run_admin_bot_transport(
            self,
            application_type=Application,
            callback_handler=CallbackQueryHandler,
            command_handler=CommandHandler,
            message_handler=MessageHandler,
            filters_object=filters,
        )

    def _pending_store(self) -> dict[str, dict[str, Any]]:
        store = getattr(self, "_pending", None)
        if not isinstance(store, dict):
            store = {}
            self._pending = store
        return store

    @staticmethod
    def _chat_key(update: Update) -> str:
        chat = getattr(update, "effective_chat", None)
        user = getattr(update, "effective_user", None)
        return str(getattr(chat, "id", "") or getattr(user, "id", "") or "default")

    def _set_pending(self, update: Update, kind: str, **payload: Any) -> None:
        self._pending_store()[self._chat_key(update)] = {"kind": kind, **payload}

    def _peek_pending(self, update: Update) -> dict[str, Any] | None:
        return self._pending_store().get(self._chat_key(update))

    def _clear_pending(self, update: Update) -> None:
        self._pending_store().pop(self._chat_key(update), None)

    async def _check_admin(self, update: Update) -> bool:
        user = getattr(update, "effective_user", None)
        if user and str(user.id).strip() == self.admin_chat_id:
            return True
        chat = getattr(update, "effective_chat", None)
        if user and chat and str(chat.id).strip() == self.admin_chat_id:
            try:
                member = await update.get_bot().get_chat_member(chat_id=chat.id, user_id=user.id)
                st = getattr(member, "status", "")
                if str(getattr(st, "value", st)).lower() in {"administrator", "creator", "owner"}:
                    return True
            except Exception:
                pass
        if update.callback_query:
            await update.callback_query.answer("Доступ запрещён", show_alert=True)
        elif update.effective_message:
            await update.effective_message.reply_text("Доступ запрещён.")
        return False

    @staticmethod
    async def _ack_callback(update: Update) -> None:
        query = getattr(update, "callback_query", None)
        if query is None:
            return
        try:
            await query.answer()
        except Exception:
            pass

    async def _show(self, update: Update, text: str, keyboard=None) -> None:
        if update.callback_query:
            await self._ack_callback(update)
            try:
                await update.callback_query.edit_message_text(
                    text,
                    parse_mode="HTML",
                    reply_markup=keyboard,
                    disable_web_page_preview=True,
                )
                return
            except Exception as exc:
                if "message is not modified" in str(exc).lower():
                    return
        if update.effective_message:
            await update.effective_message.reply_text(
                text,
                parse_mode="HTML",
                reply_markup=keyboard,
                disable_web_page_preview=True,
            )

    async def _render(self, update: Update, render, *arguments, banner: str = "") -> None:
        try:
            text, keyboard = await asyncio.to_thread(render, *arguments)
        except Exception as exc:
            await self._report_failure(update, exc)
            return
        if banner:
            text = f"{banner}\n\n{text}"
        await self._show(update, text, keyboard)

    async def _report_failure(self, update: Update, exc: Exception) -> None:
        detail = html.escape(str(exc) or exc.__class__.__name__)[:300]
        message = f"<b>⚠️ Не удалось построить экран</b>\n\n<code>{detail}</code>"
        if update.callback_query:
            try:
                await update.callback_query.answer("Ошибка при обновлении экрана", show_alert=True)
            except Exception:
                pass
        await self._show(update, message, security._back_keyboard())

    async def cmd_screen(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        *,
        name: str,
        page: int = 1,
        banner: str = "",
    ) -> None:
        del context
        if not await self._check_admin(update):
            return
        render = SCREEN_RENDERERS.get(name)
        if render is None:
            await self._show(update, "<b>Экран не найден</b>", security._back_keyboard())
            return
        await self._render(update, render, self.application, name, page, banner=banner)

    async def cmd_address(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        *,
        address: str,
        origin: str = "antidpi",
        banner: str = "",
    ) -> None:
        del context
        if not await self._check_admin(update):
            return
        await self._render(update, render_address_card, self.application, address, origin, banner=banner)

    async def cmd_user(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        *,
        key: str,
        page: int = 1,
        banner: str = "",
    ) -> None:
        del context
        if not await self._check_admin(update):
            return
        await self._render(update, render_user_card, self.application, key, page, banner=banner)

    async def cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="home")

    async def cmd_system(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="system")

    async def cmd_users(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="users")

    async def cmd_user_lookup(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        if not await self._check_admin(update):
            return
        query = " ".join(context.args or ()).strip()
        if not query:
            await self.cmd_screen(update, context, name="users")
            return
        await self._open_user_search(update, context, query)

    async def cmd_security(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="security")

    async def cmd_antidpi(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="antidpi")

    async def cmd_honeypot(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="honeypot")

    async def cmd_fail2ban(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="fail2ban")

    async def cmd_ipban(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="ipban")

    async def cmd_notifications(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        await self.cmd_screen(update, context, name="notifications")

    async def cmd_unban(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        self._clear_pending(update)
        if not await self._check_admin(update):
            return
        if not context.args:
            await self._show(update, "Формат: <code>/unban &lt;ip&gt;</code>", security._back_keyboard(refresh="security"))
            return
        message = await asyncio.to_thread(security.unban_ip_everywhere, context.args[0].strip(), self.application)
        await self._show(update, message, security._back_keyboard(refresh="security"))

    async def _open_user_search(self, update: Update, context: ContextTypes.DEFAULT_TYPE, query: str) -> None:
        matches = await asyncio.to_thread(users.find_users_by_query, self.application, query)
        if len(matches) == 1:
            await self.cmd_user(update, context, key=users.user_key(matches[0]), page=1)
            return
        view = await asyncio.to_thread(dashboards.users_view, self.application, 1, query=query)
        meta = list(view.extra.get("users", []))
        markup = users.users_list_keyboard(meta, page=view.page, pages=view.pages, query=query)
        await self._show(update, view.text, markup)

    async def handle_message(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self._check_admin(update):
            return
        text = str(getattr(update.effective_message, "text", "") or "").strip()
        if text.startswith("/"):
            self._clear_pending(update)
            command = html.escape(text.split()[0][:32])
            await self._show(update, f"❓ <b>Неизвестная команда</b> <code>{command}</code>\n\n<blockquote>{_COMMAND_HINT}</blockquote>", security._main_keyboard())
            return

        pending = self._peek_pending(update)
        if pending:
            await self._handle_pending_input(update, context, pending, text)
            return

        address = _parse_address(text)
        if address:
            await self.cmd_address(update, context, address=address)
            return
        await self._show(update, f"🐉 <b>HYDRA</b>\n\n<blockquote>{_COMMAND_HINT}</blockquote>", security._main_keyboard())

    async def _handle_pending_input(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        pending: dict[str, Any],
        text: str,
    ) -> None:
        kind = str(pending.get("kind", ""))
        if kind == "user_add":
            ok, msg, new_key = await asyncio.to_thread(users.create_user, self.application, text)
            if ok:
                self._clear_pending(update)
                await self.cmd_user(update, context, key=new_key, page=1, banner=f"✅ {html.escape(msg)}")
            else:
                await self._prompt_retry(update, msg, "view:users")
            return
        if kind == "user_find":
            self._clear_pending(update)
            await self._open_user_search(update, context, text)
            return
        if kind in {"user_rename", "user_limit", "user_expiry", "user_devs"}:
            key, page = str(pending.get("key", "")), int(pending.get("page", 1))
            fn = {
                "user_rename": users.rename_user,
                "user_limit": users.set_user_limit,
                "user_expiry": users.set_user_expiry,
                "user_devs": users.set_user_device_limit,
            }[kind]
            ok, msg = await asyncio.to_thread(fn, self.application, key, text)
            if ok:
                self._clear_pending(update)
                _, refreshed = await asyncio.to_thread(users.find_user_by_key, self.application, key)
                next_key = users.user_key(refreshed) if refreshed is not None else key
                await self.cmd_user(update, context, key=next_key, page=page, banner=f"✅ {html.escape(msg)}")
            else:
                await self._prompt_retry(update, msg, navigation.user_callback(key, page))
            return
        await self._handle_guard_pending_input(update, context, pending, text)

    async def _handle_guard_pending_input(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        pending: dict[str, Any],
        text: str,
    ) -> None:
        kind = str(pending.get("kind", ""))
        if kind == "guard_check":
            address = _parse_address(text)
            if not address:
                await self._prompt_retry(update, "Некорректный IP", "view:security")
                return
            self._clear_pending(update)
            await self.cmd_address(update, context, address=address, origin="security")
            return
        if kind == "antidpi_ban":
            res = await asyncio.to_thread(security.ban_ip_antidpi, text, self.application)
            if not res.get("ok"):
                errors = {
                    "invalid_ip": "Некорректный IP-адрес",
                    "whitelisted": "IP находится в whitelist",
                    "firewall_error": "Не удалось применить firewall ban",
                }
                err_msg = errors.get(str(res.get("error")), str(res.get("error") or "Ошибка блокировки"))
                await self._prompt_retry(update, err_msg, "view:antidpi")
                return
            self._clear_pending(update)
            await self.cmd_screen(update, context, name="antidpi", banner=f"✅ Забанен: <code>{html.escape(text)}</code>")
            return
        if kind == "wl_add":
            plugin, back = str(pending.get("plugin", "antidpi")), str(pending.get("back", "antidpi_wl"))
            ok, msg = await asyncio.to_thread(security.add_whitelist, self.application, plugin, text)
            if ok:
                self._clear_pending(update)
                await self.cmd_screen(update, context, name=back, banner=f"✅ {html.escape(msg)}")
            else:
                await self._prompt_retry(update, msg, navigation.view_callback(back))
            return
        if kind == "fail2ban_ban":
            ok, msg = await asyncio.to_thread(security.manual_ban_fail2ban, self.application, text)
            if ok:
                self._clear_pending(update)
                await self.cmd_screen(update, context, name="fail2ban", banner=f"✅ {html.escape(msg)}")
            else:
                await self._prompt_retry(update, msg, "view:fail2ban")
            return
        if kind == "f2b_jail_opts":
            jail = str(pending.get("jail", ""))
            ok, msg = await asyncio.to_thread(security.set_fail2ban_jail_options, self.application, jail, text)
            if ok:
                self._clear_pending(update)
                await self._render(update, guards.fail2ban_jail_view, self.application, jail, banner=f"✅ {html.escape(msg)}")
            else:
                await self._prompt_retry(update, msg, navigation.guard_callback("f2", "j", jail))
            return
        if kind == "hp_port":
            ok, msg = await asyncio.to_thread(security.set_honeypot_port, self.application, text)
            if ok:
                self._clear_pending(update)
                await self.cmd_screen(update, context, name="honeypot", banner=f"✅ {html.escape(msg)}")
            else:
                await self._prompt_retry(update, msg, "view:honeypot")
            return
        if kind == "ipban_add":
            ok, msg = await asyncio.to_thread(security.add_ipban, self.application, text)
            if ok:
                self._clear_pending(update)
                await self.cmd_screen(update, context, name="ipban", banner=f"✅ {html.escape(msg)}")
            else:
                await self._prompt_retry(update, msg, "view:ipban")

    async def _prompt_retry(self, update: Update, error_text: str, cancel_data: str) -> None:
        markup = InlineKeyboardMarkup([[InlineKeyboardButton("✖️ Отмена", callback_data=cancel_data)]])
        await self._show(update, f"❌ {html.escape(error_text)}", markup)

    async def _prompt_input(
        self,
        update: Update,
        title: str,
        hint: str,
        cancel_data: str,
        kind: str,
        **payload: Any,
    ) -> None:
        self._set_pending(update, kind, **payload)
        markup = InlineKeyboardMarkup([[InlineKeyboardButton("✖️ Отмена", callback_data=cancel_data)]])
        await self._show(update, f"✏️ <b>{html.escape(title)}</b>\n\n<blockquote>{hint}</blockquote>", markup)

    async def handle_callback(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self._check_admin(update):
            return
        data = str(update.callback_query.data or "")
        screen, page = navigation.parse_view(data)
        address, origin = navigation.parse_address(data)
        u_key, u_page = navigation.parse_user(data)
        u_act, ua_key, ua_page = navigation.parse_user_action(data)
        us_kind, us_val, us_key, us_page = navigation.parse_user_set(data)
        g_mod, g_act, g_arg = navigation.parse_guard(data)

        if screen:
            self._clear_pending(update)
            await self.cmd_screen(update, context, name=screen, page=page)
        elif address:
            self._clear_pending(update)
            await self.cmd_address(update, context, address=address, origin=origin)
        elif u_key:
            self._clear_pending(update)
            await self.cmd_user(update, context, key=u_key, page=u_page)
        elif u_act and ua_key:
            await self._handle_user_action(update, context, u_act, ua_key, ua_page)
        elif us_kind and us_key:
            await self._handle_user_setting(update, context, us_kind, us_val, us_key, us_page)
        elif g_mod and g_act:
            await self._handle_guard_callback(update, context, g_mod, g_act, g_arg)
        elif data.startswith("quiet:"):
            await self._shift_quiet_hours(update, context, data)
        elif data.startswith("notify:"):
            await self._toggle_notification(update, data)
        elif data == "ask:singbox_restart":
            await self._confirm_toggle(update, "Перезапустить sing-box?", "singbox:restart", "view:system")
        elif data == "singbox:restart":
            await self._restart_singbox(update)
        elif data in {"ask:antidpi_toggle", "ask:honeypot_toggle", "ask:fail2ban_toggle", "ask:ipban_toggle"}:
            name = data.split(":")[1].split("_")[0]
            titles = {"antidpi": "AntiDPI", "honeypot": "Honeypot", "fail2ban": "Fail2ban", "ipban": "IPBan"}
            await self._confirm_toggle(update, f"Изменить состояние {titles[name]}?", f"{name}:toggle", f"view:{name}")
        elif data in {"antidpi:toggle", "honeypot:toggle", "fail2ban:toggle", "ipban:toggle"}:
            await self._toggle_security_component(update, data.split(":")[0])
        elif data.startswith("ask-unban:"):
            await self._confirm_unban(update, data)
        elif data.startswith("unban:"):
            await self._unban_everywhere(update, data)
        elif data.startswith("antidpi-ban:"):
            await self._ban_antidpi(update, data)
        else:
            await update.callback_query.answer("Неизвестное действие", show_alert=True)

    async def _handle_user_action(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        action: str,
        key: str,
        page: int,
    ) -> None:
        self._clear_pending(update)
        if action == "add":
            await self._prompt_input(update, "Пользователи › Добавить", "Формат: <code>имя [лимит_ГБ] [+Nд|YYYY-MM-DD]</code>", "view:users", "user_add")
            return
        if action == "find":
            await self._prompt_input(update, "Пользователи › Поиск", "Отправьте имя или часть UUID.", "view:users", "user_find")
            return
        if action == "rename":
            await self._prompt_input(update, "Переименовать", "Отправьте новое имя без пробелов.", navigation.user_callback(key, page), "user_rename", key=key, page=page)
            return
        if action == "limit":
            self._set_pending(update, "user_limit", key=key, page=page)
            await self._render(update, users.render_user_limit, self.application, key, page)
            return
        if action == "expiry":
            self._set_pending(update, "user_expiry", key=key, page=page)
            await self._render(update, users.render_user_expiry, self.application, key, page)
            return
        if action == "devs":
            self._set_pending(update, "user_devs", key=key, page=page)
            await self._render(update, users.render_user_devices, self.application, key, page)
            return
        if action == "protos":
            await self._render(update, users.render_user_protocols, self.application, key, page)
            return
        if action == "links":
            text = await asyncio.to_thread(dashboards.user_links_text, self.application, key)
            await self._show(update, text, users.user_links_keyboard(key, page=page))
            return
        if action == "rotkey":
            ok, msg = await asyncio.to_thread(users.rotate_user_jwe, self.application, key)
            text = await asyncio.to_thread(dashboards.user_links_text, self.application, key)
            await self._show(update, f"{'✅' if ok else '❌'} {html.escape(msg)}\n\n{text}", users.user_links_keyboard(key, page=page))
            return
        if action == "toggle":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security._toggle_user_blocked, self.application, key)
            await self.cmd_user(update, context, key=key, page=page, banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
            return
        if action == "ask_reset":
            _, user = await asyncio.to_thread(users.find_user_by_key, self.application, key)
            email = html.escape(str(getattr(user, "email", key)))
            await self._confirm_toggle(update, f"Сбросить трафик <code>{email}</code>?", navigation.user_action_callback("reset", key, page), navigation.user_callback(key, page), yes_label="Сбросить")
            return
        if action == "reset":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security._reset_user_traffic, self.application, key)
            await self.cmd_user(update, context, key=key, page=page, banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
            return
        if action == "ask_del":
            _, user = await asyncio.to_thread(users.find_user_by_key, self.application, key)
            email = html.escape(str(getattr(user, "email", key)))
            await self._confirm_toggle(update, f"Удалить пользователя <code>{email}</code>?", navigation.user_action_callback("del", key, page), navigation.user_callback(key, page), yes_label="Удалить")
            return
        if action == "del":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(users.delete_user, self.application, key)
            await self.cmd_screen(update, context, name="users", page=page, banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
            return
        await update.callback_query.answer("Неизвестное действие", show_alert=True)

    async def _handle_user_setting(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        kind: str,
        val: str,
        key: str,
        page: int,
    ) -> None:
        self._clear_pending(update)
        if kind == "p":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(users.toggle_user_protocol, self.application, key, val)
            await self._render(update, users.render_user_protocols, self.application, key, page, banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
            return
        if kind == "dr":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(users.remove_user_device, self.application, key, val)
            await self._render(update, users.render_user_devices, self.application, key, page, banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
            return
        if kind == "dx":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(users.reset_user_devices, self.application, key)
            await self._render(update, users.render_user_devices, self.application, key, page, banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
            return
        fn_map = {
            "l": users.set_user_limit,
            "e": users.set_user_expiry,
            "d": users.set_user_device_limit,
        }
        fn = fn_map.get(kind)
        if fn is None:
            await update.callback_query.answer("Неизвестная настройка", show_alert=True)
            return
        await self._ack_callback(update)
        arg = f"+{val}d" if kind == "e" and val != "0" else val
        ok, msg = await asyncio.to_thread(fn, self.application, key, arg)
        await self.cmd_user(update, context, key=key, page=page, banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")

    async def _handle_guard_callback(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        mod: str,
        act: str,
        arg: str,
    ) -> None:
        self._clear_pending(update)
        if mod == "sc" and act == "check":
            await self._prompt_input(update, "Проверить IP", "Отправьте IPv4 или IPv6 адрес.", "view:security", "guard_check")
            return
        if mod == "sc" and act == "wl":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.whitelist_ip_everywhere, self.application, arg)
            await self.cmd_address(update, context, address=arg, origin="security", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
            return
        if mod == "ad":
            if act == "sync":
                await self._ack_callback(update)
                ok, msg = await asyncio.to_thread(security.sync_antidpi, self.application)
                await self.cmd_screen(update, context, name="antidpi", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
                return
            if act == "ban":
                await self._prompt_input(update, "AntiDPI › Забанить IP", "Отправьте IPv4 или IPv6.", "view:antidpi", "antidpi_ban")
                return
            if act == "wa":
                await self._prompt_input(update, "AntiDPI › Whitelist", "Отправьте IP или CIDR.", "view:antidpi_wl", "wl_add", plugin="antidpi", back="antidpi_wl")
                return
            if act == "wr":
                await self._ack_callback(update)
                ok, msg = await asyncio.to_thread(security.remove_whitelist_by_token, self.application, "antidpi", arg)
                await self.cmd_screen(update, context, name="antidpi_wl", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
                return
        if mod == "f2":
            await self._handle_fail2ban_guard(update, context, act, arg)
            return
        if mod == "hp":
            if act == "port":
                await self._prompt_input(update, "Honeypot › Порт", "Отправьте порт (1–65535).", "view:honeypot", "hp_port")
                return
            if act == "wa":
                await self._prompt_input(update, "Honeypot › Whitelist", "Отправьте IP или CIDR.", "view:honeypot_wl", "wl_add", plugin="honeypot", back="honeypot_wl")
                return
            if act == "wr":
                await self._ack_callback(update)
                ok, msg = await asyncio.to_thread(security.remove_whitelist_by_token, self.application, "honeypot", arg)
                await self.cmd_screen(update, context, name="honeypot_wl", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
                return
        if mod == "ib":
            await self._handle_ipban_guard(update, context, act, arg)
            return
        await update.callback_query.answer("Неизвестное действие", show_alert=True)

    async def _handle_fail2ban_guard(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        act: str,
        arg: str,
    ) -> None:
        if act == "app":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.apply_fail2ban, self.application)
            await self.cmd_screen(update, context, name="fail2ban", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
        elif act == "ban":
            await self._prompt_input(update, "Fail2ban › Забанить IP", "Формат: <code>IP [jail]</code>", "view:fail2ban", "fail2ban_ban")
        elif act == "wa":
            await self._prompt_input(update, "Fail2ban › Whitelist", "Отправьте IP или CIDR.", "view:fail2ban_wl", "wl_add", plugin="fail2ban", back="fail2ban_wl")
        elif act == "wr":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.remove_whitelist_by_token, self.application, "fail2ban", arg)
            await self.cmd_screen(update, context, name="fail2ban_wl", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
        elif act == "j":
            await self._render(update, guards.fail2ban_jail_view, self.application, arg)
        elif act == "jt":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.toggle_fail2ban_jail, self.application, arg)
            await self._render(update, guards.fail2ban_jail_view, self.application, arg, banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
        elif act == "jo":
            await self._prompt_input(
                update,
                f"Fail2ban › {arg}",
                "Отправьте: <code>maxretry findtime bantime</code> (в секундах, например <code>5 600 3600</code>).",
                navigation.guard_callback("f2", "j", arg),
                "f2b_jail_opts",
                jail=arg,
            )
        elif act == "ask_rst":
            await self._confirm_toggle(update, "Сбросить настройки всех джейлов Fail2ban?", navigation.guard_callback("f2", "rst"), "view:fail2ban_jails", yes_label="Сбросить")
        elif act == "rst":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.reset_fail2ban_jails, self.application)
            await self.cmd_screen(update, context, name="fail2ban_jails", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
        elif act == "ask_clr":
            await self._confirm_toggle(update, "Очистить лог Fail2ban?", navigation.guard_callback("f2", "clr"), "view:fail2ban", yes_label="Очистить")
        elif act == "clr":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.clear_fail2ban_logs, self.application)
            await self.cmd_screen(update, context, name="fail2ban", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")

    async def _handle_ipban_guard(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        act: str,
        arg: str,
    ) -> None:
        if act == "add":
            await self._prompt_input(update, "IPBan › Добавить бан", "Формат: <code>IP|CIDR|диапазон|AS12345 [комментарий]</code>", "view:ipban", "ipban_add")
        elif act == "rm":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.remove_ipban_by_token, self.application, arg)
            await self.cmd_screen(update, context, name="ipban_bans", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
        elif act == "rst":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.restore_ipban, self.application)
            await self.cmd_screen(update, context, name="ipban", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")
        elif act == "ask_clr":
            await self._confirm_toggle(update, "Удалить все записи IPBan?", navigation.guard_callback("ib", "clr"), "view:ipban", yes_label="Сбросить")
        elif act == "clr":
            await self._ack_callback(update)
            ok, msg = await asyncio.to_thread(security.reset_ipban, self.application)
            await self.cmd_screen(update, context, name="ipban", banner=f"{'✅' if ok else '❌'} {html.escape(msg)}")

    async def _shift_quiet_hours(self, update: Update, context: ContextTypes.DEFAULT_TYPE, data: str) -> None:
        parts = data.split(":")
        try:
            await asyncio.to_thread(security.shift_quiet_hour, parts[1], int(parts[2]))
        except (IndexError, ValueError):
            await update.callback_query.answer("Некорректная настройка", show_alert=True)
            return
        await self.cmd_screen(update, context, name="quiet")

    async def _toggle_notification(self, update: Update, data: str) -> None:
        field = data.split(":", 1)[1]
        msg_text = str(getattr(getattr(update.callback_query, "message", None), "text", "") or "")
        from_quiet = "Тихие часы" in msg_text and field in {"quiet_hours_enabled", "notify_only_blocks"}
        try:
            await asyncio.to_thread(security._toggle_notification, field)
            if from_quiet:
                message = await asyncio.to_thread(security.quiet_hours_text)
                keyboard = await asyncio.to_thread(security.quiet_hours_keyboard, "quiet")
            else:
                message = await asyncio.to_thread(security._notification_settings_text)
                keyboard = await asyncio.to_thread(security._notification_keyboard)
            await self._show(update, message, keyboard)
        except ValueError:
            await update.callback_query.answer("Неизвестная настройка", show_alert=True)

    async def _restart_singbox(self, update: Update) -> None:
        await self._ack_callback(update)
        try:
            ok, action = await asyncio.to_thread(security._restart_singbox, self.application)
            banner = f"{'✅' if ok else '❌'} sing-box {action}"
            status_text = await asyncio.to_thread(dashboards.get_system_info_text, self.application)
            message = f"{banner}\n\n{status_text}"
        except Exception as exc:
            message = f"❌ Ошибка: {html.escape(str(exc))}"
        markup = await asyncio.to_thread(security._system_keyboard, self.application)
        await self._show(update, message, markup)

    async def _confirm_toggle(
        self,
        update: Update,
        prompt_text: str,
        callback_data: str,
        cancel_data: str,
        *,
        yes_label: str = "Подтвердить",
    ) -> None:
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(f"✅ {yes_label}", callback_data=callback_data),
                    InlineKeyboardButton("✖️ Отмена", callback_data=cancel_data),
                ],
            ],
        )
        await self._show(update, f"⚠️ <b>Подтверждение</b>\n\n<blockquote>{prompt_text}</blockquote>", keyboard)

    async def _confirm_unban(self, update: Update, data: str) -> None:
        address = data.split(":", 1)[1]
        await self._confirm_toggle(
            update,
            f"Разбанить <code>{html.escape(address)}</code> во всех системах?",
            f"unban:{address}",
            navigation.address_callback(address, "antidpi"),
            yes_label="Разбанить",
        )

    async def _toggle_security_component(self, update: Update, name: str) -> None:
        await self._ack_callback(update)
        toggle = {
            "antidpi": security._toggle_antidpi,
            "honeypot": security._toggle_honeypot,
            "fail2ban": security._toggle_fail2ban,
            "ipban": security._toggle_ipban,
        }[name]
        dashboard = {
            "antidpi": dashboards.get_antidpi_dashboard_text,
            "honeypot": dashboards.get_honeypot_status_text,
            "fail2ban": dashboards.get_fail2ban_dashboard_text,
            "ipban": dashboards.get_ipban_dashboard_text,
        }[name]
        keyboard = {
            "antidpi": security._antidpi_keyboard,
            "honeypot": security._honeypot_keyboard,
            "fail2ban": security._fail2ban_keyboard,
            "ipban": guards.ipban_keyboard,
        }[name]
        label = {"antidpi": "AntiDPI", "honeypot": "Honeypot", "fail2ban": "Fail2ban", "ipban": "IPBan"}[name]
        try:
            ok, action = await asyncio.to_thread(toggle, self.application)
            prefix = "✅" if ok else "❌"
            status_text = await asyncio.to_thread(dashboard, self.application)
            message = f"{prefix} {label} {action}\n\n{status_text}"
        except Exception as exc:
            message = f"❌ Ошибка {label}: {html.escape(str(exc))}"
        markup = await asyncio.to_thread(keyboard, self.application)
        await self._show(update, message, markup)

    async def _unban_everywhere(self, update: Update, data: str) -> None:
        await self._ack_callback(update)
        address = data.split(":", 1)[1]
        message = await asyncio.to_thread(security.unban_ip_everywhere, address, self.application)
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("🔎 Карточка", callback_data=navigation.address_callback(address, "security")),
                    InlineKeyboardButton("🏠 Меню", callback_data=navigation.view_callback(navigation.HOME.name)),
                ],
            ],
        )
        await self._show(update, message, keyboard)

    async def _ban_antidpi(self, update: Update, data: str) -> None:
        address = data.split(":", 1)[1]
        try:
            result = await asyncio.to_thread(security.ban_ip_antidpi, address, self.application)
        except Exception:
            await update.callback_query.answer("Не удалось заблокировать IP", show_alert=True)
            return
        if not result.get("ok"):
            errors = {
                "invalid_ip": "Некорректный IP-адрес",
                "whitelisted": "IP находится в whitelist",
                "firewall_error": "Не удалось применить firewall ban",
            }
            await update.callback_query.answer(errors.get(str(result.get("error")), "Не удалось заблокировать IP"), show_alert=True)
            return

        message = update.callback_query.message
        plain_text = str(getattr(message, "text", "") or "")
        original = getattr(message, "text_html", None)
        if not isinstance(original, str) or not original:
            original = html.escape(plain_text or "AntiDPI · ALERT")

        is_alert_message = "AntiDPI · ALERT" in original
        if not is_alert_message:
            text, markup = await asyncio.to_thread(render_address_card, self.application, address)
            try:
                await update.callback_query.edit_message_text(text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)
            except Exception:
                await update.callback_query.answer("IP заблокирован, но сообщение не удалось обновить", show_alert=True)
                return
            await update.callback_query.answer("IP уже заблокирован" if result.get("already_active") else "IP заблокирован")
            return

        duration = max(0, int(result.get("remaining", result.get("duration", 0)) or 0))
        ttl = "бессрочно" if result.get("permanent") is True else dashboards._format_period(duration)
        status = "already_banned" if result.get("already_active") else "manual_ban"
        updated = (
            f"{original}\n"
            f"<b>Action:</b> <code>{status}</code>\n"
            f"<b>TTL:</b> <code>{ttl}</code>\n"
            f"<b>Offense:</b> <code>{int(result.get('offense_count', 1) or 1)}</code>"
        )
        try:
            await update.callback_query.edit_message_text(updated, parse_mode="HTML", reply_markup=None, disable_web_page_preview=True)
        except Exception:
            await update.callback_query.answer("IP заблокирован, но сообщение не удалось обновить", show_alert=True)
            return
        await update.callback_query.answer("IP уже заблокирован" if result.get("already_active") else "IP заблокирован")


def run_admin_bot(
    token: str,
    admin_chat_id: str,
    *,
    application: ApplicationService,
) -> None:
    """Start the Telegram adapter with explicitly composed dependencies."""
    AdminBot(token, admin_chat_id, application).run()


__all__ = [
    "AdminBot",
    "Rendered",
    "SCREEN_RENDERERS",
    "is_known",
    "render_address_card",
    "render_user_card",
    "run_admin_bot",
    "run_admin_bot_transport",
    "screen_names",
]
