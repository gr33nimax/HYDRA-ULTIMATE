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
from hydra.services.telegram import dashboards, navigation, security
from hydra.services.telegram.sdk import (
    Application,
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
    "Команды: /system, /antidpi, /honeypot, /fail2ban, /notifications, "
    "/unban &lt;ip&gt;.\n"
    "Пришлите IPv4 или IPv6 адрес сообщением — открою карточку с тем, "
    "что о нём известно."
)


def _home(app: ApplicationService, name: str, page: int) -> Rendered:
    del app, name, page
    return (
        "<b>🛡 HYDRA</b>\n\nВыберите раздел или отправьте IP-адрес.",
        security._main_keyboard(),
    )


def _system(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (
        dashboards.get_system_info_text(app),
        security._back_keyboard(refresh="system"),
    )


def _antidpi(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (
        dashboards.get_antidpi_dashboard_text(app),
        security._antidpi_keyboard(app),
    )


def _antidpi_details(app: ApplicationService, name: str, page: int) -> Rendered:
    del page
    return (
        dashboards.get_antidpi_status_text(app),
        security._back_keyboard(refresh=name),
    )


def _paged(
    view: dashboards.PagedView,
    *,
    name: str,
    app: ApplicationService,
) -> Rendered:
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
    return _paged(
        dashboards.antidpi_bans_view(app, page),
        name=name,
        app=app,
    )


def _honeypot(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (
        dashboards.get_honeypot_status_text(app),
        security._honeypot_keyboard(app),
    )


def _honeypot_bans(app: ApplicationService, name: str, page: int) -> Rendered:
    return _paged(
        dashboards.honeypot_bans_view(app, page),
        name=name,
        app=app,
    )


def _fail2ban(app: ApplicationService, name: str, page: int) -> Rendered:
    del name, page
    return (
        dashboards.get_fail2ban_dashboard_text(app),
        security._fail2ban_keyboard(app),
    )


def _notifications(app: ApplicationService, name: str, page: int) -> Rendered:
    del app, name, page
    return (
        security._notification_settings_text(),
        security._notification_keyboard(),
    )


def _quiet(app: ApplicationService, name: str, page: int) -> Rendered:
    del app, page
    return (
        security.quiet_hours_text(),
        security.quiet_hours_keyboard(name),
    )


SCREEN_RENDERERS: dict[str, Renderer] = {
    "home": _home,
    "system": _system,
    "antidpi": _antidpi,
    "antidpi_details": _antidpi_details,
    "antidpi_bans": _antidpi_bans,
    "honeypot": _honeypot,
    "honeypot_bans": _honeypot_bans,
    "fail2ban": _fail2ban,
    "notifications": _notifications,
    "quiet": _quiet,
}


def render_address_card(
    app: ApplicationService,
    address: str,
    origin: str = "antidpi",
) -> Rendered:
    """Render one address card with its actions."""
    text = dashboards.address_card_text(
        app,
        address,
        lookup_intel=dashboards._lookup_security_intel,
    )
    return (
        text,
        security.address_keyboard(address, origin=origin),
    )


def screen_names() -> tuple[str, ...]:
    """Return every renderable screen, for routing and tests."""
    return tuple(sorted(SCREEN_RENDERERS))


def is_known(name: object) -> bool:
    return str(name or "") in SCREEN_RENDERERS


def _parse_address(text: str) -> str:
    """Return the canonical address if the whole message is one IP."""
    candidate = text.split()[-1].strip("[]") if text.split() else ""
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        return ""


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
        bot.telegram_app = application_type.builder().token(bot.token).build()
        bot.telegram_app.add_handler(
            command_handler(
                ["start", "help", "menu"],
                bot.cmd_start,
            ),
        )
        bot.telegram_app.add_handler(
            command_handler(["system", "status"], bot.cmd_system),
        )
        bot.telegram_app.add_handler(
            command_handler("antidpi", bot.cmd_antidpi),
        )
        bot.telegram_app.add_handler(
            command_handler("honeypot", bot.cmd_honeypot),
        )
        bot.telegram_app.add_handler(
            command_handler("fail2ban", bot.cmd_fail2ban),
        )
        bot.telegram_app.add_handler(
            command_handler(
                ["notifications", "notify"],
                bot.cmd_notifications,
            ),
        )
        bot.telegram_app.add_handler(
            command_handler("unban", bot.cmd_unban),
        )
        bot.telegram_app.add_handler(
            callback_handler(bot.handle_callback),
        )
        bot.telegram_app.add_handler(
            message_handler(
                filters_object.COMMAND | filters_object.TEXT,
                bot.handle_message,
            ),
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

    def run(self) -> None:
        run_admin_bot_transport(
            self,
            application_type=Application,
            callback_handler=CallbackQueryHandler,
            command_handler=CommandHandler,
            message_handler=MessageHandler,
            filters_object=filters,
        )

    async def _check_admin(self, update: Update) -> bool:
        user = getattr(update, "effective_user", None)
        if user and str(user.id).strip() == self.admin_chat_id:
            return True

        chat = getattr(update, "effective_chat", None)
        if user and chat and str(chat.id).strip() == self.admin_chat_id:
            try:
                member = await update.get_bot().get_chat_member(
                    chat_id=chat.id,
                    user_id=user.id,
                )
                status = getattr(member, "status", "")
                status = str(getattr(status, "value", status)).lower()
                if status in {"administrator", "creator", "owner"}:
                    return True
            except Exception:
                pass
        if update.callback_query:
            await update.callback_query.answer(
                "Доступ запрещён",
                show_alert=True,
            )
        elif update.effective_message:
            await update.effective_message.reply_text("Доступ запрещён.")
        return False

    async def _show(self, update: Update, text: str, keyboard=None) -> None:
        if update.callback_query:
            await update.callback_query.answer()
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

    async def _render(self, update: Update, render, *arguments) -> None:
        """Render one screen, reporting failures instead of swallowing them."""
        try:
            text, keyboard = await asyncio.to_thread(render, *arguments)
        except Exception as exc:
            await self._report_failure(update, exc)
            return
        await self._show(update, text, keyboard)

    async def _report_failure(self, update: Update, exc: Exception) -> None:
        detail = html.escape(str(exc) or exc.__class__.__name__)[:300]
        message = (
            "<b>⚠️ Не удалось построить экран</b>\n\n"
            f"<code>{detail}</code>\n\n"
            "Панель продолжает работать — попробуйте обновить."
        )
        keyboard = security._back_keyboard()
        if update.callback_query:
            try:
                await update.callback_query.answer(
                    "Ошибка при обновлении экрана",
                    show_alert=True,
                )
            except Exception:
                pass
        await self._show(update, message, keyboard)

    async def cmd_screen(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        *,
        name: str,
        page: int = 1,
    ) -> None:
        """Render any registered screen by name."""
        del context
        if not await self._check_admin(update):
            return
        render = SCREEN_RENDERERS.get(name)
        if render is None:
            await self._show(
                update,
                "<b>Неизвестный экран</b>\n\nВернитесь в меню.",
                security._back_keyboard(),
            )
            return
        await self._render(update, render, self.application, name, page)

    async def cmd_address(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        *,
        address: str,
        origin: str = "antidpi",
    ) -> None:
        """Render the card of one address."""
        del context
        if not await self._check_admin(update):
            return
        await self._render(
            update,
            render_address_card,
            self.application,
            address,
            origin,
        )

    async def cmd_start(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        await self.cmd_screen(update, context, name="home")

    async def cmd_system(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        await self.cmd_screen(update, context, name="system")

    async def cmd_antidpi(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        await self.cmd_screen(update, context, name="antidpi")

    async def cmd_honeypot(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        await self.cmd_screen(update, context, name="honeypot")

    async def cmd_fail2ban(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        await self.cmd_screen(update, context, name="fail2ban")

    async def cmd_notifications(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        await self.cmd_screen(update, context, name="notifications")

    async def cmd_unban(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        if not await self._check_admin(update):
            return
        if not context.args:
            await self._show(
                update,
                "Использование: <code>/unban &lt;ip&gt;</code>",
                security._back_keyboard(),
            )
            return
        message = await asyncio.to_thread(
            security.unban_ip_everywhere,
            context.args[0].strip(),
            self.application,
        )
        await self._show(
            update,
            message,
            security._back_keyboard(refresh="antidpi"),
        )

    async def handle_message(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        if not await self._check_admin(update):
            return
        text = str(
            getattr(update.effective_message, "text", "") or "",
        ).strip()
        address = _parse_address(text)
        if address:
            await self.cmd_address(update, context, address=address)
            return
        if text.startswith("/"):
            command = html.escape(text.split()[0][:32])
            await self._show(
                update,
                f"<b>Неизвестная команда</b> <code>{command}</code>\n\n"
                + _COMMAND_HINT,
                security._main_keyboard(),
            )
            return
        await self._show(
            update,
            "<b>🛡️ HYDRA Control Center</b>\n\n" + _COMMAND_HINT,
            security._main_keyboard(),
        )

    async def handle_callback(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
    ) -> None:
        if not await self._check_admin(update):
            return
        data = str(update.callback_query.data or "")
        screen, page = navigation.parse_view(data)
        address, origin = navigation.parse_address(data)
        if screen:
            await self.cmd_screen(update, context, name=screen, page=page)
        elif address:
            await self.cmd_address(
                update,
                context,
                address=address,
                origin=origin,
            )
        elif data.startswith("quiet:"):
            await self._shift_quiet_hours(update, context, data)
        elif data.startswith("notify:"):
            await self._toggle_notification(update, data)
        elif data == "ask:antidpi_toggle":
            await self._confirm_toggle(
                update,
                "AntiDPI",
                "antidpi:toggle",
                "view:antidpi",
            )
        elif data == "ask:honeypot_toggle":
            await self._confirm_toggle(
                update,
                "Honeypot",
                "honeypot:toggle",
                "view:honeypot",
            )
        elif data == "ask:fail2ban_toggle":
            await self._confirm_toggle(
                update,
                "Fail2ban",
                "fail2ban:toggle",
                "view:fail2ban",
            )
        elif data.startswith("ask-unban:"):
            await self._confirm_unban(update, data, honeypot_only=False)
        elif data.startswith("ask-hp-unban:"):
            await self._confirm_unban(update, data, honeypot_only=True)
        elif data == "antidpi:toggle":
            await self._toggle_security_component(update, "antidpi")
        elif data == "honeypot:toggle":
            await self._toggle_security_component(update, "honeypot")
        elif data == "fail2ban:toggle":
            await self._toggle_security_component(update, "fail2ban")
        elif data.startswith("hp-unban:"):
            await self._unban_honeypot(update, data)
        elif data.startswith("unban:"):
            await self._unban_everywhere(update, data)
        elif data.startswith("antidpi-ban:"):
            await self._ban_antidpi(update, data)
        else:
            await update.callback_query.answer(
                "Неизвестное действие",
                show_alert=True,
            )

    async def _shift_quiet_hours(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        data: str,
    ) -> None:
        parts = data.split(":")
        try:
            await asyncio.to_thread(
                security.shift_quiet_hour,
                parts[1],
                int(parts[2]),
            )
        except (IndexError, ValueError):
            await update.callback_query.answer(
                "Некорректная настройка",
                show_alert=True,
            )
            return
        await self.cmd_screen(update, context, name="quiet")

    async def _toggle_notification(self, update: Update, data: str) -> None:
        field = data.split(":", 1)[1]
        try:
            await asyncio.to_thread(
                security._toggle_notification,
                field,
            )
            message = await asyncio.to_thread(
                security._notification_settings_text,
            )
            await self._show(
                update,
                message,
                security._notification_keyboard(),
            )
        except ValueError:
            await update.callback_query.answer(
                "Неизвестная настройка",
                show_alert=True,
            )

    async def _confirm_toggle(
        self,
        update: Update,
        name: str,
        callback_data: str,
        cancel_data: str,
    ) -> None:
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(
                        "✅ Подтвердить",
                        callback_data=callback_data,
                    ),
                    InlineKeyboardButton(
                        "Отмена",
                        callback_data=cancel_data,
                    ),
                ],
            ],
        )
        await self._show(
            update,
            f"Изменить состояние {name}?",
            keyboard,
        )

    async def _confirm_unban(
        self,
        update: Update,
        data: str,
        *,
        honeypot_only: bool,
    ) -> None:
        address = data.split(":", 1)[1]
        callback_data = (
            f"hp-unban:{address}"
            if honeypot_only
            else f"unban:{address}"
        )
        cancel_data = "view:honeypot" if honeypot_only else "view:antidpi"
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(
                        "✅ Разбанить",
                        callback_data=callback_data,
                    ),
                    InlineKeyboardButton(
                        "Отмена",
                        callback_data=cancel_data,
                    ),
                ],
            ],
        )
        scope = "Honeypot-блокировку" if honeypot_only else "блокировку"
        suffix = "" if honeypot_only else " во всех системах"
        await self._show(
            update,
            f"Снять {scope} с <code>{html.escape(address)}</code>"
            f"{suffix}?",
            keyboard,
        )

    async def _toggle_security_component(
        self,
        update: Update,
        name: str,
    ) -> None:
        toggle = {
            "antidpi": security._toggle_antidpi,
            "honeypot": security._toggle_honeypot,
            "fail2ban": security._toggle_fail2ban,
        }[name]
        dashboard = {
            "antidpi": dashboards.get_antidpi_dashboard_text,
            "honeypot": dashboards.get_honeypot_status_text,
            "fail2ban": dashboards.get_fail2ban_dashboard_text,
        }[name]
        keyboard = {
            "antidpi": security._antidpi_keyboard,
            "honeypot": security._honeypot_keyboard,
            "fail2ban": security._fail2ban_keyboard,
        }[name]
        label = {
            "antidpi": "AntiDPI",
            "honeypot": "Honeypot",
            "fail2ban": "Fail2ban",
        }[name]
        try:
            ok, action = await asyncio.to_thread(toggle, self.application)
            prefix = "✅" if ok else "❌"
            status_text = await asyncio.to_thread(
                dashboard,
                self.application,
            )
            message = f"{prefix} {label} {action}.\n\n{status_text}"
        except Exception as exc:
            message = (
                f"❌ Ошибка управления {label}: "
                f"{html.escape(str(exc))}"
            )
        markup = await asyncio.to_thread(keyboard, self.application)
        await self._show(update, message, markup)

    async def _unban_honeypot(self, update: Update, data: str) -> None:
        address = data.split(":", 1)[1]
        ok = await asyncio.to_thread(
            self.application.plugin_action,
            "honeypot",
            "unban",
            raw=address,
        )
        message = (
            f"{'✅' if ok else 'ℹ️'} Honeypot: "
            f"<code>{html.escape(address)}</code> "
            + ("разблокирован" if ok else "не найден")
        )
        keyboard = await asyncio.to_thread(
            security._honeypot_keyboard,
            self.application,
        )
        await self._show(update, message, keyboard)

    async def _unban_everywhere(self, update: Update, data: str) -> None:
        message = await asyncio.to_thread(
            security.unban_ip_everywhere,
            data.split(":", 1)[1],
            self.application,
        )
        keyboard = await asyncio.to_thread(
            security._antidpi_keyboard,
            self.application,
        )
        await self._show(update, message, keyboard)

    async def _ban_antidpi(self, update: Update, data: str) -> None:
        address = data.split(":", 1)[1]
        result = await asyncio.to_thread(
            security.ban_ip_antidpi,
            address,
            self.application,
        )
        if not result.get("ok"):
            errors = {
                "invalid_ip": "Некорректный IP-адрес",
                "whitelisted": "IP находится в whitelist",
                "firewall_error": "Не удалось применить firewall ban",
            }
            await update.callback_query.answer(
                errors.get(
                    str(result.get("error")),
                    "Не удалось заблокировать IP",
                ),
                show_alert=True,
            )
            return
        duration = max(
            0,
            int(
                result.get(
                    "remaining",
                    result.get("duration", 0),
                )
                or 0,
            ),
        )
        ttl = (
            "бессрочно"
            if result.get("permanent") is True
            else dashboards._format_period(duration)
        )
        status = (
            "already_banned"
            if result.get("already_active")
            else "manual_ban"
        )
        message = update.callback_query.message
        original = getattr(message, "text_html", None)
        if not isinstance(original, str) or not original:
            original = html.escape(
                str(
                    getattr(
                        message,
                        "text",
                        "AntiDPI · ALERT",
                    )
                    or "AntiDPI · ALERT",
                ),
            )
        updated = (
            f"{original}\n"
            f"<b>Action:</b> <code>{status}</code>\n"
            f"<b>TTL:</b> <code>{ttl}</code>\n"
            f"<b>Offense:</b> "
            f"<code>{int(result.get('offense_count', 1) or 1)}</code>"
        )
        try:
            await update.callback_query.edit_message_text(
                updated,
                parse_mode="HTML",
                reply_markup=None,
                disable_web_page_preview=True,
            )
        except Exception:
            await update.callback_query.answer(
                "IP заблокирован, но сообщение не удалось обновить",
                show_alert=True,
            )
            return
        await update.callback_query.answer(
            "IP уже заблокирован"
            if result.get("already_active")
            else "IP заблокирован",
        )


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
    "run_admin_bot",
    "run_admin_bot_transport",
    "screen_names",
]
