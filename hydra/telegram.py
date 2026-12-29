"""Compact zero-dependency async Telegram admin bot running inside hydrad."""

from __future__ import annotations

import asyncio
import html
import json
import time
import urllib.request
from collections.abc import Callable
from typing import Any

from hydra.db import Database, generate_jwe_key
from hydra.hydractl import HydraCtlClient
from hydra.models import Node, SecurityBan, User
from hydra.runtime import JobRunner
from hydra.security import SecurityManager
from hydra.stats import overview_summary
from hydra.subscriptions import build_subscription_url

TransportFn = Callable[[str, dict[str, Any]], dict[str, Any]]


def _fmt_bytes(num: int) -> str:
    if num <= 0:
        return "0 Б"
    val = float(num)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if val < 1024.0 or unit == "ТБ":
            return f"{val:.0f} {unit}" if unit == "Б" or val >= 100 else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} ТБ"


def _fmt_ts(ts: int | None) -> str:
    if not ts:
        return "бессрочно"
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(ts)))


class TelegramAPIClient:
    """Minimal async wrapper around the Telegram Bot HTTP API."""

    def __init__(self, token: str, *, transport_fn: TransportFn | None = None, timeout: float = 35.0) -> None:
        self.token = token
        self._transport = transport_fn
        self.timeout = timeout

    def _http_call(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"https://api.telegram.org/bot{self.token}/{method}"
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8")
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"ok": False}

    async def call(self, method: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        data = payload or {}
        if self._transport is not None:
            return self._transport(method, data)
        return await asyncio.to_thread(self._http_call, method, data)

    async def get_updates(self, *, offset: int = 0, timeout: int = 25) -> list[dict[str, Any]]:
        res = await self.call("getUpdates", {"offset": offset, "timeout": timeout, "allowed_updates": ["message", "callback_query"]})
        if not res.get("ok"):
            return []
        result = res.get("result")
        return list(result) if isinstance(result, list) else []

    async def send_message(
        self,
        chat_id: str | int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chat_id": str(chat_id),
            "text": text,
            "parse_mode": parse_mode,
            "disable_web_page_preview": True,
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return await self.call("sendMessage", payload)

    async def edit_message_text(
        self,
        chat_id: str | int,
        message_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chat_id": str(chat_id),
            "message_id": int(message_id),
            "text": text,
            "parse_mode": parse_mode,
            "disable_web_page_preview": True,
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return await self.call("editMessageText", payload)

    async def answer_callback_query(self, callback_id: str, text: str = "") -> dict[str, Any]:
        payload: dict[str, Any] = {"callback_query_id": callback_id}
        if text:
            payload["text"] = text
        return await self.call("answerCallbackQuery", payload)

    async def set_my_commands(self) -> dict[str, Any]:
        commands = [
            {"command": "status", "description": "Сводка состояния"},
            {"command": "users", "description": "Список пользователей"},
            {"command": "user", "description": "Карточка пользователя"},
            {"command": "adduser", "description": "Создать пользователя"},
            {"command": "block", "description": "Заблокировать пользователя"},
            {"command": "unblock", "description": "Разблокировать пользователя"},
            {"command": "bans", "description": "Активные блокировки"},
            {"command": "unban", "description": "Снять бан IP/CIDR"},
            {"command": "apply", "description": "Применить конфигурацию"},
        ]
        return await self.call("setMyCommands", {"commands": commands})


def _main_menu_markup() -> dict[str, Any]:
    return {
        "inline_keyboard": [
            [
                {"text": "Сводка", "callback_data": "menu:status"},
                {"text": "Пользователи", "callback_data": "menu:users"},
            ],
            [
                {"text": "Баны", "callback_data": "menu:bans"},
                {"text": "Применить", "callback_data": "menu:apply"},
            ],
        ],
    }


class TelegramBotService:
    """Embedded Telegram admin bot reusing hydrad DB and services directly."""

    def __init__(
        self,
        db: Database,
        security: SecurityManager,
        *,
        hydractl: HydraCtlClient | None = None,
        job_runner: JobRunner | None = None,
        hot_sync_fn: Callable[[], None] | None = None,
        ensure_user_creds_fn: Callable[[Database, User], None] | None = None,
        transport_fn: TransportFn | None = None,
    ) -> None:
        self.db = db
        self.security = security
        self.hydractl = hydractl
        self.job_runner = job_runner
        self._hot_sync = hot_sync_fn
        self._ensure_user_creds = ensure_user_creds_fn
        self._transport_fn = transport_fn
        self._offset = 0
        self._commands_set_for = ""
        self._client_token = ""
        self._client: TelegramAPIClient | None = None
        self._sent_notifications: set[str] = set()

    def _config(self) -> dict[str, Any]:
        cfg = self.db.get_setting("telegram", {})
        return cfg if isinstance(cfg, dict) else {}

    def _is_enabled(self) -> tuple[bool, TelegramAPIClient | None, set[str], dict[str, Any]]:
        cfg = self._config()
        enabled = bool(cfg.get("enabled"))
        token = str(cfg.get("bot_token") or "").strip()
        admins = {str(x).strip() for x in (cfg.get("admin_chat_ids") or []) if str(x).strip()}
        if not enabled or not token or not admins:
            return False, None, set(), cfg
        if self._client is None or self._client_token != token:
            self._client = TelegramAPIClient(token, transport_fn=self._transport_fn)
            self._client_token = token
        return True, self._client, admins, cfg

    def _notify_flag(self, cfg: dict[str, Any], key: str) -> bool:
        notifs = cfg.get("notifications")
        if isinstance(notifs, dict) and key in notifs:
            return bool(notifs[key])
        return True

    def _kick_user(self, name: str) -> None:
        if self.hydractl is not None:
            try:
                self.hydractl.kick_sessions(user=name)
            except Exception:
                pass

    def _sync_all(self) -> None:
        if self._hot_sync is not None:
            try:
                self._hot_sync()
            except Exception:
                pass

    def _render_status(self) -> str:
        s = overview_summary(self.db, hydractl=self.hydractl, node_id="all")
        t24 = s["traffic_24h"]
        total_24 = int(t24.get("rx_bytes") or 0) + int(t24.get("tx_bytes") or 0)
        return (
            "<b>HYDRA · Сводка</b>\n"
            f"Ядро: <code>{html.escape(str(s['core_status']))}</code> ({s['active_sessions']} сессий)\n"
            f"Пользователи: <b>{s['users_active']}</b> / {s['users_total']}\n"
            f"Инбаунды: <b>{s['inbounds_enabled']}</b> / {s['inbounds_total']}\n"
            f"Серверы: <b>{s['nodes_online']}</b> / {s['nodes_total']}\n"
            f"Трафик 24ч: <code>{_fmt_bytes(total_24)}</code>\n"
            f"Активные баны: <b>{s['bans_active']}</b>\n"
            f"Ожидают применения: <b>{s['pending_changes']}</b>"
        )

    def _render_users(self, query: str = "") -> tuple[str, dict[str, Any]]:
        users = self.db.list_users(query=query)[:12]
        if not users:
            return "Пользователи не найдены.", _main_menu_markup()
        lines = ["<b>Пользователи</b>"]
        kb: list[list[dict[str, str]]] = []
        for u in users:
            quota = _fmt_bytes(u.quota_bytes) if u.quota_bytes > 0 else "∞"
            lines.append(
                f"• <b>{html.escape(u.name)}</b> — <code>{html.escape(u.status)}</code> "
                f"({_fmt_bytes(u.used_bytes)} / {quota})",
            )
            kb.append([{"text": f"{u.name} ({u.status})", "callback_data": f"user:view:{u.id}"}])
        kb.append([{"text": "← Меню", "callback_data": "menu:status"}])
        return "\n".join(lines), {"inline_keyboard": kb}

    def _render_user_card(self, user: User) -> tuple[str, dict[str, Any]]:
        sub_domain = str(self.db.get_setting("subscriptions", {}).get("domain") or "")
        sub_url = build_subscription_url(user, sub_domain)
        quota = _fmt_bytes(user.quota_bytes) if user.quota_bytes > 0 else "∞"
        devices = self.db.count_devices(user.id)
        hwid_lim = str(user.hwid_limit) if user.hwid_limit > 0 else "∞"
        text = (
            f"<b>Пользователь: {html.escape(user.name)}</b>\n"
            f"Статус: <code>{html.escape(user.status)}</code>\n"
            f"Трафик: <code>{_fmt_bytes(user.used_bytes)} / {quota}</code>\n"
            f"Истекает: <code>{_fmt_ts(user.expires_at)}</code>\n"
            f"Устройства: <code>{devices} / {hwid_lim}</code>\n"
            f"Подписка:\n<code>{html.escape(sub_url)}</code>"
        )
        toggle_btn = (
            {"text": "Заблокировать", "callback_data": f"user:block:{user.id}"}
            if user.status == "active"
            else {"text": "Разблокировать", "callback_data": f"user:unblock:{user.id}"}
        )
        markup = {
            "inline_keyboard": [
                [toggle_btn, {"text": "Сброс трафика", "callback_data": f"user:reset:{user.id}"}],
                [{"text": "Ротация JWE", "callback_data": f"user:rotate:{user.id}"}, {"text": "← Список", "callback_data": "menu:users"}],
            ],
        }
        return text, markup

    def _render_bans(self) -> tuple[str, dict[str, Any]]:
        bans = self.db.list_bans(active_only=True)[:15]
        if not bans:
            return "Активных блокировок нет.", _main_menu_markup()
        lines = ["<b>Активные блокировки</b>"]
        kb: list[list[dict[str, str]]] = []
        for b in bans:
            reason = f" — {html.escape(b.reason)}" if b.reason else ""
            lines.append(f"• <code>{html.escape(b.ip_cidr)}</code> ({html.escape(b.source)}){reason}")
            kb.append([{"text": f"Разбанить {b.ip_cidr}", "callback_data": f"ban:del:{b.ip_cidr}"}])
        kb.append([{"text": "← Меню", "callback_data": "menu:status"}])
        return "\n".join(lines), {"inline_keyboard": kb}

    async def _handle_command(self, client: TelegramAPIClient, chat_id: str, text: str) -> None:
        parts = text.strip().split()
        if not parts:
            return
        cmd = parts[0].split("@", 1)[0].lower()
        args = parts[1:]

        if cmd in ("/start", "/help"):
            help_text = (
                "<b>HYDRA Admin Bot</b>\n"
                "/status — сводка\n"
                "/users [поиск] — список пользователей\n"
                "/user &lt;имя&gt; — карточка пользователя\n"
                "/adduser &lt;имя&gt; [гб] [дней] — создать\n"
                "/block &lt;имя&gt; / /unblock &lt;имя&gt;\n"
                "/bans / /unban &lt;ip_cidr&gt;\n"
                "/apply — применить конфигурацию"
            )
            await client.send_message(chat_id, help_text, reply_markup=_main_menu_markup())
            return

        if cmd == "/status":
            await client.send_message(chat_id, self._render_status(), reply_markup=_main_menu_markup())
            return

        if cmd == "/users":
            msg, markup = self._render_users(" ".join(args))
            await client.send_message(chat_id, msg, reply_markup=markup)
            return

        if cmd == "/user":
            if not args:
                await client.send_message(chat_id, "Использование: <code>/user имя</code>")
                return
            u = self.db.get_user_by_name(args[0])
            if u is None:
                await client.send_message(chat_id, f"Пользователь <code>{html.escape(args[0])}</code> не найден.")
                return
            msg, markup = self._render_user_card(u)
            await client.send_message(chat_id, msg, reply_markup=markup)
            return

        if cmd == "/adduser":
            if not args:
                await client.send_message(chat_id, "Использование: <code>/adduser имя [квота_гб] [дней]</code>")
                return
            name = args[0].strip()
            if self.db.get_user_by_name(name) is not None:
                await client.send_message(chat_id, f"Пользователь <code>{html.escape(name)}</code> уже существует.")
                return
            try:
                quota_gb = max(0, int(args[1])) if len(args) >= 2 else 0
                days = max(0, int(args[2])) if len(args) >= 3 else 0
            except ValueError:
                await client.send_message(chat_id, "Квота и срок должны быть числами.")
                return
            expires_at = int(time.time()) + days * 86400 if days > 0 else None
            user = self.db.create_user(name=name, quota_bytes=quota_gb * 1024**3, expires_at=expires_at)
            if self._ensure_user_creds is not None:
                self._ensure_user_creds(self.db, user)
            self._sync_all()
            msg, markup = self._render_user_card(user)
            await client.send_message(chat_id, msg, reply_markup=markup)
            return

        if cmd in ("/block", "/unblock"):
            if not args:
                await client.send_message(chat_id, f"Использование: <code>{cmd} имя</code>")
                return
            u = self.db.get_user_by_name(args[0])
            if u is None:
                await client.send_message(chat_id, f"Пользователь <code>{html.escape(args[0])}</code> не найден.")
                return
            if cmd == "/block":
                u.status = "disabled"
                self.db.update_user(u)
                self._kick_user(u.name)
            else:
                u.status = "active"
                self.db.update_user(u)
            self._sync_all()
            msg, markup = self._render_user_card(u)
            await client.send_message(chat_id, msg, reply_markup=markup)
            return

        if cmd == "/bans":
            msg, markup = self._render_bans()
            await client.send_message(chat_id, msg, reply_markup=markup)
            return

        if cmd == "/unban":
            if not args:
                await client.send_message(chat_id, "Использование: <code>/unban ip_cidr</code>")
                return
            try:
                removed = self.security.unban_ip(args[0])
            except ValueError as exc:
                await client.send_message(chat_id, f"Ошибка: <code>{html.escape(str(exc))}</code>")
                return
            text_out = f"Бан снят: <code>{html.escape(args[0])}</code>" if removed else "Бан не найден."
            await client.send_message(chat_id, text_out, reply_markup=_main_menu_markup())
            return

        if cmd == "/apply":
            if self.job_runner is None:
                await client.send_message(chat_id, "JobRunner недоступен.")
                return
            job = self.job_runner.enqueue_apply(node_id="local")
            await client.send_message(chat_id, f"Применение запущено: job <code>{html.escape(job.id)}</code>")
            return

    async def _handle_callback(self, client: TelegramAPIClient, chat_id: str, cb: dict[str, Any]) -> None:
        cb_id = str(cb.get("id") or "")
        data = str(cb.get("data") or "")
        msg_obj = cb.get("message") if isinstance(cb.get("message"), dict) else {}
        message_id = int(msg_obj.get("message_id") or 0)

        async def _reply(text: str, markup: dict[str, Any] | None = None, toast: str = "") -> None:
            await client.answer_callback_query(cb_id, toast)
            if message_id:
                await client.edit_message_text(chat_id, message_id, text, reply_markup=markup)
            else:
                await client.send_message(chat_id, text, reply_markup=markup)

        if data == "menu:status":
            await _reply(self._render_status(), _main_menu_markup())
            return
        if data == "menu:users":
            text, markup = self._render_users()
            await _reply(text, markup)
            return
        if data == "menu:bans":
            text, markup = self._render_bans()
            await _reply(text, markup)
            return
        if data == "menu:apply":
            if self.job_runner is None:
                await client.answer_callback_query(cb_id, "Недоступно")
                return
            job = self.job_runner.enqueue_apply(node_id="local")
            await _reply(f"Применение запущено: job <code>{html.escape(job.id)}</code>", _main_menu_markup(), "Запущено")
            return

        if data.startswith("user:"):
            parts = data.split(":", 2)
            if len(parts) != 3:
                await client.answer_callback_query(cb_id)
                return
            action, uid = parts[1], parts[2]
            user = self.db.get_user(uid)
            if user is None:
                await _reply("Пользователь не найден.", _main_menu_markup(), "Не найден")
                return
            toast = ""
            if action == "block":
                user.status = "disabled"
                self.db.update_user(user)
                self._kick_user(user.name)
                self._sync_all()
                toast = "Заблокирован"
            elif action == "unblock":
                user.status = "active"
                self.db.update_user(user)
                self._sync_all()
                toast = "Разблокирован"
            elif action == "reset":
                user.used_bytes = 0
                if user.status == "quota_exceeded":
                    user.status = "active"
                self.db.update_user(user)
                self._sync_all()
                toast = "Трафик сброшен"
            elif action == "rotate":
                user.jwe_key = generate_jwe_key()
                self.db.update_user(user)
                self.db.next_subscription_sequence()
                toast = "Ключ JWE обновлён"
            text, markup = self._render_user_card(user)
            await _reply(text, markup, toast)
            return

        if data.startswith("ban:del:"):
            cidr = data[len("ban:del:") :]
            try:
                removed = self.security.unban_ip(cidr)
            except ValueError:
                removed = False
            text, markup = self._render_bans()
            await _reply(text, markup, "Разбанен" if removed else "Не найден")
            return

        await client.answer_callback_query(cb_id)

    async def process_update(self, update: dict[str, Any]) -> bool:
        """Process one update if it comes from an authorized admin chat."""
        enabled, client, admins, _ = self._is_enabled()
        if not enabled or client is None:
            return False

        if "callback_query" in update and isinstance(update["callback_query"], dict):
            cb = update["callback_query"]
            msg = cb.get("message") if isinstance(cb.get("message"), dict) else {}
            chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
            chat_id = str(chat.get("id") or "")
            if chat_id not in admins:
                return False
            await self._handle_callback(client, chat_id, cb)
            return True

        message = update.get("message")
        if isinstance(message, dict):
            chat = message.get("chat") if isinstance(message.get("chat"), dict) else {}
            chat_id = str(chat.get("id") or "")
            if chat_id not in admins:
                return False
            text = str(message.get("text") or "")
            if text.startswith("/"):
                await self._handle_command(client, chat_id, text)
                return True
        return False

    async def poll_once(self, *, timeout: int = 25) -> int:
        enabled, client, _, _ = self._is_enabled()
        if not enabled or client is None:
            return 0
        if self._commands_set_for != client.token:
            try:
                await client.set_my_commands()
                self._commands_set_for = client.token
            except Exception:
                pass
        updates = await client.get_updates(offset=self._offset, timeout=timeout)
        handled = 0
        for upd in updates:
            uid = int(upd.get("update_id") or 0)
            if uid >= self._offset:
                self._offset = uid + 1
            if await self.process_update(upd):
                handled += 1
        return handled

    async def _broadcast(self, key: str, dedup_id: str, text: str) -> bool:
        enabled, client, admins, cfg = self._is_enabled()
        if not enabled or client is None or not self._notify_flag(cfg, key):
            return False
        if dedup_id in self._sent_notifications:
            return False
        self._sent_notifications.add(dedup_id)
        for chat_id in sorted(admins):
            try:
                await client.send_message(chat_id, text)
            except Exception:
                pass
        return True

    async def notify_ban(self, ban: SecurityBan) -> bool:
        dedup = f"ban:{ban.ip_cidr}:{ban.created_at}"
        reason = f"\nПричина: {html.escape(ban.reason)}" if ban.reason else ""
        text = (
            "<b>HYDRA · Новый бан</b>\n"
            f"Адрес: <code>{html.escape(ban.ip_cidr)}</code>\n"
            f"Источник: <code>{html.escape(ban.source)}</code>{reason}"
        )
        return await self._broadcast("bans", dedup, text)

    async def notify_node_down(self, node: Node) -> bool:
        dedup = f"node_down:{node.id}:{node.last_seen_at or 0}"
        text = (
            "<b>HYDRA · Сервер недоступен</b>\n"
            f"Узел: <b>{html.escape(node.name)}</b> (<code>{html.escape(node.id)}</code>)\n"
            f"Последний контакт: <code>{_fmt_ts(node.last_seen_at)}</code>"
        )
        return await self._broadcast("node_down", dedup, text)

    async def check_user_notifications(self, *, now: int | None = None, expiry_warn_sec: int = 86400) -> int:
        enabled, _, _, cfg = self._is_enabled()
        if not enabled:
            return 0
        ts = int(time.time()) if now is None else int(now)
        sent = 0
        for u in self.db.list_users():
            if self._notify_flag(cfg, "quota"):
                if u.status == "quota_exceeded" or (u.quota_bytes > 0 and u.used_bytes >= u.quota_bytes):
                    dedup = f"quota:{u.id}:{u.quota_bytes}"
                    text = (
                        "<b>HYDRA · Превышена квота</b>\n"
                        f"Пользователь: <b>{html.escape(u.name)}</b>\n"
                        f"Использовано: <code>{_fmt_bytes(u.used_bytes)} / {_fmt_bytes(u.quota_bytes)}</code>"
                    )
                    if await self._broadcast("quota", dedup, text):
                        sent += 1
            if self._notify_flag(cfg, "expiry") and u.expires_at is not None:
                if u.status == "expired" or u.expires_at <= ts:
                    dedup = f"expired:{u.id}:{u.expires_at}"
                    text = (
                        "<b>HYDRA · Подписка истекла</b>\n"
                        f"Пользователь: <b>{html.escape(u.name)}</b>\n"
                        f"Срок: <code>{_fmt_ts(u.expires_at)}</code>"
                    )
                    if await self._broadcast("expiry", dedup, text):
                        sent += 1
                elif 0 < u.expires_at - ts <= expiry_warn_sec:
                    dedup = f"expiring:{u.id}:{u.expires_at}"
                    text = (
                        "<b>HYDRA · Скоро истекает подписка</b>\n"
                        f"Пользователь: <b>{html.escape(u.name)}</b>\n"
                        f"Срок: <code>{_fmt_ts(u.expires_at)}</code>"
                    )
                    if await self._broadcast("expiry", dedup, text):
                        sent += 1
        return sent

    async def run_forever(self) -> None:
        while True:
            enabled, _, _, _ = self._is_enabled()
            if not enabled:
                await asyncio.sleep(5)
                continue
            try:
                await self.poll_once(timeout=25)
            except asyncio.CancelledError:
                raise
            except Exception:
                await asyncio.sleep(5)
