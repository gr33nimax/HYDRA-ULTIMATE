"""Tests for zero-dependency async Telegram admin bot inside hydrad."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

from hydra.db import Database
from hydra.models import Node, SecurityBan
from hydra.security import SecurityManager
from hydra.telegram import TelegramBotService


class FakeJobRunner:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def enqueue_apply(self, *, node_id: str = "local") -> Any:
        self.calls.append(node_id)

        class _Job:
            id = "job-tg-1"

        return _Job()


class FakeHydraCtl:
    def __init__(self) -> None:
        self.kicked: list[str] = []

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "version": "hydracore-test", "active_sessions": 2}

    def kick_sessions(self, *, user: str = "") -> dict[str, Any]:
        self.kicked.append(user)
        return {"ok": True}


def _make_bot(tmp_path: Path, *, enabled: bool = True, notifications: dict[str, bool] | None = None):
    db = Database(tmp_path / "hydra.db")
    db.set_setting("subscriptions", {"domain": "sub.example.com"})
    db.set_setting(
        "telegram",
        {
            "enabled": enabled,
            "bot_token": "123456:FAKE_TOKEN",
            "admin_chat_ids": ["777"],
            "notifications": notifications or {"expiry": True, "quota": True, "bans": True, "node_down": True},
        },
    )
    sec = SecurityManager(db, apply_nft_fn=lambda: None)
    hc = FakeHydraCtl()
    runner = FakeJobRunner()
    sent: list[tuple[str, dict[str, Any]]] = []
    synced: list[int] = []

    def transport(method: str, payload: dict[str, Any]) -> dict[str, Any]:
        sent.append((method, payload))
        return {"ok": True, "result": {}}

    bot = TelegramBotService(
        db,
        sec,
        hydractl=hc,  # type: ignore[arg-type]
        job_runner=runner,  # type: ignore[arg-type]
        hot_sync_fn=lambda: synced.append(1),
        transport_fn=transport,
    )
    return db, sec, hc, runner, sent, synced, bot


def _msg_update(chat_id: str, text: str, update_id: int = 1) -> dict[str, Any]:
    return {"update_id": update_id, "message": {"chat": {"id": chat_id}, "text": text}}


def _cb_update(chat_id: str, data: str, message_id: int = 10, update_id: int = 2) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "callback_query": {
            "id": f"cb-{update_id}",
            "data": data,
            "message": {"message_id": message_id, "chat": {"id": chat_id}},
        },
    }


def test_telegram_auth_gate_and_all_commands(tmp_path: Path) -> None:
    db, sec, hc, runner, sent, synced, bot = _make_bot(tmp_path)

    async def _run() -> None:
        # Non-admin chat is silently ignored.
        assert await bot.process_update(_msg_update("999", "/status")) is False
        assert sent == []

        for cmd in ("/start", "/help", "/status"):
            assert await bot.process_update(_msg_update("777", cmd)) is True
        assert any("HYDRA · Сводка" in p.get("text", "") for m, p in sent if m == "sendMessage")

        # Create user via /adduser.
        assert await bot.process_update(_msg_update("777", "/adduser alice 10 30")) is True
        alice = db.get_user_by_name("alice")
        assert alice is not None and alice.quota_bytes == 10 * 1024**3 and alice.expires_at is not None
        assert synced
        assert any("#hydra-key=" in p.get("text", "") for m, p in sent if m == "sendMessage")

        # List & card.
        assert await bot.process_update(_msg_update("777", "/users ali")) is True
        assert await bot.process_update(_msg_update("777", "/user alice")) is True

        # Block & unblock.
        assert await bot.process_update(_msg_update("777", "/block alice")) is True
        assert db.get_user_by_name("alice").status == "disabled"  # type: ignore[union-attr]
        assert "alice" in hc.kicked
        assert await bot.process_update(_msg_update("777", "/unblock alice")) is True
        assert db.get_user_by_name("alice").status == "active"  # type: ignore[union-attr]

        # Bans & unban.
        sec.ban_ip("198.51.100.7/32", source="manual", reason="probe")
        assert await bot.process_update(_msg_update("777", "/bans")) is True
        assert any("198.51.100.7/32" in p.get("text", "") for m, p in sent if m == "sendMessage")
        assert await bot.process_update(_msg_update("777", "/unban 198.51.100.7/32")) is True
        assert db.list_bans(active_only=True) == []

        # Apply.
        assert await bot.process_update(_msg_update("777", "/apply")) is True
        assert runner.calls == ["local"]

    asyncio.run(_run())
    db.close()


def test_telegram_inline_callbacks(tmp_path: Path) -> None:
    db, sec, hc, runner, sent, _synced, bot = _make_bot(tmp_path)
    user = db.create_user(name="bob", quota_bytes=500)
    user.used_bytes = 600
    user.status = "quota_exceeded"
    old_jwe = user.jwe_key
    db.update_user(user)
    sec.ban_ip("203.0.113.9/32", source="manual", reason="test")

    async def _run() -> None:
        # Unauthorized callback ignored.
        assert await bot.process_update(_cb_update("111", "menu:status")) is False

        assert await bot.process_update(_cb_update("777", "menu:status")) is True
        assert await bot.process_update(_cb_update("777", "menu:users")) is True
        assert await bot.process_update(_cb_update("777", "menu:bans")) is True
        assert await bot.process_update(_cb_update("777", "menu:apply")) is True
        assert runner.calls == ["local"]

        assert await bot.process_update(_cb_update("777", f"user:view:{user.id}")) is True
        assert await bot.process_update(_cb_update("777", f"user:reset:{user.id}")) is True
        u_after = db.get_user(user.id)
        assert u_after is not None and u_after.used_bytes == 0 and u_after.status == "active"

        assert await bot.process_update(_cb_update("777", f"user:rotate:{user.id}")) is True
        assert db.get_user(user.id).jwe_key != old_jwe  # type: ignore[union-attr]

        assert await bot.process_update(_cb_update("777", f"user:block:{user.id}")) is True
        assert db.get_user(user.id).status == "disabled"  # type: ignore[union-attr]
        assert "bob" in hc.kicked

        assert await bot.process_update(_cb_update("777", f"user:unblock:{user.id}")) is True
        assert db.get_user(user.id).status == "active"  # type: ignore[union-attr]

        assert await bot.process_update(_cb_update("777", "ban:del:203.0.113.9/32")) is True
        assert db.list_bans(active_only=True) == []
        assert any(m == "editMessageText" for m, _ in sent)

    asyncio.run(_run())
    db.close()


def test_telegram_notifications_dedup_and_flags(tmp_path: Path) -> None:
    db, _sec, _hc, _runner, sent, _synced, bot = _make_bot(
        tmp_path,
        notifications={"expiry": True, "quota": True, "bans": False, "node_down": True},
    )
    now = int(time.time())
    u_quota = db.create_user(name="q1", quota_bytes=100)
    u_quota.used_bytes = 150
    db.update_user(u_quota)
    db.create_user(name="e1", expires_at=now + 1800)

    ban = SecurityBan(ip_cidr="198.51.100.8/32", source="decoy", reason="scan", created_at=now, expires_at=None)
    node = Node(id="fi-1", name="Finland", role="exit", host="1.2.3.4", status="offline", last_seen_at=now - 100)

    async def _run() -> None:
        # bans flag disabled -> no message.
        assert await bot.notify_ban(ban) is False
        # node_down enabled -> sent once, deduplicated second time.
        assert await bot.notify_node_down(node) is True
        assert await bot.notify_node_down(node) is False
        # quota + expiring soon -> 2 messages once, 0 on repeat.
        assert await bot.check_user_notifications(now=now) == 2
        assert await bot.check_user_notifications(now=now) == 0

        # Disabling bot silences everything.
        cfg = db.get_setting("telegram", {})
        cfg["enabled"] = False
        db.set_setting("telegram", cfg)
        assert await bot.notify_node_down(Node(id="de-1", name="DE", last_seen_at=now)) is False
        assert len([1 for m, _ in sent if m == "sendMessage"]) == 3

    asyncio.run(_run())
    db.close()
