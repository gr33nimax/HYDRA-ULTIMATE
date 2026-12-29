"""Tests for StatsCollector monotonic deltas, restart reset, quota enforcement, and queries."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hydra.db import Database
from hydra.protocols.crypto import generate_short_id, generate_x25519_keypair
from hydra.stats import StatsCollector, overview_summary, traffic_series


class _FakeHydraCtl:
    def __init__(self) -> None:
        self.stats_payload: dict[str, Any] = {"users": {}, "inbounds": {}, "outbounds": {}}
        self.kicked_users: list[str] = []
        self.synced_tags: list[tuple[str, list[dict[str, Any]]]] = []

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "version": "1.14.0", "active_sessions": 2}

    def stats(self, *, reset: bool = False) -> dict[str, Any]:
        assert reset is False
        return self.stats_payload

    def kick_sessions(self, *, user: str = "", **kwargs: Any) -> int:
        self.kicked_users.append(user)
        return 1

    def sync_users(self, tag: str, users: list[dict[str, Any]] | None = None, **kwargs: Any) -> dict[str, Any]:
        self.synced_tags.append((tag, list(users or [])))
        return {"status": "ok"}


def test_stats_deltas_restart_reset_and_quota_enforcement(tmp_path: Path) -> None:
    db = Database(tmp_path / "hydra.db")
    try:
        priv, pub = generate_x25519_keypair(urlsafe=True)
        ib = db.create_inbound(
            name="Reality",
            protocol="vless_reality",
            listen_port=443,
            allocate_loopback=True,
            settings={"handshake_server": "www.microsoft.com", "private_key": priv, "public_key": pub, "short_id": generate_short_id()},
        )
        alice = db.create_user(name="alice", quota_bytes=500)
        bob = db.create_user(name="bob", expires_at=1_800_000_050)

        hc = _FakeHydraCtl()
        collector = StatsCollector(db, hc)  # type: ignore[arg-type]

        # Poll 1: initial traffic.
        hc.stats_payload = {
            "users": {"alice": {"up_bytes": 100, "down_bytes": 200}, "bob": {"up_bytes": 10, "down_bytes": 20}},
            "inbounds": {ib.tag: {"up_bytes": 110, "down_bytes": 220}},
        }
        r1 = collector.poll_once(now=1_800_000_000)
        assert r1["total_tx_delta"] == 110
        assert r1["total_rx_delta"] == 220
        assert db.get_user(alice.id).used_bytes == 300
        assert r1["deactivated_users"] == []

        # Poll 2: monotonic increase -> only delta added.
        hc.stats_payload = {
            "users": {"alice": {"up_bytes": 150, "down_bytes": 250}, "bob": {"up_bytes": 10, "down_bytes": 20}},
            "inbounds": {ib.tag: {"up_bytes": 160, "down_bytes": 270}},
        }
        r2 = collector.poll_once(now=1_800_000_030)
        assert r2["total_tx_delta"] == 50
        assert r2["total_rx_delta"] == 50
        assert db.get_user(alice.id).used_bytes == 400

        # Poll 3: core restarted (counters reset lower) + bob expired + alice exceeds 500 bytes.
        hc.stats_payload = {
            "users": {"alice": {"up_bytes": 60, "down_bytes": 80}},
            "inbounds": {ib.tag: {"up_bytes": 60, "down_bytes": 80}},
        }
        r3 = collector.poll_once(now=1_800_000_100)
        assert r3["total_tx_delta"] == 60
        assert r3["total_rx_delta"] == 80
        assert db.get_user(alice.id).used_bytes == 540
        assert db.get_user(alice.id).status == "quota_exceeded"
        assert db.get_user(bob.id).status == "expired"
        assert set(r3["deactivated_users"]) == {"alice", "bob"}
        assert set(hc.kicked_users) == {"alice", "bob"}
        assert hc.synced_tags and hc.synced_tags[0][0] == ib.tag
        assert hc.synced_tags[0][1] == []

        # Query traffic series without double counting.
        series = traffic_series(db, range_key="24h", now=1_800_000_100)
        assert series["granularity"] == "hour"
        assert sum(p["tx_bytes"] for p in series["points"]) == 220
        assert sum(p["rx_bytes"] for p in series["points"]) == 350

        user_series = traffic_series(db, range_key="30d", user_id=alice.id, now=1_800_000_100)
        assert user_series["granularity"] == "day"
        assert sum(p["rx_bytes"] + p["tx_bytes"] for p in user_series["points"]) == 540

        summary = overview_summary(db, hydractl=hc, now=1_800_000_100)  # type: ignore[arg-type]
        assert summary["core_status"] == "ok"
        assert summary["active_sessions"] == 2
        assert summary["users_total"] == 2
        assert summary["users_active"] == 0
        assert summary["traffic_24h"] == {"rx_bytes": 350, "tx_bytes": 220}
    finally:
        db.close()
