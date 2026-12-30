"""Hydracore UDS stats collector, monotonic delta tracking, quota enforcement, and queries."""

from __future__ import annotations

import time
from typing import Any

from hydra.db import Database
from hydra.hydractl import HydraCtlClient
from hydra.runtime import sync_inbound_users


def _component_delta(prev: int | None, curr: int) -> int:
    if curr <= 0:
        return 0
    if prev is None or curr < prev:
        return curr
    return curr - prev


def _pair_delta(prev: tuple[int, int] | None, curr: tuple[int, int]) -> tuple[int, int]:
    if prev is None:
        return _component_delta(None, curr[0]), _component_delta(None, curr[1])
    return _component_delta(prev[0], curr[0]), _component_delta(prev[1], curr[1])


class StatsCollector:
    """Polls hydractl /stats without reset and persists monotonic deltas into SQLite WAL."""

    def __init__(self, db: Database, hydractl: HydraCtlClient, *, node_id: str = "local") -> None:
        self.db = db
        self.hydractl = hydractl
        self.node_id = node_id
        self._prev_users: dict[str, tuple[int, int]] = {}
        self._prev_inbounds: dict[str, tuple[int, int]] = {}
        self._last_prune_ts: int = 0

    def seed_baseline(self) -> None:
        """Capture current counters as zero baseline (useful when attaching to a running core)."""
        snap = self.hydractl.stats(reset=False)
        for name, item in (snap.get("users") or {}).items():
            self._prev_users[str(name)] = (int(item.get("up_bytes", 0)), int(item.get("down_bytes", 0)))
        for tag, item in (snap.get("inbounds") or {}).items():
            self._prev_inbounds[str(tag)] = (int(item.get("up_bytes", 0)), int(item.get("down_bytes", 0)))

    def poll_once(self, *, now: int | None = None) -> dict[str, Any]:
        ts = int(time.time()) if now is None else now
        ts_hour = ts - (ts % 3600)
        ts_day = ts - (ts % 86400)

        snap = self.hydractl.stats(reset=False)
        users_by_name = {u.name: u for u in self.db.list_users()}
        inbounds_by_tag = {ib.tag: ib for ib in self.db.list_inbounds(node_id=self.node_id)}

        users_updated = 0
        inbounds_updated = 0
        total_rx = 0
        total_tx = 0

        for name, raw in (snap.get("users") or {}).items():
            curr = (int(raw.get("up_bytes", 0)), int(raw.get("down_bytes", 0)))
            tx_d, rx_d = _pair_delta(self._prev_users.get(name), curr)
            self._prev_users[name] = curr
            user = users_by_name.get(name)
            if user is None or (tx_d <= 0 and rx_d <= 0):
                continue
            self.db.add_user_traffic(user.id, tx_d + rx_d)
            self.db.add_traffic_delta(
                ts_bucket=ts_hour,
                granularity="hour",
                node_id=self.node_id,
                user_id=user.id,
                inbound_id="",
                rx_bytes=rx_d,
                tx_bytes=tx_d,
            )
            self.db.add_traffic_delta(
                ts_bucket=ts_day,
                granularity="day",
                node_id=self.node_id,
                user_id=user.id,
                inbound_id="",
                rx_bytes=rx_d,
                tx_bytes=tx_d,
            )
            users_updated += 1

        for tag, raw in (snap.get("inbounds") or {}).items():
            curr = (int(raw.get("up_bytes", 0)), int(raw.get("down_bytes", 0)))
            tx_d, rx_d = _pair_delta(self._prev_inbounds.get(tag), curr)
            self._prev_inbounds[tag] = curr
            ib = inbounds_by_tag.get(tag)
            if ib is None or (tx_d <= 0 and rx_d <= 0):
                continue
            self.db.add_traffic_delta(
                ts_bucket=ts_hour,
                granularity="hour",
                node_id=self.node_id,
                user_id="",
                inbound_id=ib.id,
                rx_bytes=rx_d,
                tx_bytes=tx_d,
            )
            self.db.add_traffic_delta(
                ts_bucket=ts_day,
                granularity="day",
                node_id=self.node_id,
                user_id="",
                inbound_id=ib.id,
                rx_bytes=rx_d,
                tx_bytes=tx_d,
            )
            inbounds_updated += 1
            total_rx += rx_d
            total_tx += tx_d

        deactivated = self.enforce_limits(now=ts)
        self.maybe_prune(now=ts)
        return {
            "users_updated": users_updated,
            "inbounds_updated": inbounds_updated,
            "deactivated_users": deactivated,
            "total_rx_delta": total_rx,
            "total_tx_delta": total_tx,
        }

    def enforce_limits(self, *, now: int | None = None) -> list[str]:
        ts = int(time.time()) if now is None else now
        deactivated: list[str] = []
        for user in self.db.list_users(status="active"):
            new_status = ""
            if user.expires_at is not None and user.expires_at <= ts:
                new_status = "expired"
            elif user.quota_bytes > 0 and user.used_bytes >= user.quota_bytes:
                new_status = "quota_exceeded"
            if not new_status:
                continue
            user.status = new_status
            self.db.update_user(user)
            deactivated.append(user.name)
            try:
                self.hydractl.kick_sessions(user=user.name)
            except Exception:
                pass
        if deactivated:
            for ib in self.db.list_inbounds(node_id=self.node_id, enabled_only=True):
                try:
                    sync_inbound_users(self.db, self.hydractl, ib.id, kick_removed=True)
                except Exception:
                    pass
        return deactivated

    def maybe_prune(self, *, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        if self._last_prune_ts and ts - self._last_prune_ts < 3600:
            return 0
        self._last_prune_ts = ts
        return self.db.prune_traffic(now=ts)


def traffic_series(
    db: Database,
    *,
    range_key: str = "24h",
    node_id: str = "",
    user_id: str = "",
    inbound_id: str = "",
    now: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time()) if now is None else now
    if range_key == "24h":
        granularity = "hour"
        since_ts = ts - 86400
    elif range_key == "7d":
        granularity = "hour"
        since_ts = ts - 7 * 86400
    elif range_key == "30d":
        granularity = "day"
        since_ts = ts - 30 * 86400
    else:
        raise ValueError(f"unsupported traffic range: {range_key}")

    points = db.query_traffic_series(
        granularity,
        since_ts,
        node_id=node_id,
        user_id=user_id or None,
        inbound_id=inbound_id or None,
        only_inbound_rows=not user_id and not inbound_id,
    )
    return {
        "range": range_key,
        "granularity": granularity,
        "since_ts": since_ts,
        "points": points,
    }


def overview_summary(
    db: Database,
    *,
    hydractl: HydraCtlClient | None = None,
    node_id: str = "local",
    now: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time()) if now is None else now
    users = db.list_users()
    inbounds = db.list_inbounds(node_id=None if not node_id or node_id == "all" else node_id)
    nodes = db.list_nodes()
    bans = db.list_bans(active_only=True, now=ts)
    totals_24h = db.total_traffic_since("hour", ts - 86400, node_id=node_id if node_id != "all" else "")
    pending = db.get_setting("pending_changes", {"count": 0, "items": []})

    active_sessions = 0
    core_status = "unknown"
    core_version = ""
    if hydractl is not None:
        try:
            health = hydractl.health()
            core_status = str(health.get("status") or "ok")
            core_version = str(health.get("version") or "")
            active_sessions = int(health.get("active_sessions") or 0)
        except Exception:
            core_status = "offline"

    return {
        "core_status": core_status,
        "core_version": core_version,
        "active_sessions": active_sessions,
        "users_total": len(users),
        "users_active": sum(1 for u in users if u.is_usable(ts)),
        "inbounds_total": len(inbounds),
        "inbounds_enabled": sum(1 for ib in inbounds if ib.enabled),
        "nodes_total": len(nodes),
        "nodes_online": sum(1 for n in nodes if n.status == "online"),
        "bans_active": len(bans),
        "traffic_24h": totals_24h,
        "pending_changes": int(pending.get("count", 0)),
    }
