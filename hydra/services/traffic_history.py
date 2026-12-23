"""Time-bucketed hourly and daily traffic history for rolling period reports."""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from hydra.core.state_models import AppState

DAILY_HISTORY_KEY = "traffic_daily_history"
HOURLY_HISTORY_KEY = "traffic_hourly_history"
HISTORY_STARTED_KEY = "traffic_history_started_at"
MAX_DAILY_BUCKETS = 90
MAX_HOURLY_BUCKETS = 48
TRAFFIC_PERIODS = ("all", "24h", "7d", "30d")


@dataclass(frozen=True)
class PeriodTrafficSnapshot:
    """Aggregated traffic counters over a rolling period."""

    period: str
    by_protocol: dict[str, int]
    by_user: dict[str, int]
    remote_nodes: int
    started_at: str = ""


def _non_neg(value: object) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _utc_datetime(now: float | None) -> datetime:
    stamp = time.time() if now is None else float(now)
    return datetime.fromtimestamp(stamp, tz=timezone.utc)


def _add_to_bucket(
    bucket: dict,
    *,
    delta: int,
    protocol: str | None,
    user_uuid: str | None,
    remote_nodes: bool,
) -> None:
    if protocol and not remote_nodes:
        protocols = bucket.setdefault("protocols", {})
        if isinstance(protocols, dict):
            protocols[protocol] = _non_neg(protocols.get(protocol, 0)) + delta
    if user_uuid:
        users = bucket.setdefault("users", {})
        if isinstance(users, dict):
            users[user_uuid] = _non_neg(users.get(user_uuid, 0)) + delta
    if remote_nodes:
        bucket["remote_nodes"] = _non_neg(bucket.get("remote_nodes", 0)) + delta


def _prune_buckets(buckets: dict, *, min_key: str, max_count: int) -> None:
    stale = [key for key in buckets if not isinstance(key, str) or key < min_key]
    for key in stale:
        buckets.pop(key, None)
    if len(buckets) > max_count:
        for key in sorted(buckets)[: len(buckets) - max_count]:
            buckets.pop(key, None)


def record_history_delta(
    state: AppState,
    *,
    delta: int,
    protocol: str | None = None,
    user_uuid: str | None = None,
    remote_nodes: bool = False,
    now: float | None = None,
) -> None:
    """Record a positive traffic delta into hourly (24h) and daily (7d/30d) buckets."""
    amount = _non_neg(delta)
    if amount <= 0:
        return
    dt = _utc_datetime(now)
    day_key = dt.strftime("%Y-%m-%d")
    hour_key = dt.strftime("%Y-%m-%dT%H")

    started = state.install.get(HISTORY_STARTED_KEY)
    if not isinstance(started, str) or not started or day_key < started:
        state.install[HISTORY_STARTED_KEY] = day_key

    daily = state.install.get(DAILY_HISTORY_KEY)
    if not isinstance(daily, dict):
        daily = {}
        state.install[DAILY_HISTORY_KEY] = daily
    day_bucket = daily.get(day_key)
    if not isinstance(day_bucket, dict):
        day_bucket = {}
        daily[day_key] = day_bucket
    _add_to_bucket(
        day_bucket,
        delta=amount,
        protocol=protocol,
        user_uuid=user_uuid,
        remote_nodes=remote_nodes,
    )
    min_day = (dt.date() - timedelta(days=MAX_DAILY_BUCKETS - 1)).strftime("%Y-%m-%d")
    _prune_buckets(daily, min_key=min_day, max_count=MAX_DAILY_BUCKETS)

    hourly = state.install.get(HOURLY_HISTORY_KEY)
    if not isinstance(hourly, dict):
        hourly = {}
        state.install[HOURLY_HISTORY_KEY] = hourly
    hour_bucket = hourly.get(hour_key)
    if not isinstance(hour_bucket, dict):
        hour_bucket = {}
        hourly[hour_key] = hour_bucket
    _add_to_bucket(
        hour_bucket,
        delta=amount,
        protocol=protocol,
        user_uuid=user_uuid,
        remote_nodes=remote_nodes,
    )
    min_hour = (dt - timedelta(hours=MAX_HOURLY_BUCKETS - 1)).strftime("%Y-%m-%dT%H")
    _prune_buckets(hourly, min_key=min_hour, max_count=MAX_HOURLY_BUCKETS)


def query_period_traffic(
    state: AppState,
    period: str,
    *,
    now: float | None = None,
) -> PeriodTrafficSnapshot:
    """Aggregate rolling hourly or daily traffic buckets for '24h', '7d', or '30d'."""
    if period not in {"24h", "7d", "30d"}:
        raise ValueError(f"unsupported rolling period: {period}")
    dt = _utc_datetime(now)
    if period == "24h":
        source = state.install.get(HOURLY_HISTORY_KEY, {})
        start_key = (dt - timedelta(hours=23)).strftime("%Y-%m-%dT%H")
        end_key = dt.strftime("%Y-%m-%dT%H")
    else:
        source = state.install.get(DAILY_HISTORY_KEY, {})
        days = 7 if period == "7d" else 30
        start_key = (dt.date() - timedelta(days=days - 1)).strftime("%Y-%m-%d")
        end_key = dt.date().strftime("%Y-%m-%d")

    by_protocol: dict[str, int] = {}
    by_user: dict[str, int] = {}
    remote_nodes = 0
    if isinstance(source, dict):
        for key, bucket in source.items():
            if not isinstance(key, str) or key < start_key or key > end_key:
                continue
            if not isinstance(bucket, dict):
                continue
            protocols = bucket.get("protocols")
            if isinstance(protocols, dict):
                for name, value in protocols.items():
                    amount = _non_neg(value)
                    if amount > 0:
                        by_protocol[str(name)] = by_protocol.get(str(name), 0) + amount
            users = bucket.get("users")
            if isinstance(users, dict):
                for uid, value in users.items():
                    amount = _non_neg(value)
                    if amount > 0:
                        by_user[str(uid)] = by_user.get(str(uid), 0) + amount
            remote_nodes += _non_neg(bucket.get("remote_nodes", 0))

    started_raw = state.install.get(HISTORY_STARTED_KEY, "")
    started_at = started_raw if isinstance(started_raw, str) else ""
    return PeriodTrafficSnapshot(
        period=period,
        by_protocol=by_protocol,
        by_user=by_user,
        remote_nodes=remote_nodes,
        started_at=started_at,
    )


__all__ = [
    "DAILY_HISTORY_KEY",
    "HISTORY_STARTED_KEY",
    "HOURLY_HISTORY_KEY",
    "MAX_DAILY_BUCKETS",
    "MAX_HOURLY_BUCKETS",
    "PeriodTrafficSnapshot",
    "TRAFFIC_PERIODS",
    "query_period_traffic",
    "record_history_delta",
]
