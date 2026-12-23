"""Rolling 24h / 7d / 30d traffic history bucket and query tests."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from hydra.contracts.managed_node_observations import TrafficSample
from hydra.core.state import AppState, PluginState, User
from hydra.services.managed_nodes.accounting import apply_traffic_samples
from hydra.services.traffic import refresh_user_traffic
from hydra.services.traffic_accounting import apply_connection_snapshot
from hydra.services.traffic_attribution import TrafficEvidence
from hydra.services.traffic_history import (
    DAILY_HISTORY_KEY,
    HOURLY_HISTORY_KEY,
    MAX_DAILY_BUCKETS,
    MAX_HOURLY_BUCKETS,
    query_period_traffic,
    record_history_delta,
)


def _utc_ts(dt: datetime) -> float:
    return dt.replace(tzinfo=timezone.utc).timestamp()


def test_query_period_traffic_filters_rolling_24h_7d_and_30d_windows():
    state = AppState()
    anchor = datetime(2026, 6, 15, 14, 0, 0, tzinfo=timezone.utc)

    # Within 24h (2 hours ago) and outside 24h (26 hours ago, still in 7d)
    record_history_delta(state, delta=100, protocol="vless", user_uuid="u1", now=_utc_ts(anchor - timedelta(hours=2)))
    record_history_delta(state, delta=200, protocol="vless", user_uuid="u1", now=_utc_ts(anchor - timedelta(hours=26)))
    # Within 7d (5 days ago) vs 10 days ago (only in 30d) vs 35 days ago (out of 30d)
    record_history_delta(state, delta=300, protocol="mieru", user_uuid="u2", now=_utc_ts(anchor - timedelta(days=5)))
    record_history_delta(state, delta=400, protocol="anytls", user_uuid="u1", now=_utc_ts(anchor - timedelta(days=10)))
    record_history_delta(state, delta=500, user_uuid="u2", remote_nodes=True, now=_utc_ts(anchor - timedelta(days=3)))
    record_history_delta(state, delta=999, protocol="stale", user_uuid="u1", now=_utc_ts(anchor - timedelta(days=35)))

    snap_24h = query_period_traffic(state, "24h", now=_utc_ts(anchor))
    assert snap_24h.by_protocol == {"vless": 100}
    assert snap_24h.by_user == {"u1": 100}
    assert snap_24h.remote_nodes == 0

    snap_7d = query_period_traffic(state, "7d", now=_utc_ts(anchor))
    assert snap_7d.by_protocol == {"vless": 300, "mieru": 300}
    assert snap_7d.by_user == {"u1": 300, "u2": 800}
    assert snap_7d.remote_nodes == 500

    snap_30d = query_period_traffic(state, "30d", now=_utc_ts(anchor))
    assert snap_30d.by_protocol == {"vless": 300, "mieru": 300, "anytls": 400}
    assert snap_30d.by_user == {"u1": 700, "u2": 800}
    assert snap_30d.remote_nodes == 500
    assert snap_30d.started_at == (anchor - timedelta(days=35)).strftime("%Y-%m-%d")


def test_history_pruning_caps_hourly_and_daily_buckets():
    state = AppState()
    anchor = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    for hour_offset in range(60):
        record_history_delta(
            state,
            delta=10,
            protocol="vless",
            now=_utc_ts(anchor - timedelta(hours=59 - hour_offset)),
        )
    for day_offset in range(105):
        record_history_delta(
            state,
            delta=10,
            protocol="vless",
            now=_utc_ts(anchor - timedelta(days=104 - day_offset)),
        )

    assert len(state.install[HOURLY_HISTORY_KEY]) <= MAX_HOURLY_BUCKETS
    assert len(state.install[DAILY_HISTORY_KEY]) <= MAX_DAILY_BUCKETS


def test_accounting_pipelines_record_deltas_into_rolling_history():
    user = User(email="alice@example.com", uuid="u-alice")
    state = AppState(
        users=[user],
        protocols={"anytls": PluginState(enabled=True), "mtproto_zig": PluginState(enabled=True)},
    )

    now = datetime.now(timezone.utc).timestamp()
    apply_connection_snapshot(
        state,
        [{"id": "c1", "metadata": {"user": user.email, "inboundTag": "anytls-in"}, "upload": 100, "download": 400}],
        TrafficEvidence(),
        now=lambda: now,
    )

    protocols = MagicMock()
    protocols.enabled_names.return_value = {"mtproto_zig"}
    protocols.traffic_snapshot.return_value = {user.email: 700}
    protocols.aggregate_traffic_snapshot.return_value = None
    refresh_user_traffic(state, protocols=protocols)

    apply_traffic_samples(state, "de-1", [TrafficSample("u-alice", "vless", "direct", 0, "c-1", 300)])
    # Duplicate remote sample must not double count in history
    apply_traffic_samples(state, "de-1", [TrafficSample("u-alice", "vless", "direct", 0, "c-1", 300)])

    hourly = query_period_traffic(state, "24h")
    daily = query_period_traffic(state, "30d")
    for snap in (hourly, daily):
        assert snap.by_protocol["anytls"] == 500
        assert snap.by_protocol["mtproto_zig"] == 700
        assert snap.remote_nodes == 300
        assert snap.by_user["u-alice"] == 1500


def test_history_updates_do_not_advance_revision_or_conflict_with_admin_save():
    from hydra.core.state import load_state, save_state, update_state

    state = AppState(users=[User(email="alice@example.com", uuid="u-alice", device_limit=2)])
    save_state(state)
    admin_copy = load_state()
    initial_revision = admin_copy.revision

    def daemon_tick(latest: AppState) -> None:
        record_history_delta(latest, delta=4096, protocol="vless", user_uuid="u-alice")

    update_state(daemon_tick)
    assert load_state().revision == initial_revision

    admin_copy.users[0].device_limit = 5
    save_state(admin_copy)
    reloaded = load_state()
    assert reloaded.users[0].device_limit == 5
    assert reloaded.install[HOURLY_HISTORY_KEY]
    assert reloaded.install[DAILY_HISTORY_KEY]


