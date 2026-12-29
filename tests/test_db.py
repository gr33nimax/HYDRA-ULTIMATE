"""Tests for SQLite WAL database repository and migrations."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from hydra.db import INTERNAL_PORT_MIN, Database
from hydra.models import Node, RoutingOutbound, RoutingRule, SecurityBan, UserDevice


def test_wal_fk_migration_and_seeds(tmp_path: Path) -> None:
    db_path = tmp_path / "hydra.db"
    db = Database(db_path)
    try:
        assert db.user_version() == 1
        conn = sqlite3.connect(str(db_path))
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            assert mode.lower() == "wal"
            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
            }
        finally:
            conn.close()

        expected_tables = {
            "nodes",
            "inbounds",
            "users",
            "user_inbounds",
            "user_devices",
            "routing_outbounds",
            "routing_rules",
            "traffic_buckets",
            "security_bans",
            "jobs",
            "settings",
        }
        assert expected_tables.issubset(tables)

        assert db.get_node("local") is not None
        assert db.get_routing_outbound("direct") is not None
        assert db.get_routing_outbound("block") is not None
        warp = db.get_routing_outbound("warp")
        assert warp is not None
        assert warp.enabled is False
        assert db.get_setting("dns")["mode"] == "https"
        assert db.get_setting("panel")["secret_path"].startswith("/p/")
        assert db.get_setting("pending_changes")["count"] == 0
    finally:
        db.close()

    # Re-opening is idempotent.
    db2 = Database(db_path)
    try:
        assert db2.user_version() == 1
        assert len(db2.list_nodes()) == 1
    finally:
        db2.close()


def test_nodes_inbounds_port_allocation_and_cascade(tmp_path: Path) -> None:
    db = Database(tmp_path / "hydra.db")
    try:
        with pytest.raises(ValueError):
            db.delete_node("local")

        edge = db.upsert_node(Node(id="edge-1", name="Edge EU", host="eu.example.com", status="online"))
        assert db.get_node("edge-1") == edge
        assert [n.id for n in db.list_nodes()] == ["local", "edge-1"]

        ib1 = db.create_inbound(
            node_id="local",
            name="Reality 1",
            protocol="vless_reality",
            listen_port=443,
            allocate_loopback=True,
            settings={"handshake_server": "www.microsoft.com"},
        )
        ib2 = db.create_inbound(
            node_id="local",
            name="XHTTP 1",
            protocol="vless_xhttp",
            listen_port=443,
            allocate_loopback=True,
            domain="x.example.com",
            settings={"web_internal_port": INTERNAL_PORT_MIN + 1},
        )
        assert ib1.internal_port == INTERNAL_PORT_MIN
        assert ib2.internal_port == INTERNAL_PORT_MIN + 2 or ib2.internal_port == INTERNAL_PORT_MIN + 1
        # Next allocation skips ib1, ib2, and settings web_internal_port.
        next_port = db.allocate_internal_port("local")
        assert next_port not in {ib1.internal_port, ib2.internal_port, INTERNAL_PORT_MIN + 1}

        ib1.name = "Reality Main"
        db.update_inbound(ib1)
        assert db.get_inbound(ib1.id).name == "Reality Main"

        # Edge inbound cascades on node delete.
        edge_ib = db.create_inbound(node_id="edge-1", name="Edge Hy2", protocol="hysteria2", listen_port=8443)
        assert db.delete_node("edge-1") is True
        assert db.get_inbound(edge_ib.id) is None
    finally:
        db.close()


def test_users_creds_devices_and_debounce(tmp_path: Path) -> None:
    db = Database(tmp_path / "hydra.db")
    try:
        ib = db.create_inbound(name="AWG", protocol="amneziawg", listen_port=51820)
        u = db.create_user(name="alice", quota_bytes=1024, hwid_limit=2)
        assert len(u.jwe_key) == 43
        assert db.get_user_by_name("alice").id == u.id
        assert db.get_user_by_uuid(u.uuid).id == u.id
        assert db.list_users(query="lic", status="active")[0].id == u.id

        now = int(time.time())
        assert u.is_usable(now) is True
        u.used_bytes = 1024
        db.update_user(u)
        assert db.get_user(u.id).is_usable(now) is False

        db.set_user_inbound(u.id, ib.id, allowed=False, creds={"ip": "10.8.0.2"})
        ui = db.get_user_inbound(u.id, ib.id)
        assert ui is not None and ui.allowed is False and ui.creds["ip"] == "10.8.0.2"
        assert db.list_disallowed_inbound_ids(u.id) == {ib.id}
        assert db.list_all_user_creds()[(u.id, ib.id)]["ip"] == "10.8.0.2"
        assert len(db.list_user_inbounds_for_inbound(ib.id)) == 1

        dev = UserDevice(user_id=u.id, hwid_hash="hw1", model="Pixel", os="Android", app="Hydra", ip="1.2.3.4", first_seen_at=1000, last_seen_at=1000)
        assert db.upsert_device(dev, debounce_sec=900) is True
        # Same ip/app within debounce window -> skipped.
        dev_same = UserDevice(user_id=u.id, hwid_hash="hw1", model="Pixel", os="Android", app="Hydra", ip="1.2.3.4", first_seen_at=1000, last_seen_at=1500)
        assert db.upsert_device(dev_same, debounce_sec=900) is False
        # Changed IP -> updated immediately.
        dev_ip = UserDevice(user_id=u.id, hwid_hash="hw1", model="Pixel", os="Android", app="Hydra", ip="5.6.7.8", first_seen_at=1000, last_seen_at=1500)
        assert db.upsert_device(dev_ip, debounce_sec=900) is True
        assert db.list_devices(u.id)[0].ip == "5.6.7.8"
        # After debounce window -> updated.
        dev_later = UserDevice(user_id=u.id, hwid_hash="hw1", model="Pixel", os="Android", app="Hydra", ip="5.6.7.8", first_seen_at=1000, last_seen_at=2500)
        assert db.upsert_device(dev_later, debounce_sec=900) is True
        assert db.delete_device(u.id, "hw1") is True
        assert db.list_devices(u.id) == []

        assert db.delete_user(u.id) is True
        assert db.get_user_inbound(u.id, ib.id) is None
    finally:
        db.close()


def test_routing_traffic_bans_jobs_pending_and_backup(tmp_path: Path) -> None:
    db = Database(tmp_path / "hydra.db")
    try:
        ob = db.upsert_routing_outbound(RoutingOutbound(id="warp", name="WARP", type="warp", enabled=True, settings={"mode": "masque"}))
        assert ob.enabled is True

        r = db.create_routing_rule(RoutingRule(id="", priority=10, label="Ru", match_type="domain_suffix", match_value="example.org", outbound_id="warp"))
        assert db.list_routing_rules(enabled_only=True)[0].id == r.id
        r.label = "Updated"
        db.update_routing_rule(r)
        assert db.list_routing_rules()[0].label == "Updated"
        assert db.delete_routing_rule(r.id) is True

        now = 1_800_000_000
        db.add_traffic_delta(ts_bucket=now - 40 * 86400, granularity="hour", node_id="local", user_id="u1", inbound_id="i1", rx_bytes=10, tx_bytes=20)
        db.add_traffic_delta(ts_bucket=now - 100, granularity="hour", node_id="local", user_id="u1", inbound_id="i1", rx_bytes=100, tx_bytes=200)
        db.add_traffic_delta(ts_bucket=now - 400 * 86400, granularity="day", node_id="local", user_id="u1", inbound_id="i1", rx_bytes=5, tx_bytes=5)
        db.add_traffic_delta(ts_bucket=now - 100, granularity="hour", node_id="local", user_id="u1", inbound_id="i1", rx_bytes=0, tx_bytes=0)
        assert db.prune_traffic(now=now) == 2

        db.upsert_ban(SecurityBan(ip_cidr="198.51.100.10/32", source="decoy", reason="probe", created_at=now - 100, expires_at=now + 60))
        db.upsert_ban(SecurityBan(ip_cidr="198.51.100.11/32", source="manual", reason="old", created_at=now - 100, expires_at=now - 1))
        assert [b.ip_cidr for b in db.list_bans(active_only=True, now=now)] == ["198.51.100.10/32"]
        assert db.delete_ban("198.51.100.10/32") is True

        for i in range(5):
            j = db.create_job("apply", summary=f"job-{i}")
            db.update_job(j.id, status="ok", log_text="done", finished_at=now + i)
        assert len(db.list_jobs(limit=10)) == 5
        assert db.prune_jobs(keep=2) == 3
        assert len(db.list_jobs(limit=10)) == 2

        p1 = db.increment_pending("added inbound")
        assert p1["count"] == 1
        db.clear_pending()
        assert db.get_setting("pending_changes")["count"] == 0

        backup_path = tmp_path / "backups" / "hydra-copy.db"
        db.backup_to(backup_path)
        assert backup_path.exists()
        restored = Database(backup_path)
        try:
            assert restored.user_version() == 1
            assert len(restored.list_jobs(limit=10)) == 2
        finally:
            restored.close()
    finally:
        db.close()
