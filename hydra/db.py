"""SQLite WAL storage and ordered schema migrations for HYDRA."""

from __future__ import annotations

import base64
import contextlib
import json
import os
import secrets
import shutil
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from hydra.models import (
    Inbound,
    Job,
    Node,
    RoutingOutbound,
    RoutingRule,
    SecurityBan,
    User,
    UserDevice,
    UserInbound,
)

INTERNAL_PORT_MIN = 20400
INTERNAL_PORT_MAX = 20999

_MIGRATION_1 = """
CREATE TABLE nodes (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'edge',
    host            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending',
    in_subscription INTEGER NOT NULL DEFAULT 1,
    agent_cert_fp   TEXT NOT NULL DEFAULT '',
    cpu_pct         REAL NOT NULL DEFAULT 0,
    ram_pct         REAL NOT NULL DEFAULT 0,
    disk_pct        REAL NOT NULL DEFAULT 0,
    uptime_sec      INTEGER NOT NULL DEFAULT 0,
    ping_ms         INTEGER,
    meta_json       TEXT NOT NULL DEFAULT '{}',
    last_seen_at    INTEGER
);

CREATE TABLE inbounds (
    id            TEXT PRIMARY KEY,
    node_id       TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    tag           TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    protocol      TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    listen_port   INTEGER NOT NULL DEFAULT 0,
    internal_port INTEGER,
    domain        TEXT NOT NULL DEFAULT '',
    settings_json TEXT NOT NULL DEFAULT '{}',
    sort_order    INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);
CREATE INDEX idx_inbounds_node ON inbounds(node_id);

CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    uuid          TEXT NOT NULL UNIQUE,
    status        TEXT NOT NULL DEFAULT 'active',
    quota_bytes   INTEGER NOT NULL DEFAULT 0,
    used_bytes    INTEGER NOT NULL DEFAULT 0,
    expires_at    INTEGER,
    hwid_limit    INTEGER NOT NULL DEFAULT 0,
    jwe_key       TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE user_inbounds (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    allowed    INTEGER NOT NULL DEFAULT 1,
    creds_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (user_id, inbound_id)
);

CREATE TABLE user_devices (
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hwid_hash     TEXT NOT NULL,
    model         TEXT NOT NULL DEFAULT '',
    os            TEXT NOT NULL DEFAULT '',
    app           TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT '',
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    PRIMARY KEY (user_id, hwid_hash)
);

CREATE TABLE routing_outbounds (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    type          TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    settings_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE routing_rules (
    id          TEXT PRIMARY KEY,
    priority    INTEGER NOT NULL,
    label       TEXT NOT NULL,
    match_type  TEXT NOT NULL,
    match_value TEXT NOT NULL,
    outbound_id TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_rules_priority ON routing_rules(priority);

CREATE TABLE traffic_buckets (
    ts_bucket   INTEGER NOT NULL,
    granularity TEXT NOT NULL,
    node_id     TEXT NOT NULL,
    user_id     TEXT NOT NULL,
    inbound_id  TEXT NOT NULL,
    rx_bytes    INTEGER NOT NULL DEFAULT 0,
    tx_bytes    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ts_bucket, granularity, node_id, user_id, inbound_id)
);

CREATE TABLE security_bans (
    ip_cidr    TEXT PRIMARY KEY,
    source     TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER
);

CREATE TABLE jobs (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    status      TEXT NOT NULL,
    summary     TEXT NOT NULL DEFAULT '',
    log_text    TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    finished_at INTEGER
);
CREATE INDEX idx_jobs_created ON jobs(created_at DESC);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);
"""

MIGRATIONS: tuple[str, ...] = (_MIGRATION_1,)


def generate_jwe_key() -> str:
    """Generate a 32-byte key encoded as unpadded base64url (43 chars)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")


def new_id(length: int = 8) -> str:
    return secrets.token_hex(max(4, length // 2))


def _loads(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    val = json.loads(raw)
    return val if isinstance(val, dict) else {}


def _dumps(val: dict[str, Any] | list[Any]) -> str:
    return json.dumps(val, ensure_ascii=False, separators=(",", ":"))


class Database:
    """Thread-safe SQLite WAL repository with PRAGMA user_version migrations."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._configure()
        self._migrate()
        self._seed_defaults()

    def _configure(self) -> None:
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA busy_timeout = 5000")

    def _migrate(self) -> None:
        with self.transaction():
            current = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            for target_version, sql in enumerate(MIGRATIONS, start=1):
                if target_version <= current:
                    continue
                for stmt in sql.split(";"):
                    stmt = stmt.strip()
                    if stmt:
                        self._conn.execute(stmt)
                self._conn.execute(f"PRAGMA user_version = {target_version}")

    def _seed_defaults(self) -> None:
        with self.transaction():
            self._conn.execute(
                """
                INSERT OR IGNORE INTO nodes (id, name, role, host, status, in_subscription)
                VALUES ('local', 'Primary', 'primary', '', 'online', 1)
                """,
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO routing_outbounds (id, name, type, enabled, settings_json)
                VALUES ('direct', 'Direct', 'direct', 1, '{}')
                """,
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO routing_outbounds (id, name, type, enabled, settings_json)
                VALUES ('block', 'Block', 'block', 1, '{}')
                """,
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO routing_outbounds (id, name, type, enabled, settings_json)
                VALUES ('warp', 'WARP', 'warp', 0, ?)
                """,
                (_dumps({"mode": "masque", "address": "162.159.198.1", "port": 2408, "use_http2": False}),),
            )
            default_settings = {
                "dns": {"mode": "https", "preset": "cloudflare", "strategy": "ipv4_only"},
                "panel": {"domain": "", "secret_path": f"/p/{secrets.token_hex(8)}"},
                "subscriptions": {"domain": "", "profile_title": "HYDRA", "update_interval_hours": 12},
                "security": {"ssh_port": 22, "auto_ban_decoy": True, "ban_ttl_sec": 86400, "whitelist_cidrs": []},
                "pending_changes": {"count": 0, "items": []},
            }
            for key, value in default_settings.items():
                self._conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value_json) VALUES (?, ?)",
                    (key, _dumps(value)),
                )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def user_version(self) -> int:
        with self._lock:
            return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            in_tx = self._conn.in_transaction
            if not in_tx:
                self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                if not in_tx:
                    self._conn.execute("COMMIT")
            except Exception:
                if not in_tx and self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def backup_to(self, dest_path: str | Path) -> Path:
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            dst_conn = sqlite3.connect(str(dest))
            try:
                self._conn.backup(dst_conn)
            finally:
                dst_conn.close()
        return dest

    # --- Settings & Pending ---

    def get_setting(self, key: str, default: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
        if row is None:
            return dict(default) if default is not None else {}
        return _loads(row["value_json"])

    def set_setting(self, key: str, value: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value_json) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json
                """,
                (key, _dumps(value)),
            )

    def increment_pending(self, reason: str) -> dict[str, Any]:
        with self.transaction():
            pending = self.get_setting("pending_changes", {"count": 0, "items": []})
            items = list(pending.get("items") or [])
            items.append({"reason": reason, "ts": int(time.time())})
            updated = {"count": int(pending.get("count", 0)) + 1, "items": items[-50:]}
            self.set_setting("pending_changes", updated)
            return updated

    def clear_pending(self) -> None:
        self.set_setting("pending_changes", {"count": 0, "items": []})

    # --- Nodes ---

    @staticmethod
    def _row_to_node(row: sqlite3.Row) -> Node:
        return Node(
            id=row["id"],
            name=row["name"],
            role=row["role"],
            host=row["host"],
            status=row["status"],
            in_subscription=bool(row["in_subscription"]),
            agent_cert_fp=row["agent_cert_fp"],
            cpu_pct=float(row["cpu_pct"]),
            ram_pct=float(row["ram_pct"]),
            disk_pct=float(row["disk_pct"]),
            uptime_sec=int(row["uptime_sec"]),
            ping_ms=row["ping_ms"],
            meta=_loads(row["meta_json"]),
            last_seen_at=row["last_seen_at"],
        )

    def list_nodes(self) -> list[Node]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM nodes ORDER BY CASE WHEN id = 'local' THEN 0 ELSE 1 END, id").fetchall()
        return [self._row_to_node(r) for r in rows]

    def get_node(self, node_id: str) -> Node | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        return self._row_to_node(row) if row is not None else None

    def upsert_node(self, node: Node) -> Node:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO nodes (
                    id, name, role, host, status, in_subscription, agent_cert_fp,
                    cpu_pct, ram_pct, disk_pct, uptime_sec, ping_ms, meta_json, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    role = excluded.role,
                    host = excluded.host,
                    status = excluded.status,
                    in_subscription = excluded.in_subscription,
                    agent_cert_fp = excluded.agent_cert_fp,
                    cpu_pct = excluded.cpu_pct,
                    ram_pct = excluded.ram_pct,
                    disk_pct = excluded.disk_pct,
                    uptime_sec = excluded.uptime_sec,
                    ping_ms = excluded.ping_ms,
                    meta_json = excluded.meta_json,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    node.id,
                    node.name,
                    node.role,
                    node.host,
                    node.status,
                    int(node.in_subscription),
                    node.agent_cert_fp,
                    node.cpu_pct,
                    node.ram_pct,
                    node.disk_pct,
                    node.uptime_sec,
                    node.ping_ms,
                    _dumps(node.meta),
                    node.last_seen_at,
                ),
            )
        return node

    def delete_node(self, node_id: str) -> bool:
        if node_id == "local":
            raise ValueError("cannot delete local primary node")
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM nodes WHERE id = ?", (node_id,))
        return cur.rowcount > 0

    # --- Inbounds ---

    @staticmethod
    def _row_to_inbound(row: sqlite3.Row) -> Inbound:
        return Inbound(
            id=row["id"],
            node_id=row["node_id"],
            tag=row["tag"],
            name=row["name"],
            protocol=row["protocol"],
            enabled=bool(row["enabled"]),
            listen_port=int(row["listen_port"]),
            internal_port=row["internal_port"],
            domain=row["domain"],
            settings=_loads(row["settings_json"]),
            sort_order=int(row["sort_order"]),
            created_at=int(row["created_at"]),
        )

    def allocate_internal_port(self, node_id: str = "local", *, reserve_extra: set[int] | None = None) -> int:
        with self._lock:
            rows = self._conn.execute(
                "SELECT internal_port, settings_json FROM inbounds WHERE node_id = ?",
                (node_id,),
            ).fetchall()
        used: set[int] = set(reserve_extra or ())
        for r in rows:
            if r["internal_port"] is not None:
                used.add(int(r["internal_port"]))
            s = _loads(r["settings_json"])
            for k in ("web_internal_port", "quic_internal_port"):
                if isinstance(s.get(k), int):
                    used.add(int(s[k]))
        for port in range(INTERNAL_PORT_MIN, INTERNAL_PORT_MAX + 1):
            if port not in used:
                return port
        raise RuntimeError(f"internal port pool {INTERNAL_PORT_MIN}-{INTERNAL_PORT_MAX} exhausted")

    def list_inbounds(self, node_id: str | None = None, *, enabled_only: bool = False) -> list[Inbound]:
        clauses: list[str] = []
        params: list[Any] = []
        if node_id is not None:
            clauses.append("node_id = ?")
            params.append(node_id)
        if enabled_only:
            clauses.append("enabled = 1")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM inbounds {where} ORDER BY sort_order, created_at, id",
                params,
            ).fetchall()
        return [self._row_to_inbound(r) for r in rows]

    def get_inbound(self, inbound_id: str) -> Inbound | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
        return self._row_to_inbound(row) if row is not None else None

    def create_inbound(
        self,
        *,
        node_id: str = "local",
        name: str,
        protocol: str,
        listen_port: int = 0,
        internal_port: int | None = None,
        allocate_loopback: bool = False,
        domain: str = "",
        settings: dict[str, Any] | None = None,
        enabled: bool = True,
        sort_order: int = 0,
        inbound_id: str | None = None,
    ) -> Inbound:
        iid = inbound_id or new_id(8)
        tag = f"in-{iid}"
        now = int(time.time())
        cfg = dict(settings or {})
        with self.transaction() as conn:
            if internal_port is None and allocate_loopback:
                internal_port = self.allocate_internal_port(node_id)
            conn.execute(
                """
                INSERT INTO inbounds (
                    id, node_id, tag, name, protocol, enabled, listen_port,
                    internal_port, domain, settings_json, sort_order, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    iid,
                    node_id,
                    tag,
                    name,
                    protocol,
                    int(enabled),
                    listen_port,
                    internal_port,
                    domain,
                    _dumps(cfg),
                    sort_order,
                    now,
                ),
            )
        return Inbound(
            id=iid,
            node_id=node_id,
            tag=tag,
            name=name,
            protocol=protocol,
            enabled=enabled,
            listen_port=listen_port,
            internal_port=internal_port,
            domain=domain,
            settings=cfg,
            sort_order=sort_order,
            created_at=now,
        )

    def update_inbound(self, inbound: Inbound) -> Inbound:
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE inbounds SET
                    name = ?, enabled = ?, listen_port = ?, internal_port = ?,
                    domain = ?, settings_json = ?, sort_order = ?
                WHERE id = ?
                """,
                (
                    inbound.name,
                    int(inbound.enabled),
                    inbound.listen_port,
                    inbound.internal_port,
                    inbound.domain,
                    _dumps(inbound.settings),
                    inbound.sort_order,
                    inbound.id,
                ),
            )
        return inbound

    def delete_inbound(self, inbound_id: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM inbounds WHERE id = ?", (inbound_id,))
        return cur.rowcount > 0

    # --- Users ---

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> User:
        return User(
            id=row["id"],
            name=row["name"],
            uuid=row["uuid"],
            status=row["status"],
            quota_bytes=int(row["quota_bytes"]),
            used_bytes=int(row["used_bytes"]),
            expires_at=row["expires_at"],
            hwid_limit=int(row["hwid_limit"]),
            jwe_key=row["jwe_key"],
            created_at=int(row["created_at"]),
        )

    def list_users(self, *, query: str = "", status: str = "") -> list[User]:
        clauses: list[str] = []
        params: list[Any] = []
        if query:
            clauses.append("name LIKE ?")
            params.append(f"%{query}%")
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM users {where} ORDER BY created_at, name", params).fetchall()
        return [self._row_to_user(r) for r in rows]

    def get_user(self, user_id: str) -> User | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._row_to_user(row) if row is not None else None

    def get_user_by_name(self, name: str) -> User | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()
        return self._row_to_user(row) if row is not None else None

    def get_user_by_uuid(self, user_uuid: str) -> User | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE uuid = ?", (user_uuid,)).fetchone()
        return self._row_to_user(row) if row is not None else None

    def create_user(
        self,
        *,
        name: str,
        user_uuid: str | None = None,
        status: str = "active",
        quota_bytes: int = 0,
        expires_at: int | None = None,
        hwid_limit: int = 0,
        jwe_key: str | None = None,
        user_id: str | None = None,
    ) -> User:
        uid = user_id or new_id(8)
        u_uuid = user_uuid or str(uuid.uuid4())
        jkey = jwe_key or generate_jwe_key()
        now = int(time.time())
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO users (
                    id, name, uuid, status, quota_bytes, used_bytes,
                    expires_at, hwid_limit, jwe_key, created_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                """,
                (uid, name, u_uuid, status, quota_bytes, expires_at, hwid_limit, jkey, now),
            )
        return User(
            id=uid,
            name=name,
            uuid=u_uuid,
            status=status,
            quota_bytes=quota_bytes,
            used_bytes=0,
            expires_at=expires_at,
            hwid_limit=hwid_limit,
            jwe_key=jkey,
            created_at=now,
        )

    def update_user(self, user: User) -> User:
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE users SET
                    name = ?, status = ?, quota_bytes = ?, used_bytes = ?,
                    expires_at = ?, hwid_limit = ?, jwe_key = ?
                WHERE id = ?
                """,
                (
                    user.name,
                    user.status,
                    user.quota_bytes,
                    user.used_bytes,
                    user.expires_at,
                    user.hwid_limit,
                    user.jwe_key,
                    user.id,
                ),
            )
        return user

    def delete_user(self, user_id: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return cur.rowcount > 0

    # --- User Inbounds (per-user/per-inbound creds & access) ---

    def get_user_inbound(self, user_id: str, inbound_id: str) -> UserInbound | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM user_inbounds WHERE user_id = ? AND inbound_id = ?",
                (user_id, inbound_id),
            ).fetchone()
        if row is None:
            return None
        return UserInbound(
            user_id=row["user_id"],
            inbound_id=row["inbound_id"],
            allowed=bool(row["allowed"]),
            creds=_loads(row["creds_json"]),
        )

    def set_user_inbound(
        self,
        user_id: str,
        inbound_id: str,
        *,
        allowed: bool = True,
        creds: dict[str, Any] | None = None,
    ) -> UserInbound:
        cfg = dict(creds or {})
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO user_inbounds (user_id, inbound_id, allowed, creds_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id, inbound_id) DO UPDATE SET
                    allowed = excluded.allowed,
                    creds_json = excluded.creds_json
                """,
                (user_id, inbound_id, int(allowed), _dumps(cfg)),
            )
        return UserInbound(user_id=user_id, inbound_id=inbound_id, allowed=allowed, creds=cfg)

    def list_user_inbounds_for_inbound(self, inbound_id: str) -> list[UserInbound]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM user_inbounds WHERE inbound_id = ?",
                (inbound_id,),
            ).fetchall()
        return [
            UserInbound(
                user_id=r["user_id"],
                inbound_id=r["inbound_id"],
                allowed=bool(r["allowed"]),
                creds=_loads(r["creds_json"]),
            )
            for r in rows
        ]

    def list_all_user_creds(self) -> dict[tuple[str, str], dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT user_id, inbound_id, creds_json FROM user_inbounds").fetchall()
        return {(r["user_id"], r["inbound_id"]): _loads(r["creds_json"]) for r in rows}

    def list_disallowed_inbound_ids(self, user_id: str) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT inbound_id FROM user_inbounds WHERE user_id = ? AND allowed = 0",
                (user_id,),
            ).fetchall()
        return {r["inbound_id"] for r in rows}

    # --- Devices ---

    def list_devices(self, user_id: str) -> list[UserDevice]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM user_devices WHERE user_id = ? ORDER BY last_seen_at DESC",
                (user_id,),
            ).fetchall()
        return [
            UserDevice(
                user_id=r["user_id"],
                hwid_hash=r["hwid_hash"],
                model=r["model"],
                os=r["os"],
                app=r["app"],
                ip=r["ip"],
                first_seen_at=int(r["first_seen_at"]),
                last_seen_at=int(r["last_seen_at"]),
            )
            for r in rows
        ]

    def upsert_device(self, device: UserDevice, *, debounce_sec: int = 900) -> bool:
        """Persist device record; returns False when skipped by debounce."""
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT last_seen_at, ip, app FROM user_devices WHERE user_id = ? AND hwid_hash = ?",
                (device.user_id, device.hwid_hash),
            ).fetchone()
            if existing is not None:
                unchanged = existing["ip"] == device.ip and existing["app"] == device.app
                if unchanged and device.last_seen_at - int(existing["last_seen_at"]) < debounce_sec:
                    return False
                conn.execute(
                    """
                    UPDATE user_devices SET model = ?, os = ?, app = ?, ip = ?, last_seen_at = ?
                    WHERE user_id = ? AND hwid_hash = ?
                    """,
                    (
                        device.model,
                        device.os,
                        device.app,
                        device.ip,
                        device.last_seen_at,
                        device.user_id,
                        device.hwid_hash,
                    ),
                )
                return True
            conn.execute(
                """
                INSERT INTO user_devices (user_id, hwid_hash, model, os, app, ip, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device.user_id,
                    device.hwid_hash,
                    device.model,
                    device.os,
                    device.app,
                    device.ip,
                    device.first_seen_at or device.last_seen_at,
                    device.last_seen_at,
                ),
            )
            return True

    def delete_device(self, user_id: str, hwid_hash: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM user_devices WHERE user_id = ? AND hwid_hash = ?",
                (user_id, hwid_hash),
            )
        return cur.rowcount > 0

    # --- Routing ---

    def list_routing_outbounds(self) -> list[RoutingOutbound]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM routing_outbounds ORDER BY id").fetchall()
        return [
            RoutingOutbound(
                id=r["id"],
                name=r["name"],
                type=r["type"],
                enabled=bool(r["enabled"]),
                settings=_loads(r["settings_json"]),
            )
            for r in rows
        ]

    def get_routing_outbound(self, outbound_id: str) -> RoutingOutbound | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM routing_outbounds WHERE id = ?", (outbound_id,)).fetchone()
        if r is None:
            return None
        return RoutingOutbound(
            id=r["id"],
            name=r["name"],
            type=r["type"],
            enabled=bool(r["enabled"]),
            settings=_loads(r["settings_json"]),
        )

    def upsert_routing_outbound(self, ob: RoutingOutbound) -> RoutingOutbound:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO routing_outbounds (id, name, type, enabled, settings_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    type = excluded.type,
                    enabled = excluded.enabled,
                    settings_json = excluded.settings_json
                """,
                (ob.id, ob.name, ob.type, int(ob.enabled), _dumps(ob.settings)),
            )
        return ob

    def list_routing_rules(self, *, enabled_only: bool = False) -> list[RoutingRule]:
        where = "WHERE enabled = 1" if enabled_only else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM routing_rules {where} ORDER BY priority, id",
            ).fetchall()
        return [
            RoutingRule(
                id=r["id"],
                priority=int(r["priority"]),
                label=r["label"],
                match_type=r["match_type"],
                match_value=r["match_value"],
                outbound_id=r["outbound_id"],
                enabled=bool(r["enabled"]),
            )
            for r in rows
        ]

    def create_routing_rule(self, rule: RoutingRule) -> RoutingRule:
        rid = rule.id or new_id(8)
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO routing_rules (id, priority, label, match_type, match_value, outbound_id, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (rid, rule.priority, rule.label, rule.match_type, rule.match_value, rule.outbound_id, int(rule.enabled)),
            )
        rule.id = rid
        return rule

    def update_routing_rule(self, rule: RoutingRule) -> RoutingRule:
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE routing_rules SET
                    priority = ?, label = ?, match_type = ?, match_value = ?,
                    outbound_id = ?, enabled = ?
                WHERE id = ?
                """,
                (
                    rule.priority,
                    rule.label,
                    rule.match_type,
                    rule.match_value,
                    rule.outbound_id,
                    int(rule.enabled),
                    rule.id,
                ),
            )
        return rule

    def delete_routing_rule(self, rule_id: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM routing_rules WHERE id = ?", (rule_id,))
        return cur.rowcount > 0

    # --- Traffic Buckets ---

    def add_traffic_delta(
        self,
        *,
        ts_bucket: int,
        granularity: str,
        node_id: str,
        user_id: str,
        inbound_id: str,
        rx_bytes: int,
        tx_bytes: int,
    ) -> None:
        if rx_bytes <= 0 and tx_bytes <= 0:
            return
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO traffic_buckets (ts_bucket, granularity, node_id, user_id, inbound_id, rx_bytes, tx_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ts_bucket, granularity, node_id, user_id, inbound_id) DO UPDATE SET
                    rx_bytes = rx_bytes + excluded.rx_bytes,
                    tx_bytes = tx_bytes + excluded.tx_bytes
                """,
                (ts_bucket, granularity, node_id, user_id, inbound_id, rx_bytes, tx_bytes),
            )

    def prune_traffic(self, *, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        hour_cutoff = ts - 30 * 86400
        day_cutoff = ts - 365 * 86400
        with self.transaction() as conn:
            c1 = conn.execute(
                "DELETE FROM traffic_buckets WHERE granularity = 'hour' AND ts_bucket < ?",
                (hour_cutoff,),
            )
            c2 = conn.execute(
                "DELETE FROM traffic_buckets WHERE granularity = 'day' AND ts_bucket < ?",
                (day_cutoff,),
            )
        return c1.rowcount + c2.rowcount

    # --- Security Bans ---

    def list_bans(self, *, active_only: bool = False, now: int | None = None) -> list[SecurityBan]:
        ts = int(time.time()) if now is None else now
        where = "WHERE expires_at IS NULL OR expires_at > ?" if active_only else ""
        params = (ts,) if active_only else ()
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM security_bans {where} ORDER BY created_at DESC",
                params,
            ).fetchall()
        return [
            SecurityBan(
                ip_cidr=r["ip_cidr"],
                source=r["source"],
                reason=r["reason"],
                created_at=int(r["created_at"]),
                expires_at=r["expires_at"],
            )
            for r in rows
        ]

    def upsert_ban(self, ban: SecurityBan) -> SecurityBan:
        created = ban.created_at or int(time.time())
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO security_bans (ip_cidr, source, reason, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ip_cidr) DO UPDATE SET
                    source = excluded.source,
                    reason = excluded.reason,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at
                """,
                (ban.ip_cidr, ban.source, ban.reason, created, ban.expires_at),
            )
        ban.created_at = created
        return ban

    def delete_ban(self, ip_cidr: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM security_bans WHERE ip_cidr = ?", (ip_cidr,))
        return cur.rowcount > 0

    # --- Jobs ---

    @staticmethod
    def _row_to_job(row: sqlite3.Row) -> Job:
        return Job(
            id=row["id"],
            kind=row["kind"],
            status=row["status"],
            summary=row["summary"],
            log_text=row["log_text"],
            created_at=int(row["created_at"]),
            finished_at=row["finished_at"],
        )

    def create_job(self, kind: str, *, status: str = "queued", summary: str = "") -> Job:
        jid = new_id(10)
        now = int(time.time())
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO jobs (id, kind, status, summary, log_text, created_at, finished_at)
                VALUES (?, ?, ?, ?, '', ?, NULL)
                """,
                (jid, kind, status, summary, now),
            )
        return Job(id=jid, kind=kind, status=status, summary=summary, log_text="", created_at=now, finished_at=None)

    def update_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        summary: str | None = None,
        log_text: str | None = None,
        finished_at: int | None = None,
    ) -> Job | None:
        with self.transaction() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if row is None:
                return None
            new_status = row["status"] if status is None else status
            new_summary = row["summary"] if summary is None else summary
            new_log = row["log_text"] if log_text is None else log_text
            new_fin = row["finished_at"] if finished_at is None else finished_at
            conn.execute(
                "UPDATE jobs SET status = ?, summary = ?, log_text = ?, finished_at = ? WHERE id = ?",
                (new_status, new_summary, new_log, new_fin, job_id),
            )
            return Job(
                id=job_id,
                kind=row["kind"],
                status=new_status,
                summary=new_summary,
                log_text=new_log,
                created_at=int(row["created_at"]),
                finished_at=new_fin,
            )

    def get_job(self, job_id: str) -> Job | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        return self._row_to_job(row) if row is not None else None

    def list_jobs(self, limit: int = 50) -> list[Job]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM jobs ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_job(r) for r in rows]

    def prune_jobs(self, keep: int = 200) -> int:
        with self.transaction() as conn:
            cur = conn.execute(
                """
                DELETE FROM jobs WHERE id NOT IN (
                    SELECT id FROM jobs ORDER BY created_at DESC, rowid DESC LIMIT ?
                )
                """,
                (keep,),
            )
        return cur.rowcount

    # --- Wave 2 Helpers ---

    def add_user_traffic(self, user_id: str, delta_bytes: int) -> None:
        if delta_bytes <= 0:
            return
        with self.transaction() as conn:
            conn.execute(
                "UPDATE users SET used_bytes = used_bytes + ? WHERE id = ?",
                (int(delta_bytes), user_id),
            )

    def list_user_creds(self, user_id: str) -> dict[tuple[str, str], dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT user_id, inbound_id, creds_json FROM user_inbounds WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        return {(r["user_id"], r["inbound_id"]): _loads(r["creds_json"]) for r in rows}

    def get_device(self, user_id: str, hwid_hash: str) -> UserDevice | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM user_devices WHERE user_id = ? AND hwid_hash = ?",
                (user_id, hwid_hash),
            ).fetchone()
        if row is None:
            return None
        return UserDevice(
            user_id=row["user_id"],
            hwid_hash=row["hwid_hash"],
            model=row["model"],
            os=row["os"],
            app=row["app"],
            ip=row["ip"],
            first_seen_at=int(row["first_seen_at"]),
            last_seen_at=int(row["last_seen_at"]),
        )

    def count_devices(self, user_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM user_devices WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def query_traffic_series(
        self,
        granularity: str,
        since_ts: int,
        *,
        node_id: str = "",
        user_id: str | None = None,
        inbound_id: str | None = None,
        only_user_rows: bool = False,
        only_inbound_rows: bool = False,
    ) -> list[dict[str, Any]]:
        clauses = ["granularity = ?", "ts_bucket >= ?"]
        params: list[Any] = [granularity, int(since_ts)]
        if node_id:
            clauses.append("node_id = ?")
            params.append(node_id)
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        elif only_user_rows:
            clauses.append("user_id != ''")
        if inbound_id is not None:
            clauses.append("inbound_id = ?")
            params.append(inbound_id)
        elif only_inbound_rows:
            clauses.append("inbound_id != ''")
        where = " AND ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT ts_bucket, SUM(rx_bytes) AS rx_bytes, SUM(tx_bytes) AS tx_bytes
                FROM traffic_buckets
                WHERE {where}
                GROUP BY ts_bucket
                ORDER BY ts_bucket ASC
                """,
                params,
            ).fetchall()
        return [
            {
                "ts_bucket": int(r["ts_bucket"]),
                "rx_bytes": int(r["rx_bytes"] or 0),
                "tx_bytes": int(r["tx_bytes"] or 0),
            }
            for r in rows
        ]

    def total_traffic_since(
        self,
        granularity: str,
        since_ts: int,
        *,
        node_id: str = "",
        only_inbound_rows: bool = True,
    ) -> dict[str, int]:
        clauses = ["granularity = ?", "ts_bucket >= ?"]
        params: list[Any] = [granularity, int(since_ts)]
        if node_id:
            clauses.append("node_id = ?")
            params.append(node_id)
        if only_inbound_rows:
            clauses.append("inbound_id != ''")
        where = " AND ".join(clauses)
        with self._lock:
            row = self._conn.execute(
                f"SELECT COALESCE(SUM(rx_bytes), 0) AS rx, COALESCE(SUM(tx_bytes), 0) AS tx FROM traffic_buckets WHERE {where}",
                params,
            ).fetchone()
        return {"rx_bytes": int(row["rx"]), "tx_bytes": int(row["tx"])}

    def get_subscription_sequence(self) -> int:
        val = self.get_setting("subscription_sequence", {"seq": 1})
        try:
            seq = int(val.get("seq", 1))
        except (TypeError, ValueError):
            seq = 1
        return max(1, seq)

    def next_subscription_sequence(self) -> int:
        with self.transaction():
            seq = self.get_subscription_sequence() + 1
            self.set_setting("subscription_sequence", {"seq": seq})
            return seq

    def quick_check(self) -> tuple[bool, str]:
        with self._lock:
            rows = self._conn.execute("PRAGMA quick_check").fetchall()
        msgs = [str(r[0]) for r in rows]
        ok = len(msgs) == 1 and msgs[0].lower() == "ok"
        return ok, "; ".join(msgs) if msgs else "empty result"

    def restore_from(self, src: Path) -> None:
        """Safely validate and hot-restore a SQLite backup over the active WAL DB."""
        src_path = Path(src)
        if not src_path.is_file():
            raise FileNotFoundError(f"backup file not found: {src_path}")
        check_conn: sqlite3.Connection | None = None
        try:
            check_conn = sqlite3.connect(f"file:{src_path.resolve()}?mode=ro", uri=True)
            rows = check_conn.execute("PRAGMA quick_check").fetchall()
            msgs = [str(r[0]) for r in rows]
            ok = len(msgs) == 1 and msgs[0].lower() == "ok"
            if not ok:
                raise ValueError(f"backup failed quick_check: {'; '.join(msgs) if msgs else 'empty result'}")
        except sqlite3.Error as exc:
            raise ValueError(f"backup failed quick_check: {exc}") from exc
        finally:
            if check_conn is not None:
                check_conn.close()

        if str(self.path) == ":memory:":
            return

        with self._lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            self._conn.close()
            for suffix in ("-wal", "-shm"):
                sidecar = self.path.with_name(f"{self.path.name}{suffix}")
                if sidecar.exists():
                    with contextlib.suppress(OSError):
                        sidecar.unlink()
            tmp = self.path.with_name(f".{self.path.name}.restore-{os.getpid()}")
            shutil.copy2(src_path, tmp)
            os.replace(tmp, self.path)
            self._conn = sqlite3.connect(
                str(self.path),
                check_same_thread=False,
                isolation_level=None,
            )
            self._conn.row_factory = sqlite3.Row
            self._configure()
            self._migrate()
