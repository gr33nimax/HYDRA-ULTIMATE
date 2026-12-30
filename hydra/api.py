"""FastAPI control-plane daemon (hydrad): REST/SSE API, auth/TOTP/CSRF, subscriptions, webcam, static panel."""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import struct
import threading
import time
import urllib.parse
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)

from hydra.cli import DEFAULT_BACKUP_DIR, DEFAULT_DB_PATH, hash_password, verify_password
from hydra.db import Database, generate_jwe_key
from hydra.decoy.static import list_themes
from hydra.decoy.webcam import WebcamManager, render_player_html
from hydra.diagnostics import run_diagnostics
from hydra.firewall import apply_nftables
from hydra.hydractl import DEFAULT_HYDRACTL_SOCKET, HydraCtlClient, HydraCtlError
from hydra.models import Inbound, Node, RenderContext, RoutingOutbound, RoutingRule, User
from hydra.node_agent import collect_host_metrics
from hydra.nodes import (
    DEFAULT_NODE_CA_DIR,
    NodeCA,
    NodeHub,
    cascade_extra_users_for_inbound,
    enroll_node,
    list_cascades,
    normalize_and_enrich_cascades,
    public_cascade_dict,
    render_node_install_script,
)
from hydra.protocols import get_driver, schemas_json
from hydra.protocols.amneziawg import CARRIER_OVERRIDES, STRATEGIES, generate_awg_preset
from hydra.protocols.crypto import generate_password, generate_preshared_key, generate_short_id, generate_x25519_keypair
from hydra.routing import BUILTIN_RULE_SETS, DNS_PRESETS, render_dns, test_routing
from hydra.runtime import (
    DEFAULT_CADDY_STORAGE_DIR,
    DEFAULT_NFT_CONFIG_PATH,
    ApplyEngine,
    JobRunner,
    collect_tls_domains,
    preflight_check,
    render_firewall,
    sync_caddy_certs,
    sync_inbound_users,
)
from hydra.security import LoginRateLimiter, SecurityManager, get_fail2ban_status, redact_config, redact_text
from hydra.stats import StatsCollector, overview_summary, traffic_series
from hydra.subscriptions import (
    build_subscription_url,
    collect_user_endpoints,
    export_individual_configs,
    serve_subscription,
)
from hydra.telegram import TelegramBotService
from hydra.vk_auth import VkQrAuthManager

SESSION_COOKIE_NAME = "hydra_session"
SESSION_TTL_SEC = 86400
_BACKUP_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.db$")
_DEFAULT_WEB_DIR = Path(__file__).resolve().parent / "web"
_DEFAULT_CERT_DIR = Path("/var/lib/hydra/certs")
_DEFAULT_DECOY_DIR = Path("/var/lib/hydra/decoys")


# --- Pure stdlib RFC 6238 TOTP ---


def generate_totp_secret() -> str:
    """Return 20 random bytes encoded as unpadded base32."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, *, for_time: int | None = None, step: int = 30, digits: int = 6) -> str:
    cleaned = secret.strip().replace(" ", "").upper()
    padded = cleaned + "=" * (-len(cleaned) % 8)
    key = base64.b32decode(padded, casefold=True)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = struct.pack(">Q", ts // step)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp(secret: str, code: str, *, window: int = 1, step: int = 30, now: int | None = None) -> bool:
    cleaned = str(code or "").strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6 or not secret:
        return False
    ts = int(time.time()) if now is None else int(now)
    matched = False
    for delta in range(-window, window + 1):
        try:
            candidate = totp_code(secret, for_time=ts + delta * step, step=step)
        except Exception:
            return False
        if hmac.compare_digest(candidate, cleaned):
            matched = True
    return matched


def totp_uri(secret: str, *, account: str = "admin", issuer: str = "HYDRA") -> str:
    label = urllib.parse.quote(f"{issuer}:{account}", safe="")
    qs = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": "6", "period": "30"})
    return f"otpauth://totp/{label}?{qs}"


# --- Sessions & CSRF ---


class SessionManager:
    """Thread-safe in-memory session store with per-session CSRF token."""

    def __init__(self, *, ttl_sec: int = SESSION_TTL_SEC, max_sessions: int = 256) -> None:
        self.ttl_sec = ttl_sec
        self.max_sessions = max_sessions
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}

    def _prune(self, now: float) -> None:
        expired = [k for k, v in self._sessions.items() if float(v["expires_at"]) <= now]
        for k in expired:
            self._sessions.pop(k, None)
        while len(self._sessions) >= self.max_sessions:
            oldest = min(self._sessions.items(), key=lambda kv: kv[1]["created_at"])[0]
            self._sessions.pop(oldest, None)

    def create(self, *, now: float | None = None) -> tuple[str, str]:
        ts = time.time() if now is None else now
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        with self._lock:
            self._prune(ts)
            self._sessions[sid] = {"csrf": csrf, "created_at": ts, "expires_at": ts + self.ttl_sec}
        return sid, csrf

    def get(self, sid: str | None, *, now: float | None = None) -> dict[str, Any] | None:
        if not sid:
            return None
        ts = time.time() if now is None else now
        with self._lock:
            entry = self._sessions.get(sid)
            if entry is None:
                return None
            if float(entry["expires_at"]) <= ts:
                self._sessions.pop(sid, None)
                return None
            return dict(entry)

    def revoke(self, sid: str | None) -> None:
        if not sid:
            return
        with self._lock:
            self._sessions.pop(sid, None)

    def revoke_all(self, *, keep_sid: str | None = None) -> None:
        with self._lock:
            if keep_sid and keep_sid in self._sessions:
                kept = self._sessions[keep_sid]
                self._sessions = {keep_sid: kept}
            else:
                self._sessions.clear()


# --- Secret Path ASGI Middleware ---


def _normalize_secret_path(raw: str | None) -> str:
    text = str(raw or "/p/hydra").strip()
    if not text.startswith("/"):
        text = "/" + text
    text = text.rstrip("/")
    return text or "/p/hydra"


class SecretPathMiddleware:
    """Enforces dynamic panel secret URL prefix and adds strict security headers."""

    _PUBLIC_EXACT = ("/healthz",)
    _PUBLIC_PREFIXES = ("/sub/", "/internal/decoy/webcam/", "/ws/node")

    def __init__(self, app: Any, db: Database, *, enforce: bool = True) -> None:
        self.app = app
        self.db = db
        self.enforce = enforce

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or "/"
        is_public = path in self._PUBLIC_EXACT or any(path.startswith(p) for p in self._PUBLIC_PREFIXES)

        async def _send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start" and not path.startswith("/internal/decoy/webcam/"):
                headers = list(message.get("headers") or [])
                existing = {k.lower() for k, _ in headers}
                for key, val in (
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                ):
                    if key not in existing:
                        headers.append((key, val))
                message = {**message, "headers": headers}
            await send(message)

        if is_public or not self.enforce:
            await self.app(scope, receive, _send_with_headers)
            return

        panel_cfg = self.db.get_setting("panel", {})
        secret_path = _normalize_secret_path(panel_cfg.get("secret_path"))
        raw_prev = str(panel_cfg.get("prev_secret_path") or "").strip()
        allowed_paths = [secret_path]
        if raw_prev:
            prev_path = _normalize_secret_path(raw_prev)
            if prev_path not in allowed_paths:
                allowed_paths.append(prev_path)

        for candidate in allowed_paths:
            if path == candidate:
                resp = RedirectResponse(url=f"{candidate}/", status_code=308)
                await resp(scope, receive, _send_with_headers)
                return
            if path.startswith(candidate + "/"):
                stripped = path[len(candidate) :] or "/"
                new_scope = dict(scope)
                new_scope["path"] = stripped
                new_scope["root_path"] = (scope.get("root_path") or "") + candidate
                await self.app(new_scope, receive, _send_with_headers)
                return

        resp = JSONResponse({"detail": "not found"}, status_code=404)
        await resp(scope, receive, _send_with_headers)


# --- Runtime Container ---


@dataclass
class AppRuntime:
    db: Database
    hydractl: HydraCtlClient | None = None
    security: SecurityManager = field(init=False)
    rate_limiter: LoginRateLimiter = field(init=False)
    stats: StatsCollector | None = None
    apply_engine: ApplyEngine | None = None
    job_runner: JobRunner | None = None
    webcam: WebcamManager | None = None
    sessions: SessionManager = field(default_factory=SessionManager)
    web_dir: Path = _DEFAULT_WEB_DIR
    backup_dir: Path = DEFAULT_BACKUP_DIR
    cert_dir: Path = _DEFAULT_CERT_DIR
    decoy_dir: Path = _DEFAULT_DECOY_DIR
    caddy_storage_dir: Path = DEFAULT_CADDY_STORAGE_DIR
    ca_dir: Path = DEFAULT_NODE_CA_DIR
    nft_path: Path = DEFAULT_NFT_CONFIG_PATH
    caddy_log_path: Path = Path("/var/log/caddy-l4/decoy-access.json")
    enable_background_tasks: bool = False
    telegram_transport: Any = None
    vk_auth: VkQrAuthManager = field(default_factory=VkQrAuthManager)
    node_ca: NodeCA = field(init=False)
    node_hub: NodeHub = field(init=False)
    telegram_bot: TelegramBotService = field(init=False)
    job_events: dict[str, list[str]] = field(default_factory=dict)
    _events_lock: threading.Lock = field(default_factory=threading.Lock)
    _local_prev_cpu: tuple[int, int] | None = field(default=None, init=False, repr=False)
    _local_metrics_at: float = field(default=0.0, init=False, repr=False)

    def __post_init__(self) -> None:
        self.security = SecurityManager(self.db, apply_nft_fn=self._apply_nft_safe)
        self.rate_limiter = LoginRateLimiter(self.security, max_attempts=5, window_sec=60, ban_ttl_sec=900)
        self.node_ca = NodeCA(self.ca_dir)
        self.node_hub = NodeHub(self.db, self.node_ca)
        if self.stats is None and self.hydractl is not None:
            self.stats = StatsCollector(self.db, self.hydractl)
        if self.webcam is None:
            self.webcam = WebcamManager()
        if self.apply_engine is None:
            self.apply_engine = ApplyEngine(
                self.db,
                nft_config_path=self.nft_path,
                decoy_dir=self.decoy_dir,
                cert_dir=self.cert_dir,
                caddy_storage_dir=self.caddy_storage_dir,
                node_ca_cert_path=str(self.node_ca.ca_cert_path),
                on_event=self.record_job_event,
                remote_apply_fn=self._push_remote_apply,
                connected_nodes_fn=self.node_hub.connected_node_ids,
            )
        else:
            prev_cb = self.apply_engine._on_event

            def _chained(job_id: str, msg: str) -> None:
                self.record_job_event(job_id, msg)
                if prev_cb is not None:
                    prev_cb(job_id, msg)

            self.apply_engine._on_event = _chained
            if self.apply_engine._remote_apply_fn is None:
                self.apply_engine._remote_apply_fn = self._push_remote_apply
            if self.apply_engine._connected_nodes_fn is None:
                self.apply_engine._connected_nodes_fn = self.node_hub.connected_node_ids
        if self.job_runner is None:
            self.job_runner = JobRunner(self.db, self.apply_engine)
        self.telegram_bot = TelegramBotService(
            self.db,
            self.security,
            hydractl=self.hydractl,
            job_runner=self.job_runner,
            hot_sync_fn=self.hot_sync_all,
            ensure_user_creds_fn=_ensure_creds_for_user,
            transport_fn=self.telegram_transport,
        )

    def refresh_local_metrics(self, *, force: bool = False) -> None:
        now_mono = time.monotonic()
        if not force and self._local_metrics_at > 0 and (now_mono - self._local_metrics_at) < 5.0:
            return
        local = self.db.get_node("local")
        if local is None:
            return
        metrics, self._local_prev_cpu = collect_host_metrics(prev_cpu=self._local_prev_cpu)
        local.cpu_pct = float(metrics.get("cpu_pct") or 0.0)
        local.ram_pct = float(metrics.get("ram_pct") or 0.0)
        local.disk_pct = float(metrics.get("disk_pct") or 0.0)
        local.uptime_sec = int(metrics.get("uptime_sec") or 0)
        local.status = "online"
        local.last_seen_at = int(time.time())
        self.db.upsert_node(local)
        self._local_metrics_at = now_mono

    def _push_remote_apply(self, node_id: str, job_id: str) -> tuple[bool, str]:
        bundle = preflight_check(
            self.db,
            node_id=node_id,
            cert_dir=str(self.cert_dir),
            decoy_dir=str(self.decoy_dir),
            caddy_storage_dir=str(self.caddy_storage_dir),
        )
        l4_routes = bundle.caddy_config.get("apps", {}).get("layer4", {}).get("servers", {}).get("edge443", {}).get("routes") or []
        http_routes = bundle.caddy_config.get("apps", {}).get("http", {}).get("servers", {}).get("tls_internal", {}).get("routes") or []
        payload = {
            "singbox_config": bundle.hydracore_config,
            "caddy_config": bundle.caddy_config if (l4_routes or http_routes) else None,
            "nft_script": bundle.nft_script,
        }
        return self.node_hub.push_apply_sync(node_id, job_id, payload)

    def _apply_nft_safe(self) -> None:
        if not self.nft_path.parent.exists():
            return
        try:
            script = render_firewall(self.db)
            self.nft_path.write_text(script, encoding="utf-8")
            apply_nftables(str(self.nft_path))
        except Exception:
            pass

    def record_job_event(self, job_id: str, message: str) -> None:
        with self._events_lock:
            self.job_events.setdefault(job_id, []).append(message)

    def get_job_events_slice(self, job_id: str, start: int) -> list[str]:
        with self._events_lock:
            lines = self.job_events.get(job_id) or []
            return list(lines[start:])

    def healthy_calls_links(self) -> dict[str, tuple[str, ...]]:
        out: dict[str, tuple[str, ...]] = dict(self.node_hub.healthy_calls_links())
        if self.hydractl is None:
            return out
        for ib in self.db.list_inbounds(enabled_only=True):
            if ib.protocol != "calls" or ib.node_id != "local":
                continue
            try:
                status = self.hydractl.calls_pool(ib.tag)
                if int(status.get("active_count") or 0) > 0:
                    links = tuple(str(x) for x in (status.get("join_links") or []) if x)
                    if links:
                        out[ib.tag] = links
            except Exception:
                continue
        return out

    def hot_sync_all(self, *, kick_user: str = "") -> None:
        now = int(time.time())
        all_users = self.db.list_users()
        all_creds = self.db.list_all_user_creds()
        for ib in self.db.list_inbounds(enabled_only=True):
            if ib.node_id == "local":
                if self.hydractl is None:
                    continue
                try:
                    sync_inbound_users(self.db, self.hydractl, ib.id, kick_removed=True)
                except Exception:
                    continue
            elif self.node_hub.is_connected(ib.node_id):
                try:
                    driver = get_driver(ib.protocol)
                    if not driver.supports_hot_sync:
                        continue
                    node = self.db.get_node(ib.node_id)
                    if node is None:
                        continue
                    disallowed = {
                        ui.user_id
                        for ui in self.db.list_user_inbounds_for_inbound(ib.id)
                        if not ui.allowed
                    }
                    active_users = [u for u in all_users if u.is_usable(now) and u.id not in disallowed]
                    extra_users = cascade_extra_users_for_inbound(self.db, ib, active_users)
                    ctx = RenderContext(node=node, user_creds=all_creds)
                    payload = driver.render_sync_payload(ib, [*active_users, *extra_users], ctx)
                    if payload is not None:
                        tag, body = payload
                        self.node_hub.send_sync_users_sync(ib.node_id, tag, body, kick_removed=True)
                except Exception:
                    continue
        if kick_user:
            for nid in self.node_hub.connected_node_ids():
                with contextlib.suppress(Exception):
                    self.node_hub.send_kick_sync(nid, user=kick_user)


# --- Serialization Helpers ---


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "127.0.0.1"
    try:
        peer_addr = ipaddress.ip_address(peer)
        is_loopback = peer_addr.is_loopback
    except ValueError:
        is_loopback = False
    if is_loopback:
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",", 1)[0].strip()
    return peer


def _is_https(request: Request) -> bool:
    xfp = request.headers.get("x-forwarded-proto", "").lower()
    return request.url.scheme == "https" or xfp == "https"


def _inbound_to_dict(ib: Inbound) -> dict[str, Any]:
    return {
        "id": ib.id,
        "node_id": ib.node_id,
        "tag": ib.tag,
        "name": ib.name,
        "protocol": ib.protocol,
        "enabled": ib.enabled,
        "listen_port": ib.listen_port,
        "internal_port": ib.internal_port,
        "domain": ib.domain,
        "settings": dict(ib.settings),
        "sort_order": ib.sort_order,
        "created_at": ib.created_at,
    }


def _user_to_dict(db: Database, user: User, *, sub_domain: str, include_detail: bool = False, calls_links: dict[str, tuple[str, ...]] | None = None) -> dict[str, Any]:
    disallowed = sorted(db.list_disallowed_inbound_ids(user.id))
    data: dict[str, Any] = {
        "id": user.id,
        "name": user.name,
        "uuid": user.uuid,
        "status": user.status,
        "quota_bytes": user.quota_bytes,
        "used_bytes": user.used_bytes,
        "expires_at": user.expires_at,
        "hwid_limit": user.hwid_limit,
        "created_at": user.created_at,
        "sub_url": build_subscription_url(user, sub_domain),
        "device_count": db.count_devices(user.id),
        "disallowed_inbound_ids": disallowed,
    }
    if include_detail:
        data["devices"] = [
            {
                "hwid_hash": d.hwid_hash,
                "model": d.model,
                "os": d.os,
                "app": d.app,
                "ip": d.ip,
                "first_seen_at": d.first_seen_at,
                "last_seen_at": d.last_seen_at,
            }
            for d in db.list_devices(user.id)
        ]
        eps = collect_user_endpoints(db, user, calls_join_links=calls_links)
        data["individual_configs"] = export_individual_configs(eps)
    return data


def _node_to_dict(node: Node) -> dict[str, Any]:
    return {
        "id": node.id,
        "name": node.name,
        "role": node.role,
        "host": node.host,
        "status": node.status,
        "in_subscription": node.in_subscription,
        "agent_cert_fp": node.agent_cert_fp,
        "cpu_pct": node.cpu_pct,
        "ram_pct": node.ram_pct,
        "disk_pct": node.disk_pct,
        "uptime_sec": node.uptime_sec,
        "ping_ms": node.ping_ms,
        "meta": dict(node.meta),
        "last_seen_at": node.last_seen_at,
    }


def _outbound_to_dict(ob: RoutingOutbound) -> dict[str, Any]:
    return {"id": ob.id, "name": ob.name, "type": ob.type, "enabled": ob.enabled, "settings": dict(ob.settings)}


def _rule_to_dict(r: RoutingRule) -> dict[str, Any]:
    return {
        "id": r.id,
        "priority": r.priority,
        "label": r.label,
        "match_type": r.match_type,
        "match_value": r.match_value,
        "outbound_id": r.outbound_id,
        "enabled": r.enabled,
    }


def _job_to_dict(job: Any) -> dict[str, Any]:
    return {
        "id": job.id,
        "kind": job.kind,
        "status": job.status,
        "summary": redact_text(job.summary),
        "log_text": redact_text(job.log_text),
        "created_at": job.created_at,
        "finished_at": job.finished_at,
    }


def _ensure_creds_for_inbound(db: Database, ib: Inbound) -> None:
    driver = get_driver(ib.protocol)
    all_existing = [ui.creds for ui in db.list_user_inbounds_for_inbound(ib.id)]
    for user in db.list_users():
        current = db.get_user_inbound(user.id, ib.id)
        existing_creds = current.creds if current else {}
        new_creds = driver.ensure_user_creds(ib, user, existing_creds, all_existing)
        if new_creds != existing_creds:
            db.set_user_inbound(user.id, ib.id, allowed=current.allowed if current else True, creds=new_creds)
            all_existing.append(new_creds)


def _ensure_creds_for_user(db: Database, user: User) -> None:
    for ib in db.list_inbounds():
        driver = get_driver(ib.protocol)
        all_existing = [ui.creds for ui in db.list_user_inbounds_for_inbound(ib.id)]
        current = db.get_user_inbound(user.id, ib.id)
        existing_creds = current.creds if current else {}
        new_creds = driver.ensure_user_creds(ib, user, existing_creds, all_existing)
        if new_creds != existing_creds:
            db.set_user_inbound(user.id, ib.id, allowed=current.allowed if current else True, creds=new_creds)


# --- App Factory ---


def create_app(runtime: AppRuntime, *, enforce_secret_path: bool = True) -> Any:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        runtime.node_hub.bind_loop(asyncio.get_running_loop())
        task: asyncio.Task[None] | None = None
        tg_task: asyncio.Task[None] | None = None
        if runtime.enable_background_tasks:
            async def _bg_loop() -> None:
                caddy_offset = 0
                while True:
                    with contextlib.suppress(Exception):
                        await asyncio.to_thread(runtime.refresh_local_metrics, force=True)
                    with contextlib.suppress(Exception):
                        doms = collect_tls_domains(runtime.db, node_id="local")
                        if doms:
                            await asyncio.to_thread(sync_caddy_certs, doms, runtime.caddy_storage_dir, runtime.cert_dir)
                    if runtime.stats is not None:
                        with contextlib.suppress(Exception):
                            await asyncio.to_thread(runtime.stats.poll_once)
                    if runtime.webcam is not None:
                        with contextlib.suppress(Exception):
                            await runtime.webcam.reap_idle()
                    if runtime.caddy_log_path.exists():
                        with contextlib.suppress(Exception):
                            caddy_offset, _ = await asyncio.to_thread(
                                runtime.security.poll_caddy_log_file,
                                runtime.caddy_log_path,
                                offset=caddy_offset,
                            )
                    down_nodes = runtime.node_hub.check_stale_nodes()
                    for dnode in down_nodes:
                        with contextlib.suppress(Exception):
                            await runtime.telegram_bot.notify_node_down(dnode)
                    with contextlib.suppress(Exception):
                        await runtime.telegram_bot.check_user_notifications()
                    await asyncio.sleep(15)

            task = asyncio.create_task(_bg_loop())
            tg_task = asyncio.create_task(runtime.telegram_bot.run_forever())
        try:
            yield
        finally:
            for t in (task, tg_task):
                if t is not None:
                    t.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await t
            if runtime.webcam is not None:
                await runtime.webcam.stop_all()

    app = FastAPI(title="HYDRA", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    def _require_auth(request: Request) -> dict[str, Any]:
        sid = request.cookies.get(SESSION_COOKIE_NAME)
        sess = runtime.sessions.get(sid)
        if sess is None:
            raise HTTPException(status_code=401, detail="authentication required")
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            csrf_hdr = request.headers.get("x-csrf-token", "")
            if not csrf_hdr or not hmac.compare_digest(csrf_hdr, str(sess["csrf"])):
                raise HTTPException(status_code=403, detail="invalid CSRF token")
        return {"sid": sid, "csrf": sess["csrf"]}

    def _set_session_cookie(response: Response, sid: str, request: Request) -> None:
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=sid,
            httponly=True,
            samesite="strict",
            secure=_is_https(request),
            max_age=SESSION_TTL_SEC,
            path="/",
        )

    async def _json_body(request: Request) -> dict[str, Any]:
        try:
            raw = await request.json()
        except Exception:
            return {}
        return raw if isinstance(raw, dict) else {}

    # --- Public Endpoints ---

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/ws/node/install.sh")
    async def node_install_script() -> PlainTextResponse:
        panel_domain = str(runtime.db.get_setting("panel", {}).get("domain") or "PANEL_HOST")
        return PlainTextResponse(render_node_install_script(panel_domain), media_type="text/x-shellscript")

    @app.get("/ws/node/agent.py")
    async def node_agent_script() -> PlainTextResponse:
        agent_path = Path(__file__).resolve().parent / "node_agent.py"
        src = agent_path.read_text(encoding="utf-8")
        if not src.startswith("#!"):
            src = "#!/usr/bin/env python3\n" + src
        return PlainTextResponse(src, media_type="text/x-python")

    @app.post("/ws/node/enroll", status_code=201)
    async def node_enroll(request: Request) -> JSONResponse:
        body = await _json_body(request)
        panel_domain = str(runtime.db.get_setting("panel", {}).get("domain") or "")
        host = str(body.get("host") or "").strip() or _client_ip(request)
        try:
            creds = enroll_node(
                runtime.db,
                runtime.node_ca,
                token=str(body.get("token") or ""),
                host=host,
                panel_domain=panel_domain,
                role=str(body.get("role") or "edge"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(creds, status_code=201)

    @app.websocket("/ws/node")
    async def ws_node(ws: WebSocket) -> None:
        node = runtime.node_hub.authenticate_ws(ws.headers)
        if node is None:
            await ws.close(code=4403)
            return
        await ws.accept()
        runtime.node_hub.register(node.id, ws)
        try:
            while True:
                msg = await ws.receive_json()
                if not isinstance(msg, dict):
                    continue
                reply = runtime.node_hub.handle_message(node.id, msg)
                if reply is not None:
                    await ws.send_json(reply)
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            runtime.node_hub.unregister(node.id, ws)

    @app.get("/sub/{token}")
    async def get_subscription(token: str, request: Request) -> Response:
        calls_links = runtime.healthy_calls_links()
        hwid = request.headers.get("x-hydra-hwid") or request.headers.get("x-hwid") or ""
        res = serve_subscription(
            runtime.db,
            token,
            user_agent=request.headers.get("user-agent", ""),
            accept=request.headers.get("accept", ""),
            explicit_format=request.query_params.get("format", ""),
            hwid=hwid,
            device_model=request.headers.get("x-device-model", ""),
            device_os=request.headers.get("x-device-os", ""),
            client_ip=_client_ip(request),
            calls_join_links=calls_links,
        )
        return Response(content=res.body, status_code=res.status_code, media_type=res.content_type, headers=res.headers)

    def _find_webcam_inbound(inbound_id: str) -> Inbound:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None or not ib.enabled or ib.protocol != "vless_cdn":
            raise HTTPException(status_code=404, detail="not found")
        if str(ib.settings.get("decoy_kind") or "static") != "webcam":
            raise HTTPException(status_code=404, detail="not found")
        return ib

    @app.get("/internal/decoy/webcam/{inbound_id}")
    @app.get("/internal/decoy/webcam/{inbound_id}/")
    async def webcam_page(inbound_id: str) -> HTMLResponse:
        ib = _find_webcam_inbound(inbound_id)
        return HTMLResponse(content=render_player_html(ib), headers={"Cache-Control": "no-store"})

    @app.get("/internal/decoy/webcam/{inbound_id}/index.m3u8")
    async def webcam_playlist(inbound_id: str) -> Response:
        ib = _find_webcam_inbound(inbound_id)
        assert runtime.webcam is not None
        data = await runtime.webcam.get_playlist(ib)
        if data is None:
            raise HTTPException(status_code=503, detail="stream unavailable")
        return Response(content=data, media_type="application/vnd.apple.mpegurl", headers={"Cache-Control": "no-store"})

    @app.get("/internal/decoy/webcam/{inbound_id}/seg/{filename}")
    async def webcam_segment(inbound_id: str, filename: str) -> Response:
        ib = _find_webcam_inbound(inbound_id)
        assert runtime.webcam is not None
        data = runtime.webcam.read_segment(ib.id, filename)
        if data is None:
            raise HTTPException(status_code=404, detail="segment not found")
        return Response(content=data, media_type="video/mp2t", headers={"Cache-Control": "max-age=60"})

    # --- Auth ---

    @app.get("/api/auth/me")
    async def auth_me(request: Request) -> dict[str, Any]:
        panel = runtime.db.get_setting("panel", {})
        setup_required = not bool(panel.get("password_hash"))
        sess = runtime.sessions.get(request.cookies.get(SESSION_COOKIE_NAME))
        if sess is None:
            return {
                "authenticated": False,
                "setup_required": setup_required,
                "totp_enabled": bool(panel.get("totp_enabled")),
            }
        return {
            "authenticated": True,
            "setup_required": setup_required,
            "totp_enabled": bool(panel.get("totp_enabled")),
            "csrf_token": sess["csrf"],
            "secret_path": _normalize_secret_path(panel.get("secret_path")),
        }

    @app.post("/api/auth/setup")
    async def auth_setup(request: Request) -> JSONResponse:
        panel = runtime.db.get_setting("panel", {})
        if panel.get("password_hash"):
            raise HTTPException(status_code=403, detail="panel already initialized")
        body = await _json_body(request)
        pw = str(body.get("password") or "")
        if len(pw) < 8:
            raise HTTPException(status_code=400, detail="password must be at least 8 characters")
        panel["password_hash"] = hash_password(pw)
        runtime.db.set_setting("panel", panel)
        sid, csrf = runtime.sessions.create()
        resp = JSONResponse({"authenticated": True, "csrf_token": csrf})
        _set_session_cookie(resp, sid, request)
        return resp

    @app.post("/api/auth/login")
    async def auth_login(request: Request) -> JSONResponse:
        ip = _client_ip(request)
        if not runtime.rate_limiter.check(ip):
            raise HTTPException(status_code=429, detail="too many attempts")
        panel = runtime.db.get_setting("panel", {})
        pw_hash = str(panel.get("password_hash") or "")
        if not pw_hash:
            raise HTTPException(status_code=400, detail="setup required")
        body = await _json_body(request)
        pw = str(body.get("password") or "")
        code = str(body.get("code") or "")
        if not verify_password(pw, pw_hash):
            allowed = runtime.rate_limiter.record_failure(ip)
            raise HTTPException(status_code=401 if allowed else 429, detail="invalid credentials")
        if panel.get("totp_enabled"):
            secret = str(panel.get("totp_secret") or "")
            if not verify_totp(secret, code):
                allowed = runtime.rate_limiter.record_failure(ip)
                raise HTTPException(status_code=401 if allowed else 429, detail="invalid totp code")
        runtime.rate_limiter.record_success(ip)
        sid, csrf = runtime.sessions.create()
        resp = JSONResponse({"authenticated": True, "csrf_token": csrf})
        _set_session_cookie(resp, sid, request)
        return resp

    @app.post("/api/auth/logout")
    async def auth_logout(sess: dict[str, Any] = Depends(_require_auth)) -> JSONResponse:
        runtime.sessions.revoke(sess["sid"])
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
        return resp

    @app.post("/api/auth/password")
    async def auth_password(request: Request, sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        cur_pw = str(body.get("current_password") or "")
        new_pw = str(body.get("new_password") or "")
        panel = runtime.db.get_setting("panel", {})
        if not verify_password(cur_pw, str(panel.get("password_hash") or "")):
            raise HTTPException(status_code=400, detail="current password is incorrect")
        if len(new_pw) < 8:
            raise HTTPException(status_code=400, detail="new password must be at least 8 characters")
        panel["password_hash"] = hash_password(new_pw)
        runtime.db.set_setting("panel", panel)
        runtime.sessions.revoke_all(keep_sid=sess["sid"])
        return {"ok": True}

    @app.post("/api/auth/totp")
    async def auth_totp(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        action = str(body.get("action") or "").strip().lower()
        panel = runtime.db.get_setting("panel", {})
        if action == "begin":
            secret = generate_totp_secret()
            panel["totp_pending_secret"] = secret
            runtime.db.set_setting("panel", panel)
            return {"secret": secret, "uri": totp_uri(secret)}
        if action == "confirm":
            pending = str(panel.get("totp_pending_secret") or "")
            if not pending or not verify_totp(pending, str(body.get("code") or "")):
                raise HTTPException(status_code=400, detail="invalid totp code")
            panel["totp_secret"] = pending
            panel["totp_enabled"] = True
            panel.pop("totp_pending_secret", None)
            runtime.db.set_setting("panel", panel)
            return {"totp_enabled": True}
        if action == "disable":
            pw_ok = verify_password(str(body.get("password") or ""), str(panel.get("password_hash") or ""))
            code_ok = verify_totp(str(panel.get("totp_secret") or ""), str(body.get("code") or ""))
            if not (pw_ok or code_ok):
                raise HTTPException(status_code=400, detail="valid password or totp code required")
            panel["totp_enabled"] = False
            panel.pop("totp_secret", None)
            panel.pop("totp_pending_secret", None)
            runtime.db.set_setting("panel", panel)
            return {"totp_enabled": False}
        raise HTTPException(status_code=400, detail="unsupported totp action")

    # --- Overview & Traffic ---

    @app.get("/api/overview")
    async def api_overview(
        node_id: str = Query(default="local"),
        _sess: dict[str, Any] = Depends(_require_auth),
    ) -> dict[str, Any]:
        with contextlib.suppress(Exception):
            runtime.refresh_local_metrics()
        nid = "" if node_id == "all" else node_id
        summary = overview_summary(runtime.db, hydractl=runtime.hydractl, node_id=node_id)
        dns_cfg = runtime.db.get_setting("dns", {})
        tg_cfg = runtime.db.get_setting("telegram", {})
        active_ibs = [
            _inbound_to_dict(ib)
            for ib in runtime.db.list_inbounds(node_id=nid or None, enabled_only=True)
        ]
        summary.update({
            "nodes": [_node_to_dict(n) for n in runtime.db.list_nodes()],
            "active_inbounds": active_ibs,
            "dns": dns_cfg,
            "telegram_enabled": bool(tg_cfg.get("enabled")),
        })
        return summary

    @app.get("/api/sessions")
    async def api_list_sessions(
        user: str = Query(default=""),
        inbound: str = Query(default=""),
        _sess: dict[str, Any] = Depends(_require_auth),
    ) -> dict[str, Any]:
        if runtime.hydractl is None:
            return {"sessions": [], "available": False}
        try:
            rows = runtime.hydractl.sessions(user=user, inbound=inbound)
            return {"sessions": rows, "available": True}
        except (HydraCtlError, OSError):
            return {"sessions": [], "available": False}

    @app.delete("/api/sessions/{session_id}")
    async def api_kick_session(session_id: int, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        if runtime.hydractl is None:
            raise HTTPException(status_code=503, detail="hydractl unavailable")
        try:
            kicked = runtime.hydractl.kick_session(session_id)
            return {"ok": True, "kicked": kicked}
        except HydraCtlError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        except OSError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/traffic")
    async def api_traffic(
        range_key: str = Query(default="24h", alias="range"),
        node_id: str = Query(default=""),
        user_id: str = Query(default=""),
        inbound_id: str = Query(default=""),
        _sess: dict[str, Any] = Depends(_require_auth),
    ) -> dict[str, Any]:
        try:
            return traffic_series(
                runtime.db,
                range_key=range_key,
                node_id="" if node_id == "all" else node_id,
                user_id=user_id,
                inbound_id=inbound_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Inbounds ---

    @app.get("/api/inbounds/schemas")
    async def api_inbound_schemas(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        return {
            "protocols": schemas_json(),
            "decoy_themes": list_themes(),
            "awg_strategies": [{"value": k, "label": v.label} for k, v in STRATEGIES.items()],
            "awg_carriers": [{"value": k, "label": v.label} for k, v in CARRIER_OVERRIDES.items()],
        }

    @app.post("/api/inbounds/generate")
    async def api_inbound_generate(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        kind = str(body.get("kind") or "")
        if kind == "reality_keys":
            priv, pub = generate_x25519_keypair(urlsafe=True)
            return {"private_key": priv, "public_key": pub, "short_id": generate_short_id()}
        if kind == "wg_keys":
            priv, pub = generate_x25519_keypair(urlsafe=False)
            return {"private_key": priv, "public_key": pub}
        if kind == "short_id":
            return {"short_id": generate_short_id()}
        if kind == "password":
            return {"value": generate_password()}
        if kind == "psk":
            return {"value": generate_preshared_key()}
        if kind == "awg_preset":
            gen = str(body.get("generation") or "3.0")
            strat = str(body.get("strategy") or "wired")
            carrier = str(body.get("carrier") or "none")
            return generate_awg_preset(generation=gen, strategy=strat, carrier=carrier)
        raise HTTPException(status_code=400, detail=f"unsupported generator kind: {kind}")

    @app.get("/api/inbounds")
    async def api_list_inbounds(
        node_id: str = Query(default=""),
        _sess: dict[str, Any] = Depends(_require_auth),
    ) -> dict[str, Any]:
        nid = None if not node_id or node_id == "all" else node_id
        return {"inbounds": [_inbound_to_dict(ib) for ib in runtime.db.list_inbounds(node_id=nid)]}

    @app.post("/api/inbounds", status_code=201)
    async def api_create_inbound(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        protocol = str(body.get("protocol") or "").strip()
        name = str(body.get("name") or "").strip()
        node_id = str(body.get("node_id") or "local").strip()
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        try:
            driver = get_driver(protocol)
        except KeyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if runtime.db.get_node(node_id) is None:
            raise HTTPException(status_code=400, detail=f"unknown node: {node_id}")
        if driver.cardinality == "singleton":
            existing = [ib for ib in runtime.db.list_inbounds(node_id=node_id) if ib.protocol == protocol]
            if existing:
                raise HTTPException(status_code=400, detail=f"singleton protocol {protocol!r} already exists")

        listen_port = int(body.get("listen_port") if body.get("listen_port") is not None else driver.default_port)
        domain = str(body.get("domain") or "").strip()
        settings = dict(driver.default_settings())
        if isinstance(body.get("settings"), dict):
            settings.update(body["settings"])
        try:
            driver.validate(settings, listen_port, domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        allocate_loopback = driver.uses_caddy and listen_port == 443
        ib = runtime.db.create_inbound(
            node_id=node_id,
            name=name,
            protocol=protocol,
            listen_port=listen_port,
            allocate_loopback=allocate_loopback,
            domain=domain,
            settings=settings,
            enabled=bool(body.get("enabled", True)),
            sort_order=int(body.get("sort_order") or 0),
        )
        _ensure_creds_for_inbound(runtime.db, ib)
        runtime.db.next_subscription_sequence()
        runtime.db.increment_pending(f"added inbound {ib.name}")
        return _inbound_to_dict(ib)

    @app.patch("/api/inbounds/{inbound_id}")
    async def api_update_inbound(inbound_id: str, request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None:
            raise HTTPException(status_code=404, detail="inbound not found")
        body = await _json_body(request)
        if "name" in body:
            ib.name = str(body["name"]).strip() or ib.name
        if "enabled" in body:
            ib.enabled = bool(body["enabled"])
        if "listen_port" in body:
            ib.listen_port = int(body["listen_port"])
        if "domain" in body:
            ib.domain = str(body["domain"]).strip()
        if "sort_order" in body:
            ib.sort_order = int(body["sort_order"])
        if isinstance(body.get("settings"), dict):
            merged = dict(ib.settings)
            merged.update(body["settings"])
            ib.settings = merged
        driver = get_driver(ib.protocol)
        try:
            driver.validate(ib.settings, ib.listen_port, ib.domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if driver.uses_caddy and ib.listen_port == 443 and ib.internal_port is None:
            ib.internal_port = runtime.db.allocate_internal_port(ib.node_id)
        runtime.db.update_inbound(ib)
        runtime.db.next_subscription_sequence()
        runtime.db.increment_pending(f"updated inbound {ib.name}")
        return _inbound_to_dict(ib)

    @app.delete("/api/inbounds/{inbound_id}")
    async def api_delete_inbound(inbound_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None:
            raise HTTPException(status_code=404, detail="inbound not found")
        runtime.db.delete_inbound(inbound_id)
        runtime.db.next_subscription_sequence()
        runtime.db.increment_pending(f"deleted inbound {ib.name}")
        return {"ok": True}

    @app.post("/api/inbounds/{inbound_id}/duplicate", status_code=201)
    async def api_duplicate_inbound(inbound_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        src = runtime.db.get_inbound(inbound_id)
        if src is None:
            raise HTTPException(status_code=404, detail="inbound not found")
        driver = get_driver(src.protocol)
        if driver.cardinality == "singleton":
            raise HTTPException(status_code=400, detail=f"cannot duplicate singleton protocol {src.protocol!r}")
        new_settings = dict(src.settings)
        new_port = src.listen_port
        if new_port != 443:
            used_ports = {ib.listen_port for ib in runtime.db.list_inbounds(node_id=src.node_id)}
            while new_port in used_ports and new_port < 65535:
                new_port += 1
        if src.protocol == "vless_reality":
            priv, pub = generate_x25519_keypair(urlsafe=True)
            new_settings["private_key"] = priv
            new_settings["public_key"] = pub
            new_settings["short_id"] = generate_short_id()
        elif src.protocol == "amneziawg":
            priv, pub = generate_x25519_keypair(urlsafe=False)
            new_settings["private_key"] = priv
            new_settings["public_key"] = pub
            try:
                net = ipaddress.ip_interface(str(new_settings.get("subnet") or "10.8.0.1/24"))
                octets = str(net.ip).split(".")
                if len(octets) == 4:
                    used_subnets = {str(x.settings.get("subnet") or "") for x in runtime.db.list_inbounds(node_id=src.node_id)}
                    for third in range(1, 254):
                        cand = f"{octets[0]}.{octets[1]}.{third}.{octets[3]}/{net.network.prefixlen}"
                        if cand not in used_subnets:
                            new_settings["subnet"] = cand
                            break
            except ValueError:
                pass
        clone = runtime.db.create_inbound(
            node_id=src.node_id,
            name=f"{src.name} (копия)",
            protocol=src.protocol,
            listen_port=new_port,
            allocate_loopback=driver.uses_caddy and new_port == 443,
            domain=src.domain,
            settings=new_settings,
            enabled=False,
            sort_order=src.sort_order + 1,
        )
        _ensure_creds_for_inbound(runtime.db, clone)
        runtime.db.next_subscription_sequence()
        runtime.db.increment_pending(f"duplicated inbound {clone.name}")
        return _inbound_to_dict(clone)

    @app.post("/api/inbounds/{inbound_id}/preview")
    async def api_preview_inbound(inbound_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None:
            raise HTTPException(status_code=404, detail="inbound not found")
        node = runtime.db.get_node(ib.node_id)
        if node is None:
            raise HTTPException(status_code=404, detail="node not found")
        driver = get_driver(ib.protocol)
        now = int(time.time())
        active_users = [u for u in runtime.db.list_users() if u.is_usable(now)]
        ctx = RenderContext(
            node=node,
            cert_dir=str(runtime.cert_dir),
            decoy_dir=str(runtime.decoy_dir),
            user_creds=runtime.db.list_all_user_creds(),
        )
        rendered = driver.render_server(ib, active_users, ctx)
        return dict(
            redact_config({
                "inbounds": list(rendered.inbounds),
                "endpoints": list(rendered.endpoints),
                "caddy_route": rendered.caddy_route,
                "tcp_ports": [list(p) if isinstance(p, tuple) else p for p in rendered.tcp_ports],
                "udp_ports": [list(p) if isinstance(p, tuple) else p for p in rendered.udp_ports],
            }),
        )

    @app.get("/api/inbounds/{inbound_id}/calls/pool")
    async def api_calls_pool(inbound_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None or ib.protocol != "calls":
            raise HTTPException(status_code=404, detail="calls inbound not found")
        if ib.node_id != "local":
            snap = runtime.node_hub.get_calls_pool_snapshot(ib.node_id, ib.tag)
            if snap is None:
                raise HTTPException(status_code=503, detail="remote calls pool unavailable")
            return snap
        if runtime.hydractl is None:
            raise HTTPException(status_code=503, detail="hydractl unavailable")
        try:
            return dict(redact_config(runtime.hydractl.calls_pool(ib.tag)))
        except HydraCtlError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        except OSError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/inbounds/{inbound_id}/calls/credentials")
    async def api_calls_credentials(inbound_id: str, request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None or ib.protocol != "calls":
            raise HTTPException(status_code=404, detail="calls inbound not found")
        if runtime.hydractl is None:
            raise HTTPException(status_code=503, detail="hydractl unavailable")
        body = await _json_body(request)
        try:
            res = runtime.hydractl.calls_credentials(
                ib.tag,
                cookie_header=str(body.get("cookie_header") or ""),
                cookies=body.get("cookies") if isinstance(body.get("cookies"), list) else None,
                validate=bool(body.get("validate", True)),
                bootstrap=bool(body.get("bootstrap", True)),
            )
            return dict(redact_config(res))
        except HydraCtlError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        except OSError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/inbounds/{inbound_id}/calls/rotate")
    async def api_calls_rotate(inbound_id: str, request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None or ib.protocol != "calls":
            raise HTTPException(status_code=404, detail="calls inbound not found")
        body = await _json_body(request)
        slot = int(body.get("slot", -1))
        if ib.node_id != "local":
            sent = await runtime.node_hub.send_call_rotate(ib.node_id, ib.tag, slot=slot)
            if not sent:
                raise HTTPException(status_code=503, detail="remote node offline")
            return {"ok": True, "dispatched": True, "node_id": ib.node_id, "slot": slot}
        if runtime.hydractl is None:
            raise HTTPException(status_code=503, detail="hydractl unavailable")
        try:
            return dict(redact_config(runtime.hydractl.calls_rotate(ib.tag, slot=slot)))
        except HydraCtlError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        except OSError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/inbounds/{inbound_id}/calls/vk-auth/start")
    async def api_calls_vk_auth_start(inbound_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None or ib.protocol != "calls":
            raise HTTPException(status_code=404, detail="calls inbound not found")
        try:
            return runtime.vk_auth.start(ib.id)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get("/api/inbounds/{inbound_id}/calls/vk-auth/{session_id}")
    async def api_calls_vk_auth_poll(
        inbound_id: str,
        session_id: str,
        _sess: dict[str, Any] = Depends(_require_auth),
    ) -> dict[str, Any]:
        ib = runtime.db.get_inbound(inbound_id)
        if ib is None or ib.protocol != "calls":
            raise HTTPException(status_code=404, detail="calls inbound not found")
        res = runtime.vk_auth.poll(session_id, inbound_id=ib.id)
        status = str(res.get("status") or "pending")
        if status != "ok":
            return {"status": status, "error": str(res.get("error") or "")}
        if runtime.hydractl is None:
            return {"status": "ok", "applied": False, "error": "hydractl unavailable"}
        try:
            pool_res = runtime.hydractl.calls_credentials(
                ib.tag,
                cookie_header=str(res.get("cookie_header") or ""),
                cookies=res.get("cookies") if isinstance(res.get("cookies"), list) else None,
                validate=True,
                bootstrap=True,
            )
            return {"status": "ok", "applied": True, "pool": dict(redact_config(pool_res))}
        except HydraCtlError as exc:
            return {"status": "ok", "applied": False, "error": exc.message}
        except OSError as exc:
            return {"status": "ok", "applied": False, "error": str(exc)}

    # --- Users ---

    @app.get("/api/users")
    async def api_list_users(
        q: str = Query(default=""),
        status: str = Query(default=""),
        _sess: dict[str, Any] = Depends(_require_auth),
    ) -> dict[str, Any]:
        sub_domain = str(runtime.db.get_setting("subscriptions", {}).get("domain") or "")
        users = runtime.db.list_users(query=q, status=status)
        return {"users": [_user_to_dict(runtime.db, u, sub_domain=sub_domain) for u in users]}

    @app.post("/api/users", status_code=201)
    async def api_create_user(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        name = str(body.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        if runtime.db.get_user_by_name(name) is not None:
            raise HTTPException(status_code=409, detail="user with this name already exists")
        user = runtime.db.create_user(
            name=name,
            quota_bytes=max(0, int(body.get("quota_bytes") or 0)),
            expires_at=int(body["expires_at"]) if body.get("expires_at") else None,
            hwid_limit=max(0, int(body.get("hwid_limit") or 0)),
        )
        _ensure_creds_for_user(runtime.db, user)
        disallowed = body.get("disallowed_inbound_ids")
        if isinstance(disallowed, list):
            for ib_id in disallowed:
                existing = runtime.db.get_user_inbound(user.id, str(ib_id))
                runtime.db.set_user_inbound(user.id, str(ib_id), allowed=False, creds=existing.creds if existing else {})
        runtime.db.next_subscription_sequence()
        runtime.hot_sync_all()
        sub_domain = str(runtime.db.get_setting("subscriptions", {}).get("domain") or "")
        return _user_to_dict(runtime.db, user, sub_domain=sub_domain, include_detail=True, calls_links=runtime.healthy_calls_links())

    @app.get("/api/users/{user_id}")
    async def api_get_user(user_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        user = runtime.db.get_user(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="user not found")
        sub_domain = str(runtime.db.get_setting("subscriptions", {}).get("domain") or "")
        return _user_to_dict(runtime.db, user, sub_domain=sub_domain, include_detail=True, calls_links=runtime.healthy_calls_links())

    @app.patch("/api/users/{user_id}")
    async def api_update_user(user_id: str, request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        user = runtime.db.get_user(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="user not found")
        body = await _json_body(request)
        prev_status = user.status
        if "name" in body:
            user.name = str(body["name"]).strip() or user.name
        if "status" in body and body["status"] in ("active", "disabled", "expired", "quota_exceeded"):
            user.status = str(body["status"])
        if "quota_bytes" in body:
            user.quota_bytes = max(0, int(body["quota_bytes"] or 0))
        if "expires_at" in body:
            user.expires_at = int(body["expires_at"]) if body["expires_at"] else None
        if "hwid_limit" in body:
            user.hwid_limit = max(0, int(body["hwid_limit"] or 0))
        runtime.db.update_user(user)
        if isinstance(body.get("disallowed_inbound_ids"), list):
            new_dis = {str(x) for x in body["disallowed_inbound_ids"]}
            for ib in runtime.db.list_inbounds():
                existing = runtime.db.get_user_inbound(user.id, ib.id)
                allowed = ib.id not in new_dis
                if existing is not None or not allowed:
                    runtime.db.set_user_inbound(user.id, ib.id, allowed=allowed, creds=existing.creds if existing else {})
        kick_target = ""
        if prev_status == "active" and user.status != "active":
            kick_target = user.name
            if runtime.hydractl is not None:
                with contextlib.suppress(Exception):
                    runtime.hydractl.kick_sessions(user=user.name)
        runtime.db.next_subscription_sequence()
        runtime.hot_sync_all(kick_user=kick_target)
        sub_domain = str(runtime.db.get_setting("subscriptions", {}).get("domain") or "")
        return _user_to_dict(runtime.db, user, sub_domain=sub_domain, include_detail=True, calls_links=runtime.healthy_calls_links())

    @app.delete("/api/users/{user_id}")
    async def api_delete_user(user_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        user = runtime.db.get_user(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="user not found")
        if runtime.hydractl is not None:
            with contextlib.suppress(Exception):
                runtime.hydractl.kick_sessions(user=user.name)
        runtime.db.delete_user(user_id)
        runtime.db.next_subscription_sequence()
        runtime.hot_sync_all(kick_user=user.name)
        return {"ok": True}

    @app.post("/api/users/{user_id}/reset-traffic")
    async def api_reset_traffic(user_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        user = runtime.db.get_user(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="user not found")
        user.used_bytes = 0
        if user.status == "quota_exceeded":
            user.status = "active"
        runtime.db.update_user(user)
        runtime.hot_sync_all()
        sub_domain = str(runtime.db.get_setting("subscriptions", {}).get("domain") or "")
        return _user_to_dict(runtime.db, user, sub_domain=sub_domain)

    @app.delete("/api/users/{user_id}/devices/{hwid_hash}")
    async def api_delete_device(user_id: str, hwid_hash: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        if not runtime.db.delete_device(user_id, hwid_hash):
            raise HTTPException(status_code=404, detail="device not found")
        return {"ok": True}

    @app.post("/api/users/{user_id}/rotate-jwe")
    async def api_rotate_jwe(user_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        user = runtime.db.get_user(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="user not found")
        user.jwe_key = generate_jwe_key()
        runtime.db.update_user(user)
        runtime.db.next_subscription_sequence()
        sub_domain = str(runtime.db.get_setting("subscriptions", {}).get("domain") or "")
        return _user_to_dict(runtime.db, user, sub_domain=sub_domain, include_detail=True, calls_links=runtime.healthy_calls_links())

    @app.post("/api/users/bulk")
    async def api_users_bulk(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        action = str(body.get("action") or "")
        user_ids = [str(x) for x in (body.get("user_ids") or [])]
        if action not in ("enable", "disable", "reset_traffic", "delete"):
            raise HTTPException(status_code=400, detail=f"unsupported bulk action: {action}")
        affected = 0
        kicked_names: list[str] = []
        for uid in user_ids:
            u = runtime.db.get_user(uid)
            if u is None:
                continue
            if action == "enable":
                u.status = "active"
                runtime.db.update_user(u)
            elif action == "disable":
                u.status = "disabled"
                runtime.db.update_user(u)
                kicked_names.append(u.name)
                if runtime.hydractl is not None:
                    with contextlib.suppress(Exception):
                        runtime.hydractl.kick_sessions(user=u.name)
            elif action == "reset_traffic":
                u.used_bytes = 0
                if u.status == "quota_exceeded":
                    u.status = "active"
                runtime.db.update_user(u)
            elif action == "delete":
                kicked_names.append(u.name)
                if runtime.hydractl is not None:
                    with contextlib.suppress(Exception):
                        runtime.hydractl.kick_sessions(user=u.name)
                runtime.db.delete_user(uid)
            affected += 1
        if affected:
            runtime.db.next_subscription_sequence()
            runtime.hot_sync_all()
            for uname in kicked_names:
                for nid in runtime.node_hub.connected_node_ids():
                    with contextlib.suppress(Exception):
                        runtime.node_hub.send_kick_sync(nid, user=uname)
        return {"ok": True, "affected": affected}

    # --- Routing & DNS ---

    @app.get("/api/routing")
    async def api_get_routing(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        cascade_obs = [
            {"id": f"node:{c.exit_node_id}", "label": c.label, "exit_node_id": c.exit_node_id}
            for c in list_cascades(runtime.db, enabled_only=True)
        ]
        rule_sets = [
            {"tag": tag, "label": info["label"], "kind": info["kind"], "url": info["url"]}
            for tag, info in BUILTIN_RULE_SETS.items()
        ]
        return {
            "outbounds": [_outbound_to_dict(o) for o in runtime.db.list_routing_outbounds()],
            "rules": [_rule_to_dict(r) for r in runtime.db.list_routing_rules()],
            "dns": runtime.db.get_setting("dns", {"mode": "https", "preset": "cloudflare", "strategy": "ipv4_only"}),
            "dns_presets": list(DNS_PRESETS.keys()),
            "builtin_rule_sets": rule_sets,
            "cascade_outbounds": cascade_obs,
        }

    @app.put("/api/routing/outbounds/{outbound_id}")
    async def api_put_outbound(outbound_id: str, request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        existing = runtime.db.get_routing_outbound(outbound_id)
        body = await _json_body(request)
        if existing is None:
            ob = RoutingOutbound(
                id=outbound_id,
                name=str(body.get("name") or outbound_id),
                type=str(body.get("type") or "wireguard"),
                enabled=bool(body.get("enabled", True)),
                settings=dict(body.get("settings") or {}),
            )
        else:
            ob = RoutingOutbound(
                id=existing.id,
                name=str(body.get("name") or existing.name),
                type=existing.type,
                enabled=bool(body.get("enabled", existing.enabled)),
                settings={**existing.settings, **(body.get("settings") or {})} if isinstance(body.get("settings"), dict) else dict(existing.settings),
            )
        if ob.id == "direct" and not ob.enabled:
            raise HTTPException(status_code=400, detail="cannot disable direct outbound")
        runtime.db.upsert_routing_outbound(ob)
        runtime.db.increment_pending(f"updated outbound {ob.id}")
        return _outbound_to_dict(ob)

    @app.put("/api/routing/dns")
    async def api_put_dns(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        try:
            render_dns(body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        runtime.db.set_setting("dns", body)
        runtime.db.increment_pending("updated DNS settings")
        return {"dns": body}

    @app.post("/api/routing/rules", status_code=201)
    async def api_create_rule(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        existing_rules = runtime.db.list_routing_rules()
        default_prio = (max((r.priority for r in existing_rules), default=0) + 10)
        rule = RoutingRule(
            id="",
            priority=int(body.get("priority") or default_prio),
            label=str(body.get("label") or "").strip() or "Rule",
            match_type=str(body.get("match_type") or "domain_suffix"),
            match_value=str(body.get("match_value") or "").strip(),
            outbound_id=str(body.get("outbound_id") or "direct"),
            enabled=bool(body.get("enabled", True)),
        )
        outbounds = runtime.db.list_routing_outbounds()
        cascade_ids = {f"node:{c.exit_node_id}" for c in list_cascades(runtime.db, enabled_only=True)}
        if not any(o.id == rule.outbound_id for o in outbounds) and rule.outbound_id not in cascade_ids:
            raise HTTPException(status_code=400, detail=f"unknown outbound: {rule.outbound_id}")
        if not rule.match_value:
            raise HTTPException(status_code=400, detail="match_value is required")
        created = runtime.db.create_routing_rule(rule)
        runtime.db.increment_pending(f"added routing rule {created.label}")
        return _rule_to_dict(created)

    @app.patch("/api/routing/rules/{rule_id}")
    async def api_update_rule(rule_id: str, request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        rules = {r.id: r for r in runtime.db.list_routing_rules()}
        rule = rules.get(rule_id)
        if rule is None:
            raise HTTPException(status_code=404, detail="rule not found")
        body = await _json_body(request)
        if "priority" in body:
            rule.priority = int(body["priority"])
        if "label" in body:
            rule.label = str(body["label"]).strip() or rule.label
        if "match_type" in body:
            rule.match_type = str(body["match_type"])
        if "match_value" in body:
            rule.match_value = str(body["match_value"]).strip()
        if "outbound_id" in body:
            ob_id = str(body["outbound_id"])
            outbounds = runtime.db.list_routing_outbounds()
            cascade_ids = {f"node:{c.exit_node_id}" for c in list_cascades(runtime.db, enabled_only=True)}
            if not any(o.id == ob_id for o in outbounds) and ob_id not in cascade_ids:
                raise HTTPException(status_code=400, detail=f"unknown outbound: {ob_id}")
            rule.outbound_id = ob_id
        if "enabled" in body:
            rule.enabled = bool(body["enabled"])
        runtime.db.update_routing_rule(rule)
        runtime.db.increment_pending(f"updated routing rule {rule.label}")
        return _rule_to_dict(rule)

    @app.put("/api/routing/rules/order")
    async def api_reorder_rules(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        order = [str(x) for x in (body.get("rule_ids") or [])]
        rules = {r.id: r for r in runtime.db.list_routing_rules()}
        prio = 10
        for rid in order:
            rule = rules.pop(rid, None)
            if rule is not None:
                rule.priority = prio
                runtime.db.update_routing_rule(rule)
                prio += 10
        for rule in sorted(rules.values(), key=lambda x: x.priority):
            rule.priority = prio
            runtime.db.update_routing_rule(rule)
            prio += 10
        runtime.db.increment_pending("reordered routing rules")
        return {"rules": [_rule_to_dict(r) for r in runtime.db.list_routing_rules()]}

    @app.delete("/api/routing/rules/{rule_id}")
    async def api_delete_rule(rule_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        if not runtime.db.delete_routing_rule(rule_id):
            raise HTTPException(status_code=404, detail="rule not found")
        runtime.db.increment_pending("deleted routing rule")
        return {"ok": True}

    @app.post("/api/routing/test")
    async def api_test_routing(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        target = str(body.get("target") or "").strip()
        if not target:
            raise HTTPException(status_code=400, detail="target is required")
        return test_routing(target, runtime.db.list_routing_rules(), runtime.db.list_routing_outbounds())

    @app.post("/api/routing/warp/probe")
    async def api_warp_probe(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        if runtime.hydractl is None:
            raise HTTPException(status_code=503, detail="hydractl unavailable")
        body = await _json_body(request)
        mode = str(body.get("mode") or "masque")
        endpoints = body.get("endpoints") if isinstance(body.get("endpoints"), list) else None
        limit = int(body.get("limit") or 12)
        try:
            return runtime.hydractl.warp_probe(mode=mode, endpoints=endpoints, limit=limit)
        except HydraCtlError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        except OSError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    # --- Nodes & Cascades ---

    @app.get("/api/nodes")
    async def api_list_nodes(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        raw_cascades = runtime.db.get_setting("cascades", {"items": []}).get("items") or []
        cascades = [public_cascade_dict(c) for c in raw_cascades if isinstance(c, dict)]
        nodes_out = []
        for n in runtime.db.list_nodes():
            d = _node_to_dict(n)
            d["connected"] = True if n.id == "local" else runtime.node_hub.is_connected(n.id)
            nodes_out.append(d)
        return {"nodes": nodes_out, "cascades": cascades}

    @app.post("/api/nodes/enroll-token")
    async def api_enroll_token(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        now = int(time.time())
        expires_at = now + 900
        token = secrets.token_urlsafe(24)
        node_name = str(body.get("name") or "").strip() or "Edge Node"
        store = runtime.db.get_setting("enroll_tokens", {"items": []})
        items = [t for t in (store.get("items") or []) if int(t.get("expires_at") or 0) > now]
        items.append({"token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(), "name": node_name, "expires_at": expires_at})
        runtime.db.set_setting("enroll_tokens", {"items": items[-20:]})
        panel_domain = str(runtime.db.get_setting("panel", {}).get("domain") or "PANEL_HOST")
        return {
            "token": token,
            "name": node_name,
            "expires_at": expires_at,
            "command": f"curl -fsSL https://{panel_domain}/ws/node/install.sh | sh -s -- --token {token}",
        }

    @app.put("/api/nodes/cascade")
    async def api_put_cascade(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        items = body.get("cascades") if isinstance(body.get("cascades"), list) else []
        try:
            enriched = normalize_and_enrich_cascades(runtime.db, items)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        runtime.db.set_setting("cascades", {"items": enriched})
        runtime.db.next_subscription_sequence()
        runtime.db.increment_pending("updated cascades")
        return {"cascades": [public_cascade_dict(c) for c in enriched]}

    @app.patch("/api/nodes/{node_id}")
    async def api_update_node(node_id: str, request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        node = runtime.db.get_node(node_id)
        if node is None:
            raise HTTPException(status_code=404, detail="node not found")
        body = await _json_body(request)
        if "name" in body:
            node.name = str(body["name"]).strip() or node.name
        if "host" in body:
            node.host = str(body["host"]).strip()
        if "role" in body and body["role"] in ("primary", "edge", "exit"):
            node.role = str(body["role"])
        if "in_subscription" in body:
            node.in_subscription = bool(body["in_subscription"])
        runtime.db.upsert_node(node)
        runtime.db.next_subscription_sequence()
        d = _node_to_dict(node)
        d["connected"] = True if node.id == "local" else runtime.node_hub.is_connected(node.id)
        return d

    @app.delete("/api/nodes/{node_id}")
    async def api_delete_node(node_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        if node_id == "local":
            raise HTTPException(status_code=400, detail="cannot delete primary local node")
        if not runtime.db.delete_node(node_id):
            raise HTTPException(status_code=404, detail="node not found")
        raw_cascades = runtime.db.get_setting("cascades", {"items": []}).get("items") or []
        kept_cascades = [
            c
            for c in raw_cascades
            if isinstance(c, dict) and c.get("entry_node_id") != node_id and c.get("exit_node_id") != node_id
        ]
        if len(kept_cascades) != len(raw_cascades):
            runtime.db.set_setting("cascades", {"items": kept_cascades})
        await runtime.node_hub.disconnect(node_id, code=4403)
        runtime.db.next_subscription_sequence()
        runtime.db.increment_pending(f"removed node {node_id}")
        return {"ok": True}

    # --- System ---

    @app.get("/api/system/security")
    async def api_get_security(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        sec = runtime.db.get_setting("security", {})
        bans = [
            {
                "ip_cidr": b.ip_cidr,
                "source": b.source,
                "reason": b.reason,
                "created_at": b.created_at,
                "expires_at": b.expires_at,
            }
            for b in runtime.db.list_bans(active_only=True)
        ]
        return {"settings": sec, "bans": bans, "fail2ban": get_fail2ban_status()}

    @app.put("/api/system/security")
    async def api_put_security(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        cur = runtime.db.get_setting("security", {})
        if "ssh_port" in body:
            cur["ssh_port"] = int(body["ssh_port"])
        if "auto_ban_decoy" in body:
            cur["auto_ban_decoy"] = bool(body["auto_ban_decoy"])
        if "ban_ttl_sec" in body:
            cur["ban_ttl_sec"] = max(0, int(body["ban_ttl_sec"]))
        if isinstance(body.get("whitelist_cidrs"), list):
            cur["whitelist_cidrs"] = [str(x).strip() for x in body["whitelist_cidrs"] if str(x).strip()]
        runtime.db.set_setting("security", cur)
        runtime.db.increment_pending("updated security settings")
        return {"settings": cur}

    @app.post("/api/system/bans", status_code=201)
    async def api_add_ban(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        reason = str(body.get("reason") or "")
        ttl_sec = int(body["ttl_sec"]) if body.get("ttl_sec") else None
        if body.get("asn"):
            try:
                added = await runtime.security.ban_asn(str(body["asn"]), reason=reason, ttl_sec=ttl_sec)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            for item in added:
                with contextlib.suppress(Exception):
                    await runtime.telegram_bot.notify_ban(item)
            return {"added": [b.ip_cidr for b in added], "count": len(added)}
        raw_ip = str(body.get("ip_cidr") or "").strip()
        if not raw_ip:
            raise HTTPException(status_code=400, detail="ip_cidr or asn is required")
        try:
            ban = runtime.security.ban_ip(raw_ip, source="manual", reason=reason, ttl_sec=ttl_sec)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if ban is None:
            raise HTTPException(status_code=400, detail="address is whitelisted")
        with contextlib.suppress(Exception):
            await runtime.telegram_bot.notify_ban(ban)
        return {"ip_cidr": ban.ip_cidr, "source": ban.source, "reason": ban.reason, "expires_at": ban.expires_at}

    @app.delete("/api/system/bans/{ip_cidr:path}")
    async def api_delete_ban(ip_cidr: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        decoded = urllib.parse.unquote(ip_cidr)
        try:
            removed = runtime.security.unban_ip(decoded)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not removed:
            raise HTTPException(status_code=404, detail="ban not found")
        return {"ok": True}

    @app.get("/api/system/telegram")
    async def api_get_telegram(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        tg = runtime.db.get_setting("telegram", {})
        has_token = bool(tg.get("bot_token"))
        return {
            "enabled": bool(tg.get("enabled")),
            "has_token": has_token,
            "bot_token": "***" if has_token else "",
            "admin_chat_ids": list(tg.get("admin_chat_ids") or []),
            "notifications": dict(tg.get("notifications") or {"expiry": True, "quota": True, "bans": True, "node_down": True}),
        }

    @app.put("/api/system/telegram")
    async def api_put_telegram(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        tg = runtime.db.get_setting("telegram", {})
        if "enabled" in body:
            tg["enabled"] = bool(body["enabled"])
        if "bot_token" in body:
            raw_tok = str(body["bot_token"] or "").strip()
            if raw_tok and raw_tok != "***":
                tg["bot_token"] = raw_tok
            elif raw_tok == "":
                tg["bot_token"] = ""
        if isinstance(body.get("admin_chat_ids"), list):
            tg["admin_chat_ids"] = [str(x).strip() for x in body["admin_chat_ids"] if str(x).strip()]
        if isinstance(body.get("notifications"), dict):
            tg["notifications"] = {k: bool(v) for k, v in body["notifications"].items()}
        runtime.db.set_setting("telegram", tg)
        return {
            "enabled": bool(tg.get("enabled")),
            "has_token": bool(tg.get("bot_token")),
            "bot_token": "***" if tg.get("bot_token") else "",
            "admin_chat_ids": list(tg.get("admin_chat_ids") or []),
            "notifications": dict(tg.get("notifications") or {}),
        }

    @app.get("/api/system/subscriptions")
    async def api_get_subscriptions(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        return {
            "settings": runtime.db.get_setting("subscriptions", {}),
            "decoy_themes": list_themes(),
        }

    @app.put("/api/system/subscriptions")
    async def api_put_subscriptions(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        cur = runtime.db.get_setting("subscriptions", {})
        prev_domain = str(cur.get("domain") or "")
        if "domain" in body:
            cur["domain"] = str(body["domain"] or "").strip()
        if "profile_title" in body:
            cur["profile_title"] = str(body["profile_title"] or "HYDRA").strip() or "HYDRA"
        if "update_interval_hours" in body:
            cur["update_interval_hours"] = max(1, min(168, int(body["update_interval_hours"] or 12)))
        runtime.db.set_setting("subscriptions", cur)
        if str(cur.get("domain") or "") != prev_domain:
            runtime.db.increment_pending("updated subscription domain")
        return {"settings": cur}

    @app.get("/api/system/logs")
    async def api_get_logs(
        filter_kind: str = Query(default="", alias="filter"),
        q: str = Query(default=""),
        _sess: dict[str, Any] = Depends(_require_auth),
    ) -> dict[str, Any]:
        ql = q.strip().lower()
        entries: list[dict[str, Any]] = []
        for job in runtime.db.list_jobs(limit=50):
            entries.append({
                "ts": job.created_at,
                "level": "ERR" if job.status == "failed" else "INFO",
                "source": job.kind,
                "message": redact_text(job.summary or job.status),
                "log_text": redact_text(job.log_text),
            })
        for ban in runtime.db.list_bans(active_only=False)[:50]:
            entries.append({
                "ts": ban.created_at,
                "level": "WARN",
                "source": f"ban:{ban.source}",
                "message": f"{ban.ip_cidr} {ban.reason}".strip(),
                "log_text": "",
            })
        entries.sort(key=lambda e: int(e["ts"]), reverse=True)
        if filter_kind:
            fl = filter_kind.lower()
            entries = [e for e in entries if fl in e["level"].lower() or fl in e["source"].lower()]
        if ql:
            entries = [e for e in entries if ql in e["message"].lower() or ql in e["source"].lower()]
        return {"entries": entries[:100]}

    @app.get("/api/system/backups")
    async def api_list_backups(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        if not runtime.backup_dir.is_dir():
            return {"backups": []}
        items = []
        try:
            for p in sorted(runtime.backup_dir.glob("*.db"), key=lambda x: x.stat().st_mtime, reverse=True):
                st = p.stat()
                items.append({"id": p.name, "size_bytes": st.st_size, "mtime": int(st.st_mtime)})
        except OSError:
            return {"backups": []}
        return {"backups": items}

    @app.post("/api/system/backups", status_code=201)
    async def api_create_backup(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        dest = runtime.backup_dir / f"hydra-{stamp}-{secrets.token_hex(2)}.db"
        try:
            runtime.db.backup_to(dest)
            st = dest.stat()
        except OSError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        return {"id": dest.name, "size_bytes": st.st_size, "mtime": int(st.st_mtime)}

    @app.post("/api/system/backups/{backup_id}/restore")
    async def api_restore_backup(backup_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        if not _BACKUP_NAME_RE.fullmatch(backup_id):
            raise HTTPException(status_code=400, detail="invalid backup id")
        src = (runtime.backup_dir / backup_id).resolve()
        if src.parent != runtime.backup_dir.resolve() or not src.is_file():
            raise HTTPException(status_code=404, detail="backup not found")
        if str(runtime.db.path) == ":memory:":
            check_db = Database(src)
            try:
                ok, msg = check_db.quick_check()
                if not ok:
                    raise HTTPException(status_code=400, detail=f"backup failed quick_check: {msg}")
            finally:
                check_db.close()
            return {"ok": True, "restored": backup_id, "in_memory": True}
        try:
            runtime.db.restore_from(src)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True, "restored": backup_id}

    @app.get("/api/system/diagnostics")
    async def api_diagnostics(
        probe_warp: int = Query(default=0),
        _sess: dict[str, Any] = Depends(_require_auth),
    ) -> dict[str, Any]:
        return run_diagnostics(
            runtime.db,
            hydractl=runtime.hydractl,
            cert_dir=runtime.cert_dir,
            decoy_dir=runtime.decoy_dir,
            probe_warp=bool(probe_warp),
        )

    @app.get("/api/system/panel")
    async def api_get_panel(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        panel = runtime.db.get_setting("panel", {})
        return {
            "domain": str(panel.get("domain") or ""),
            "secret_path": _normalize_secret_path(panel.get("secret_path")),
            "prev_secret_path": str(panel.get("prev_secret_path") or ""),
            "totp_enabled": bool(panel.get("totp_enabled")),
        }

    @app.put("/api/system/panel")
    async def api_put_panel(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        panel = runtime.db.get_setting("panel", {})
        changed = False
        if "domain" in body:
            dom = str(body["domain"] or "").strip()
            if dom != str(panel.get("domain") or ""):
                panel["domain"] = dom
                changed = True
        old_sp = _normalize_secret_path(panel.get("secret_path"))
        if body.get("rotate_secret_path"):
            panel["prev_secret_path"] = old_sp
            panel["secret_path"] = f"/p/{secrets.token_hex(8)}"
            changed = True
        elif body.get("secret_path"):
            sp = _normalize_secret_path(str(body["secret_path"]))
            if sp != old_sp:
                panel["prev_secret_path"] = old_sp
                panel["secret_path"] = sp
                changed = True
        runtime.db.set_setting("panel", panel)
        if changed:
            runtime.db.increment_pending("updated panel settings")
        return {
            "domain": str(panel.get("domain") or ""),
            "secret_path": _normalize_secret_path(panel.get("secret_path")),
            "prev_secret_path": str(panel.get("prev_secret_path") or ""),
            "totp_enabled": bool(panel.get("totp_enabled")),
        }

    # --- Pending, Apply & Jobs SSE ---

    @app.get("/api/pending")
    async def api_pending(_sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        return runtime.db.get_setting("pending_changes", {"count": 0, "items": []})

    @app.post("/api/apply", status_code=202)
    async def api_apply(request: Request, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        body = await _json_body(request)
        node_id = str(body.get("node_id") or "local")
        assert runtime.job_runner is not None
        job = runtime.job_runner.enqueue_apply(node_id=node_id)
        return {"job_id": job.id, "status": job.status}

    @app.get("/api/jobs/{job_id}")
    async def api_get_job(job_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
        job = runtime.db.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="job not found")
        return _job_to_dict(job)

    @app.get("/api/jobs/{job_id}/events")
    async def api_job_events(job_id: str, _sess: dict[str, Any] = Depends(_require_auth)) -> StreamingResponse:
        if runtime.db.get_job(job_id) is None:
            raise HTTPException(status_code=404, detail="job not found")

        async def _stream() -> AsyncIterator[str]:
            idx = 0
            while True:
                lines = runtime.get_job_events_slice(job_id, idx)
                for line in lines:
                    idx += 1
                    payload = json.dumps({"message": redact_text(line)}, ensure_ascii=False)
                    yield f"event: log\ndata: {payload}\n\n"
                job = runtime.db.get_job(job_id)
                if job is None:
                    break
                if job.status in ("ok", "failed") and not runtime.get_job_events_slice(job_id, idx):
                    if idx == 0 and job.log_text:
                        for line in job.log_text.splitlines():
                            payload = json.dumps({"message": redact_text(line)}, ensure_ascii=False)
                            yield f"event: log\ndata: {payload}\n\n"
                    done_payload = json.dumps(
                        {"status": job.status, "summary": redact_text(job.summary)},
                        ensure_ascii=False,
                    )
                    yield f"event: done\ndata: {done_payload}\n\n"
                    break
                await asyncio.sleep(0.05)

        return StreamingResponse(
            _stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # --- Static Swiss Graphite Web Panel ---

    @app.get("/", include_in_schema=False)
    async def serve_index() -> Response:
        index_path = runtime.web_dir / "index.html"
        if index_path.is_file():
            return FileResponse(index_path, media_type="text/html; charset=utf-8")
        return JSONResponse({"status": "ok", "panel": "not built"})

    @app.get("/{asset_path:path}", include_in_schema=False)
    async def serve_static(asset_path: str) -> Response:
        if asset_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="not found")
        web_root = runtime.web_dir.resolve()
        candidate = (web_root / asset_path).resolve()
        if candidate.is_file() and web_root in candidate.parents:
            media_type, _ = mimetypes.guess_type(str(candidate))
            return FileResponse(candidate, media_type=media_type or "application/octet-stream")
        index_path = web_root / "index.html"
        if index_path.is_file():
            return FileResponse(index_path, media_type="text/html; charset=utf-8")
        raise HTTPException(status_code=404, detail="not found")

    return SecretPathMiddleware(app, runtime.db, enforce=enforce_secret_path)


def create_uds_app(runtime: AppRuntime) -> FastAPI:
    """Internal control API exposed on /run/hydra/hydrad.sock for hydra CLI."""
    uds = FastAPI(title="HYDRA UDS", docs_url=None, redoc_url=None, openapi_url=None)

    @uds.get("/status")
    async def uds_status() -> dict[str, Any]:
        return overview_summary(runtime.db, hydractl=runtime.hydractl)

    @uds.post("/apply")
    async def uds_apply() -> dict[str, Any]:
        assert runtime.apply_engine is not None
        job = await asyncio.to_thread(runtime.apply_engine.apply)
        return {"job_id": job.id, "status": job.status, "summary": job.summary}

    return uds


DEFAULT_HYDRAD_UDS_SOCKET = "/run/hydra/hydrad.sock"


def main(argv: list[str] | None = None) -> int:
    import uvicorn

    parser = argparse.ArgumentParser(prog="hydrad", description="HYDRA control-plane daemon")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8448)
    parser.add_argument("--uds-socket", default=DEFAULT_HYDRAD_UDS_SOCKET)
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH))
    parser.add_argument("--backup-dir", default=str(DEFAULT_BACKUP_DIR))
    parser.add_argument("--hydractl-socket", default=DEFAULT_HYDRACTL_SOCKET)
    parser.add_argument("--web-dir", default=str(_DEFAULT_WEB_DIR))
    args = parser.parse_args(argv)

    db = Database(args.db)
    hc = HydraCtlClient(args.hydractl_socket)
    runtime = AppRuntime(
        db=db,
        hydractl=hc,
        backup_dir=Path(args.backup_dir),
        web_dir=Path(args.web_dir),
        enable_background_tasks=True,
    )
    tcp_app = create_app(runtime, enforce_secret_path=True)
    uds_path = Path(args.uds_socket) if str(args.uds_socket or "").strip() else None

    async def _serve_all() -> None:
        servers = [
            uvicorn.Server(
                uvicorn.Config(tcp_app, host=args.host, port=args.port, log_level="info"),
            ),
        ]
        if uds_path is not None:
            uds_path.parent.mkdir(parents=True, exist_ok=True)
            uds_path.unlink(missing_ok=True)
            uds_app = create_uds_app(runtime)
            servers.append(
                uvicorn.Server(
                    uvicorn.Config(uds_app, uds=str(uds_path), log_level="warning"),
                ),
            )
        chmod_task: asyncio.Task[None] | None = None
        if uds_path is not None:
            async def _chmod_uds() -> None:
                for _ in range(40):
                    if uds_path.exists():
                        with contextlib.suppress(OSError):
                            os.chmod(uds_path, 0o660)
                        return
                    await asyncio.sleep(0.05)

            chmod_task = asyncio.create_task(_chmod_uds())
        try:
            await asyncio.gather(*(s.serve() for s in servers))
        finally:
            if chmod_task is not None:
                chmod_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await chmod_task
            if uds_path is not None:
                uds_path.unlink(missing_ok=True)

    try:
        asyncio.run(_serve_all())
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
