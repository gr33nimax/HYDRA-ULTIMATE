"""End-to-end pure-ASGI tests for hydrad FastAPI control plane (no httpx dependency)."""

from __future__ import annotations

import asyncio
import json
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from hydra.api import AppRuntime, create_app, create_uds_app, totp_code
from hydra.db import Database
from hydra.models import Node, UserDevice
from hydra.runtime import ApplyEngine


class ASGIClient:
    """Minimal pure-ASGI HTTP client with cookie persistence."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self.cookies: dict[str, str] = {}

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        query: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        client_ip: str = "198.51.100.10",
        scheme: str = "https",
    ) -> tuple[int, dict[str, str], bytes]:
        return asyncio.run(
            self._arequest(
                method,
                path,
                json_body=json_body,
                query=query,
                headers=headers,
                client_ip=client_ip,
                scheme=scheme,
            ),
        )

    async def _arequest(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        query: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        client_ip: str = "198.51.100.10",
        scheme: str = "https",
    ) -> tuple[int, dict[str, str], bytes]:
        raw_path, _, existing_qs = path.partition("?")
        qs = existing_qs
        if query:
            extra = urlencode({k: str(v) for k, v in query.items()})
            qs = f"{qs}&{extra}" if qs else extra

        body_bytes = b""
        req_headers: list[tuple[bytes, bytes]] = [(b"host", b"panel.example.com")]
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.append((b"content-type", b"application/json"))
            req_headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))
        if self.cookies:
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            req_headers.append((b"cookie", cookie_hdr.encode("latin-1")))
        for k, v in (headers or {}).items():
            req_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": scheme,
            "path": raw_path,
            "raw_path": raw_path.encode("utf-8"),
            "query_string": qs.encode("ascii"),
            "headers": req_headers,
            "client": (client_ip, 54321),
            "server": ("panel.example.com", 443 if scheme == "https" else 80),
        }

        sent_body = False
        done_event = asyncio.Event()

        async def receive() -> dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            await done_event.wait()
            return {"type": "http.disconnect"}

        status = 500
        resp_headers: dict[str, str] = {}
        chunks: list[bytes] = []

        async def send(message: dict[str, Any]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
                for raw_k, raw_v in message.get("headers") or []:
                    k = raw_k.decode("latin-1").lower()
                    v = raw_v.decode("latin-1")
                    if k == "set-cookie":
                        jar = SimpleCookie()
                        jar.load(v)
                        for cname, morsel in jar.items():
                            if morsel["max-age"] == "0" or morsel.value == "":
                                self.cookies.pop(cname, None)
                            else:
                                self.cookies[cname] = morsel.value
                    resp_headers[k] = v
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body") or b"")
                if not message.get("more_body", False):
                    done_event.set()

        await self.app(scope, receive, send)
        return status, resp_headers, b"".join(chunks)

    def json(self, method: str, path: str, **kwargs: Any) -> tuple[int, Any]:
        status, _, body = self.request(method, path, **kwargs)
        return status, json.loads(body.decode("utf-8")) if body else {}


class FakeHydraCtl:
    def __init__(self) -> None:
        self.kicked: list[str] = []
        self.calls_state: dict[str, Any] = {
            "active_count": 1,
            "join_links": ["https://vk.com/call/join/test-link"],
            "slots": [{"slot": 0, "status": "ok", "cookie": "secret-cookie-value"}],
        }

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "version": "hydracore-test", "active_sessions": 3}

    def inbound_stats(self) -> list[dict[str, Any]]:
        return []

    def user_stats(self) -> list[dict[str, Any]]:
        return []

    def calls_pool(self, _tag: str) -> dict[str, Any]:
        return dict(self.calls_state)

    def calls_credentials(self, _tag: str, **_kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "cookie": "should-be-redacted", "active_count": 2}

    def calls_rotate(self, _tag: str, *, slot: int = -1) -> dict[str, Any]:
        return {"ok": True, "slot": slot}

    def kick_sessions(self, *, user: str = "") -> dict[str, Any]:
        self.kicked.append(user)
        return {"ok": True}

    def warp_probe(self, *, mode: str = "masque", endpoints: list[str] | None = None, limit: int = 12) -> dict[str, Any]:
        return {"mode": mode, "limit": limit, "endpoints": endpoints or ["162.159.198.1:443"], "best": "162.159.198.1:443"}


class FakeWebcam:
    async def get_playlist(self, _ib: Any) -> bytes | None:
        return b"#EXTM3U\n#EXT-X-VERSION:3\nseg/seg_000.ts\n"

    def read_segment(self, _ib_id: str, filename: str) -> bytes | None:
        if filename == "seg_000.ts":
            return b"\x47fake-ts"
        return None

    async def reap_idle(self) -> None:
        return None

    async def stop_all(self) -> None:
        return None


def _make_runtime(tmp_path: Path) -> tuple[AppRuntime, FakeHydraCtl]:
    db = Database(tmp_path / "hydra.db")
    db.set_setting("panel", {"domain": "panel.example.com", "secret_path": "/p/testsecret"})
    db.set_setting("subscriptions", {"domain": "sub.example.com", "profile_title": "HydraTest", "update_interval_hours": 6})
    hc = FakeHydraCtl()
    engine = ApplyEngine(
        db,
        hydracore_config_path=tmp_path / "hc.json",
        caddy_config_path=tmp_path / "caddy.json",
        nft_config_path=tmp_path / "nft.conf",
        validate_hydracore=lambda _p: (True, "ok"),
        validate_caddy=lambda _p: (True, "ok"),
        validate_nft=lambda _p: (True, "ok"),
        apply_nft=lambda _p: (True, "ok"),
        reload_services=lambda: (True, "ok"),
        healthcheck=lambda: (True, "ok"),
    )
    web_dir = Path(__file__).resolve().parent.parent / "hydra" / "web"
    rt = AppRuntime(
        db=db,
        hydractl=hc,  # type: ignore[arg-type]
        apply_engine=engine,
        webcam=FakeWebcam(),  # type: ignore[arg-type]
        web_dir=web_dir,
        backup_dir=tmp_path / "backups",
        cert_dir=tmp_path / "certs",
        decoy_dir=tmp_path / "decoys",
        nft_path=tmp_path / "nft.conf",
    )
    return rt, hc


def test_secret_path_and_static_panel(tmp_path: Path) -> None:
    rt, _ = _make_runtime(tmp_path)
    app = create_app(rt, enforce_secret_path=True)
    client = ASGIClient(app)

    st, hdrs, _ = client.request("GET", "/api/overview")
    assert st == 404
    assert hdrs.get("x-content-type-options") == "nosniff"
    assert hdrs.get("x-frame-options") == "DENY"
    assert hdrs.get("referrer-policy") == "no-referrer"

    st, hdrs, _ = client.request("GET", "/p/testsecret")
    assert st == 308
    assert hdrs["location"] == "/p/testsecret/"

    st, hdrs, body = client.request("GET", "/p/testsecret/")
    assert st == 200
    assert b"<div id=\"app\"></div>" in body
    assert "text/html" in hdrs["content-type"]

    # Built JS asset is served under secret prefix.
    assets_dir = rt.web_dir / "assets"
    js_files = list(assets_dir.glob("*.js"))
    assert js_files
    st, hdrs, body = client.request("GET", f"/p/testsecret/assets/{js_files[0].name}")
    assert st == 200
    assert len(body) > 1000
    rt.db.close()


def test_public_healthz_sub_and_webcam(tmp_path: Path) -> None:
    rt, _ = _make_runtime(tmp_path)
    user = rt.db.create_user(name="alice")
    rt.db.create_inbound(
        node_id="local",
        name="CDN Cam",
        protocol="vless_cdn",
        listen_port=443,
        allocate_loopback=True,
        domain="cam.example.com",
        settings={"decoy_kind": "webcam", "cdn_host": "cam.example.com", "path": "/ws", "webcam_url": "https://cam.example.com/live.m3u8"},
        enabled=True,
    )
    ib = rt.db.list_inbounds()[0]

    app = create_app(rt, enforce_secret_path=True)
    client = ASGIClient(app)

    st, data = client.json("GET", "/healthz")
    assert st == 200
    assert data == {"status": "ok"}

    st, hdrs, body = client.request("GET", f"/sub/{user.uuid}")
    assert st == 200
    assert hdrs.get("profile-title") == "base64:SHlkcmFUZXN0"
    jwe_doc = json.loads(body.decode("utf-8"))
    assert "protected" in jwe_doc and "ciphertext" in jwe_doc

    st, _, html_body = client.request("GET", f"/internal/decoy/webcam/{ib.id}/")
    assert st == 200
    assert b"index.m3u8" in html_body

    st, hdrs, m3u8 = client.request("GET", f"/internal/decoy/webcam/{ib.id}/index.m3u8")
    assert st == 200
    assert "mpegurl" in hdrs["content-type"]
    assert b"#EXTM3U" in m3u8

    st, hdrs, seg = client.request("GET", f"/internal/decoy/webcam/{ib.id}/seg/seg_000.ts")
    assert st == 200
    assert seg == b"\x47fake-ts"
    rt.db.close()


def test_auth_csrf_totp_and_rate_limit(tmp_path: Path) -> None:
    rt, _ = _make_runtime(tmp_path)
    app = create_app(rt, enforce_secret_path=True)
    client = ASGIClient(app)
    base = "/p/testsecret"

    st, data = client.json("GET", f"{base}/api/auth/me")
    assert st == 200 and data["authenticated"] is False and data["setup_required"] is True

    st, _ = client.json("POST", f"{base}/api/auth/setup", json_body={"password": "short"})
    assert st == 400

    st, data = client.json("POST", f"{base}/api/auth/setup", json_body={"password": "strongpassword1"})
    assert st == 200 and data["authenticated"] is True
    csrf = data["csrf_token"]

    st, _ = client.json("POST", f"{base}/api/auth/setup", json_body={"password": "strongpassword2"})
    assert st == 403

    # Missing CSRF rejected on mutating call.
    st, _ = client.json("POST", f"{base}/api/auth/logout")
    assert st == 403

    # Valid CSRF succeeds.
    st, _ = client.json("POST", f"{base}/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert st == 200

    st, _ = client.json("GET", f"{base}/api/overview")
    assert st == 401

    st, data = client.json("POST", f"{base}/api/auth/login", json_body={"password": "strongpassword1"})
    assert st == 200
    csrf = data["csrf_token"]

    # Change password.
    st, _ = client.json(
        "POST",
        f"{base}/api/auth/password",
        headers={"X-CSRF-Token": csrf},
        json_body={"current_password": "strongpassword1", "new_password": "newstrongpassword2"},
    )
    assert st == 200

    # Enable TOTP 2FA.
    st, begin = client.json("POST", f"{base}/api/auth/totp", headers={"X-CSRF-Token": csrf}, json_body={"action": "begin"})
    assert st == 200 and begin["uri"].startswith("otpauth://totp/")
    secret = begin["secret"]

    st, conf = client.json(
        "POST",
        f"{base}/api/auth/totp",
        headers={"X-CSRF-Token": csrf},
        json_body={"action": "confirm", "code": totp_code(secret)},
    )
    assert st == 200 and conf["totp_enabled"] is True

    client.json("POST", f"{base}/api/auth/logout", headers={"X-CSRF-Token": csrf})

    # Login without TOTP fails.
    st, _ = client.json("POST", f"{base}/api/auth/login", json_body={"password": "newstrongpassword2"})
    assert st == 401

    # Login with valid TOTP succeeds.
    st, data = client.json(
        "POST",
        f"{base}/api/auth/login",
        json_body={"password": "newstrongpassword2", "code": totp_code(secret)},
    )
    assert st == 200
    csrf = data["csrf_token"]

    # Disable TOTP.
    st, dis = client.json(
        "POST",
        f"{base}/api/auth/totp",
        headers={"X-CSRF-Token": csrf},
        json_body={"action": "disable", "password": "newstrongpassword2"},
    )
    assert st == 200 and dis["totp_enabled"] is False

    # 5 failed logins from a separate IP trigger 429 and panel_auth ban.
    statuses = []
    for _ in range(5):
        s, _ = client.json("POST", f"{base}/api/auth/login", json_body={"password": "wrong"}, client_ip="203.0.113.77")
        statuses.append(s)
    assert statuses[-1] == 429
    bans = rt.db.list_bans(active_only=True)
    assert any("203.0.113.77" in b.ip_cidr and b.source == "panel_auth" for b in bans)
    rt.db.close()


def test_full_rest_crud_and_sse_apply(tmp_path: Path) -> None:
    rt, hc = _make_runtime(tmp_path)
    app = create_app(rt, enforce_secret_path=True)
    client = ASGIClient(app)
    base = "/p/testsecret"

    _, auth = client.json("POST", f"{base}/api/auth/setup", json_body={"password": "strongpassword1"})
    csrf_hdr = {"X-CSRF-Token": auth["csrf_token"]}

    # Overview & Traffic.
    st, ov = client.json("GET", f"{base}/api/overview")
    assert st == 200 and ov["active_sessions"] == 3 and "nodes" in ov
    st, tr = client.json("GET", f"{base}/api/traffic", query={"range": "24h"})
    assert st == 200 and tr["range"] == "24h"
    st, _ = client.json("GET", f"{base}/api/traffic", query={"range": "invalid"})
    assert st == 400

    # Schemas & Generators.
    st, sch = client.json("GET", f"{base}/api/inbounds/schemas")
    assert st == 200 and len(sch["protocols"]) == 14
    assert len(sch["decoy_themes"]) == 11
    for kind in ("reality_keys", "wg_keys", "short_id", "password", "psk", "awg_preset"):
        st, gen = client.json("POST", f"{base}/api/inbounds/generate", headers=csrf_hdr, json_body={"kind": kind})
        assert st == 200 and gen

    # Create, duplicate, preview (redacted), patch, delete inbound.
    _, rkeys = client.json("POST", f"{base}/api/inbounds/generate", headers=csrf_hdr, json_body={"kind": "reality_keys"})
    st, ib = client.json(
        "POST",
        f"{base}/api/inbounds",
        headers=csrf_hdr,
        json_body={
            "protocol": "vless_reality",
            "name": "Reality 1",
            "listen_port": 443,
            "settings": {
                "sni": "www.microsoft.com",
                "private_key": rkeys["private_key"],
                "public_key": rkeys["public_key"],
                "short_id": rkeys["short_id"],
            },
        },
    )
    assert st == 201
    ib_id = ib["id"]

    st, dup = client.json("POST", f"{base}/api/inbounds/{ib_id}/duplicate", headers=csrf_hdr)
    assert st == 201 and dup["id"] != ib_id and dup["enabled"] is False
    assert dup["settings"]["private_key"] != rkeys["private_key"]

    st, prev = client.json("POST", f"{base}/api/inbounds/{ib_id}/preview", headers=csrf_hdr)
    assert st == 200 and rkeys["private_key"] not in json.dumps(prev)

    # Calls endpoints (redacted).
    st, calls_ib = client.json(
        "POST",
        f"{base}/api/inbounds",
        headers=csrf_hdr,
        json_body={"protocol": "calls", "name": "VK Pool", "listen_port": 56002, "settings": {"obfs_password": "test-obfs-password"}},
    )
    assert st == 201
    cid = calls_ib["id"]
    st, pool = client.json("GET", f"{base}/api/inbounds/{cid}/calls/pool")
    assert st == 200 and "secret-cookie-value" not in json.dumps(pool)
    st, creds = client.json(
        "POST",
        f"{base}/api/inbounds/{cid}/calls/credentials",
        headers=csrf_hdr,
        json_body={"cookie_header": "a=b"},
    )
    assert st == 200 and "should-be-redacted" not in json.dumps(creds)
    st, rot = client.json("POST", f"{base}/api/inbounds/{cid}/calls/rotate", headers=csrf_hdr, json_body={"slot": 0})
    assert st == 200 and rot["ok"] is True

    # Users CRUD + detail + rotate-jwe + device delete + bulk.
    st, usr = client.json("POST", f"{base}/api/users", headers=csrf_hdr, json_body={"name": "bob", "quota_bytes": 1024})
    assert st == 201 and "#hydra-key=" in usr["sub_url"]
    uid = usr["id"]
    rt.db.upsert_device(UserDevice(user_id=uid, hwid_hash="hash123", model="Pixel", os="Android", app="Hydra", ip="1.2.3.4"))

    st, detail = client.json("GET", f"{base}/api/users/{uid}")
    assert st == 200 and len(detail["devices"]) == 1 and "individual_configs" in detail
    old_url = detail["sub_url"]

    st, detail2 = client.json(
        "PATCH",
        f"{base}/api/users/{uid}",
        headers=csrf_hdr,
        json_body={"disallowed_inbound_ids": [dup["id"]], "used_bytes": 50},
    )
    assert st == 200 and dup["id"] in detail2["disallowed_inbound_ids"]

    st, rot_u = client.json("POST", f"{base}/api/users/{uid}/rotate-jwe", headers=csrf_hdr)
    assert st == 200 and rot_u["sub_url"] != old_url

    st, _ = client.json("POST", f"{base}/api/users/{uid}/reset-traffic", headers=csrf_hdr)
    assert st == 200

    st, _ = client.json("DELETE", f"{base}/api/users/{uid}/devices/hash123", headers=csrf_hdr)
    assert st == 200

    st, blk = client.json("POST", f"{base}/api/users/bulk", headers=csrf_hdr, json_body={"action": "disable", "user_ids": [uid]})
    assert st == 200 and blk["affected"] == 1 and "bob" in hc.kicked
    st, _ = client.json("POST", f"{base}/api/users/bulk", headers=csrf_hdr, json_body={"action": "enable", "user_ids": [uid]})
    assert st == 200

    # Routing outbounds, DNS, rules, reorder, test, warp probe.
    st, _ = client.json("PUT", f"{base}/api/routing/outbounds/direct", headers=csrf_hdr, json_body={"enabled": False})
    assert st == 400
    st, warp = client.json(
        "PUT",
        f"{base}/api/routing/outbounds/warp",
        headers=csrf_hdr,
        json_body={"name": "WARP", "type": "warp", "enabled": True, "settings": {"mode": "masque", "address": "162.159.198.1", "port": 443}},
    )
    assert st == 200 and warp["enabled"] is True

    st, _ = client.json("PUT", f"{base}/api/routing/dns", headers=csrf_hdr, json_body={"mode": "sdns", "preset": "quad9_dnscrypt"})
    assert st == 200
    st, _ = client.json("PUT", f"{base}/api/routing/dns", headers=csrf_hdr, json_body={"mode": "bogus"})
    assert st == 400

    st, r1 = client.json(
        "POST",
        f"{base}/api/routing/rules",
        headers=csrf_hdr,
        json_body={"label": "RU", "match_type": "domain_suffix", "match_value": ".ru", "outbound_id": "direct"},
    )
    assert st == 201
    st, r2 = client.json(
        "POST",
        f"{base}/api/routing/rules",
        headers=csrf_hdr,
        json_body={"label": "AI", "match_type": "domain_suffix", "match_value": "openai.com", "outbound_id": "warp"},
    )
    assert st == 201
    st, reord = client.json("PUT", f"{base}/api/routing/rules/order", headers=csrf_hdr, json_body={"rule_ids": [r2["id"], r1["id"]]})
    assert st == 200 and reord["rules"][0]["id"] == r2["id"]
    st, tres = client.json("POST", f"{base}/api/routing/test", headers=csrf_hdr, json_body={"target": "api.openai.com"})
    assert st == 200 and tres["outbound_id"] == "warp"
    st, wprobe = client.json("POST", f"{base}/api/routing/warp/probe", headers=csrf_hdr, json_body={"mode": "masque"})
    assert st == 200 and wprobe["best"] == "162.159.198.1:443"

    # Nodes & cascades.
    rt.db.upsert_node(Node(id="fi-1", name="Finland", role="exit", host="198.51.100.5", status="online"))
    st, enr = client.json("POST", f"{base}/api/nodes/enroll-token", headers=csrf_hdr, json_body={"name": "DE"})
    assert st == 200 and "--token" in enr["command"]
    st, _ = client.json("DELETE", f"{base}/api/nodes/local", headers=csrf_hdr)
    assert st == 400
    st, casc = client.json(
        "PUT",
        f"{base}/api/nodes/cascade",
        headers=csrf_hdr,
        json_body={"cascades": [{"entry_node_id": "local", "exit_node_id": "fi-1", "label": "RU->FI", "enabled": True}]},
    )
    assert st == 200 and len(casc["cascades"]) == 1
    st, _ = client.json("DELETE", f"{base}/api/nodes/fi-1", headers=csrf_hdr)
    assert st == 200

    # System: security, CIDR ban/unban with slash, telegram masking, subs, logs, backups, diag, secret_path rotation.
    st, _ = client.json("PUT", f"{base}/api/system/security", headers=csrf_hdr, json_body={"ssh_port": 2222, "auto_ban_decoy": True})
    assert st == 200
    st, ban = client.json("POST", f"{base}/api/system/bans", headers=csrf_hdr, json_body={"ip_cidr": "198.51.100.0/24", "reason": "scan"})
    assert st == 201 and ban["ip_cidr"] == "198.51.100.0/24"
    st, _ = client.json("DELETE", f"{base}/api/system/bans/198.51.100.0%2F24", headers=csrf_hdr)
    assert st == 200

    st, tg1 = client.json(
        "PUT",
        f"{base}/api/system/telegram",
        headers=csrf_hdr,
        json_body={"enabled": True, "bot_token": "12345:SECRETTOKEN", "admin_chat_ids": ["111"]},
    )
    assert st == 200 and tg1["bot_token"] == "***" and tg1["has_token"] is True
    # Sending "***" preserves stored token.
    client.json("PUT", f"{base}/api/system/telegram", headers=csrf_hdr, json_body={"bot_token": "***"})
    assert rt.db.get_setting("telegram", {})["bot_token"] == "12345:SECRETTOKEN"

    st, _ = client.json("PUT", f"{base}/api/system/subscriptions", headers=csrf_hdr, json_body={"profile_title": "HydraPro"})
    assert st == 200
    st, logs = client.json("GET", f"{base}/api/system/logs")
    assert st == 200 and "entries" in logs

    st, bkp = client.json("POST", f"{base}/api/system/backups", headers=csrf_hdr)
    assert st == 201 and bkp["id"].endswith(".db")
    st, _ = client.json("POST", f"{base}/api/system/backups/../etc.db/restore", headers=csrf_hdr)
    assert st in (400, 404, 405)
    st, _ = client.json("POST", f"{base}/api/system/backups/..%2Fetc.db/restore", headers=csrf_hdr)
    assert st == 400
    st, _ = client.json("POST", f"{base}/api/system/backups/{bkp['id']}/restore", headers=csrf_hdr)
    assert st == 200

    st, diag = client.json("GET", f"{base}/api/system/diagnostics")
    assert st == 200 and "checks" in diag

    # Apply + SSE stream.
    st, apply_res = client.json("POST", f"{base}/api/apply", headers=csrf_hdr, json_body={})
    assert st == 202
    job_id = apply_res["job_id"]
    st, hdrs, sse_bytes = client.request("GET", f"{base}/api/jobs/{job_id}/events")
    assert st == 200 and "text/event-stream" in hdrs["content-type"]
    sse_text = sse_bytes.decode("utf-8")
    assert "event: log" in sse_text
    assert "event: done" in sse_text
    assert rt.job_runner is not None
    rt.job_runner.wait_idle()

    # Live secret_path rotation keeps grace window until Apply succeeds.
    st, pnew = client.json("PUT", f"{base}/api/system/panel", headers=csrf_hdr, json_body={"rotate_secret_path": True})
    assert st == 200 and pnew["secret_path"] != "/p/testsecret"
    assert pnew["prev_secret_path"] == "/p/testsecret"
    st, _ = client.json("GET", f"{base}/api/overview")
    assert st == 200
    st, _ = client.json("GET", f"{pnew['secret_path']}/api/overview")
    assert st == 200

    # UDS internal app.
    uds_client = ASGIClient(create_uds_app(rt))
    st, ustat = uds_client.json("GET", "/status")
    assert st == 200 and ustat["active_sessions"] == 3
    st, uapp = uds_client.json("POST", "/apply")
    assert st == 200 and uapp["status"] == "ok"

    # Grace window closed once local apply succeeds.
    st, _ = client.json("GET", f"{base}/api/overview")
    assert st == 404
    st, _ = client.json("GET", f"{pnew['secret_path']}/api/overview")
    assert st == 200
    rt.db.close()
