"""Tests for Production Polish Pass fixes across backend, runtime, agent, VK auth, and portal."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import socketserver
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from hydra.api import AppRuntime, create_app
from hydra.db import Database
from hydra.decoy.webcam import WebcamManager, resolve_ffmpeg_bin
from hydra.hydractl import HydraCtlClient
from hydra.models import EndpointSpec, Node, RoutingOutbound, RoutingRule, User
from hydra.node_agent import DEFAULT_HYDRACTL_SOCKET, LocalHydraCtl, NodeAgent
from hydra.nodes import render_node_install_script
from hydra.protocols.crypto import generate_x25519_keypair
from hydra.routing import BUILTIN_RULE_SETS, render_route
from hydra.runtime import ApplyEngine, preflight_check, sync_caddy_certs
from hydra.subscriptions import render_client_portal_html
from hydra.vk_auth import VkQrAuthManager
from tests.test_api import ASGIClient


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_mock_core(sock_path: Path):
    calls: list[tuple[str, str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Any:
            length = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(length).decode("utf-8")) if length else None

        def do_GET(self) -> None:  # noqa: N802
            calls.append(("GET", self.path, None))
            if self.path == "/health":
                self._send(200, {"status": "ok", "version": "hydracore-polish"})
            elif self.path.startswith("/stats"):
                self._send(200, {
                    "users": {
                        "alice": {"up_bytes": 100, "down_bytes": 500, "connections": 1, "active": True},
                    },
                    "inbounds": {},
                    "outbounds": {},
                })
            elif self.path.startswith("/sessions"):
                self._send(200, {
                    "sessions": [
                        {
                            "id": 9,
                            "inbound": "in-1",
                            "user": "alice",
                            "source": "1.2.3.4:1111",
                            "destination": "example.com:443",
                            "up_bytes": 12,
                            "down_bytes": 34,
                        },
                    ],
                })
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_json()
            calls.append(("POST", self.path, body))
            if self.path == "/warp/probe":
                self._send(200, {"mode": body.get("mode"), "results": []})
            elif self.path == "/users/sync":
                self._send(200, {"status": "ok"})
            elif self.path == "/sessions/kick":
                self._send(200, {"kicked": 2})
            else:
                self._send(404, {"error": "not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            calls.append(("DELETE", self.path, None))
            if self.path.startswith("/sessions/"):
                self._send(200, {"kicked": 1})
            else:
                self._send(404, {"error": "not found"})

    srv = _UnixServer(str(sock_path), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, calls


def test_warp_probe_payload_uses_max_targets_and_timeout_ms(tmp_path: Path) -> None:
    sock = tmp_path / "core.sock"
    srv, th, calls = _start_mock_core(sock)
    try:
        client = HydraCtlClient(str(sock))
        client.warp_probe("masque", limit=7, timeout="3s")
        client.warp_probe("wireguard", limit=4, timeout_ms=1500)
        warp_calls = [c[2] for c in calls if c[1] == "/warp/probe"]
        assert warp_calls[0] == {"mode": "masque", "max_targets": 7, "timeout_ms": 3000}
        assert warp_calls[1] == {"mode": "wireguard", "max_targets": 4, "timeout_ms": 1500}
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)


def test_db_restore_from_wal_and_rejects_corrupt(tmp_path: Path) -> None:
    db_path = tmp_path / "live.db"
    backup_path = tmp_path / "snap.db"
    corrupt_path = tmp_path / "bad.db"
    corrupt_path.write_bytes(b"not a sqlite database")

    db = Database(db_path)
    try:
        u1 = db.create_user(name="alice")
        db.backup_to(backup_path)
        db.create_user(name="bob")
        assert len(db.list_users()) == 2

        with pytest.raises(ValueError, match="quick_check"):
            db.restore_from(corrupt_path)
        assert len(db.list_users()) == 2

        db.restore_from(backup_path)
        names = [u.name for u in db.list_users()]
        assert names == [u1.name]
        ok, msg = db.quick_check()
        assert ok, msg
    finally:
        db.close()


def test_webcam_resolve_ffmpeg_bin() -> None:
    resolved = resolve_ffmpeg_bin()
    assert resolved
    mgr = WebcamManager()
    assert mgr.ffmpeg_bin == resolved


def test_rule_sets_and_warp_license_key_render_and_real_check() -> None:
    assert "geosite-ru" in BUILTIN_RULE_SETS
    assert "geoip-ru" in BUILTIN_RULE_SETS
    outbounds = [
        RoutingOutbound(id="direct", name="Direct", type="direct", enabled=True),
        RoutingOutbound(
            id="warp",
            name="WARP",
            type="warp",
            enabled=True,
            settings={"mode": "masque", "address": "162.159.198.1", "port": 443, "license_key": "LIC-KEY-TEST"},
        ),
    ]
    rules = [
        RoutingRule(id="r1", priority=10, label="RU", match_type="rule_set", match_value="geosite-ru, geoip-ru", outbound_id="direct", enabled=True),
        RoutingRule(id="r2", priority=20, label="OpenAI", match_type="rule_set", match_value="geosite-openai", outbound_id="warp", enabled=True),
    ]
    dns_cfg = {"mode": "https", "preset": "cloudflare", "strategy": "ipv4_only"}
    route_doc = render_route(outbounds, rules, dns_cfg)
    rs_tags = {item["tag"] for item in route_doc["rule_set"]}
    assert rs_tags == {"geosite-ru", "geoip-ru", "geosite-openai"}
    for item in route_doc["rule_set"]:
        assert item["type"] == "remote"
        assert item["format"] == "binary"
        assert item["url"].endswith(".srs")
        assert item["download_detour"] == "direct"

    bad_rules = [RoutingRule(id="rbad", priority=10, label="Bad", match_type="rule_set", match_value="geosite-missing-xyz", outbound_id="direct", enabled=True)]
    with pytest.raises(ValueError, match="unknown rule_set"):
        render_route(outbounds, bad_rules, dns_cfg)

    hc_bin = os.environ.get("HYDRACORE_BIN", "")
    if hc_bin:
        from hydra.routing import render_dns, render_outbounds_and_endpoints

        obs, eps = render_outbounds_and_endpoints(outbounds)
        warp_ob = next(o for o in obs if o.get("tag") == "warp")
        assert warp_ob["profile"]["license_key"] == "LIC-KEY-TEST"
        cfg: dict[str, Any] = {
            "log": {"level": "error"},
            "dns": render_dns(dns_cfg),
            "inbounds": [],
            "outbounds": obs,
            "route": route_doc,
        }
        if eps:
            cfg["endpoints"] = eps
        tmp_cfg = Path("/tmp/hydra-polish-ruleset-check.json")
        try:
            tmp_cfg.write_text(json.dumps(cfg), encoding="utf-8")
            res = subprocess.run([hc_bin, "check", "-c", str(tmp_cfg)], capture_output=True, text=True, check=False)
            assert res.returncode == 0, res.stderr or res.stdout
        finally:
            tmp_cfg.unlink(missing_ok=True)


def test_caddy_cert_sync_decoy_sync_and_apply_clears_grace(tmp_path: Path) -> None:
    storage = tmp_path / "caddy-storage"
    cert_dir = tmp_path / "certs"
    decoy_dir = tmp_path / "decoys"
    old_dir = storage / "certificates" / "acme-staging" / "cdn.example.com"
    new_dir = storage / "certificates" / "acme-prod" / "cdn.example.com"
    old_dir.mkdir(parents=True)
    new_dir.mkdir(parents=True)
    (old_dir / "cdn.example.com.crt").write_bytes(b"OLD-CRT")
    (old_dir / "cdn.example.com.key").write_bytes(b"OLD-KEY")
    os.utime(old_dir / "cdn.example.com.crt", (1000, 1000))
    (new_dir / "cdn.example.com.crt").write_bytes(b"NEW-CRT")
    (new_dir / "cdn.example.com.key").write_bytes(b"NEW-KEY")
    os.utime(new_dir / "cdn.example.com.crt", (2000, 2000))

    synced = sync_caddy_certs(["cdn.example.com"], storage, cert_dir)
    assert synced == ["cdn.example.com"]
    assert (cert_dir / "cdn.example.com" / "fullchain.pem").read_bytes() == b"NEW-CRT"
    assert (cert_dir / "cdn.example.com" / "privkey.pem").read_bytes() == b"NEW-KEY"
    assert oct((cert_dir / "cdn.example.com" / "privkey.pem").stat().st_mode & 0o777) == "0o600"

    db = Database(tmp_path / "hydra.db")
    try:
        db.set_setting("panel", {"domain": "panel.example.com", "secret_path": "/p/new", "prev_secret_path": "/p/old"})
        db.create_inbound(
            name="XHTTP",
            protocol="vless_xhttp",
            listen_port=443,
            allocate_loopback=True,
            domain="cdn.example.com",
            settings={"path": "/xh", "mode": "auto", "decoy_theme": "landing"},
        )
        rt = AppRuntime(
            db=db,
            cert_dir=cert_dir,
            decoy_dir=decoy_dir,
            caddy_storage_dir=storage,
            ca_dir=tmp_path / "ca",
            nft_path=tmp_path / "hydra.nft",
        )
        ca_pem, _ = rt.node_ca.ensure_ca()
        expected_der = x509.load_pem_x509_certificate(ca_pem).public_bytes(serialization.Encoding.DER)

        bundle = preflight_check(
            db,
            cert_dir=str(cert_dir),
            decoy_dir=str(decoy_dir),
            caddy_storage_dir=str(storage),
            node_ca_cert_path=str(rt.node_ca.ca_cert_path),
        )
        assert bundle.caddy_config["storage"] == {"module": "file_system", "root": str(storage)}
        subjects = bundle.caddy_config["apps"]["tls"]["automation"]["policies"][0]["subjects"]
        assert "cdn.example.com" in subjects and "panel.example.com" in subjects
        caddy_routes = json.dumps(bundle.caddy_config["apps"]["http"]["servers"]["tls_internal"]["routes"])
        assert "/p/new*" in caddy_routes and "/p/old*" in caddy_routes
        trusted = bundle.caddy_config["apps"]["http"]["servers"]["tls_internal"]["tls_connection_policies"][0]["client_authentication"]["trusted_ca_certs"][0]
        assert base64.b64decode(trusted) == expected_der

        eng = ApplyEngine(
            db,
            hydracore_config_path=tmp_path / "hc.json",
            caddy_config_path=tmp_path / "caddy.json",
            nft_config_path=tmp_path / "hydra.nft",
            decoy_dir=decoy_dir,
            cert_dir=cert_dir,
            caddy_storage_dir=storage,
            node_ca_cert_path=str(rt.node_ca.ca_cert_path),
            validate_hydracore=lambda _p: (True, "ok"),
            validate_caddy=lambda _p: (True, "ok"),
            validate_nft=lambda _p: (True, "ok"),
            apply_nft=lambda _p: (True, "ok"),
            reload_services=lambda: (True, "ok"),
            healthcheck=lambda: (True, "ok"),
        )
        job = eng.apply()
        assert job.status == "ok"
        assert (decoy_dir / db.list_inbounds()[0].id / "index.html").is_file()
        assert "prev_secret_path" not in db.get_setting("panel", {})
    finally:
        db.close()


def test_node_agent_socket_stats_deltas_and_ws_commands(tmp_path: Path) -> None:
    assert DEFAULT_HYDRACTL_SOCKET == "/run/hydra/core.sock"
    sock = tmp_path / "core.sock"
    srv, th, calls = _start_mock_core(sock)
    try:
        hc = LocalHydraCtl(str(sock))
        assert hc.stats()["users"]["alice"]["down_bytes"] == 500
        assert hc.sync_users("in-1", [{"name": "alice"}])["status"] == "ok"
        assert hc.kick_sessions(user="alice") == 2

        class StepCtl(LocalHydraCtl):
            def __init__(self) -> None:
                super().__init__(str(sock))
                self._n = 0

            def stats(self, *, reset: bool = False) -> dict[str, Any]:
                self._n += 1
                if self._n == 1:
                    return {"users": {"alice": {"up_bytes": 100, "down_bytes": 400}}}
                return {"users": {"alice": {"up_bytes": 250, "down_bytes": 900}}}

        agent = NodeAgent({"node_id": "n1", "ws_url": "ws://127.0.0.1:9/ws/node"}, hydractl=StepCtl())
        assert agent._compute_user_deltas() == []
        deltas = agent._compute_user_deltas()
        assert deltas == [{"inbound_tag": "", "user": "alice", "rx": 500, "tx": 150}]

        # Exercise sync_users and kick messages through _run_session.
        sent: list[dict[str, Any]] = []
        queue: list[dict[str, Any] | None] = [
            {"type": "sync_users", "tag": "in-ws", "users": [{"name": "bob"}]},
            {"type": "kick", "user": "bob"},
            None,
        ]

        class FakeWS:
            async def send_json(self, obj: dict[str, Any]) -> None:
                sent.append(obj)

            async def recv_json(self) -> dict[str, Any] | None:
                return queue.pop(0)

        live_agent = NodeAgent(
            {"node_id": "n2", "ws_url": "ws://127.0.0.1:9/ws/node"},
            hydractl=hc,
            heartbeat_interval=999,
            stats_interval=999,
        )
        asyncio.run(live_agent._run_session(FakeWS()))  # type: ignore[arg-type]
        assert any(c[1] == "/users/sync" and c[2]["tag"] == "in-ws" for c in calls)
        assert any(c[1] == "/sessions/kick" and c[2]["user"] == "bob" for c in calls)
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)


def test_agent_py_endpoint_install_script_vk_qr_sessions_metrics_seq_and_portal(tmp_path: Path) -> None:
    script = render_node_install_script("panel.example.com")
    assert "/ws/node/agent.py" in script
    assert "HYDRACORE_RELEASE_URL" in script and "sing-box" in script

    # VkQrAuthManager start -> pending -> ok -> expired.
    t = [100.0]
    polls = [
        (200, {"data": {"status": "pending"}}, []),
        (200, {"data": {"status": "ok", "cookies": [{"name": "remixnsid", "value": "SUPERSECRET"}]}}, []),
    ]

    def fake_req(_method: str, url: str, _hdrs: Any, _body: Any, _to: float):
        if "start" in url:
            return 200, {"data": {"auth_hash": "hash123", "auth_url": "https://id.vk.com/qr?hash=hash123", "expires_in": 60}}, []
        return polls.pop(0)

    vk_mgr = VkQrAuthManager(request_fn=fake_req, clock=lambda: t[0])
    started = vk_mgr.start("ib-calls")
    assert started["qr_url"].startswith("https://id.vk.com/")
    assert vk_mgr.poll(started["session_id"], inbound_id="ib-calls")["status"] == "pending"
    ok_res = vk_mgr.poll(started["session_id"], inbound_id="ib-calls")
    assert ok_res["status"] == "ok" and "remixnsid=SUPERSECRET" in ok_res["cookie_header"]
    t[0] = 250.0
    expired_start = vk_mgr.start("ib-calls")
    t[0] = 400.0
    assert vk_mgr.poll(expired_start["session_id"], inbound_id="ib-calls")["status"] == "expired"

    # Full FastAPI checks via mock core socket.
    sock = tmp_path / "core.sock"
    srv, th, _ = _start_mock_core(sock)
    try:
        db = Database(tmp_path / "hydra.db")
        db.set_setting("panel", {"domain": "panel.example.com", "secret_path": "/p/pol"})
        db.set_setting("subscriptions", {"domain": "sub.example.com"})
        hc_calls: list[dict[str, Any]] = []

        class MockCtl(HydraCtlClient):
            def calls_credentials(self, tag: str, **kwargs: Any) -> dict[str, Any]:
                hc_calls.append({"tag": tag, **kwargs})
                return {"ok": True, "active_count": 2, "cookie": "SHOULD_BE_REDACTED"}

        polls_api = [(200, {"data": {"status": "ok", "cookies": [{"name": "remixnsid", "value": "RAWCOOKIE"}]}}, [])]

        def api_req(_method: str, url: str, _hdrs: Any, _body: Any, _to: float):
            if "start" in url:
                return 200, {"data": {"auth_hash": "h1", "auth_url": "https://id.vk.com/qr?hash=h1", "expires_in": 60}}, []
            return polls_api.pop(0)

        rt = AppRuntime(
            db=db,
            hydractl=MockCtl(str(sock)),
            vk_auth=VkQrAuthManager(request_fn=api_req),
            web_dir=Path(__file__).resolve().parent.parent / "hydra" / "web",
            backup_dir=tmp_path / "backups",
            cert_dir=tmp_path / "certs",
            decoy_dir=tmp_path / "decoys",
            caddy_storage_dir=tmp_path / "caddy",
            ca_dir=tmp_path / "ca",
            nft_path=tmp_path / "hydra.nft",
        )
        client = ASGIClient(create_app(rt, enforce_secret_path=True))

        # Public agent.py endpoint.
        st, hdrs, body = client.request("GET", "/ws/node/agent.py")
        assert st == 200
        assert body.decode("utf-8").startswith("#!/usr/bin/env python3\n")
        assert "DEFAULT_HYDRACTL_SOCKET = \"/run/hydra/core.sock\"" in body.decode("utf-8")
        assert "python" in hdrs["content-type"]

        # Auth setup.
        base = "/p/pol"
        st, setup = client.json("POST", f"{base}/api/auth/setup", json_body={"password": "strong-password-1"})
        assert st == 200
        csrf = {"X-CSRF-Token": setup["csrf_token"]}

        # Overview triggers local host metrics.
        st, ov = client.json("GET", f"{base}/api/overview")
        assert st == 200
        local_node = next(n for n in ov["nodes"] if n["id"] == "local")
        assert local_node["uptime_sec"] > 0 and local_node["disk_pct"] > 0

        # Sessions list & kick.
        st, sess_res = client.json("GET", f"{base}/api/sessions")
        assert st == 200 and sess_res["available"] is True and sess_res["sessions"][0]["id"] == 9
        st, kick_res = client.json("DELETE", f"{base}/api/sessions/9", headers=csrf)
        assert st == 200 and kick_res["ok"] is True and kick_res["kicked"] == 1

        # Routing exposes builtin_rule_sets & cascade_outbounds.
        db.upsert_node(Node(id="exit-1", name="FI", role="exit", host="198.51.100.10", status="online", in_subscription=True))
        seq0 = db.get_subscription_sequence()
        st, _ = client.json(
            "PUT",
            f"{base}/api/nodes/cascade",
            headers=csrf,
            json_body={"cascades": [{"entry_node_id": "local", "exit_node_id": "exit-1", "label": "RU->FI", "enabled": True}]},
        )
        assert st == 200 and db.get_subscription_sequence() > seq0

        st, rt_res = client.json("GET", f"{base}/api/routing")
        assert st == 200
        assert any(rs["tag"] == "geosite-ru" for rs in rt_res["builtin_rule_sets"])
        assert any(c["id"] == "node:exit-1" for c in rt_res["cascade_outbounds"])

        # Rule targeting cascade outbound accepted.
        st, rule = client.json(
            "POST",
            f"{base}/api/routing/rules",
            headers=csrf,
            json_body={"label": "Via FI", "match_type": "rule_set", "match_value": "geosite-openai", "outbound_id": "node:exit-1"},
        )
        assert st == 201 and rule["outbound_id"] == "node:exit-1"

        # Sequence bumps on inbound/user/node mutations.
        seq1 = db.get_subscription_sequence()
        st, calls_ib = client.json(
            "POST",
            f"{base}/api/inbounds",
            headers=csrf,
            json_body={
                "name": "VK Calls",
                "protocol": "calls",
                "listen_port": 56002,
                "settings": {"obfs_password": "obfs-test-password", "pool_size": 2},
            },
        )
        assert st == 201 and db.get_subscription_sequence() > seq1

        # Regression: overview?node_id=all counts inbounds across all nodes, and missing backup_dir returns 200 [].
        st, ov_all = client.json("GET", f"{base}/api/overview?node_id=all")
        assert st == 200 and ov_all["inbounds_total"] == 1 and ov_all["inbounds_enabled"] == 1
        st, bk_empty = client.json("GET", f"{base}/api/system/backups")
        assert st == 200 and bk_empty == {"backups": []}

        seq2 = db.get_subscription_sequence()
        st, user_res = client.json("POST", f"{base}/api/users", headers=csrf, json_body={"name": "alice"})
        assert st == 201 and db.get_subscription_sequence() > seq2
        seq3 = db.get_subscription_sequence()
        st, _ = client.json("PATCH", f"{base}/api/nodes/exit-1", headers=csrf, json_body={"name": "FI-2"})
        assert st == 200 and db.get_subscription_sequence() > seq3
        assert user_res["name"] == "alice"

        # VK QR endpoints push cookies to hydractl and never leak raw cookies.
        st, vk_start = client.json("POST", f"{base}/api/inbounds/{calls_ib['id']}/calls/vk-auth/start", headers=csrf, json_body={})
        assert st == 200 and vk_start["session_id"]
        st, vk_poll = client.json("GET", f"{base}/api/inbounds/{calls_ib['id']}/calls/vk-auth/{vk_start['session_id']}")
        assert st == 200 and vk_poll["status"] == "ok" and vk_poll["applied"] is True
        assert "RAWCOOKIE" not in json.dumps(vk_poll)
        assert "SHOULD_BE_REDACTED" not in json.dumps(vk_poll)
        assert hc_calls and "RAWCOOKIE" in hc_calls[0]["cookie_header"]

        # Client portal includes copy button and AWG .conf download payload.
        priv, pub = generate_x25519_keypair(urlsafe=False)
        awg_ep = EndpointSpec(
            kind="amneziawg",
            tag="awg-main",
            name="DE · AWG",
            server="198.51.100.5",
            port=51820,
            node_id="local",
            params={
                "private_key": priv,
                "server_public_key": pub,
                "address": "10.8.0.2/32",
                "dns": "1.1.1.1",
                "generation": "2.0",
                "amnezia": {"jc": 4, "jmin": 40, "jmax": 70},
            },
        )
        html_out = render_client_portal_html(
            User(id="u1", name="alice", uuid="uuid-1", status="active", jwe_key="k", created_at=int(time.time())),
            sub_url_base="https://sub.example.com/sub/uuid-1",
            endpoint_count=1,
            endpoints=[awg_ep],
        )
        assert "Копировать" in html_out
        assert "awg-main.conf" in html_out
        assert "[Interface]" in html_out
        db.close()
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)
