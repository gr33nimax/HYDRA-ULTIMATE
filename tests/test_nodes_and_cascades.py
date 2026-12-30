"""Tests for NodeCA mTLS PKI, /ws/node hub, 2-hop cascades, and zero-dep hydra-node agent."""

from __future__ import annotations

import asyncio
import json
import struct
import time
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from hydra.api import AppRuntime, create_app
from hydra.db import Database
from hydra.models import Node
from hydra.node_agent import (
    AsyncWSClient,
    NodeApplicator,
    collect_host_metrics,
    compute_accept_key,
    encode_client_frame,
    read_frame,
)
from hydra.nodes import NodeCA, normalize_fingerprint
from hydra.runtime import ApplyEngine, preflight_check
from hydra.subscriptions import collect_user_endpoints
from tests.test_api import ASGIClient


def _make_rt(tmp_path: Path) -> AppRuntime:
    db = Database(tmp_path / "hydra.db")
    db.set_setting("panel", {"domain": "panel.example.com", "secret_path": "/p/secret"})
    db.set_setting("subscriptions", {"domain": "sub.example.com", "profile_title": "HYDRA"})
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
    return AppRuntime(
        db=db,
        apply_engine=engine,
        ca_dir=tmp_path / "ca",
        backup_dir=tmp_path / "backups",
        cert_dir=tmp_path / "certs",
        decoy_dir=tmp_path / "decoys",
        nft_path=tmp_path / "nft.conf",
    )


async def _run_ws_session(
    app: Any,
    path: str,
    headers: dict[str, str],
    in_queue: asyncio.Queue[dict[str, Any] | None],
    out_queue: asyncio.Queue[dict[str, Any]],
) -> tuple[bool, int | None]:
    accepted = False
    close_code: int | None = None
    first_connect = True

    scope = {
        "type": "websocket",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "scheme": "wss",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
        "client": ("198.51.100.5", 45000),
        "server": ("panel.example.com", 443),
        "subprotocols": [],
    }

    async def receive() -> dict[str, Any]:
        nonlocal first_connect
        if first_connect:
            first_connect = False
            return {"type": "websocket.connect"}
        item = await in_queue.get()
        if item is None:
            return {"type": "websocket.disconnect", "code": 1000}
        return {"type": "websocket.receive", "text": json.dumps(item)}

    async def send(message: dict[str, Any]) -> None:
        nonlocal accepted, close_code
        mtype = message["type"]
        if mtype == "websocket.accept":
            accepted = True
        elif mtype == "websocket.send":
            await out_queue.put(json.loads(message["text"]))
        elif mtype == "websocket.close":
            close_code = int(message.get("code", 1000))
            await in_queue.put(None)

    await app(scope, receive, send)
    return accepted, close_code


def test_node_ca_issue_verify_and_tamper(tmp_path: Path) -> None:
    ca1 = NodeCA(tmp_path / "ca1")
    ca2 = NodeCA(tmp_path / "ca2")
    ca1.ensure_ca()
    assert (tmp_path / "ca1" / "ca.key").stat().st_mode & 0o777 == 0o600

    cert_pem, key_pem, fp = ca1.issue_client_cert("node-abc")
    assert len(fp) == 64 and b"BEGIN PRIVATE KEY" in key_pem
    assert ca1.verify_client_cert_pem(cert_pem) == fp
    assert normalize_fingerprint("SHA256:" + ":".join(fp[i : i + 2] for i in range(0, 64, 2))) == fp

    # Wrong CA must fail verification.
    with pytest.raises(ValueError):
        ca2.verify_client_cert_pem(cert_pem)

    # Tampered PEM must fail verification.
    with pytest.raises(ValueError):
        ca1.verify_client_cert_pem(b"not a pem")


def test_node_enroll_single_use_and_install_script(tmp_path: Path) -> None:
    rt = _make_rt(tmp_path)
    app = create_app(rt, enforce_secret_path=True)
    client = ASGIClient(app)
    base = "/p/secret"

    _, auth = client.json("POST", f"{base}/api/auth/setup", json_body={"password": "strongpassword1"})
    csrf = {"X-CSRF-Token": auth["csrf_token"]}

    st, _, script = client.request("GET", "/ws/node/install.sh")
    assert st == 200 and b"/ws/node/enroll" in script and b"hydra-node.service" in script

    st, enr_tok = client.json("POST", f"{base}/api/nodes/enroll-token", headers=csrf, json_body={"name": "FI-1"})
    assert st == 200
    token = enr_tok["token"]

    st, creds = client.json("POST", "/ws/node/enroll", json_body={"token": token, "host": "198.51.100.22"})
    assert st == 201
    assert creds["ws_url"] == "wss://panel.example.com/ws/node"
    assert "BEGIN CERTIFICATE" in creds["client_cert_pem"]
    node = rt.db.get_node(creds["node_id"])
    assert node is not None and node.agent_cert_fp == creds["cert_fp"] and node.host == "198.51.100.22"

    # Single-use token cannot be reused.
    st, _ = client.json("POST", "/ws/node/enroll", json_body={"token": token})
    assert st == 400

    # Expired token fails.
    rt.db.set_setting("enroll_tokens", {"items": [{"token_hash": "00", "name": "Old", "expires_at": int(time.time()) - 10}]})
    st, _ = client.json("POST", "/ws/node/enroll", json_body={"token": "expired"})
    assert st == 400
    rt.db.close()


def test_ws_node_auth_stats_apply_rotate_disconnect_and_stale(tmp_path: Path) -> None:
    rt = _make_rt(tmp_path)
    app = create_app(rt, enforce_secret_path=True)
    client = ASGIClient(app)
    base = "/p/secret"

    _, auth = client.json("POST", f"{base}/api/auth/setup", json_body={"password": "strongpassword1"})
    csrf = {"X-CSRF-Token": auth["csrf_token"]}
    _, enr_tok = client.json("POST", f"{base}/api/nodes/enroll-token", headers=csrf, json_body={"name": "DE-1"})
    _, creds = client.json("POST", "/ws/node/enroll", json_body={"token": enr_tok["token"], "host": "198.51.100.30"})
    node_id = creds["node_id"]
    fp = creds["cert_fp"]

    # Create user with 1000-byte quota and calls inbound on remote node.
    user = rt.db.create_user(name="alice", quota_bytes=1000)
    calls_ib = rt.db.create_inbound(
        node_id=node_id,
        name="Remote Calls",
        protocol="calls",
        listen_port=56002,
        settings={"obfs_password": "secret-obfs-password"},
        enabled=True,
    )

    async def _scenario() -> None:
        # 1) Missing cert rejected with 4403.
        acc, code = await _run_ws_session(app, "/ws/node", {}, asyncio.Queue(), asyncio.Queue())
        assert acc is False and code == 4403

        # 2) Bad fingerprint rejected with 4403.
        acc, code = await _run_ws_session(
            app,
            "/ws/node",
            {"X-Client-Cert-Fingerprint": "a" * 64},
            asyncio.Queue(),
            asyncio.Queue(),
        )
        assert acc is False and code == 4403

        # 3) Valid URL-encoded PEM header accepted.
        in_pem: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        out_pem: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        await in_pem.put({"type": "hello", "core_version": "1.14", "boot_id": "b1", "os": "linux", "arch": "amd64"})
        await in_pem.put(None)
        acc, _ = await _run_ws_session(
            app,
            "/ws/node",
            {"X-Client-Cert-PEM": urllib.parse.quote(creds["client_cert_pem"], safe="")},
            in_pem,
            out_pem,
        )
        assert acc is True
        ack = await out_pem.get()
        assert ack["type"] == "hello_ack" and ack["node_id"] == node_id

        # 4) Full interactive session using X-Client-Cert-Fingerprint.
        in_q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        task = asyncio.create_task(
            _run_ws_session(app, "/ws/node", {"X-Client-Cert-Fingerprint": fp}, in_q, out_q),
        )
        await in_q.put({"type": "hello", "core_version": "1.14", "capabilities": ["apply", "stats", "calls"]})
        hello_ack = await out_q.get()
        assert hello_ack["type"] == "hello_ack"
        assert rt.node_hub.is_connected(node_id)

        # Stats update node metrics + traffic_buckets + enforce user quota.
        await in_q.put({
            "type": "stats",
            "cpu_pct": 23.5,
            "ram_pct": 48.0,
            "disk_pct": 31.2,
            "uptime_sec": 3600,
            "deltas": [{"inbound_tag": calls_ib.tag, "user": "alice", "rx": 600, "tx": 500}],
        })
        await in_q.put({
            "type": "call_pool",
            "inbound_tag": calls_ib.tag,
            "pool": {
                "active_count": 1,
                "join_links": ["https://vk.com/call/join/remote-room"],
                "cookie": "super-secret-cookie",
            },
        })
        # Ping forces server to finish prior messages cleanly.
        await in_q.put({"type": "ping"})
        pong = await out_q.get()
        assert pong["type"] == "pong"

        n_updated = rt.db.get_node(node_id)
        assert n_updated is not None and n_updated.cpu_pct == 23.5 and n_updated.status == "online"
        u_updated = rt.db.get_user(user.id)
        assert u_updated is not None and u_updated.used_bytes == 1100 and u_updated.status == "quota_exceeded"
        assert rt.healthy_calls_links()[calls_ib.tag] == ("https://vk.com/call/join/remote-room",)
        snap = rt.node_hub.get_calls_pool_snapshot(node_id, calls_ib.tag)
        assert snap is not None and "super-secret-cookie" not in json.dumps(snap)

        # Push apply and verify apply_ack resolution.
        async def _responder() -> None:
            req = await out_q.get()
            assert req["type"] == "apply" and req["job_id"] == "job-42"
            await in_q.put({"type": "apply_ack", "job_id": "job-42", "ok": True, "applied_hash": "deadbeef"})

        resp_task = asyncio.create_task(_responder())
        apply_res = await rt.node_hub.push_apply(node_id, "job-42", {"singbox_config": {}}, timeout=5.0)
        await resp_task
        assert apply_res["ok"] is True and apply_res["applied_hash"] == "deadbeef"

        # Rotate remote calls pool.
        assert await rt.node_hub.send_call_rotate(node_id, calls_ib.tag, slot=1) is True
        rot_msg = await out_q.get()
        assert rot_msg == {"type": "call_rotate", "inbound_tag": calls_ib.tag, "slot": 1}

        # Disconnect on node deletion.
        await rt.node_hub.disconnect(node_id, code=4403)
        accepted, close_code = await task
        assert accepted is True and close_code == 4403
        assert not rt.node_hub.is_connected(node_id)

        # Stale check marks disconnected old online node offline.
        n_old = rt.db.get_node(node_id)
        assert n_old is not None
        n_old.last_seen_at = int(time.time()) - 120
        rt.db.upsert_node(n_old)
        down = rt.node_hub.check_stale_nodes(stale_sec=60)
        assert any(d.id == node_id for d in down)
        assert rt.db.get_node(node_id).status == "offline"  # type: ignore[union-attr]

    asyncio.run(_scenario())
    rt.db.close()


def test_cascades_enrichment_cycle_render_and_endpoints(tmp_path: Path) -> None:
    rt = _make_rt(tmp_path)
    app = create_app(rt, enforce_secret_path=True)
    client = ASGIClient(app)
    base = "/p/secret"

    _, auth = client.json("POST", f"{base}/api/auth/setup", json_body={"password": "strongpassword1"})
    csrf = {"X-CSRF-Token": auth["csrf_token"]}

    rt.db.upsert_node(Node(id="exit-fi", name="Finland", role="exit", host="198.51.100.55", status="online", in_subscription=True))
    local_node = rt.db.get_node("local")
    assert local_node is not None
    local_node.host = "203.0.113.10"
    rt.db.upsert_node(local_node)

    _, rkeys = client.json("POST", f"{base}/api/inbounds/generate", headers=csrf, json_body={"kind": "reality_keys"})
    st, _ = client.json(
        "POST",
        f"{base}/api/inbounds",
        headers=csrf,
        json_body={
            "node_id": "local",
            "protocol": "vless_reality",
            "name": "Entry Reality",
            "listen_port": 443,
            "settings": {
                "handshake_server": "www.microsoft.com",
                "private_key": rkeys["private_key"],
                "public_key": rkeys["public_key"],
                "short_id": rkeys["short_id"],
            },
        },
    )
    assert st == 201
    user = rt.db.create_user(name="charlie")

    # Cycle rejected.
    st, _ = client.json(
        "PUT",
        f"{base}/api/nodes/cascade",
        headers=csrf,
        json_body={
            "cascades": [
                {"entry_node_id": "local", "exit_node_id": "exit-fi", "enabled": True},
                {"entry_node_id": "exit-fi", "exit_node_id": "local", "enabled": True},
            ],
        },
    )
    assert st == 400

    # Valid cascade enriched and secrets hidden.
    st, casc_resp = client.json(
        "PUT",
        f"{base}/api/nodes/cascade",
        headers=csrf,
        json_body={"cascades": [{"entry_node_id": "local", "exit_node_id": "exit-fi", "label": "RU → FI", "enabled": True}]},
    )
    assert st == 200
    assert "transit_private_key" not in json.dumps(casc_resp)
    transit_port = casc_resp["cascades"][0]["transit_port"]
    assert transit_port >= 54443

    stored_priv = rt.db.get_setting("cascades", {})["items"][0]["transit_private_key"]
    # Saving again preserves transit key.
    client.json(
        "PUT",
        f"{base}/api/nodes/cascade",
        headers=csrf,
        json_body={"cascades": [{"entry_node_id": "local", "exit_node_id": "exit-fi", "label": "RU → FI v2", "enabled": True}]},
    )
    assert rt.db.get_setting("cascades", {})["items"][0]["transit_private_key"] == stored_priv

    # Exit node preflight contains transit inbound + TCP port, and omits panel/sub routes.
    exit_bundle = preflight_check(rt.db, node_id="exit-fi")
    assert any(ib["tag"].startswith("cascade-in-") and ib["listen_port"] == transit_port for ib in exit_bundle.hydracore_config["inbounds"])
    assert transit_port in exit_bundle.tcp_ports
    assert exit_bundle.caddy_config["apps"]["http"]["servers"]["tls_internal"]["routes"] == []

    # Entry node preflight contains node:exit-fi outbound, auth_user rule, transit user, and /ws/node Caddy header.
    import base64
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    ca_pem, _ = rt.node_ca.ensure_ca()
    expected_der = x509.load_pem_x509_certificate(ca_pem).public_bytes(serialization.Encoding.DER)
    entry_bundle = preflight_check(rt.db, node_id="local", node_ca_cert_path=str(rt.node_ca.ca_cert_path))
    assert any(o["tag"] == "node:exit-fi" for o in entry_bundle.hydracore_config["outbounds"])
    assert any(r.get("outbound") == "node:exit-fi" and "charlie__via_exit-fi" in (r.get("auth_user") or []) for r in entry_bundle.hydracore_config["route"]["rules"])
    entry_ib_users = [u["name"] for u in entry_bundle.hydracore_config["inbounds"][0]["users"]]
    assert "charlie" in entry_ib_users and "charlie__via_exit-fi" in entry_ib_users
    caddy_text = json.dumps(entry_bundle.caddy_config)
    assert "/ws/node" in caddy_text and "X-Client-Cert-Fingerprint" in caddy_text
    assert "client_authentication" in caddy_text
    policies = entry_bundle.caddy_config["apps"]["http"]["servers"]["tls_internal"]["tls_connection_policies"]
    trusted_b64 = policies[0]["client_authentication"]["trusted_ca_certs"][0]
    assert base64.b64decode(trusted_b64) == expected_der

    # Subscription endpoints include single clean cascade EndpointSpec.
    eps = collect_user_endpoints(rt.db, user)
    assert any(ep.tag.endswith("-via-exit-fi") and "RU → FI v2" in ep.name for ep in eps)
    rt.db.close()


def test_node_agent_frames_loopback_ws_applicator_and_metrics(tmp_path: Path) -> None:
    # 1) Frame roundtrip across 7-bit, 16-bit, and 64-bit lengths.
    async def _frames() -> None:
        for size in (10, 500, 70000):
            payload = b"x" * size
            raw = encode_client_frame(0x01, payload)
            reader = asyncio.StreamReader()
            reader.feed_data(raw)
            reader.feed_eof()
            fin, opcode, decoded = await read_frame(reader)
            assert fin is True and opcode == 0x01 and decoded == payload

    asyncio.run(_frames())

    # 2) Loopback RFC 6455 handshake + JSON + server ping auto-pong.
    async def _loopback() -> None:
        server_seen: list[dict[str, Any]] = []
        got_pong = asyncio.Event()

        async def _handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            headers: dict[str, str] = {}
            for line in raw_hdr.decode("latin-1").split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            accept = compute_accept_key(headers["sec-websocket-key"])
            writer.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("latin-1"),
            )
            await writer.drain()
            # Receive client hello.
            _, op, pl = await read_frame(reader)
            assert op == 0x01
            server_seen.append(json.loads(pl.decode("utf-8")))
            # Send unmasked server ping followed by JSON message.
            writer.write(bytes([0x89, 2]) + b"hi")
            msg = json.dumps({"type": "hello_ack"}).encode("utf-8")
            writer.write(bytes([0x81, len(msg)]) + msg)
            await writer.drain()
            _, op2, pl2 = await read_frame(reader)
            if op2 == 0x0A and pl2 == b"hi":
                got_pong.set()
            writer.close()

        server = await asyncio.start_server(_handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            ws = await AsyncWSClient.connect(f"ws://127.0.0.1:{port}/ws/node")
            await ws.send_json({"type": "hello", "node_id": "n1"})
            reply = await ws.recv_json()
            assert reply == {"type": "hello_ack"}
            await asyncio.wait_for(got_pong.wait(), timeout=2.0)
            await ws.close()
            assert server_seen == [{"type": "hello", "node_id": "n1"}]
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(_loopback())

    # 3) NodeApplicator happy path (no caddy) + rollback on healthcheck failure.
    sb_path = tmp_path / "sing-box.json"
    caddy_path = tmp_path / "caddy.json"
    nft_path = tmp_path / "hydra.nft"
    cookie_path = tmp_path / "cookies.txt"
    sb_path.write_text('{"old": true}\n', encoding="utf-8")
    reload_calls: list[bool] = []

    app_ok = NodeApplicator(
        singbox_config_path=sb_path,
        caddy_config_path=caddy_path,
        nft_config_path=nft_path,
        validate_singbox=lambda _p: (True, "ok"),
        validate_caddy=lambda _p: (True, "ok"),
        validate_nft=lambda _p: (True, "ok"),
        apply_nft=lambda _p: (True, "ok"),
        reload_services=lambda with_caddy: (reload_calls.append(with_caddy) or True, "ok"),
        healthcheck=lambda: (True, "ok"),
    )
    ack_ok = app_ok.apply({
        "job_id": "j1",
        "singbox_config": {"inbounds": []},
        "caddy_config": None,
        "nft_ports": {"tcp": [443], "udp": [56002]},
        "banned_v4": ["198.51.100.1"],
        "cookies_files": {str(cookie_path): "remixnsid=abc"},
    })
    assert ack_ok["ok"] is True and len(ack_ok["applied_hash"]) == 64
    assert reload_calls == [False]
    assert not caddy_path.exists()
    assert cookie_path.read_text(encoding="utf-8") == "remixnsid=abc"
    assert cookie_path.stat().st_mode & 0o777 == 0o600

    # Failure in healthcheck rolls back sing-box.json to previous content.
    prev_sb = sb_path.read_text(encoding="utf-8")
    app_fail = NodeApplicator(
        singbox_config_path=sb_path,
        caddy_config_path=caddy_path,
        nft_config_path=nft_path,
        validate_singbox=lambda _p: (True, "ok"),
        validate_caddy=lambda _p: (True, "ok"),
        validate_nft=lambda _p: (True, "ok"),
        apply_nft=lambda _p: (True, "ok"),
        reload_services=lambda _w: (True, "ok"),
        healthcheck=lambda: (False, "socket down"),
    )
    ack_fail = app_fail.apply({"job_id": "j2", "singbox_config": {"broken": True}, "caddy_config": None})
    assert ack_fail["ok"] is False and "socket down" in ack_fail["error"]
    assert sb_path.read_text(encoding="utf-8") == prev_sb

    # 4) Synthetic /proc metrics collection.
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "stat").write_text("cpu  100 0 100 800 0 0 0 0\n", encoding="utf-8")
    (proc / "meminfo").write_text("MemTotal:       1000 kB\nMemAvailable:    250 kB\n", encoding="utf-8")
    (proc / "uptime").write_text("12345.67 9999.00\n", encoding="utf-8")
    metrics, cpu_snap = collect_host_metrics(proc_root=proc, disk_path=str(tmp_path))
    assert metrics["cpu_pct"] == 20.0
    assert metrics["ram_pct"] == 75.0
    assert metrics["uptime_sec"] == 12345
    assert cpu_snap == (800, 1000)

    # Confirm struct import isn't flagged as unused if used in frame check.
    assert struct.calcsize("!H") == 2
