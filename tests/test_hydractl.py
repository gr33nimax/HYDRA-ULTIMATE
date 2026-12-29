"""Tests for HydraCtlClient over a local AF_UNIX mock HTTP server."""

from __future__ import annotations

import json
import socketserver
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import pytest

from hydra.hydractl import HydraCtlClient, HydraCtlError


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_mock_hydractl(sock_path: Path):
    recorded: list[tuple[str, str, Any]] = []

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
            if length == 0:
                return None
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            recorded.append(("GET", self.path, None))
            if parsed.path == "/health":
                self._send(200, {"status": "ok"})
            elif parsed.path == "/stats":
                self._send(200, {"reset": qs.get("reset") == ["1"], "users": {}})
            elif parsed.path == "/sessions":
                self._send(200, {"sessions": [{"id": 7, "user": qs.get("user", [""])[0], "inbound": qs.get("inbound", [""])[0]}]})
            elif parsed.path == "/calls/pool":
                self._send(200, {"tag": qs.get("tag", [""])[0], "rooms": []})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_json()
            recorded.append(("POST", self.path, body))
            if self.path == "/sessions/kick":
                self._send(200, {"kicked": 3})
            elif self.path == "/users/sync":
                if body.get("tag") == "bad":
                    self._send(400, {"error": "duplicate password"})
                else:
                    self._send(200, {"status": "ok", "tag": body.get("tag")})
            elif self.path == "/calls/credentials":
                self._send(200, {"valid": True, "slots": 4})
            elif self.path == "/calls/rotate":
                self._send(200, {"rotated": body.get("slot")})
            elif self.path == "/warp/probe":
                self._send(200, {"mode": body.get("mode"), "best": "162.159.198.1:2408"})
            else:
                self._send(500, {"error": "boom"})

        def do_DELETE(self) -> None:  # noqa: N802
            recorded.append(("DELETE", self.path, None))
            if self.path.startswith("/sessions/"):
                self._send(200, {"kicked": 1})
            else:
                self._send(404, {"error": "missing"})

    server = _UnixHTTPServer(str(sock_path), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, recorded


def test_hydractl_all_routes_and_errors(tmp_path: Path) -> None:
    sock_path = tmp_path / "core.sock"
    server, thread, recorded = _start_mock_hydractl(sock_path)
    try:
        client = HydraCtlClient(str(sock_path), timeout=5.0)
        assert client.health() == {"status": "ok"}
        assert client.stats(reset=True)["reset"] is True
        assert client.sessions(user="alice", inbound="in-1")[0]["id"] == 7
        assert client.kick_sessions(ids=[1, 2], user="alice", inbound="in-1", all_sessions=True) == 3
        assert client.kick_session(42) == 1
        assert client.sync_users("in-vless", [{"name": "a", "uuid": "u"}])["tag"] == "in-vless"
        assert client.sync_users("in-awg", peers=[{"name": "a", "public_key": "pk"}])["tag"] == "in-awg"
        assert client.calls_pool("in-call")["tag"] == "in-call"
        assert client.calls_credentials("in-call", cookie_header="a=1", cookies=[{"name": "a", "value": "1"}])["valid"] is True
        assert client.calls_rotate("in-call", slot=2)["rotated"] == 2
        assert client.warp_probe("masque", endpoints=["162.159.198.1:2408"], limit=5, timeout="3s")["mode"] == "masque"

        with pytest.raises(HydraCtlError) as exc_info:
            client.sync_users("bad", [{"name": "x", "password": "dup"}])
        assert exc_info.value.status == 400
        assert "duplicate password" in exc_info.value.message

        sync_peer_call = [r for r in recorded if r[1] == "/users/sync" and "peers" in r[2]][0]
        assert "users" not in sync_peer_call[2]
        assert sync_peer_call[2]["kick_removed"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
