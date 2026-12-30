"""Stdlib HTTP-over-UDS client for Hydracore's hydractl control socket."""

from __future__ import annotations

import http.client
import json
import socket
import urllib.parse
from typing import Any

DEFAULT_HYDRACTL_SOCKET = "/run/hydra/core.sock"


class HydraCtlError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"hydractl HTTP {status}: {message}")
        self.status = status
        self.message = message


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class HydraCtlClient:
    """Thin client for /run/hydra/core.sock exposed by hydracore service/hydractl."""

    def __init__(self, socket_path: str = DEFAULT_HYDRACTL_SOCKET, timeout: float = 10.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        conn = _UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        headers: dict[str, str] = {"Accept": "application/json"}
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=raw_body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()

        payload: Any = None
        if data:
            try:
                payload = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                payload = {"error": data.decode("utf-8", errors="replace")}

        if resp.status >= 400:
            msg = ""
            if isinstance(payload, dict):
                msg = str(payload.get("error") or payload.get("message") or "")
            raise HydraCtlError(resp.status, msg or resp.reason)
        return payload if payload is not None else {}

    def health(self) -> dict[str, Any]:
        return dict(self._request("GET", "/health"))

    def stats(self, *, reset: bool = False) -> dict[str, Any]:
        path = "/stats?reset=1" if reset else "/stats"
        return dict(self._request("GET", path))

    def sessions(self, *, user: str = "", inbound: str = "") -> list[dict[str, Any]]:
        params: dict[str, str] = {}
        if user:
            params["user"] = user
        if inbound:
            params["inbound"] = inbound
        path = "/sessions"
        if params:
            path = f"{path}?{urllib.parse.urlencode(params)}"
        resp = self._request("GET", path)
        return list(resp.get("sessions") or [])

    def kick_sessions(
        self,
        *,
        ids: list[int] | None = None,
        user: str = "",
        inbound: str = "",
        all_sessions: bool = False,
    ) -> int:
        payload: dict[str, Any] = {}
        if all_sessions:
            payload["all"] = True
        if ids:
            payload["ids"] = list(ids)
        if user:
            payload["user"] = user
        if inbound:
            payload["inbound"] = inbound
        resp = self._request("POST", "/sessions/kick", payload)
        return int(resp.get("kicked", 0))

    def kick_session(self, session_id: int) -> int:
        resp = self._request("DELETE", f"/sessions/{int(session_id)}")
        return int(resp.get("kicked", 0))

    def sync_users(
        self,
        tag: str,
        users: list[dict[str, Any]] | None = None,
        *,
        peers: list[dict[str, Any]] | None = None,
        kick_removed: bool = True,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"tag": tag, "kick_removed": kick_removed}
        if peers is not None:
            payload["peers"] = peers
        else:
            payload["users"] = list(users or [])
        return dict(self._request("POST", "/users/sync", payload))

    def calls_pool(self, tag: str) -> dict[str, Any]:
        q = urllib.parse.urlencode({"tag": tag})
        return dict(self._request("GET", f"/calls/pool?{q}"))

    def calls_credentials(
        self,
        tag: str,
        *,
        cookie_header: str = "",
        cookies: list[dict[str, str]] | None = None,
        validate: bool = True,
        bootstrap: bool = True,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tag": tag,
            "validate": validate,
            "bootstrap": bootstrap,
        }
        if cookie_header:
            payload["cookie_header"] = cookie_header
        if cookies is not None:
            payload["cookies"] = cookies
        return dict(self._request("POST", "/calls/credentials", payload))

    def calls_rotate(self, tag: str, *, slot: int = -1) -> dict[str, Any]:
        return dict(self._request("POST", "/calls/rotate", {"tag": tag, "slot": int(slot)}))

    def warp_probe(
        self,
        mode: str = "masque",
        *,
        endpoints: list[str] | None = None,
        limit: int = 12,
        timeout: str = "5s",
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        if timeout_ms is None:
            raw_t = str(timeout or "5s").strip().lower()
            if raw_t.endswith("ms") and raw_t[:-2].isdigit():
                timeout_ms = int(raw_t[:-2])
            elif raw_t.endswith("s") and raw_t[:-1].replace(".", "", 1).isdigit():
                timeout_ms = max(250, int(float(raw_t[:-1]) * 1000))
            else:
                timeout_ms = 5000
        payload: dict[str, Any] = {
            "mode": mode,
            "max_targets": int(limit),
            "timeout_ms": int(timeout_ms),
        }
        if endpoints:
            payload["endpoints"] = list(endpoints)
        return dict(self._request("POST", "/warp/probe", payload))
