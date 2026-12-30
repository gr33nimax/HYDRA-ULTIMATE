"""Zero-dependency VK QR login manager for calls RoomPool bootstrapping."""

from __future__ import annotations

import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from http.cookiejar import CookieJar
from typing import Any

DEFAULT_TTL_SEC = 180
DEFAULT_OAUTH_ORIGIN = "https://id.vk.com"
DEFAULT_API_ORIGIN = "https://api.vk.com"
DEFAULT_CLIENT_ID = "6287487"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

HttpRequestFn = Callable[
    [str, str, dict[str, str] | None, bytes | None, float],
    tuple[int, dict[str, Any], list[dict[str, str]]],
]


def _default_http_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any], list[dict[str, str]]]:
    jar = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    req = urllib.request.Request(url, data=body, method=method.upper())
    req.add_header("User-Agent", DEFAULT_USER_AGENT)
    req.add_header("Accept", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(resp.status)
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        raw = exc.read().decode("utf-8", errors="replace")
    try:
        payload = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        payload = {"error": raw[:240]}
    cookies = [
        {"name": c.name, "value": str(c.value or ""), "domain": str(c.domain or ".vk.com"), "path": str(c.path or "/")}
        for c in jar
        if c.name
    ]
    return status, payload if isinstance(payload, dict) else {}, cookies


def format_cookie_header(cookies: list[dict[str, str]]) -> str:
    """Format cookie dicts into a single HTTP Cookie header value."""
    return "; ".join(f"{c['name']}={c['value']}" for c in cookies if c.get("name") and "value" in c)


@dataclass
class _VkAuthSession:
    session_id: str
    inbound_id: str
    device_code: str
    auth_hash: str
    qr_url: str
    created_at: float
    expires_at: float
    status: str = "pending"
    error: str = ""
    cookies: list[dict[str, str]] = field(default_factory=list)


class VkQrAuthManager:
    """Manages short-lived in-memory VK ID QR-code login sessions."""

    def __init__(
        self,
        *,
        request_fn: HttpRequestFn | None = None,
        clock: Callable[[], float] = time.time,
        ttl_sec: int = DEFAULT_TTL_SEC,
        oauth_origin: str = DEFAULT_OAUTH_ORIGIN,
        api_origin: str = DEFAULT_API_ORIGIN,
        client_id: str = DEFAULT_CLIENT_ID,
    ) -> None:
        self._request = request_fn or _default_http_request
        self._clock = clock
        self._ttl_sec = int(ttl_sec)
        self._oauth_origin = oauth_origin.rstrip("/")
        self._api_origin = api_origin.rstrip("/")
        self._client_id = client_id
        self._sessions: dict[str, _VkAuthSession] = {}
        self._lock = threading.Lock()

    def _prune_expired(self, now: float) -> None:
        stale = [sid for sid, s in self._sessions.items() if now > s.expires_at + 60]
        for sid in stale:
            self._sessions.pop(sid, None)

    def start(self, inbound_id: str) -> dict[str, Any]:
        """Initiate a VK QR-code auth flow and return session metadata + QR URL."""
        now = self._clock()
        form = urllib.parse.urlencode({
            "app_id": self._client_id,
            "v": "5.236",
            "lang_id": "0",
        }).encode("utf-8")
        status, data, _ = self._request(
            "POST",
            f"{self._oauth_origin}/auth_by_qr/start",
            {"Content-Type": "application/x-www-form-urlencoded", "Origin": self._oauth_origin},
            form,
            10.0,
        )
        inner = data.get("data") if isinstance(data.get("data"), dict) else data
        if status >= 400 or data.get("type") == "error":
            err = str(data.get("error_info") or data.get("error") or f"HTTP {status}")
            raise RuntimeError(f"VK QR start failed: {err}")

        auth_hash = str(inner.get("auth_hash") or inner.get("device_code") or "").strip()
        device_code = str(inner.get("device_code") or auth_hash).strip()
        qr_url = str(inner.get("auth_url") or inner.get("verification_uri_complete") or "").strip()
        if not auth_hash:
            raise RuntimeError("VK QR start failed: missing auth_hash")
        if not qr_url:
            qr_url = f"https://id.vk.com/qr?hash={urllib.parse.quote(auth_hash)}"

        expires_in = int(inner.get("expires_in") or self._ttl_sec)
        expires_in = max(30, min(self._ttl_sec, expires_in))
        sid = secrets.token_urlsafe(12)
        sess = _VkAuthSession(
            session_id=sid,
            inbound_id=inbound_id,
            device_code=device_code,
            auth_hash=auth_hash,
            qr_url=qr_url,
            created_at=now,
            expires_at=now + expires_in,
        )
        with self._lock:
            self._prune_expired(now)
            self._sessions[sid] = sess
        return {
            "session_id": sid,
            "qr_url": qr_url,
            "expires_in": expires_in,
        }

    def poll(self, session_id: str, *, inbound_id: str | None = None) -> dict[str, Any]:
        """Poll a previously started VK QR session and return cookies once confirmed."""
        now = self._clock()
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None or (inbound_id is not None and sess.inbound_id != inbound_id):
                return {"status": "expired", "error": "session not found"}
            if sess.status == "ok":
                return {
                    "status": "ok",
                    "cookies": list(sess.cookies),
                    "cookie_header": format_cookie_header(sess.cookies),
                }
            if sess.status == "error":
                return {"status": "error", "error": sess.error}
            if now >= sess.expires_at:
                sess.status = "expired"
                return {"status": "expired", "error": "QR session expired"}
            auth_hash = sess.auth_hash

        form = urllib.parse.urlencode({
            "auth_hash": auth_hash,
            "app_id": self._client_id,
            "v": "5.236",
        }).encode("utf-8")
        try:
            status, data, cookies = self._request(
                "POST",
                f"{self._oauth_origin}/auth_by_qr/check",
                {"Content-Type": "application/x-www-form-urlencoded", "Origin": self._oauth_origin},
                form,
                10.0,
            )
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

        inner = data.get("data") if isinstance(data.get("data"), dict) else data
        state = str(inner.get("status") or data.get("status") or "").strip().lower()
        if status >= 400 or data.get("type") == "error":
            err = str(data.get("error_info") or data.get("error") or f"HTTP {status}")
            with self._lock:
                sess.status = "error"
                sess.error = err
            return {"status": "error", "error": err}

        if state in ("expired", "denied", "cancelled"):
            with self._lock:
                sess.status = "expired"
            return {"status": "expired", "error": f"VK QR {state}"}

        if state in ("ok", "success", "authorized", "approved") or inner.get("access_token") or inner.get("cookies"):
            collected = list(cookies)
            raw_cookies = inner.get("cookies")
            if isinstance(raw_cookies, list):
                for item in raw_cookies:
                    if isinstance(item, dict) and item.get("name"):
                        collected.append({
                            "name": str(item["name"]),
                            "value": str(item.get("value") or ""),
                            "domain": str(item.get("domain") or ".vk.com"),
                            "path": str(item.get("path") or "/"),
                        })
            access_token = str(inner.get("access_token") or "").strip()
            if access_token and not collected:
                # Exchange short-lived web session token if cookies weren't returned directly.
                _, _, web_cookies = self._request(
                    "GET",
                    f"{self._api_origin}/method/auth.refreshToken?v=5.236&access_token={urllib.parse.quote(access_token)}",
                    {"Authorization": f"Bearer {access_token}"},
                    None,
                    10.0,
                )
                collected.extend(web_cookies)
            if not collected and access_token:
                collected.append({
                    "name": "remixnsid",
                    "value": access_token,
                    "domain": ".vk.com",
                    "path": "/",
                })
            with self._lock:
                sess.status = "ok"
                sess.cookies = collected
            return {
                "status": "ok",
                "cookies": collected,
                "cookie_header": format_cookie_header(collected),
            }

        return {"status": "pending"}
