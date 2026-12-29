"""Security controls: secret redaction, decoy scanner auto-ban, ASN bans, login rate-limit, fail2ban wrapper."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import subprocess
import time
import urllib.request
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import Any

from hydra.db import Database
from hydra.models import SecurityBan

REDACTED = "***REDACTED***"

NEUTRAL_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

SENSITIVE_KEYS: frozenset[str] = frozenset({
    "private_key",
    "password",
    "uuid",
    "secret",
    "psk",
    "pre_shared_key",
    "preshared_key",
    "obfs_password",
    "header_protection_key",
    "userkey",
    "cookie",
    "cookies",
    "cookie_header",
    "join_link",
    "join_links",
    "join_token",
    "join_tokens",
    "jwe_key",
    "token",
    "vk_auth",
    "decryption",
    "encryption",
    "bot_token",
    "api_key",
    "password_hash",
    "totp_secret",
    "transit_private_key",
    "client_key_pem",
    "ca_key_pem",
})

_SENSITIVE_SUFFIXES = ("_secret", "_password", "_token")

DEFAULT_SCANNER_PATTERNS: tuple[str, ...] = (
    "/.env",
    "/.git/",
    "/wp-login",
    "/xmlrpc.php",
    "/actuator",
    "/cgi-bin/",
    "/server-status",
    "/wp-admin",
    "/phpmyadmin",
)

DEFAULT_WHITELIST_CIDRS: tuple[str, ...] = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
    # Cloudflare IPv4
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    # Yandex CDN / Cloud egress ranges
    "5.255.192.0/18",
    "77.88.0.0/18",
    "87.250.224.0/19",
    "93.158.128.0/18",
    "95.108.128.0/17",
    "178.154.128.0/17",
    "213.180.192.0/19",
)

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_HYDRA_KEY_RE = re.compile(r"(hydra-key=)[A-Za-z0-9_-]+")
_BEARER_RE = re.compile(r"(Authorization\s*:\s*Bearer\s+)\S+", re.IGNORECASE)
_COOKIE_HDR_RE = re.compile(r"(Cookie\s*:\s*)[^\r\n]+", re.IGNORECASE)
_VK_JOIN_RE = re.compile(r"https?://vk\.com/call/join/\S+", re.IGNORECASE)
_JSON_SECRET_RE = re.compile(
    r'("(?:private_key|password|uuid|secret|psk|pre_shared_key|preshared_key|obfs_password|'
    r'header_protection_key|userkey|cookie_header|join_link|join_token|jwe_key|token|'
    r'vk_auth|decryption|encryption|bot_token|api_key|password_hash|totp_secret)"\s*:\s*)"[^"]*"',
    re.IGNORECASE,
)
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    if low in SENSITIVE_KEYS:
        return True
    return low.endswith(_SENSITIVE_SUFFIXES)


def redact_config(obj: Any) -> Any:
    """Return a deep copy of a config/diagnostic structure with all secrets redacted."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _is_sensitive_key(ks):
                if isinstance(v, list):
                    out[ks] = [REDACTED for _ in v] if v else []
                elif v in (None, ""):
                    out[ks] = v
                else:
                    out[ks] = REDACTED
            elif ks.lower() == "obfs" and isinstance(v, dict):
                out[ks] = redact_config(v)
            else:
                out[ks] = redact_config(v)
        return out
    if isinstance(obj, list):
        return [redact_config(item) for item in obj]
    if isinstance(obj, tuple):
        return [redact_config(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def redact_text(text: str) -> str:
    """Mask UUIDs, tokens, cookies, VK call links, and JSON secret fields in free-form text."""
    if not text:
        return text
    out = _JSON_SECRET_RE.sub(rf'\1"{REDACTED}"', text)
    out = _HYDRA_KEY_RE.sub(rf"\1{REDACTED}", out)
    out = _BEARER_RE.sub(rf"\1{REDACTED}", out)
    out = _COOKIE_HDR_RE.sub(rf"\1{REDACTED}", out)
    out = _VK_JOIN_RE.sub(REDACTED, out)
    out = _UUID_RE.sub(REDACTED, out)
    return out


def normalize_cidr(raw: str) -> str:
    """Validate and canonicalize an IP address or CIDR block."""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("empty IP/CIDR")
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        return str(net)
    addr = ipaddress.ip_address(text)
    suffix = 32 if addr.version == 4 else 128
    return f"{addr}/{suffix}"


def _default_fetch_asn_json(asn_digits: str) -> dict[str, Any]:
    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn_digits}"
    req = urllib.request.Request(url, headers={"User-Agent": NEUTRAL_USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return dict(json.loads(resp.read().decode("utf-8")))


class SecurityManager:
    """Manages IP/CIDR/ASN bans, whitelist protection, and decoy scanner auto-ban."""

    def __init__(
        self,
        db: Database,
        *,
        apply_nft_fn: Callable[[], None] | None = None,
        scanner_patterns: tuple[str, ...] = DEFAULT_SCANNER_PATTERNS,
    ) -> None:
        self.db = db
        self._apply_nft_fn = apply_nft_fn
        self.scanner_patterns = tuple(p.lower() for p in scanner_patterns)

    def _security_settings(self) -> dict[str, Any]:
        return self.db.get_setting("security", {})

    def whitelist_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        sec = self._security_settings()
        raw_list = list(DEFAULT_WHITELIST_CIDRS) + list(sec.get("whitelist_cidrs") or [])
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for item in raw_list:
            try:
                nets.append(ipaddress.ip_network(str(item).strip(), strict=False))
            except ValueError:
                continue
        return nets

    def is_whitelisted(self, raw_ip_or_cidr: str) -> bool:
        target = ipaddress.ip_network(normalize_cidr(raw_ip_or_cidr), strict=False)
        for net in self.whitelist_networks():
            if net.version == target.version and target.subnet_of(net):
                return True
        return False

    def ban_ip(
        self,
        raw: str,
        *,
        source: str = "manual",
        reason: str = "",
        ttl_sec: int | None = None,
        force: bool = False,
        now: int | None = None,
    ) -> SecurityBan | None:
        cidr = normalize_cidr(raw)
        if not force and self.is_whitelisted(cidr):
            return None
        ts = int(time.time()) if now is None else now
        expires_at = ts + int(ttl_sec) if ttl_sec is not None and ttl_sec > 0 else None
        ban = SecurityBan(ip_cidr=cidr, source=source, reason=reason[:200], created_at=ts, expires_at=expires_at)
        self.db.upsert_ban(ban)
        if self._apply_nft_fn is not None:
            self._apply_nft_fn()
        return ban

    def unban_ip(self, raw: str) -> bool:
        cidr = normalize_cidr(raw)
        removed = self.db.delete_ban(cidr)
        if not removed:
            # Also try exact raw string in case caller passed bare IP or non-canonical form.
            removed = self.db.delete_ban(str(raw).strip())
        if removed and self._apply_nft_fn is not None:
            self._apply_nft_fn()
        return removed

    async def resolve_asn_prefixes(
        self,
        asn: str,
        *,
        fetcher: Callable[[str], Awaitable[dict[str, Any]]] | None = None,
    ) -> list[str]:
        match = _ASN_RE.fullmatch(str(asn or "").strip())
        if match is None:
            raise ValueError(f"invalid ASN: {asn}")
        digits = match.group(1)
        if fetcher is not None:
            payload = await fetcher(digits)
        else:
            payload = await asyncio.to_thread(_default_fetch_asn_json, digits)
        raw_prefixes = (payload.get("data") or {}).get("prefixes") or []
        prefixes: list[str] = []
        seen: set[str] = set()
        for item in raw_prefixes:
            raw_prefix = item.get("prefix") if isinstance(item, dict) else item
            if not raw_prefix:
                continue
            try:
                cidr = normalize_cidr(str(raw_prefix))
            except ValueError:
                continue
            if cidr not in seen:
                seen.add(cidr)
                prefixes.append(cidr)
        return prefixes

    async def ban_asn(
        self,
        asn: str,
        *,
        reason: str = "",
        ttl_sec: int | None = None,
        fetcher: Callable[[str], Awaitable[dict[str, Any]]] | None = None,
        now: int | None = None,
    ) -> list[SecurityBan]:
        # Network lookup runs completely outside any SQLite transaction.
        prefixes = await self.resolve_asn_prefixes(asn, fetcher=fetcher)
        ts = int(time.time()) if now is None else now
        expires_at = ts + int(ttl_sec) if ttl_sec is not None and ttl_sec > 0 else None
        asn_label = f"AS{asn.upper().removeprefix('AS').strip()}"
        wl = self.whitelist_networks()
        added: list[SecurityBan] = []
        for cidr in prefixes:
            net = ipaddress.ip_network(cidr, strict=False)
            if any(w.version == net.version and net.subnet_of(w) for w in wl):
                continue
            ban = SecurityBan(
                ip_cidr=cidr,
                source="asn",
                reason=(reason or asn_label)[:200],
                created_at=ts,
                expires_at=expires_at,
            )
            self.db.upsert_ban(ban)
            added.append(ban)
        if added and self._apply_nft_fn is not None:
            self._apply_nft_fn()
        return added

    def _matches_scanner(self, uri: str) -> str | None:
        low = uri.lower()
        for pat in self.scanner_patterns:
            if pat in low:
                return pat
        return None

    def process_caddy_log_lines(
        self,
        lines: Iterable[str],
        *,
        now: int | None = None,
    ) -> list[SecurityBan]:
        sec = self._security_settings()
        if not sec.get("auto_ban_decoy", True):
            return []
        ttl_sec = int(sec.get("ban_ttl_sec") or 86400)
        ts = int(time.time()) if now is None else now
        wl = self.whitelist_networks()
        added: list[SecurityBan] = []
        seen_ips: set[str] = set()

        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            req = entry.get("request")
            if not isinstance(req, dict):
                continue
            uri = str(req.get("uri") or "")
            pattern = self._matches_scanner(uri)
            if pattern is None:
                continue
            raw_ip = str(req.get("client_ip") or req.get("remote_ip") or "").strip()
            if not raw_ip:
                continue
            # Strip optional :port for IPv4 or [ip]:port for IPv6.
            if raw_ip.startswith("[") and "]:" in raw_ip:
                raw_ip = raw_ip[1:].split("]:", 1)[0]
            elif raw_ip.count(":") == 1:
                raw_ip = raw_ip.split(":", 1)[0]
            try:
                cidr = normalize_cidr(raw_ip)
            except ValueError:
                continue
            if cidr in seen_ips:
                continue
            net = ipaddress.ip_network(cidr, strict=False)
            if any(w.version == net.version and net.subnet_of(w) for w in wl):
                continue
            seen_ips.add(cidr)
            ban = SecurityBan(
                ip_cidr=cidr,
                source="decoy",
                reason=f"scanner:{pattern}",
                created_at=ts,
                expires_at=ts + ttl_sec if ttl_sec > 0 else None,
            )
            self.db.upsert_ban(ban)
            added.append(ban)

        if added and self._apply_nft_fn is not None:
            self._apply_nft_fn()
        return added

    def poll_caddy_log_file(
        self,
        log_path: Path,
        *,
        offset: int = 0,
        now: int | None = None,
    ) -> tuple[int, list[SecurityBan]]:
        """Read newly appended JSON access-log lines, handling file rotation."""
        if not log_path.exists():
            return 0, []
        size = log_path.stat().st_size
        start = 0 if size < offset else offset
        with log_path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(start)
            data = fh.read()
            new_offset = fh.tell()
        if not data:
            return new_offset, []
        return new_offset, self.process_caddy_log_lines(data.splitlines(), now=now)


class LoginRateLimiter:
    """Sliding-window IP rate limiter for panel login attempts."""

    def __init__(
        self,
        security: SecurityManager | None = None,
        *,
        max_attempts: int = 5,
        window_sec: int = 60,
        ban_ttl_sec: int = 900,
    ) -> None:
        self.security = security
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self.ban_ttl_sec = ban_ttl_sec
        self._attempts: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, ip: str, now: float) -> deque[float]:
        dq = self._attempts[ip]
        cutoff = now - self.window_sec
        while dq and dq[0] <= cutoff:
            dq.popleft()
        return dq

    def check(self, ip: str, *, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        dq = self._prune(ip, ts)
        return len(dq) < self.max_attempts

    def record_failure(self, ip: str, *, now: float | None = None) -> bool:
        """Record a failed login attempt; returns False when limit is exceeded."""
        ts = time.monotonic() if now is None else now
        dq = self._prune(ip, ts)
        dq.append(ts)
        if len(dq) >= self.max_attempts:
            if self.security is not None:
                self.security.ban_ip(
                    ip,
                    source="panel_auth",
                    reason="login rate limit exceeded",
                    ttl_sec=self.ban_ttl_sec,
                )
            return False
        return True

    def record_success(self, ip: str) -> None:
        self._attempts.pop(ip, None)


def _default_cmd_runner(cmd: list[str]) -> tuple[bool, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    return res.returncode == 0, (res.stdout or res.stderr or "").strip()


def get_fail2ban_status(
    *,
    jails: tuple[str, ...] = ("sshd", "recidive"),
    runner: Callable[[list[str]], tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    """Thin read-only wrapper around system fail2ban for SSH jails."""
    run = runner or _default_cmd_runner
    ok, ping_out = run(["fail2ban-client", "ping"])
    if not ok or "pong" not in ping_out.lower():
        return {"available": False, "jails": {}}
    result: dict[str, dict[str, Any]] = {}
    for jail in jails:
        j_ok, out = run(["fail2ban-client", "status", jail])
        if not j_ok:
            result[jail] = {"active": False, "banned_current": 0, "banned_total": 0}
            continue
        cur_m = re.search(r"Currently banned:\s*(\d+)", out)
        tot_m = re.search(r"Total banned:\s*(\d+)", out)
        result[jail] = {
            "active": True,
            "banned_current": int(cur_m.group(1)) if cur_m else 0,
            "banned_total": int(tot_m.group(1)) if tot_m else 0,
        }
    return {"available": True, "jails": result}
