"""Lightweight zero-dependency remote node agent (hydra-node).

Runs on edge/exit VPS nodes without SQLite, FastAPI, or the panel repository.
Maintains an outbound mTLS RFC 6455 WebSocket connection to hydrad /ws/node.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import http.client
import json
import os
import platform
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEFAULT_CONFIG_PATH = Path("/etc/hydra-node/config.json")
DEFAULT_HYDRACTL_SOCKET = "/run/hydra/core.sock"
DEFAULT_SINGBOX_CONFIG = Path("/etc/sing-box/config.json")
DEFAULT_CADDY_CONFIG = Path("/etc/caddy-l4/config.json")
DEFAULT_NFT_CONFIG = Path("/etc/nftables.d/hydra.nft")


# --- RFC 6455 Async WebSocket Client ---


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = b ^ mask[i & 3]
    return bytes(out)


def encode_client_frame(opcode: int, payload: bytes, *, fin: bool = True) -> bytes:
    """Encode a masked RFC 6455 client frame supporting 7/16/64-bit lengths."""
    first = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    mask = secrets.token_bytes(4)
    if length < 126:
        header = struct.pack("!BB", first, 0x80 | length)
    elif length <= 0xFFFF:
        header = struct.pack("!BBH", first, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", first, 0x80 | 127, length)
    return header + mask + _xor_mask(payload, mask)


async def read_frame(reader: asyncio.StreamReader) -> tuple[bool, int, bytes]:
    """Read and decode a single RFC 6455 frame."""
    head = await reader.readexactly(2)
    b1, b2 = head[0], head[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    mask = await reader.readexactly(4) if masked else b""
    payload = await reader.readexactly(length) if length else b""
    if masked:
        payload = _xor_mask(payload, mask)
    return fin, opcode, payload


def compute_accept_key(ws_key: str) -> str:
    digest = hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


class AsyncWSClient:
    """Minimal RFC 6455 client over asyncio streams (supports wss mTLS and ws)."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._closed = False
        self._send_lock = asyncio.Lock()

    @classmethod
    async def connect(
        cls,
        ws_url: str,
        *,
        ca_cert_path: str | Path | None = None,
        client_cert_path: str | Path | None = None,
        client_key_path: str | Path | None = None,
        extra_headers: dict[str, str] | None = None,
        connect_timeout: float = 15.0,
    ) -> AsyncWSClient:
        parsed = urllib.parse.urlsplit(ws_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("ws", "wss"):
            raise ValueError(f"unsupported WebSocket scheme: {scheme!r}")
        host = parsed.hostname
        if not host:
            raise ValueError(f"missing host in WebSocket URL: {ws_url!r}")
        port = parsed.port or (443 if scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        ssl_ctx: ssl.SSLContext | None = None
        if scheme == "wss":
            ssl_ctx = ssl.create_default_context(
                ssl.Purpose.SERVER_AUTH,
                cafile=str(ca_cert_path) if ca_cert_path else None,
            )
            ssl_ctx.verify_mode = ssl.CERT_REQUIRED
            if client_cert_path and client_key_path:
                ssl_ctx.load_cert_chain(certfile=str(client_cert_path), keyfile=str(client_key_path))

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx, server_hostname=host if ssl_ctx else None),
            timeout=connect_timeout,
        )
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        host_hdr = f"{host}:{port}" if parsed.port else host
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_hdr}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in (extra_headers or {}).items():
            lines.append(f"{k}: {v}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        writer.write(req)
        await writer.drain()

        raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=connect_timeout)
        header_lines = raw_hdr.decode("latin-1").split("\r\n")
        status_line = header_lines[0] if header_lines else ""
        if " 101 " not in f"{status_line} ":
            writer.close()
            raise ConnectionError(f"WebSocket handshake failed: {status_line}")

        resp_headers: dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        expected_accept = compute_accept_key(ws_key)
        if resp_headers.get("sec-websocket-accept") != expected_accept:
            writer.close()
            raise ConnectionError("WebSocket handshake failed: invalid Sec-WebSocket-Accept")

        return cls(reader, writer)

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._closed:
            raise ConnectionError("WebSocket is closed")
        frame = encode_client_frame(opcode, payload)
        async with self._send_lock:
            self._writer.write(frame)
            await self._writer.drain()

    async def send_json(self, obj: dict[str, Any]) -> None:
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        await self._send_frame(0x01, data)

    async def send_ping(self, payload: bytes = b"ping") -> None:
        await self._send_frame(0x09, payload)

    async def recv_json(self) -> dict[str, Any] | None:
        fragments: list[bytes] = []
        msg_opcode = 0
        while True:
            try:
                fin, opcode, payload = await read_frame(self._reader)
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                return None

            if opcode == 0x08:  # Close
                await self.close()
                return None
            if opcode == 0x09:  # Ping
                try:
                    await self._send_frame(0x0A, payload)
                except Exception:
                    return None
                continue
            if opcode == 0x0A:  # Pong
                continue

            if opcode in (0x01, 0x02):
                msg_opcode = opcode
                fragments = [payload]
            elif opcode == 0x00 and msg_opcode:
                fragments.append(payload)
            else:
                continue

            if fin:
                full = b"".join(fragments)
                fragments = []
                msg_opcode = 0
                try:
                    parsed = json.loads(full.decode("utf-8"))
                except Exception:
                    return None
                return parsed if isinstance(parsed, dict) else None

    async def close(self, code: int = 1000) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            frame = encode_client_frame(0x08, struct.pack("!H", code))
            async with self._send_lock:
                self._writer.write(frame)
                await self._writer.drain()
        except Exception:
            pass
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass


# --- Host Metrics ---


def _read_cpu_times(proc_stat: Path = Path("/proc/stat")) -> tuple[int, int] | None:
    try:
        line = proc_stat.read_text(encoding="utf-8").splitlines()[0]
    except Exception:
        return None
    parts = line.split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    vals = [int(x) for x in parts[1:] if x.isdigit()]
    if len(vals) < 4:
        return None
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals)
    return idle, total


def collect_host_metrics(
    *,
    prev_cpu: tuple[int, int] | None = None,
    proc_root: Path = Path("/proc"),
    disk_path: str = "/",
) -> tuple[dict[str, Any], tuple[int, int] | None]:
    """Read CPU, RAM, disk, and uptime metrics directly from /proc and disk_usage."""
    cur_cpu = _read_cpu_times(proc_root / "stat")
    cpu_pct = 0.0
    if cur_cpu is not None and prev_cpu is not None:
        d_total = cur_cpu[1] - prev_cpu[1]
        d_idle = cur_cpu[0] - prev_cpu[0]
        if d_total > 0:
            cpu_pct = max(0.0, min(100.0, round(100.0 * (d_total - d_idle) / d_total, 1)))
    elif cur_cpu is not None and cur_cpu[1] > 0:
        cpu_pct = max(0.0, min(100.0, round(100.0 * (cur_cpu[1] - cur_cpu[0]) / cur_cpu[1], 1)))

    ram_pct = 0.0
    try:
        mem_total = 0
        mem_avail = 0
        for line in (proc_root / "meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_avail = int(line.split()[1])
        if mem_total > 0:
            ram_pct = max(0.0, min(100.0, round(100.0 * (mem_total - mem_avail) / mem_total, 1)))
    except Exception:
        pass

    disk_pct = 0.0
    try:
        du = shutil.disk_usage(disk_path)
        if du.total > 0:
            disk_pct = max(0.0, min(100.0, round(100.0 * du.used / du.total, 1)))
    except Exception:
        pass

    uptime_sec = 0
    try:
        uptime_raw = (proc_root / "uptime").read_text(encoding="utf-8").split()[0]
        uptime_sec = int(float(uptime_raw))
    except Exception:
        pass

    return {
        "cpu_pct": cpu_pct,
        "ram_pct": ram_pct,
        "disk_pct": disk_pct,
        "uptime_sec": uptime_sec,
    }, cur_cpu


# --- Minimal Stdlib Unix-Socket hydractl Client ---


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class LocalHydraCtl:
    """Zero-dependency HTTP-over-Unix-socket client for local hydractl."""

    def __init__(self, socket_path: str = DEFAULT_HYDRACTL_SOCKET, timeout: float = 5.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        conn = _UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        try:
            payload = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"Accept": "application/json"}
            if payload is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            if resp.status >= 400:
                raise RuntimeError(f"hydractl {path} HTTP {resp.status}: {raw}")
            return json.loads(raw) if raw else {}
        finally:
            conn.close()

    def health(self) -> dict[str, Any]:
        return dict(self._request("GET", "/health"))

    def stats(self, *, reset: bool = False) -> dict[str, Any]:
        path = "/stats?reset=1" if reset else "/stats"
        return dict(self._request("GET", path))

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
        res = self._request("POST", "/sessions/kick", payload)
        return int(res.get("kicked", 0)) if isinstance(res, dict) else 0

    def calls_pool(self, tag: str) -> dict[str, Any]:
        qs = urllib.parse.urlencode({"tag": tag})
        return dict(self._request("GET", f"/calls/pool?{qs}"))

    def calls_rotate(self, tag: str, slot: int = -1) -> dict[str, Any]:
        return dict(self._request("POST", "/calls/rotate", {"tag": tag, "slot": int(slot)}))


# --- Atomic Local Applicator with Rollback ---


def _run_cmd(cmd: list[str]) -> tuple[bool, str]:
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    output = (res.stderr or res.stdout or "").strip()
    return res.returncode == 0, output


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _render_simple_nft(ports: dict[str, Any], banned_v4: list[str], banned_v6: list[str]) -> str:
    tcp_ports = [str(p) for p in (ports.get("tcp") or [])]
    udp_ports = [str(p) for p in (ports.get("udp") or [])]
    lines = [
        "table inet hydra {",
        "  set banned_v4 {",
        "    type ipv4_addr;",
        "    flags interval;",
    ]
    if banned_v4:
        lines.append(f"    elements = {{ {', '.join(banned_v4)} }}")
    lines += [
        "  }",
        "  set banned_v6 {",
        "    type ipv6_addr;",
        "    flags interval;",
    ]
    if banned_v6:
        lines.append(f"    elements = {{ {', '.join(banned_v6)} }}")
    lines += [
        "  }",
        "  chain input {",
        "    type filter hook input priority 0; policy accept;",
        "    iif lo accept",
        "    ct state established,related accept",
        "    ip saddr @banned_v4 drop",
        "    ip6 saddr @banned_v6 drop",
    ]
    if tcp_ports:
        lines.append(f"    tcp dport {{ {', '.join(tcp_ports)} }} accept")
    if udp_ports:
        lines.append(f"    udp dport {{ {', '.join(udp_ports)} }} accept")
    lines += ["  }", "}", ""]
    return "\n".join(lines)


class NodeApplicator:
    """Validates, atomically writes, reloads, and rolls back local node configs."""

    def __init__(
        self,
        *,
        singbox_config_path: Path = DEFAULT_SINGBOX_CONFIG,
        caddy_config_path: Path = DEFAULT_CADDY_CONFIG,
        nft_config_path: Path = DEFAULT_NFT_CONFIG,
        validate_singbox: Callable[[Path], tuple[bool, str]] | None = None,
        validate_caddy: Callable[[Path], tuple[bool, str]] | None = None,
        validate_nft: Callable[[Path], tuple[bool, str]] | None = None,
        apply_nft: Callable[[Path], tuple[bool, str]] | None = None,
        reload_services: Callable[[bool], tuple[bool, str]] | None = None,
        healthcheck: Callable[[], tuple[bool, str]] | None = None,
    ) -> None:
        self.singbox_config_path = Path(singbox_config_path)
        self.caddy_config_path = Path(caddy_config_path)
        self.nft_config_path = Path(nft_config_path)
        self._validate_singbox = validate_singbox or (lambda p: _run_cmd(["sing-box", "check", "-c", str(p)]))
        self._validate_caddy = validate_caddy or (lambda p: _run_cmd(["caddy-l4", "validate", "--config", str(p)]))
        self._validate_nft = validate_nft or (lambda p: _run_cmd(["nft", "-c", "-f", str(p)]))
        self._apply_nft = apply_nft or (lambda p: _run_cmd(["nft", "-f", str(p)]))
        self._reload_services = reload_services or self._default_reload
        self._healthcheck = healthcheck or self._default_healthcheck

    @staticmethod
    def _default_reload(with_caddy: bool) -> tuple[bool, str]:
        units = ["sing-box.service", "caddy-l4.service"] if with_caddy else ["sing-box.service"]
        return _run_cmd(["systemctl", "restart", *units])

    @staticmethod
    def _default_healthcheck() -> tuple[bool, str]:
        try:
            LocalHydraCtl().health()
            return True, "ok"
        except Exception as exc:
            return False, str(exc)

    def apply(self, msg: dict[str, Any]) -> dict[str, Any]:
        job_id = str(msg.get("job_id") or "")
        singbox_cfg = msg.get("singbox_config")
        caddy_cfg = msg.get("caddy_config")
        nft_script = msg.get("nft_script")
        cookies_files = msg.get("cookies_files") if isinstance(msg.get("cookies_files"), dict) else {}

        if not isinstance(singbox_cfg, dict):
            return {"type": "apply_ack", "job_id": job_id, "ok": False, "error": "missing singbox_config", "applied_hash": ""}

        has_caddy = isinstance(caddy_cfg, dict)
        sb_bytes = (json.dumps(singbox_cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        caddy_bytes = (json.dumps(caddy_cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8") if has_caddy else None
        if isinstance(nft_script, str) and nft_script.strip():
            nft_bytes = nft_script.encode("utf-8")
        else:
            ports = msg.get("nft_ports") if isinstance(msg.get("nft_ports"), dict) else {}
            nft_bytes = _render_simple_nft(
                ports,
                list(msg.get("banned_v4") or []),
                list(msg.get("banned_v6") or []),
            ).encode("utf-8")

        digest = hashlib.sha256(sb_bytes + (caddy_bytes or b"") + nft_bytes).hexdigest()

        tmp_dir = Path(tempfile.mkdtemp(prefix="hydra-node-apply-"))
        backed_up: dict[Path, bytes | None] = {}
        swapped = False
        try:
            sb_tmp = tmp_dir / "sing-box.json"
            nft_tmp = tmp_dir / "hydra.nft"
            sb_tmp.write_bytes(sb_bytes)
            nft_tmp.write_bytes(nft_bytes)

            ok, out = self._validate_singbox(sb_tmp)
            if not ok:
                raise RuntimeError(f"sing-box check failed: {out}")

            if has_caddy and caddy_bytes is not None:
                caddy_tmp = tmp_dir / "caddy.json"
                caddy_tmp.write_bytes(caddy_bytes)
                ok, out = self._validate_caddy(caddy_tmp)
                if not ok:
                    raise RuntimeError(f"caddy-l4 validate failed: {out}")

            ok, out = self._validate_nft(nft_tmp)
            if not ok:
                raise RuntimeError(f"nft validate failed: {out}")

            targets: list[tuple[Path, bytes]] = [
                (self.singbox_config_path, sb_bytes),
                (self.nft_config_path, nft_bytes),
            ]
            if has_caddy and caddy_bytes is not None:
                targets.append((self.caddy_config_path, caddy_bytes))
            for raw_path, raw_content in cookies_files.items():
                targets.append((Path(str(raw_path)), str(raw_content).encode("utf-8")))

            for path, _ in targets:
                backed_up[path] = path.read_bytes() if path.exists() else None

            for path, content in targets:
                _atomic_write_bytes(path, content, 0o600)
            swapped = True

            ok, out = self._apply_nft(self.nft_config_path)
            if not ok:
                raise RuntimeError(f"nft apply failed: {out}")

            ok, out = self._reload_services(has_caddy)
            if not ok:
                raise RuntimeError(f"service reload failed: {out}")

            ok, out = self._healthcheck()
            if not ok:
                raise RuntimeError(f"healthcheck failed: {out}")

            return {"type": "apply_ack", "job_id": job_id, "ok": True, "error": "", "applied_hash": digest}
        except Exception as exc:
            if swapped:
                for path, old_data in backed_up.items():
                    if old_data is None:
                        path.unlink(missing_ok=True)
                    else:
                        _atomic_write_bytes(path, old_data, 0o600)
                if self.nft_config_path.exists():
                    self._apply_nft(self.nft_config_path)
                self._reload_services(has_caddy)
            return {"type": "apply_ack", "job_id": job_id, "ok": False, "error": str(exc), "applied_hash": ""}
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


# --- Agent Runner ---


class NodeAgent:
    """Persistent outbound WS agent managing hello, heartbeat, stats, apply, and calls rotation."""

    def __init__(
        self,
        config: dict[str, Any],
        *,
        applicator: NodeApplicator | None = None,
        hydractl: LocalHydraCtl | None = None,
        heartbeat_interval: float = 20.0,
        stats_interval: float = 15.0,
    ) -> None:
        self.config = config
        self.node_id = str(config["node_id"])
        self.ws_url = str(config["ws_url"])
        sock_path = str(config.get("hydractl_socket") or DEFAULT_HYDRACTL_SOCKET)
        self.hydractl = hydractl or LocalHydraCtl(sock_path)
        if applicator is not None:
            self.applicator = applicator
        else:
            def _healthcheck() -> tuple[bool, str]:
                try:
                    self.hydractl.health()
                    return True, "ok"
                except Exception as exc:
                    return False, str(exc)

            self.applicator = NodeApplicator(healthcheck=_healthcheck)
        self.heartbeat_interval = heartbeat_interval
        self.stats_interval = stats_interval
        self._prev_cpu: tuple[int, int] | None = None
        self._last_user_counters: dict[tuple[str, str], tuple[int, int]] = {}
        self._stop = asyncio.Event()

    def stop(self) -> None:
        self._stop.set()

    def _compute_user_deltas(self) -> list[dict[str, Any]]:
        try:
            snapshot = self.hydractl.stats()
        except Exception:
            return []
        users_map = snapshot.get("users") if isinstance(snapshot, dict) else None
        if not isinstance(users_map, dict):
            return []
        deltas: list[dict[str, Any]] = []
        for name, row in users_map.items():
            if not isinstance(row, dict):
                continue
            user = str(name)
            rx = int(row.get("down_bytes") or 0)
            tx = int(row.get("up_bytes") or 0)
            key = ("", user)
            prev = self._last_user_counters.get(key)
            self._last_user_counters[key] = (rx, tx)
            if prev is None:
                continue
            d_rx = rx - prev[0] if rx >= prev[0] else rx
            d_tx = tx - prev[1] if tx >= prev[1] else tx
            if d_rx > 0 or d_tx > 0:
                deltas.append({"inbound_tag": "", "user": user, "rx": d_rx, "tx": d_tx})
        return deltas

    async def _run_session(self, ws: AsyncWSClient) -> None:
        core_version = ""
        try:
            health = self.hydractl.health()
            core_version = str(health.get("version") or "")
        except Exception:
            pass
        boot_id = ""
        try:
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        except Exception:
            pass
        await ws.send_json({
            "type": "hello",
            "node_id": self.node_id,
            "core_version": core_version,
            "boot_id": boot_id,
            "os": platform.system().lower(),
            "arch": platform.machine(),
            "capabilities": ["apply", "stats", "calls", "sync_users", "kick"],
        })

        async def _heartbeat() -> None:
            while not self._stop.is_set():
                await asyncio.sleep(self.heartbeat_interval)
                await ws.send_json({"type": "ping"})

        async def _reporter() -> None:
            while not self._stop.is_set():
                metrics, self._prev_cpu = collect_host_metrics(prev_cpu=self._prev_cpu)
                deltas = await asyncio.to_thread(self._compute_user_deltas)
                await ws.send_json({"type": "stats", **metrics, "deltas": deltas})
                await asyncio.sleep(self.stats_interval)

        hb_task = asyncio.create_task(_heartbeat())
        stat_task = asyncio.create_task(_reporter())
        try:
            while not self._stop.is_set():
                msg = await ws.recv_json()
                if msg is None:
                    break
                mtype = str(msg.get("type") or "")
                if mtype == "apply":
                    ack = await asyncio.to_thread(self.applicator.apply, msg)
                    await ws.send_json(ack)
                elif mtype == "sync_users":
                    tag = str(msg.get("tag") or msg.get("inbound_tag") or "")
                    users = msg.get("users") if isinstance(msg.get("users"), list) else None
                    peers = msg.get("peers") if isinstance(msg.get("peers"), list) else None
                    kick_removed = bool(msg.get("kick_removed", True))
                    if tag:
                        try:
                            await asyncio.to_thread(
                                self.hydractl.sync_users,
                                tag,
                                users,
                                peers=peers,
                                kick_removed=kick_removed,
                            )
                        except Exception:
                            pass
                elif mtype == "kick":
                    user = str(msg.get("user") or "")
                    inbound = str(msg.get("inbound") or "")
                    if user or inbound:
                        try:
                            await asyncio.to_thread(self.hydractl.kick_sessions, user=user, inbound=inbound)
                        except Exception:
                            pass
                elif mtype == "call_rotate":
                    tag = str(msg.get("inbound_tag") or "")
                    slot = int(msg.get("slot", -1))
                    if tag:
                        try:
                            await asyncio.to_thread(self.hydractl.calls_rotate, tag, slot)
                            pool = await asyncio.to_thread(self.hydractl.calls_pool, tag)
                            await ws.send_json({"type": "call_pool", "inbound_tag": tag, "pool": pool})
                        except Exception:
                            pass
                elif mtype == "ping":
                    await ws.send_json({"type": "pong"})
        finally:
            hb_task.cancel()
            stat_task.cancel()
            for t in (hb_task, stat_task):
                try:
                    await t
                except (asyncio.CancelledError, Exception):
                    pass

    async def run_forever(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            ws: AsyncWSClient | None = None
            try:
                ws = await AsyncWSClient.connect(
                    self.ws_url,
                    ca_cert_path=self.config.get("ca_cert_path"),
                    client_cert_path=self.config.get("client_cert_path"),
                    client_key_path=self.config.get("client_key_path"),
                )
                backoff = 1.0
                await self._run_session(ws)
            except Exception:
                pass
            finally:
                if ws is not None:
                    await ws.close()
            if self._stop.is_set():
                break
            await asyncio.sleep(backoff)
            backoff = min(60.0, backoff * 2.0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hydra-node", description="HYDRA remote node agent")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    args = parser.parse_args(argv)
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    agent = NodeAgent(cfg)
    asyncio.run(agent.run_forever())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
