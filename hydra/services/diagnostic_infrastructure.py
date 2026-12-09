"""Local-host adapter for diagnostic network, clock, benchmark, and filesystem probes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import http.client
import json
import os
import random
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from hydra.services.diagnostics import (
    DiagnosticOperations,
    DiskBenchResult,
    DpiProbeResult,
    HttpProbeResult,
    TlsProbeResult,
    VpsSystemSnapshot,
)


IP_VERSION_SELECTOR = threading.local()
_ORIGINAL_GETADDRINFO = socket.getaddrinfo


def original_getaddrinfo(
    host: str,
    port: int | str | None,
    family: int = 0,
    type: int = 0,
    proto: int = 0,
    flags: int = 0,
) -> Sequence[object]:
    return _ORIGINAL_GETADDRINFO(host, port, family, type, proto, flags)


def address_family(version: int | None, fallback: int = 0) -> int:
    if version == 4:
        return socket.AF_INET
    if version == 6:
        return socket.AF_INET6
    return fallback


def _filtered_getaddrinfo(
    host: str,
    port: int | str | None,
    family: int = 0,
    type: int = 0,
    proto: int = 0,
    flags: int = 0,
):
    selected = getattr(IP_VERSION_SELECTOR, "ip_version", None)
    return original_getaddrinfo(
        host,
        port,
        address_family(selected, family),
        type,
        proto,
        flags,
    )


_FILTER_LOCK = threading.RLock()
_FILTER_DEPTH = 0
_FILTER_PREVIOUS: Any = None


class _ScopedAddressFilter:
    def __init__(self) -> None:
        self._active = False

    def __enter__(self) -> None:
        global _FILTER_DEPTH, _FILTER_PREVIOUS
        if getattr(IP_VERSION_SELECTOR, "ip_version", None) not in (4, 6):
            return
        with _FILTER_LOCK:
            if _FILTER_DEPTH == 0 and socket.getaddrinfo is not _filtered_getaddrinfo:
                _FILTER_PREVIOUS = socket.getaddrinfo
                socket.getaddrinfo = _filtered_getaddrinfo
            _FILTER_DEPTH += 1
            self._active = True

    def __exit__(self, *_args: object) -> None:
        global _FILTER_DEPTH, _FILTER_PREVIOUS
        if not self._active:
            return
        with _FILTER_LOCK:
            self._active = False
            if _FILTER_DEPTH <= 0:
                return
            _FILTER_DEPTH -= 1
            if _FILTER_DEPTH == 0 and _FILTER_PREVIOUS is not None:
                socket.getaddrinfo = _FILTER_PREVIOUS
                _FILTER_PREVIOUS = None


def _connect_family_socket(
    host: str,
    port: int,
    timeout: float,
    ip_version: int | None = None,
) -> socket.socket:
    family = address_family(ip_version, 0)
    infos = original_getaddrinfo(host, port, family, socket.SOCK_STREAM)
    last_exc: Exception | None = None
    for af, socktype, proto, _canon, sockaddr in infos:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except Exception as exc:
            last_exc = exc
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    if last_exc is not None:
        raise last_exc
    raise socket.gaierror(f"Could not resolve {host}:{port}")


class _FamilyHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int | None = None, *, timeout: float = 2.0, ip_version: int | None = None, **kwargs: Any):
        super().__init__(host, port=port, timeout=timeout, **kwargs)
        self._ip_version = ip_version

    def connect(self) -> None:
        port = self.port if self.port is not None else 80
        self.sock = _connect_family_socket(
            self.host,
            port,
            self.timeout if self.timeout is not None else 2.0,
            self._ip_version,
        )


class _FamilyHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        timeout: float = 2.0,
        context: ssl.SSLContext | None = None,
        ip_version: int | None = None,
        **kwargs: Any,
    ):
        super().__init__(host, port=port, timeout=timeout, context=context, **kwargs)
        self._ip_version = ip_version

    def connect(self) -> None:
        port = self.port if self.port is not None else 443
        raw = _connect_family_socket(
            self.host,
            port,
            self.timeout if self.timeout is not None else 2.0,
            self._ip_version,
        )
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            try:
                raw.close()
            except Exception:
                pass
            raise


class _FamilyHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, ip_version: int | None = None):
        super().__init__()
        self._ip_version = ip_version

    def http_open(self, req: urllib.request.Request):
        return self.do_open(
            lambda host, **kw: _FamilyHTTPConnection(host, ip_version=self._ip_version, **kw),
            req,
        )


class _FamilyHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, ip_version: int | None = None):
        super().__init__(context=context)
        self._ip_version = ip_version

    def https_open(self, req: urllib.request.Request):
        return self.do_open(
            lambda host, **kw: _FamilyHTTPSConnection(
                host,
                context=self._context,
                ip_version=self._ip_version,
                **kw,
            ),
            req,
        )


def _error_result(exc: BaseException, *, latency_ms: float = 0.0) -> HttpProbeResult:
    if isinstance(exc, urllib.error.HTTPError):
        try:
            body = exc.read()
        except Exception:
            body = b""
        status = exc.code if isinstance(exc.code, int) else 0
        return HttpProbeResult(
            status=status,
            body=body,
            headers=dict(getattr(exc, "headers", {}) or {}),
            error_kind="http",
            error_detail=str(exc),
            latency_ms=latency_ms,
        )
    if isinstance(exc, ssl.SSLError):
        return HttpProbeResult(error_kind="tls", error_detail=str(exc), latency_ms=latency_ms)
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return HttpProbeResult(error_kind="timeout", error_detail=str(exc), latency_ms=latency_ms)
    if isinstance(exc, ConnectionResetError):
        return HttpProbeResult(error_kind="reset", error_detail=str(exc), latency_ms=latency_ms)
    if isinstance(exc, ConnectionRefusedError):
        return HttpProbeResult(error_kind="refused", error_detail=str(exc), latency_ms=latency_ms)
    if isinstance(exc, socket.gaierror):
        return HttpProbeResult(error_kind="dns", error_detail=str(exc), latency_ms=latency_ms)
    if isinstance(exc, urllib.error.URLError):
        reason = str(exc.reason)
        lowered = reason.lower()
        if "timed out" in lowered or "timeout" in lowered:
            kind = "timeout"
        elif "reset" in lowered:
            kind = "reset"
        elif "refused" in lowered:
            kind = "refused"
        elif "not known" in lowered or "resolve" in lowered or "name or service" in lowered:
            kind = "dns"
        elif "ssl" in lowered or "certificate" in lowered:
            kind = "tls"
        else:
            kind = "url"
        return HttpProbeResult(error_kind=kind, error_detail=reason, latency_ms=latency_ms)
    return HttpProbeResult(error_kind="other", error_detail=str(exc), latency_ms=latency_ms)


# A host without an IPv6 stack must not look like a host with a busy port.
_IPV6_UNAVAILABLE = frozenset(
    {
        errno.EAFNOSUPPORT,
        errno.EADDRNOTAVAIL,
        errno.EPROTONOSUPPORT,
    }
)


def _encode_dns_name(domain: str) -> bytes:
    parts = [part.encode("idna") for part in domain.strip(".").split(".") if part]
    out = bytearray()
    for part in parts:
        out.append(len(part))
        out.extend(part)
    out.append(0)
    return bytes(out)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def _parse_dns_a_records(packet: bytes) -> tuple[str, ...]:
    if len(packet) < 12:
        return ()
    _txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4
        if offset > len(packet):
            return ()
    ips: list[str] = []
    for _ in range(ancount):
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        if rtype == 1 and rdlength == 4:
            ips.append(socket.inet_ntoa(packet[offset : offset + 4]))
        offset += rdlength
    return tuple(ips)


def _read_proc_stat_cpu() -> tuple[int, int] | None:
    try:
        with open("/proc/stat", "r", encoding="utf-8") as handle:
            first = handle.readline()
        if not first.startswith("cpu "):
            return None
        fields = [int(item) for item in first.split()[1:]]
        if len(fields) < 8:
            return None
        total = sum(fields)
        steal = fields[7]
        return total, steal
    except Exception:
        return None


def _build_mtproto_obfuscated_init() -> bytes:
    while True:
        buf = bytearray(os.urandom(64))
        first_byte = buf[0]
        first4 = bytes(buf[:4])
        if first_byte == 0xEF:
            continue
        if first4 in (b"HEAD", b"POST", b"GET ", b"OPTI", b"\xee\xee\xee\xee", b"\xdd\xdd\xdd\xdd"):
            continue
        if first4[:2] == b"\x16\x03":
            continue
        if buf[4:8] == b"\x00\x00\x00\x00":
            continue
        break
    buf[56:60] = b"\xdd\xdd\xdd\xdd"
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        key = bytes(buf[8:40])
        iv = bytes(buf[40:56])
        encryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        encrypted = encryptor.update(bytes(buf)) + encryptor.finalize()
        return bytes(buf[:56]) + encrypted[56:64]
    except Exception:
        return bytes(buf)


class HostDiagnosticOperations(DiagnosticOperations):
    """Use Python's standard library behind the diagnostic capability port."""

    @property
    def pipe(self) -> object:
        return subprocess.PIPE

    @property
    def devnull(self) -> object:
        return subprocess.DEVNULL

    @property
    def stdout(self) -> object:
        return subprocess.STDOUT

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        data: bytes | None = None,
        timeout: float = 2.0,
        verify_tls: bool = True,
        ip_version: int | None = None,
    ) -> HttpProbeResult:
        request = urllib.request.Request(
            url,
            headers=dict(headers or {}),
            data=data,
            method=method,
        )
        context = ssl.create_default_context()
        if not verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        started = time.monotonic()
        try:
            urlopen_is_stdlib = getattr(urllib.request.urlopen, "__module__", "") == "urllib.request"
            if ip_version in (4, 6) and urlopen_is_stdlib:
                opener = urllib.request.build_opener(
                    _FamilyHTTPHandler(ip_version),
                    _FamilyHTTPSHandler(context, ip_version),
                )
                with opener.open(request, timeout=timeout) as response:
                    elapsed = (time.monotonic() - started) * 1000.0
                    return HttpProbeResult(
                        status=int(getattr(response, "status", 0) or 0),
                        body=response.read(),
                        headers=dict(getattr(response, "headers", {}) or {}),
                        latency_ms=elapsed,
                    )
            with _ScopedAddressFilter(), urllib.request.urlopen(
                request,
                context=context,
                timeout=timeout,
            ) as response:
                elapsed = (time.monotonic() - started) * 1000.0
                return HttpProbeResult(
                    status=int(getattr(response, "status", 0) or 0),
                    body=response.read(),
                    headers=dict(getattr(response, "headers", {}) or {}),
                    latency_ms=elapsed,
                )
        except Exception as exc:
            elapsed = (time.monotonic() - started) * 1000.0
            return _error_result(exc, latency_ms=elapsed)

    def resolve_addresses(
        self,
        host: str,
        *,
        ip_version: int | None = None,
    ) -> tuple[str, ...]:
        family = address_family(ip_version, 0)
        if ip_version in (4, 6):
            addresses = original_getaddrinfo(host, None, family, socket.SOCK_STREAM)
        else:
            with _ScopedAddressFilter():
                addresses = socket.getaddrinfo(host, None)
        seen: list[str] = []
        for item in addresses:
            addr = str(item[4][0])
            if addr not in seen:
                seen.append(addr)
        return tuple(seen)

    def ipv6_available(self) -> bool:
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as stream:
                stream.settimeout(1.0)
                stream.connect(("2001:4860:4860::8888", 53))
            return True
        except Exception:
            return False

    def port_listening(self, port: int) -> bool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
                stream.bind(("127.0.0.1", port))
            return False
        except OSError:
            return True

    def port_occupied(self, port: int) -> bool:
        """Report whether any listener already owns the port on every family."""
        for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            try:
                with socket.socket(family, socket.SOCK_STREAM) as stream:
                    stream.bind((address, port))
            except OSError as exc:
                if family == socket.AF_INET6 and exc.errno in _IPV6_UNAVAILABLE:
                    continue
                return True
        return False

    def tcp_connect(
        self,
        host: str,
        port: int,
        timeout: float,
        *,
        ip_version: int | None = None,
    ) -> bool:
        if ip_version is None:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
                    stream.settimeout(timeout)
                    stream.connect((host, port))
                return True
            except Exception:
                return False
        try:
            with _connect_family_socket(host, port, timeout, ip_version):
                return True
        except Exception:
            return False

    def tcp_rtt_ms(
        self,
        host: str,
        port: int = 443,
        timeout: float = 1.5,
        *,
        ip_version: int | None = None,
    ) -> float | None:
        started = time.monotonic()
        try:
            with _connect_family_socket(host, port, timeout, ip_version):
                return max(0.1, (time.monotonic() - started) * 1000.0)
        except Exception:
            return None

    def tls_probe(
        self,
        host: str,
        port: int = 443,
        sni: str | None = None,
        *,
        alpn: tuple[str, ...] = ("h2", "http/1.1"),
        timeout: float = 3.0,
        ip_version: int | None = None,
    ) -> TlsProbeResult:
        server_name = sni or host
        ctx = ssl.create_default_context()
        if alpn:
            ctx.set_alpn_protocols(list(alpn))
        started = time.monotonic()
        raw: socket.socket | None = None
        try:
            raw = _connect_family_socket(host, port, timeout, ip_version)
            with ctx.wrap_socket(raw, server_hostname=server_name) as ssock:
                raw = None
                latency = (time.monotonic() - started) * 1000.0
                cert = ssock.getpeercert() or {}
                sans = tuple(
                    str(val)
                    for kind, val in cert.get("subjectAltName", ())
                    if kind == "DNS"
                )
                return TlsProbeResult(
                    ok=True,
                    tls_version=str(ssock.version() or ""),
                    alpn=str(ssock.selected_alpn_protocol() or ""),
                    latency_ms=latency,
                    cert_valid=True,
                    cert_sans=sans,
                )
        except ssl.SSLCertVerificationError as exc:
            latency = (time.monotonic() - started) * 1000.0
            return TlsProbeResult(
                ok=False,
                latency_ms=latency,
                cert_valid=False,
                error_kind="cert",
                error_detail=str(exc),
            )
        except ssl.SSLError as exc:
            return TlsProbeResult(error_kind="tls", error_detail=str(exc))
        except (socket.timeout, TimeoutError) as exc:
            return TlsProbeResult(error_kind="timeout", error_detail=str(exc))
        except ConnectionResetError as exc:
            return TlsProbeResult(error_kind="reset", error_detail=str(exc))
        except ConnectionRefusedError as exc:
            return TlsProbeResult(error_kind="refused", error_detail=str(exc))
        except socket.gaierror as exc:
            return TlsProbeResult(error_kind="dns", error_detail=str(exc))
        except Exception as exc:
            return TlsProbeResult(error_kind="other", error_detail=str(exc))
        finally:
            if raw is not None:
                try:
                    raw.close()
                except Exception:
                    pass

    def dpi_http_probe(
        self,
        host: str,
        port: int = 443,
        *,
        path: str = "/",
        timeout: float = 4.0,
        target_bytes: int = 32_768,
        headers: Mapping[str, str] | None = None,
        ip_version: int | None = None,
    ) -> DpiProbeResult:
        ctx = ssl.create_default_context()
        req_headers = {
            "Host": host,
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if headers:
            req_headers.update(dict(headers))
        payload = (
            f"GET {path} HTTP/1.1\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in req_headers.items())
            + "\r\n"
        ).encode("utf-8")

        started = time.monotonic()
        raw: socket.socket | None = None
        bytes_read = 0
        status = 0
        redirect_url = ""
        try:
            raw = _connect_family_socket(host, port, timeout, ip_version)
            with ctx.wrap_socket(raw, server_hostname=host) as ssock:
                raw = None
                ssock.settimeout(timeout)
                ssock.sendall(payload)
                head_buf = bytearray()
                header_done = False
                while len(head_buf) < 16384:
                    chunk = ssock.recv(4096)
                    if not chunk:
                        break
                    head_buf.extend(chunk)
                    sep = head_buf.find(b"\r\n\r\n")
                    if sep != -1:
                        header_done = True
                        head_raw = bytes(head_buf[:sep]).decode("latin-1", errors="ignore")
                        body_initial = bytes(head_buf[sep + 4 :])
                        bytes_read = len(body_initial)
                        lines = head_raw.split("\r\n")
                        if lines:
                            parts = lines[0].split(" ", 2)
                            if len(parts) >= 2 and parts[1].isdigit():
                                status = int(parts[1])
                        for line in lines[1:]:
                            if ":" in line:
                                k, v = line.split(":", 1)
                                if k.strip().lower() == "location":
                                    redirect_url = v.strip()
                        break
                if not header_done and not head_buf:
                    return DpiProbeResult(
                        status=0,
                        bytes_read=0,
                        latency_ms=(time.monotonic() - started) * 1000.0,
                        error_kind="reset",
                        error_detail="empty response",
                    )
                while bytes_read < target_bytes:
                    chunk = ssock.recv(4096)
                    if not chunk:
                        break
                    bytes_read += len(chunk)
                return DpiProbeResult(
                    status=status,
                    bytes_read=bytes_read,
                    aborted_16k=False,
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    redirect_url=redirect_url,
                )
        except (socket.timeout, TimeoutError) as exc:
            is_16k = 10_240 <= bytes_read <= 26_624
            return DpiProbeResult(
                status=status,
                bytes_read=bytes_read,
                aborted_16k=is_16k,
                latency_ms=(time.monotonic() - started) * 1000.0,
                redirect_url=redirect_url,
                error_kind="timeout_16k" if is_16k else "timeout",
                error_detail=str(exc),
            )
        except ConnectionResetError as exc:
            is_16k = 10_240 <= bytes_read <= 26_624
            return DpiProbeResult(
                status=status,
                bytes_read=bytes_read,
                aborted_16k=is_16k,
                latency_ms=(time.monotonic() - started) * 1000.0,
                redirect_url=redirect_url,
                error_kind="reset_16k" if is_16k else "reset",
                error_detail=str(exc),
            )
        except ssl.SSLError as exc:
            return DpiProbeResult(
                latency_ms=(time.monotonic() - started) * 1000.0,
                error_kind="tls",
                error_detail=str(exc),
            )
        except ConnectionRefusedError as exc:
            return DpiProbeResult(
                latency_ms=(time.monotonic() - started) * 1000.0,
                error_kind="refused",
                error_detail=str(exc),
            )
        except socket.gaierror as exc:
            return DpiProbeResult(
                latency_ms=(time.monotonic() - started) * 1000.0,
                error_kind="dns",
                error_detail=str(exc),
            )
        except Exception as exc:
            return DpiProbeResult(
                status=status,
                bytes_read=bytes_read,
                latency_ms=(time.monotonic() - started) * 1000.0,
                error_kind="other",
                error_detail=str(exc),
            )
        finally:
            if raw is not None:
                try:
                    raw.close()
                except Exception:
                    pass

    def mtproto_tg_probe(
        self,
        host: str,
        port: int = 443,
        *,
        timeout: float = 3.0,
    ) -> tuple[bool, float, str]:
        init_packet = _build_mtproto_obfuscated_init()
        started = time.monotonic()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((host, port))
                rtt_ms = max(0.1, (time.monotonic() - started) * 1000.0)
                sock.sendall(init_packet)
                sock.settimeout(0.35)
                try:
                    data = sock.recv(16)
                    if data:
                        return True, rtt_ms, "handshake ok"
                    # Immediate clean FIN after sending obfuscated2 header can indicate DPI drop
                    return False, rtt_ms, "eof"
                except (socket.timeout, TimeoutError):
                    return True, rtt_ms, "session open"
        except ConnectionResetError:
            return False, 0.0, "tcp reset"
        except (socket.timeout, TimeoutError):
            return False, 0.0, "timeout"
        except Exception as exc:
            return False, 0.0, str(exc)

    def dns_udp_query(
        self,
        server_ip: str,
        domain: str,
        *,
        timeout: float = 2.0,
    ) -> tuple[tuple[str, ...], float, str]:
        txid = random.randint(1, 65535)
        packet = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + _encode_dns_name(domain) + struct.pack("!HH", 1, 1)
        started = time.monotonic()
        try:
            af = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
            with socket.socket(af, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(packet, (server_ip, 53))
                reply, _ = sock.recvfrom(2048)
            rtt_ms = max(0.1, (time.monotonic() - started) * 1000.0)
            return _parse_dns_a_records(reply), rtt_ms, ""
        except (socket.timeout, TimeoutError):
            return (), 0.0, "timeout"
        except Exception as exc:
            return (), 0.0, str(exc)

    def read_json_file(self, path: str) -> Any:
        """Read one JSON file, reporting a missing or malformed file as an error."""
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except FileNotFoundError:
            raise FileNotFoundError(path) from None
        except json.JSONDecodeError as exc:
            raise ValueError(f"Некорректный JSON в {path}: {exc}") from exc

    def read_text_file(self, path: str) -> str:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read()

    def path_exists(self, path: str) -> bool:
        return os.path.exists(path)

    def which(self, binary: str) -> str | None:
        return shutil.which(binary)

    def env_var(self, name: str, default: str = "") -> str:
        return os.environ.get(name, default)

    def monotonic(self) -> float:
        return time.monotonic()

    def wall_time(self) -> float:
        return time.time()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def url_hostname(self, url: str) -> str:
        return str(urlparse(url).hostname or "")

    def download_speed_mbps(
        self,
        url: str,
        *,
        timeout: float = 3.0,
        duration: float = 4.0,
        chunk_size: int = 65_536,
    ) -> float:
        try:
            start_time = time.monotonic()
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0"},
            )
            with urllib.request.urlopen(request, timeout=timeout) as response:
                bytes_downloaded = 0
                elapsed = 0.0
                while True:
                    chunk = response.read(chunk_size)
                    if not chunk:
                        break
                    bytes_downloaded += len(chunk)
                    elapsed = time.monotonic() - start_time
                    if elapsed >= duration:
                        break
                if bytes_downloaded and elapsed == 0.0:
                    elapsed = time.monotonic() - start_time
                if elapsed <= 0:
                    return 0.0
                return (bytes_downloaded * 8) / elapsed / 1_000_000
        except Exception:
            return 0.0

    def download_speed_multi_mbps(
        self,
        url: str,
        *,
        streams: int = 4,
        timeout: float = 4.0,
        duration: float = 4.0,
        min_bytes: int = 131_072,
    ) -> float:
        streams = max(1, min(int(streams), 8))
        started = time.monotonic()
        deadline = started + duration
        lock = threading.Lock()
        total_bytes = 0

        def worker() -> None:
            nonlocal total_bytes
            try:
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "curl/8.5.0", "Accept": "*/*"},
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    ctype = str(resp.headers.get("Content-Type", "") or "").lower()
                    if "text/html" in ctype:
                        return
                    local_bytes = 0
                    while time.monotonic() < deadline:
                        chunk = resp.read(65_536)
                        if not chunk:
                            break
                        local_bytes += len(chunk)
                    with lock:
                        total_bytes += local_bytes
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=streams) as pool:
            futures = [pool.submit(worker) for _ in range(streams)]
            for future in futures:
                future.result()

        elapsed = time.monotonic() - started
        if total_bytes < min_bytes or elapsed <= 0.05:
            return 0.0
        return (total_bytes * 8) / elapsed / 1_000_000

    def vps_system_info(self) -> VpsSystemSnapshot:
        cpu_model = "Unknown"
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    if ":" in line and line.split(":", 1)[0].strip() in ("model name", "Hardware", "Processor"):
                        val = line.split(":", 1)[1].strip()
                        if val:
                            cpu_model = val
                            break
        except Exception:
            pass

        cores = os.cpu_count() or 1
        ram_bytes = 0
        swap_bytes = 0
        try:
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    if line.startswith("MemTotal:"):
                        ram_bytes = int(line.split()[1]) * 1024
                    elif line.startswith("SwapTotal:"):
                        swap_bytes = int(line.split()[1]) * 1024
        except Exception:
            pass

        virt = "physical"
        try:
            if os.path.exists("/.dockerenv"):
                virt = "docker"
            elif os.path.exists("/run/.containerenv"):
                virt = "podman"
            else:
                dmi_parts: list[str] = []
                for dmi_path in ("/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor"):
                    if os.path.exists(dmi_path):
                        with open(dmi_path, "r", encoding="utf-8", errors="ignore") as h:
                            dmi_parts.append(h.read().strip().lower())
                dmi_text = " ".join(dmi_parts)
                for marker, label in (
                    ("kvm", "kvm"),
                    ("qemu", "kvm"),
                    ("vmware", "vmware"),
                    ("virtualbox", "oracle"),
                    ("microsoft", "hyper-v"),
                    ("xen", "xen"),
                    ("bochs", "bochs"),
                ):
                    if marker in dmi_text:
                        virt = label
                        break
                else:
                    if os.path.exists("/proc/cpuinfo"):
                        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as h:
                            if "hypervisor" in h.read().lower():
                                virt = "vm"
        except Exception:
            virt = "unknown"

        tcp_cc = ""
        qdisc = ""
        try:
            with open("/proc/sys/net/ipv4/tcp_congestion_control", "r", encoding="utf-8") as handle:
                tcp_cc = handle.read().strip()
        except Exception:
            pass
        try:
            with open("/proc/sys/net/core/default_qdisc", "r", encoding="utf-8") as handle:
                qdisc = handle.read().strip()
        except Exception:
            pass

        steal_pct: float | None = None
        s1 = _read_proc_stat_cpu()
        if s1 is not None:
            time.sleep(0.35)
            s2 = _read_proc_stat_cpu()
            if s2 is not None and s2[0] > s1[0]:
                steal_pct = max(0.0, ((s2[1] - s1[1]) / (s2[0] - s1[0])) * 100.0)

        return VpsSystemSnapshot(
            cpu_model=cpu_model,
            cpu_cores=cores,
            ram_total_bytes=ram_bytes,
            swap_total_bytes=swap_bytes,
            virt_type=virt,
            tcp_cc=tcp_cc,
            qdisc=qdisc,
            steal_pct=steal_pct,
        )

    def cpu_sha256_mbps(
        self,
        *,
        threads: int = 1,
        duration: float = 1.2,
    ) -> float:
        threads = max(1, min(int(threads), 64))
        block = b"hydra-cpu-bench" * (65_536)  # ~983 KB contiguous block
        block_size_mb = len(block) / (1024 * 1024)
        deadline = time.monotonic() + duration
        started = time.monotonic()
        lock = threading.Lock()
        total_mb = 0.0

        def worker() -> None:
            nonlocal total_mb
            local_mb = 0.0
            while time.monotonic() < deadline:
                hashlib.sha256(block).digest()
                local_mb += block_size_mb
            with lock:
                total_mb += local_mb

        if threads == 1:
            worker()
        else:
            with ThreadPoolExecutor(max_workers=threads) as pool:
                futs = [pool.submit(worker) for _ in range(threads)]
                for f in futs:
                    f.result()

        elapsed = time.monotonic() - started
        if elapsed <= 0.05:
            return 0.0
        return total_mb / elapsed

    def disk_bench(
        self,
        work_dir: str = "/tmp",
        size_mb: int = 64,
    ) -> DiskBenchResult:
        tmp_path = ""
        iops_path = ""
        try:
            fd, tmp_path = tempfile.mkstemp(prefix="hydra_disk_", dir=work_dir)
            chunk = os.urandom(1024 * 1024)
            started = time.monotonic()
            try:
                for _ in range(max(1, size_mb)):
                    os.write(fd, chunk)
                os.fsync(fd)
            finally:
                os.close(fd)
            elapsed = time.monotonic() - started
            seq_mbps = (size_mb / elapsed) if elapsed > 0.01 else 0.0

            # Quick 4K random read/write sample on an 8 MiB file (~0.4s budget)
            fd2, iops_path = tempfile.mkstemp(prefix="hydra_iops_", dir=work_dir)
            iops = 0
            try:
                file_mb = 8
                block4k = b"\x55" * 4096
                for _ in range(file_mb):
                    os.write(fd2, chunk)
                os.fsync(fd2)
                max_page = (file_mb * 1024 * 1024 // 4096) - 1
                ops = 0
                iops_deadline = time.monotonic() + 0.45
                iops_start = time.monotonic()
                while time.monotonic() < iops_deadline:
                    off = random.randint(0, max_page) * 4096
                    os.pread(fd2, 4096, off)
                    os.pwrite(fd2, block4k, off)
                    ops += 2
                os.fsync(fd2)
                iops_elapsed = time.monotonic() - iops_start
                iops = int(ops / iops_elapsed) if iops_elapsed > 0.01 else 0
            finally:
                os.close(fd2)

            return DiskBenchResult(seq_write_mbps=seq_mbps, rand_4k_iops=iops)
        except Exception as exc:
            return DiskBenchResult(error=str(exc))
        finally:
            for path in (tmp_path, iops_path):
                if path and os.path.exists(path):
                    try:
                        os.unlink(path)
                    except Exception:
                        pass


HOST_DIAGNOSTICS = HostDiagnosticOperations()
