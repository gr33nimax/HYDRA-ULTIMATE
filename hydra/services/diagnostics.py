"""Ports for network and host probes used by diagnostic presentation adapters.

The TUI deliberately works with plain values returned by this contract.  URL
openers, sockets, clocks, filesystem reads, and subprocess sentinels belong to
the host adapter in :mod:`hydra.services.diagnostic_infrastructure`.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Iterator, Mapping, Protocol


@dataclass(frozen=True)
class HttpProbeResult:
    """Normalized result of one HTTP request."""

    status: int = 0
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)
    error_kind: str = ""
    error_detail: str = ""
    latency_ms: float = 0.0

    def text(self) -> str:
        return self.body.decode("utf-8", errors="ignore")


@dataclass(frozen=True)
class TlsProbeResult:
    """Normalized result of one TLS handshake probe."""

    ok: bool = False
    tls_version: str = ""
    alpn: str = ""
    latency_ms: float = 0.0
    cert_valid: bool = False
    cert_sans: tuple[str, ...] = ()
    error_kind: str = ""
    error_detail: str = ""


@dataclass(frozen=True)
class DpiProbeResult:
    """Normalized result of an HTTP/TLS probe with 16-20KB drop detection."""

    status: int = 0
    bytes_read: int = 0
    aborted_16k: bool = False
    latency_ms: float = 0.0
    redirect_url: str = ""
    error_kind: str = ""
    error_detail: str = ""


@dataclass(frozen=True)
class VpsSystemSnapshot:
    """Hardware, virtualization, CPU steal, and TCP stack snapshot."""

    cpu_model: str = "Unknown"
    cpu_cores: int = 1
    ram_total_bytes: int = 0
    swap_total_bytes: int = 0
    virt_type: str = "unknown"
    tcp_cc: str = ""
    qdisc: str = ""
    steal_pct: float | None = None


@dataclass(frozen=True)
class DiskBenchResult:
    """Sequential write and 4K random IOPS sample result."""

    seq_write_mbps: float = 0.0
    rand_4k_iops: int = 0
    error: str = ""


class DiagnosticOperations(Protocol):
    """Read-only host capabilities needed by the diagnostics UI."""

    @property
    def pipe(self) -> object: ...

    @property
    def devnull(self) -> object: ...

    @property
    def stdout(self) -> object: ...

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
    ) -> HttpProbeResult: ...

    def resolve_addresses(
        self,
        host: str,
        *,
        ip_version: int | None = None,
    ) -> tuple[str, ...]: ...

    def ipv6_available(self) -> bool: ...

    def port_listening(self, port: int) -> bool: ...

    def port_occupied(self, port: int) -> bool: ...

    def tcp_connect(
        self,
        host: str,
        port: int,
        timeout: float,
        *,
        ip_version: int | None = None,
    ) -> bool: ...

    def tcp_rtt_ms(
        self,
        host: str,
        port: int = 443,
        timeout: float = 1.5,
        *,
        ip_version: int | None = None,
    ) -> float | None: ...

    def tls_probe(
        self,
        host: str,
        port: int = 443,
        sni: str | None = None,
        *,
        alpn: tuple[str, ...] = ("h2", "http/1.1"),
        timeout: float = 3.0,
        ip_version: int | None = None,
    ) -> TlsProbeResult: ...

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
    ) -> DpiProbeResult: ...

    def mtproto_tg_probe(
        self,
        host: str,
        port: int = 443,
        *,
        timeout: float = 3.0,
    ) -> tuple[bool, float, str]: ...

    def dns_udp_query(
        self,
        server_ip: str,
        domain: str,
        *,
        timeout: float = 2.0,
    ) -> tuple[tuple[str, ...], float, str]: ...

    def read_json_file(self, path: str) -> Any: ...

    def read_text_file(self, path: str) -> str: ...

    def path_exists(self, path: str) -> bool: ...

    def which(self, binary: str) -> str | None: ...

    def env_var(self, name: str, default: str = "") -> str: ...

    def monotonic(self) -> float: ...

    def wall_time(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...

    def url_hostname(self, url: str) -> str: ...

    def download_speed_mbps(
        self,
        url: str,
        *,
        timeout: float = 3.0,
        duration: float = 4.0,
        chunk_size: int = 65_536,
    ) -> float: ...

    def download_speed_multi_mbps(
        self,
        url: str,
        *,
        streams: int = 4,
        timeout: float = 4.0,
        duration: float = 4.0,
        min_bytes: int = 131_072,
    ) -> float: ...

    def vps_system_info(self) -> VpsSystemSnapshot: ...

    def cpu_sha256_mbps(
        self,
        *,
        threads: int = 1,
        duration: float = 1.2,
    ) -> float: ...

    def disk_bench(
        self,
        work_dir: str = "/tmp",
        size_mb: int = 64,
    ) -> DiskBenchResult: ...


class UnavailableDiagnosticOperations:
    """Default for application instances assembled without diagnostic I/O."""

    def __getattr__(self, name: str):
        raise RuntimeError(f"diagnostic operation is not configured: {name}")


_ACTIVE_OPERATIONS: ContextVar[DiagnosticOperations | None] = ContextVar(
    "hydra_diagnostic_operations",
    default=None,
)


def active_diagnostic_operations() -> DiagnosticOperations | None:
    """Return the operations explicitly scoped by the composition adapter."""

    return _ACTIVE_OPERATIONS.get()


@contextmanager
def diagnostic_scope(
    operations: DiagnosticOperations,
) -> Iterator[DiagnosticOperations]:
    """Temporarily bind diagnostic operations for nested legacy collectors."""

    token = _ACTIVE_OPERATIONS.set(operations)
    try:
        yield operations
    finally:
        _ACTIVE_OPERATIONS.reset(token)
