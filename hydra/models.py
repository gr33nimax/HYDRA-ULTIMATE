"""Plain dataclass domain models for HYDRA control plane."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

FieldKind = Literal["text", "number", "select", "bool", "secret", "domain", "file"]
Cardinality = Literal["multi", "singleton"]
TransportKind = Literal["tcp", "udp", "mixed"]


@dataclass(frozen=True)
class FieldSpec:
    key: str
    label: str
    kind: FieldKind
    default: Any = None
    required: bool = False
    options: tuple[dict[str, str], ...] = ()
    generator: str | None = None
    advanced: bool = False
    help: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "kind": self.kind,
            "default": self.default,
            "required": self.required,
            "options": list(self.options),
            "generator": self.generator,
            "advanced": self.advanced,
            "help": self.help,
        }


@dataclass(frozen=True)
class ServerRender:
    inbounds: tuple[dict[str, Any], ...] = ()
    endpoints: tuple[dict[str, Any], ...] = ()
    caddy_route: dict[str, Any] | None = None
    tcp_ports: tuple[int | tuple[int, int], ...] = ()
    udp_ports: tuple[int | tuple[int, int], ...] = ()


@dataclass(frozen=True)
class EndpointSpec:
    kind: str
    tag: str
    name: str
    server: str
    port: int
    node_id: str
    params: dict[str, Any] = field(default_factory=dict)
    singbox_outbound: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Node:
    id: str
    name: str
    role: str = "edge"
    host: str = ""
    status: str = "pending"
    in_subscription: bool = True
    agent_cert_fp: str = ""
    cpu_pct: float = 0.0
    ram_pct: float = 0.0
    disk_pct: float = 0.0
    uptime_sec: int = 0
    ping_ms: int | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    last_seen_at: int | None = None


@dataclass
class Inbound:
    id: str
    node_id: str
    tag: str
    name: str
    protocol: str
    enabled: bool = True
    listen_port: int = 0
    internal_port: int | None = None
    domain: str = ""
    settings: dict[str, Any] = field(default_factory=dict)
    sort_order: int = 0
    created_at: int = 0


@dataclass
class User:
    id: str
    name: str
    uuid: str
    status: str = "active"
    quota_bytes: int = 0
    used_bytes: int = 0
    expires_at: int | None = None
    hwid_limit: int = 0
    jwe_key: str = ""
    created_at: int = 0

    def is_usable(self, now: int) -> bool:
        if self.status != "active":
            return False
        if self.expires_at is not None and self.expires_at <= now:
            return False
        if self.quota_bytes > 0 and self.used_bytes >= self.quota_bytes:
            return False
        return True


@dataclass
class UserInbound:
    user_id: str
    inbound_id: str
    allowed: bool = True
    creds: dict[str, Any] = field(default_factory=dict)


@dataclass
class UserDevice:
    user_id: str
    hwid_hash: str
    model: str = ""
    os: str = ""
    app: str = ""
    ip: str = ""
    first_seen_at: int = 0
    last_seen_at: int = 0


@dataclass
class RoutingOutbound:
    id: str
    name: str
    type: str
    enabled: bool = True
    settings: dict[str, Any] = field(default_factory=dict)


@dataclass
class RoutingRule:
    id: str
    priority: int
    label: str
    match_type: str
    match_value: str
    outbound_id: str
    enabled: bool = True


@dataclass
class SecurityBan:
    ip_cidr: str
    source: str
    reason: str = ""
    created_at: int = 0
    expires_at: int | None = None


@dataclass
class Job:
    id: str
    kind: str
    status: str
    summary: str = ""
    log_text: str = ""
    created_at: int = 0
    finished_at: int | None = None


@dataclass
class RenderContext:
    node: Node
    cert_dir: str = "/var/lib/hydra/certs"
    decoy_dir: str = "/var/lib/hydra/decoys"
    trusted_proxies: tuple[str, ...] = ("127.0.0.1/32", "::1/128")
    webcam_internal_base: str = "http://127.0.0.1:8448/internal/decoy/webcam"
    dns_config: dict[str, Any] = field(default_factory=dict)
    # Mapping: (user_id, inbound_id) -> creds dict
    user_creds: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    # Mapping: inbound_tag -> tuple of healthy VK call join links
    calls_join_links: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def creds_for(self, user_id: str, inbound_id: str) -> dict[str, Any]:
        return self.user_creds.get((user_id, inbound_id), {})
