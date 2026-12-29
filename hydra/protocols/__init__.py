"""Unified ProtocolDriver registry and schema metadata."""

from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod
from typing import Any

from hydra.models import Cardinality, EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, TransportKind, User

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def validate_port(port: int, *, allow_zero: bool = False) -> None:
    if allow_zero and port == 0:
        return
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError(f"invalid port: {port}")


def validate_port_range(raw: str) -> tuple[int, int]:
    text = str(raw or "").strip()
    if not text:
        raise ValueError("port_range is required")
    if "-" in text:
        parts = text.split("-", 1)
        if not parts[0].strip().isdigit() or not parts[1].strip().isdigit():
            raise ValueError(f"invalid port range: {raw}")
        start, end = int(parts[0].strip()), int(parts[1].strip())
    elif text.isdigit():
        start = end = int(text)
    else:
        raise ValueError(f"invalid port range: {raw}")
    validate_port(start)
    validate_port(end)
    if start > end:
        raise ValueError(f"port range start exceeds end: {raw}")
    return start, end


def validate_domain(domain: str, *, required: bool = True) -> None:
    text = str(domain or "").strip()
    if not text:
        if required:
            raise ValueError("domain is required")
        return
    try:
        ipaddress.ip_address(text)
        return
    except ValueError:
        pass
    if not _DOMAIN_RE.fullmatch(text):
        raise ValueError(f"invalid domain: {domain}")


def parse_range_str(raw: Any, label: str, *, min_val: int = 0, max_val: int = 65535) -> tuple[int, int] | None:
    if raw is None or raw == "":
        return None
    text = str(raw).strip()
    if ":" in text:
        lo_s, hi_s = text.split(":", 1)
        lo, hi = int(lo_s.strip()), int(hi_s.strip())
    elif "-" in text:
        lo_s, hi_s = text.split("-", 1)
        lo, hi = int(lo_s.strip()), int(hi_s.strip())
    else:
        lo = hi = int(text)
    if lo < min_val or hi > max_val or lo > hi:
        raise ValueError(f"{label} must be within {min_val}..{max_val} with min <= max")
    return lo, hi


def format_range_str(pair: tuple[int, int] | None) -> str:
    if pair is None:
        return ""
    return f"{pair[0]}-{pair[1]}"


class ProtocolDriver(ABC):
    id: str
    label: str
    cardinality: Cardinality
    transport: TransportKind
    default_port: int
    needs_domain: bool
    supports_hot_sync: bool = True
    uses_caddy: bool = False

    @abstractmethod
    def fields(self) -> list[FieldSpec]:
        raise NotImplementedError

    def default_settings(self) -> dict[str, Any]:
        return {f.key: f.default for f in self.fields() if f.default is not None}

    @abstractmethod
    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        raise NotImplementedError

    def ensure_user_creds(
        self,
        ib: Inbound,
        user: User,
        existing: dict[str, Any],
        all_existing: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return dict(existing)

    @abstractmethod
    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        raise NotImplementedError

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]] | None:
        return None

    @abstractmethod
    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        raise NotImplementedError

    def schema_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "cardinality": self.cardinality,
            "transport": self.transport,
            "default_port": self.default_port,
            "needs_domain": self.needs_domain,
            "supports_hot_sync": self.supports_hot_sync,
            "uses_caddy": self.uses_caddy,
            "fields": [f.to_dict() for f in self.fields()],
        }


_DRIVERS: dict[str, ProtocolDriver] = {}


def register(driver: ProtocolDriver) -> ProtocolDriver:
    _DRIVERS[driver.id] = driver
    return driver


def get_driver(protocol_id: str) -> ProtocolDriver:
    driver = _DRIVERS.get(protocol_id)
    if driver is None:
        raise KeyError(f"unknown protocol driver: {protocol_id}")
    return driver


def list_drivers() -> list[ProtocolDriver]:
    return list(_DRIVERS.values())


def schemas_json() -> list[dict[str, Any]]:
    return [d.schema_dict() for d in _DRIVERS.values()]


def _load_builtin_drivers() -> None:
    if _DRIVERS:
        return
    from hydra.protocols import (  # noqa: F401
        amneziawg,
        anytls,
        calls,
        csqtt,
        hysteria2,
        mieru,
        mtproxy,
        naive,
        shadowtls,
        snell,
        trusttunnel,
        vless,
    )


_load_builtin_drivers()

__all__ = [
    "ProtocolDriver",
    "format_range_str",
    "get_driver",
    "list_drivers",
    "parse_range_str",
    "register",
    "schemas_json",
    "validate_domain",
    "validate_port",
    "validate_port_range",
]
