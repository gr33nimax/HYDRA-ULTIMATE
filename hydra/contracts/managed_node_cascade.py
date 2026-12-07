"""Dependency-neutral cascade overlay contracts for managed nodes."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from hydra.contracts.managed_node_common import (
    _ID,
    _identifier,
    _mapping,
    _text,
    canonical_digest,
)

CASCADE_PROTOCOLS = frozenset({"vless", "anytls"})


@dataclass(frozen=True)
class CascadeTransitRule:
    cascade_id: str
    protocol: str
    transit_email: str
    transit_uuid: str

    def validate(self) -> None:
        _identifier(self.cascade_id, "transit.cascade_id")
        if self.protocol not in CASCADE_PROTOCOLS:
            raise ValueError("cascade transit protocol is unsupported")
        _text(self.transit_email, "transit.transit_email", maximum=254)
        _identifier(self.transit_uuid, "transit.transit_uuid")

    def to_document(self) -> dict[str, Any]:
        self.validate()
        return {
            "cascade_id": self.cascade_id,
            "protocol": self.protocol,
            "transit_email": self.transit_email,
            "transit_uuid": self.transit_uuid,
        }

    @classmethod
    def from_document(cls, raw: object) -> "CascadeTransitRule":
        keys = {"cascade_id", "protocol", "transit_email", "transit_uuid"}
        if not isinstance(raw, dict) or set(raw) != keys:
            raise ValueError("cascade transit rule has an invalid shape")
        item = cls(raw["cascade_id"], raw["protocol"], raw["transit_email"], raw["transit_uuid"])
        item.validate()
        return item


@dataclass(frozen=True)
class CascadeEntryRoute:
    cascade_id: str
    cascade_name: str
    protocol: str
    outbound: dict[str, Any]
    entry_seed: str
    probe_email: str
    probe_uuid: str

    def validate(self) -> None:
        _identifier(self.cascade_id, "entry.cascade_id")
        _text(self.cascade_name, "entry.cascade_name", maximum=128)
        if self.protocol not in CASCADE_PROTOCOLS:
            raise ValueError("cascade entry protocol is unsupported")
        outbound = _mapping(self.outbound, "entry.outbound")
        if outbound.get("type") != self.protocol:
            raise ValueError("cascade exit outbound type must match cascade protocol")
        if not isinstance(outbound.get("server"), str) or not outbound.get("server"):
            raise ValueError("cascade exit outbound must specify a server")
        port = outbound.get("server_port")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("cascade exit outbound must specify a valid server_port")
        seed = _text(self.entry_seed, "entry.entry_seed", maximum=128)
        if len(seed) < 16 or not _ID.fullmatch(seed):
            raise ValueError("cascade entry seed is invalid")
        _text(self.probe_email, "entry.probe_email", maximum=254)
        _identifier(self.probe_uuid, "entry.probe_uuid")

    def to_document(self) -> dict[str, Any]:
        self.validate()
        return {
            "cascade_id": self.cascade_id,
            "cascade_name": self.cascade_name,
            "protocol": self.protocol,
            "outbound": copy.deepcopy(self.outbound),
            "entry_seed": self.entry_seed,
            "probe_email": self.probe_email,
            "probe_uuid": self.probe_uuid,
        }

    @classmethod
    def from_document(cls, raw: object) -> "CascadeEntryRoute":
        keys = {"cascade_id", "cascade_name", "protocol", "outbound", "entry_seed", "probe_email", "probe_uuid"}
        if not isinstance(raw, dict) or set(raw) != keys:
            raise ValueError("cascade entry route has an invalid shape")
        item = cls(
            raw["cascade_id"],
            raw["cascade_name"],
            raw["protocol"],
            _mapping(raw["outbound"], "entry.outbound"),
            raw["entry_seed"],
            raw["probe_email"],
            raw["probe_uuid"],
        )
        item.validate()
        return item


@dataclass(frozen=True)
class CascadeOverlay:
    participant_id: str
    transit_rules: list[CascadeTransitRule] = field(default_factory=list)
    entry_routes: list[CascadeEntryRoute] = field(default_factory=list)

    @classmethod
    def empty(cls, participant_id: str) -> "CascadeOverlay":
        item = cls(participant_id=participant_id)
        item.validate()
        return item

    def validate(self) -> None:
        _identifier(self.participant_id, "overlay.participant_id")
        if not isinstance(self.transit_rules, list) or any(
            not isinstance(item, CascadeTransitRule) for item in self.transit_rules
        ):
            raise ValueError("overlay.transit_rules has an invalid shape")
        if not isinstance(self.entry_routes, list) or any(
            not isinstance(item, CascadeEntryRoute) for item in self.entry_routes
        ):
            raise ValueError("overlay.entry_routes has an invalid shape")
        seen_transit: set[tuple[str, str]] = set()
        for rule in self.transit_rules:
            rule.validate()
            key = (rule.cascade_id, rule.protocol)
            if key in seen_transit:
                raise ValueError("overlay repeats cascade transit rule")
            seen_transit.add(key)
        seen_entry: set[tuple[str, str]] = set()
        for route in self.entry_routes:
            route.validate()
            key = (route.cascade_id, route.protocol)
            if key in seen_entry:
                raise ValueError("overlay repeats cascade entry route")
            seen_entry.add(key)

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_document())

    def to_document(self) -> dict[str, Any]:
        self.validate()
        return {
            "participant_id": self.participant_id,
            "transit_rules": [
                item.to_document()
                for item in sorted(self.transit_rules, key=lambda r: (r.cascade_id, r.protocol))
            ],
            "entry_routes": [
                item.to_document()
                for item in sorted(self.entry_routes, key=lambda r: (r.cascade_id, r.protocol))
            ],
        }

    @classmethod
    def from_document(cls, raw: object) -> "CascadeOverlay":
        keys = {"participant_id", "transit_rules", "entry_routes"}
        if not isinstance(raw, dict) or set(raw) != keys:
            raise ValueError("cascade overlay has an invalid shape")
        if not isinstance(raw["transit_rules"], list) or not isinstance(raw["entry_routes"], list):
            raise ValueError("cascade overlay collections must be lists")
        item = cls(
            raw["participant_id"],
            [CascadeTransitRule.from_document(value) for value in raw["transit_rules"]],
            [CascadeEntryRoute.from_document(value) for value in raw["entry_routes"]],
        )
        item.validate()
        return item


__all__ = [
    "CASCADE_PROTOCOLS",
    "CascadeEntryRoute",
    "CascadeOverlay",
    "CascadeTransitRule",
]
