"""Pure AntiScan model, log parsers, decoy normalization, and decision core.

This module knows nothing about files, subprocesses, systemd, ipset, Telegram,
or the plugin registry. Callers provide the current time and persist the mutated
dictionaries through an explicit state store.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from hydra.contracts.coercion import as_float as _as_float, as_int as _as_int
from hydra.core.yandex_cdn import contains_peer

NAIVE_ACCESS_LOG = Path("/var/log/caddy-naive/access.log")

# Progressive ban ladder. Enforcement no longer consults a score: one proven
# protocol reject or decoy scan starts the ladder at its first step.
BAN_DURATIONS = (600, 3600, 86400, 604800)
LEGACY_BAN_DURATION = 86400
BAN_NOTIFICATION_COOLDOWN = 5.0

# Retention for legacy runtime state written by earlier AntiDPI versions. The
# current runtime never reads those entries for a decision; the retention
# window only lets old data age out instead of being migrated destructively.
SCORE_RETENTION = 86400.0
MAX_SCORE_ENTRIES = 20000
MAX_HISTORY_ENTRIES = 1000
DEFAULT_TRUSTED_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )
)


def _is_permanent(metadata: object) -> bool:
    """Return True only for the JSON boolean ``true`` of an admin-owned ban."""
    if not isinstance(metadata, dict):
        return False
    return isinstance(metadata.get("permanent"), bool) and metadata["permanent"]


_WHITELIST_CACHE: tuple[
    tuple[str, ...],
    list[ipaddress.IPv4Network | ipaddress.IPv6Network],
] = ((), [])


def get_whitelisted_networks(
    raw_list: list[str],
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse configured networks once while preserving object identity."""
    global _WHITELIST_CACHE
    current_raw = tuple(raw_list)
    if _WHITELIST_CACHE[0] == current_raw:
        return _WHITELIST_CACHE[1]
    parsed = []
    for raw in raw_list:
        try:
            parsed.append(ipaddress.ip_network(str(raw), strict=False))
        except ValueError:
            continue
    _WHITELIST_CACHE = (current_raw, parsed)
    return parsed


def is_whitelisted(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    configured: object,
    host_addresses: Iterable[str] = (),
) -> bool:
    """Return whether an address is local, trusted, or explicitly configured."""
    if address.is_loopback or address.is_link_local:
        return True
    if address.compressed in set(host_addresses):
        return True
    raw_networks = configured if isinstance(configured, list) else []
    networks = (*DEFAULT_TRUSTED_NETWORKS, *get_whitelisted_networks(raw_networks))
    return any(address in network for network in networks)


def get_ban_duration(offense_count: int) -> int:
    """Return ban duration in seconds based on progressive offense count."""
    index = min(max(0, offense_count - 1), len(BAN_DURATIONS) - 1)
    return BAN_DURATIONS[index]


def track_notification(data: dict, delivered: bool, *, now: float) -> None:
    """Persist delivery telemetry without storing notification credentials."""
    stats = data.setdefault("notification_stats", {})
    if not isinstance(stats, dict):
        stats = {}
        data["notification_stats"] = stats
    stats["attempted"] = _as_int(stats.get("attempted", 0)) + 1
    stats["last_attempt_at"] = now
    key = "delivered" if delivered else "failed"
    stats[key] = _as_int(stats.get(key, 0)) + 1
    stats[f"last_{key}_at"] = now


def ban_duration(metadata: object) -> int:
    """Return persisted duration, preserving the old 24-hour ban format."""
    if not isinstance(metadata, dict):
        return 0
    try:
        return max(0, int(metadata.get("duration", LEGACY_BAN_DURATION)))
    except (TypeError, ValueError):
        return 0


def active_bans(data: dict, *, now: float | None = None) -> dict:
    """Return only bans whose persisted timeout has not expired."""
    banned = data.get("banned", {}) if isinstance(data, dict) else {}
    if not isinstance(banned, dict):
        return {}
    timestamp = time.time() if now is None else now
    result = {}
    for address, metadata in banned.items():
        if not isinstance(metadata, dict):
            continue
        if _is_permanent(metadata):
            result[address] = metadata
            continue
        try:
            expires_at = float(metadata.get("at", 0)) + ban_duration(metadata)
        except (TypeError, ValueError):
            continue
        if timestamp < expires_at:
            result[address] = metadata
    return result


def expire_bans(data: dict, *, now: float | None = None) -> bool:
    """Remove elapsed bans and reconcile their latest history records."""
    banned = data.get("banned", {}) if isinstance(data, dict) else {}
    if not isinstance(banned, dict):
        data["banned"] = {}
        return True
    timestamp = time.time() if now is None else now
    changed = False
    for address, metadata in list(banned.items()):
        if not isinstance(metadata, dict):
            banned.pop(address, None)
            changed = True
            continue
        if _is_permanent(metadata):
            continue
        try:
            elapsed = timestamp >= float(metadata.get("at", 0)) + ban_duration(metadata)
        except (TypeError, ValueError):
            elapsed = True
        if elapsed:
            banned.pop(address, None)
            changed = True
    active = set(active_bans(data, now=timestamp))
    history = data.get("history", [])
    if isinstance(history, list):
        for item in reversed(history):
            if not isinstance(item, dict):
                continue
            if item.get("status") == "active" and item.get("ip") not in active:
                item["status"] = "expired"
                item["expired_at"] = timestamp
                changed = True
    return changed


def prune_ban_counts(data: dict, *, now: float | None = None) -> None:
    """Bound escalation memory to addresses with a live ban or ban history."""
    counts = data.get("ban_counts", {}) if isinstance(data, dict) else {}
    if not isinstance(counts, dict):
        data["ban_counts"] = {}
        return
    if not counts:
        return
    timestamp = time.time() if now is None else now
    known = set(active_bans(data, now=timestamp))
    history = data.get("history", [])
    if isinstance(history, list):
        known.update(str(item.get("ip")) for item in history if isinstance(item, dict) and item.get("ip"))
    data["ban_counts"] = {address: value for address, value in counts.items() if address in known}


def record_ban_failure(data: dict, address: str, *, now: float) -> None:
    """Persist firewall enforcement failures observed by the detector service."""
    stats = data.setdefault("ban_failures", {})
    if not isinstance(stats, dict):
        stats = {}
        data["ban_failures"] = stats
    stats["count"] = _as_int(stats.get("count", 0)) + 1
    stats["last_at"] = now
    stats["last_ip"] = str(address)[:64]


def prune_runtime_state(
    data: dict,
    *,
    now: float | None = None,
    max_entries: int = MAX_SCORE_ENTRIES,
) -> None:
    """Bound per-address evidence while retaining active bans and recent scores."""
    prune_ban_counts(data, now=now)
    scores = data.get("scores", {})
    if not isinstance(scores, dict):
        data["scores"] = {}
        return
    timestamp = time.time() if now is None else now
    active = set(active_bans(data, now=timestamp))
    retained = {}
    for address, metadata in scores.items():
        if not isinstance(metadata, dict):
            continue
        try:
            updated = float(metadata.get("updated", 0))
        except (TypeError, ValueError):
            continue
        if address in active or timestamp - updated <= SCORE_RETENTION:
            retained[address] = metadata
    if len(retained) > max_entries:
        protected = {address: retained[address] for address in active if address in retained}
        candidates = sorted(
            ((address, metadata) for address, metadata in retained.items() if address not in protected),
            key=lambda item: _as_float(item[1].get("updated", 0)),
            reverse=True,
        )
        available = max(0, max_entries - len(protected))
        retained = {**protected, **dict(candidates[:available])}
    data["scores"] = retained


def record_unban(data: dict, address: str, *, now: float) -> None:
    """Remove active evidence and close the newest matching history record."""
    banned = data.get("banned", {})
    if isinstance(banned, dict):
        banned.pop(address, None)
    scores = data.get("scores", {})
    if isinstance(scores, dict):
        scores.pop(address, None)
    history = data.get("history", [])
    if not isinstance(history, list):
        return
    for item in reversed(history):
        if isinstance(item, dict) and item.get("ip") == address and item.get("status") == "active":
            item["status"] = "unbanned"
            item["unbanned_at"] = now
            break


def record_manual_ban(
    data: dict,
    address: str,
    *,
    source: str,
    timestamp: float,
    current: dict | None,
) -> dict:
    """Promote or create a permanent administrator-owned ban."""
    ban_counts = data.setdefault("ban_counts", {})
    if not isinstance(ban_counts, dict):
        ban_counts = {}
        data["ban_counts"] = ban_counts
    offense_count = (
        max(1, _as_int(current.get("offense_count", 1), default=1))
        if isinstance(current, dict)
        else _as_int(ban_counts.get(address, 0)) + 1
    )
    scores = data.get("scores", {})
    if not isinstance(scores, dict):
        scores = {}
    entry = scores.get(address, {})
    if not isinstance(entry, dict):
        entry = {}
    raw_signals = entry.get("signals", [])
    if not isinstance(raw_signals, list):
        raw_signals = [str(raw_signals)] if raw_signals else []
    signals = list(dict.fromkeys([*raw_signals, "manual_ban"]))[-16:]
    metadata = {
        "at": timestamp,
        "score": _as_float(
            entry.get("verified_score", entry.get("score", 0)),
        ),
        "signals": signals,
        "source": str(source)[:80],
        "protocol": "manual",
        "kind": "manual_ban",
        "duration": 0,
        "permanent": True,
        "offense_count": offense_count,
    }
    banned = data.setdefault("banned", {})
    if not isinstance(banned, dict):
        banned = {}
        data["banned"] = banned
    banned[address] = metadata
    ban_counts[address] = offense_count
    history = data.setdefault("history", [])
    if not isinstance(history, list):
        history = []
    promoted = False
    if isinstance(current, dict):
        for item in reversed(history):
            if isinstance(item, dict) and item.get("ip") == address and item.get("status") == "active":
                item.clear()
                item.update({"ip": address, **metadata, "status": "active"})
                promoted = True
                break
    if not promoted:
        history.append({"ip": address, **metadata, "status": "active"})
    data["history"] = history[-MAX_HISTORY_ENTRIES:]
    return metadata


# --- strict protocol-reject adapters --------------------------------------

_PROTOCOL_REJECTS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "snell",
        "record_auth_failed",
        "direct",
        re.compile(
            r"inbound/snell\[[^\]]+\]:\s*"
            r"process connection from\s+(?P<peer>\[[0-9a-fA-F:]+\]|[0-9.]+):(?P<port>\d+):\s*"
            r"snell:\s*serve\s+(?P<served>\[[0-9a-fA-F:]+\]|[0-9.]+):(?P<served_port>\d+):\s*"
            r"read request:\s*open record header:\s*cipher:\s*"
            r"message authentication failed",
        ),
    ),
)

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def decode_log_message(value: object) -> str:
    """Decode journald's JSON byte-array representation used by sing-box."""
    candidate = value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("[") and stripped.endswith("]") and len(stripped) <= 1_000_000:
            try:
                candidate = json.loads(stripped)
            except (TypeError, ValueError):
                candidate = value
    if (
        isinstance(candidate, list)
        and len(candidate) <= 262_144
        and all(isinstance(item, int) and 0 <= item <= 255 for item in candidate)
    ):
        text = bytes(candidate).decode("utf-8", errors="replace")
    else:
        text = str(value or "")
    return _ANSI_ESCAPE.sub("", text)


def remote_ip(value: object) -> str | None:
    """Return the canonical IP from a raw address or host:port endpoint."""
    raw = str(value or "").strip()
    if raw.startswith("[") and "]" in raw:
        raw = raw[1 : raw.index("]")]
    else:
        try:
            return ipaddress.ip_address(raw).compressed
        except ValueError:
            raw = raw.rsplit(":", 1)[0]
    try:
        return ipaddress.ip_address(raw).compressed
    except ValueError:
        return None


# Compatibility name for older parser tests and internal imports.
_remote_ip = remote_ip


def parse_protocol_line(service: str, line: object) -> tuple[str, dict] | None:
    """Return one proven protocol reject, or ``None`` for anything weaker."""
    _ = service
    text = decode_log_message(line)
    for protocol, reason, attribution, pattern in _PROTOCOL_REJECTS:
        match = pattern.search(text)
        if match is None:
            continue
        peer = remote_ip(match.group("peer"))
        served = remote_ip(match.group("served"))
        if peer is None or served is None or peer != served:
            continue
        return peer, {
            "kind": "protocol_reject",
            "protocol": protocol,
            "reason": reason,
            "source": "journal",
            "attribution": attribution,
        }
    return None


# --- decoy normalization ---------------------------------------------------

Normalizer = Callable[[dict], "tuple[str, dict] | None"]

DECOY_PATH_TOKENS = (
    "/.env",
    "/.git/",
    "/wp-login",
    "/xmlrpc.php",
    "/actuator",
    "/cgi-bin/",
    "/server-status",
)
MAX_EVIDENCE_PATH = 120


def _bounded_path(path: str) -> str:
    cleaned = "".join(character for character in path if character.isprintable())
    return cleaned[:MAX_EVIDENCE_PATH]


def _request_path(request: dict) -> str:
    return str(request.get("uri", request.get("path", ""))).split("?", 1)[0]


def _decoy_path_is_suspicious(path: str) -> bool:
    """Match scanner paths against the normalized path, never the query."""
    if not path:
        return False
    if any(path.startswith(token) for token in DECOY_PATH_TOKENS):
        return True
    return any(part == ".env" or part.startswith(".env.") for part in path.split("/"))


def normalize_decoy_record(record: dict) -> tuple[str, dict] | None:
    """Recognize an explicit scanner path on a decoy surface."""
    request = record.get("request", {}) if isinstance(record, dict) else {}
    if not isinstance(request, dict):
        return None
    address = remote_ip(
        request.get("remote_ip", request.get("remote_addr", "")),
    )
    if address is None:
        return None
    path = _request_path(request).lower()
    if not _decoy_path_is_suspicious(path):
        return None
    return address, {
        "kind": "decoy_scan",
        "protocol": "https",
        "reason": "scanner_path",
        "source": "caddy-decoy",
        "attribution": "direct",
        "path": _bounded_path(path),
    }


def normalize_vless_cdn_record(
    record: dict,
    *,
    is_cdn_peer: Callable[[object], bool] = contains_peer,
) -> tuple[str, dict] | None:
    """Suppress a scanner record only for a verified VLESS-CDN socket peer."""
    event = normalize_decoy_record(record)
    return None if event is None or is_cdn_peer(event[0]) else event


# --- decision core ---------------------------------------------------------

MAX_EVENT_TIME_SKEW = 5.0

PROTOCOL_REJECT_KIND = "protocol_reject"
DECOY_SCAN_KIND = "decoy_scan"

PROTOCOL_REJECT_RULES: dict[str, frozenset[str]] = {}
PROTOCOL_REJECT_SOURCES = frozenset({"journal", "caddy-source-relay"})

DECOY_REASONS = frozenset({"scanner_path"})
DECOY_PROTOCOLS = frozenset({"https"})
DECOY_SOURCES = frozenset({"caddy-decoy"})

ATTRIBUTIONS = frozenset({"direct", "relay-exact"})


def evidence_problem(event: object) -> str:
    """Return why ``event`` is not enforcement evidence, or ``""`` if it is."""
    if not isinstance(event, dict):
        return "not a mapping"
    kind = str(event.get("kind", "")).strip()
    attribution = str(event.get("attribution", "")).strip()
    if attribution not in ATTRIBUTIONS:
        return "unproven attribution"
    if kind == PROTOCOL_REJECT_KIND:
        protocol = str(event.get("protocol", "")).strip().lower()
        allowed = PROTOCOL_REJECT_RULES.get(protocol)
        if allowed is None:
            return f"protocol {protocol or '?'} has no proven reject"
        if str(event.get("reason", "")).strip() not in allowed:
            return "reason is not a proven reject"
        if str(event.get("source", "")).strip() not in PROTOCOL_REJECT_SOURCES:
            return "source is not a proven reject stream"
        return ""
    if kind == DECOY_SCAN_KIND:
        if str(event.get("protocol", "")).strip().lower() not in DECOY_PROTOCOLS:
            return "decoy scan protocol mismatch"
        if str(event.get("reason", "")).strip() not in DECOY_REASONS:
            return "decoy scan reason mismatch"
        if str(event.get("source", "")).strip() not in DECOY_SOURCES:
            return "source is not a decoy surface"
        return ""
    return f"kind {kind or '?'} is not enforcement evidence"


def is_enforcement_evidence(event: object) -> bool:
    """Return whether one event may start an automatic ban."""
    return evidence_problem(event) == ""


def event_time(event: dict) -> float | None:
    """Return the original event time when plausible, else ``None``."""
    try:
        timestamp = float(event.get("event_time", 0) or 0)
    except (TypeError, ValueError):
        return None
    if timestamp <= 0 or timestamp > time.time() + MAX_EVENT_TIME_SKEW:
        return None
    return timestamp


@dataclass
class Observation:
    """Computed decision and the mutable evidence entry behind it."""

    address: str
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    event: dict
    timestamp: float
    enforced_at: float
    source: str
    signals: tuple[str, ...]
    entry: dict
    active_ban: bool
    should_ban: bool


def _evidence_signal(event: dict) -> str:
    """Return the single human-readable signal name of one evidence event."""
    protocol = str(event.get("protocol", "unknown"))[:40]
    reason = str(event.get("reason", event.get("kind", "unknown")))[:60]
    return f"{protocol}:{reason}"


def _existing_ban(data: dict, address: str, timestamp: float) -> bool:
    try:
        return address in active_bans(data, now=timestamp)
    except (TypeError, ValueError):
        return False


def observe_state(
    data: dict,
    parsed_address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    event: dict,
    *,
    timestamp: float,
    enforcement_time: float | None = None,
    max_score_entries: int,
) -> Observation:
    """Decide whether one proven evidence event must ban its address."""
    address = parsed_address.compressed
    enforced_at = timestamp if enforcement_time is None else enforcement_time
    source = str(event.get("source", "unknown"))[:80]
    entry = {
        "signals": [_evidence_signal(event)],
        "last_evidence_at": timestamp,
    }
    event_count = _as_int(data.get("events", 0)) + 1
    data["events"] = event_count
    data["last_event_at"] = timestamp
    data["last_event_source"] = source
    if event_count % 256 == 0:
        expire_bans(data, now=enforced_at)
        prune_runtime_state(
            data,
            now=enforced_at,
            max_entries=max_score_entries,
        )
    active_ban = _existing_ban(data, address, enforced_at)
    return Observation(
        address=address,
        ip=parsed_address,
        event=event,
        timestamp=timestamp,
        enforced_at=enforced_at,
        source=source,
        signals=(_evidence_signal(event),),
        entry=entry,
        active_ban=active_ban,
        should_ban=not active_ban,
    )


def record_automatic_ban(
    data: dict,
    observation: Observation,
    *,
    duration: int | None = None,
) -> dict:
    """Commit a successful firewall ban into persistent state."""
    address = observation.address
    ban_counts = data.setdefault("ban_counts", {})
    if not isinstance(ban_counts, dict):
        ban_counts = {}
        data["ban_counts"] = ban_counts
    offense_count = _as_int(ban_counts.get(address, 0)) + 1
    duration = get_ban_duration(offense_count) if duration is None else max(0, _as_int(duration))
    ban_counts[address] = offense_count
    event = observation.event
    metadata = {
        "at": observation.enforced_at,
        "signals": observation.entry["signals"],
        "source": observation.source,
        "protocol": str(event.get("protocol", "unknown"))[:40],
        "kind": str(event.get("kind", event.get("reason", "anomaly")))[:80],
        "reason": str(event.get("reason", ""))[:80],
        "attribution": str(event.get("attribution", ""))[:20],
        "duration": duration,
        "offense_count": offense_count,
    }
    banned = data.setdefault("banned", {})
    if not isinstance(banned, dict):
        banned = {}
        data["banned"] = banned
    banned[address] = metadata
    history = data.setdefault("history", [])
    if not isinstance(history, list):
        history = []
    history.append({"ip": address, **metadata, "status": "active"})
    data["history"] = history[-MAX_HISTORY_ENTRIES:]
    return metadata
