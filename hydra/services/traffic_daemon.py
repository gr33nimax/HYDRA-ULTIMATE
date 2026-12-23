"""Background Sing-box traffic-accounting entry point.

Infrastructure polling stays here; attribution parsing and state mutation live
in independently testable modules.  Compatibility helpers retain the historic
test/import surface while delegating to those modules.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace

import json
import signal
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from hydra.core.host import HOST
from hydra.core.state import load_state, update_state
from hydra.core.state_models import AppState
from hydra.services.traffic_accounting import apply_connection_snapshot
from hydra.services.traffic_attribution import (
    TrafficEvidence,
    evidence_from_journal,
    parse_hysteria2_users,
)
from hydra.utils.commands import redact_text


TRAFFIC_LOG = Path("/var/log/hydra/traffic-daemon.log")
TRAFFIC_LOG_BACKUP = Path("/var/log/hydra/traffic-daemon.log.1")
TRAFFIC_LOG_MAX_BYTES = 5 * 1024 * 1024
JOURNAL_COMMAND = (
    "journalctl",
    "-u",
    "sing-box",
    "-n",
    "1000",
    "--no-pager",
)

# Historical private import retained for callers and tests.
_parse_hysteria2_users = parse_hysteria2_users


def collect_traffic_evidence(host: Any) -> TrafficEvidence:
    """Read Sing-box once and build every protocol attribution index."""
    try:
        result = host.run(
            list(JOURNAL_COMMAND),
            capture_output=True,
            text=True,
            timeout=3,
        )
    except Exception:
        return evidence_from_journal(())
    if result.returncode != 0:
        return evidence_from_journal(())
    return evidence_from_journal(result.stdout.splitlines())


def _awg_source_addresses(state: AppState) -> dict[str, str]:
    """Tunnel address to user for the AmneziaWG peers the core serves.

    The address is the only stable identity a peer has on the data path, and it lives with the credentials.
    """
    protocol = state.protocols.get("amneziawg")
    profiles = protocol.config.get("profiles") if protocol else None
    if not isinstance(profiles, dict):
        return {}
    result: dict[str, str] = {}
    for profile_name, profile in profiles.items():
        if not isinstance(profile, dict):
            continue
        default_network = "10.68.68.0/24" if profile_name == "mobile" else "10.67.67.0/24"
        network = str(profile.get("network") or default_network)
        base = network.split("/", 1)[0].rsplit(".", 1)[0]
        credential_name = "amneziawg" if profile_name == "desktop" else f"amneziawg_{profile_name}"
        for user in state.users:
            if user.blocked:
                continue
            credentials = user.credentials.get(credential_name)
            octet = str((credentials or {}).get("address_octet") or "").strip()
            if octet:
                result[f"{base}.{octet}".lower()] = user.email
    return result


def maintain_traffic_log(
    log: Path | None = None,
    backup: Path | None = None,
    max_bytes: int | None = None,
) -> None:
    """Compact an oversized log while preserving its recent complete lines."""
    target_log = TRAFFIC_LOG if log is None else log
    target_backup = TRAFFIC_LOG_BACKUP if backup is None else backup
    limit = TRAFFIC_LOG_MAX_BYTES if max_bytes is None else max_bytes
    try:
        target_log.parent.mkdir(parents=True, exist_ok=True)
        if target_log.exists() and target_log.stat().st_size >= limit:
            with target_log.open("rb") as handle:
                handle.seek(-min(target_log.stat().st_size, limit), 2)
                tail = handle.read()
            newline = tail.find(b"\n")
            if newline >= 0:
                tail = tail[newline + 1 :]
            target_backup.write_bytes(tail)
            target_log.write_text("", encoding="utf-8")
    except OSError:
        pass


def _write_log(message: str) -> None:
    """Append one redacted event while keeping the custom log bounded."""
    try:
        maintain_traffic_log()
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with TRAFFIC_LOG.open("a", encoding="utf-8") as handle:
            handle.write(f"[{timestamp}] {redact_text(message)}\n")
    except OSError:
        pass


def _split_destination_evidence(
    values: dict[tuple[str, str], str | None],
) -> tuple[dict[tuple[str, str], str | None], dict[str, str]]:
    destinations: dict[tuple[str, str], str | None] = {}
    connection_ids: dict[str, str] = {}
    for key, user in values.items():
        if key[0] == "__id__":
            if user:
                connection_ids[key[1]] = user
        else:
            destinations[key] = user
    return destinations, connection_ids


def _apply_connection_snapshot(
    state: AppState,
    connections: list[dict[str, Any]],
    anytls_ports: dict[str, str],
    trusttunnel_users: dict[tuple[str, str], str | None],
    mieru_users: dict[tuple[str, str], str],
    shadowtls_users: dict[tuple[str, str], str | None] | None = None,
    hysteria2_users: dict[tuple[str, str], str] | None = None,
) -> bool:
    """Compatibility adapter for the former protocol-specific signature."""
    trust_destinations, trust_ids = _split_destination_evidence(
        trusttunnel_users,
    )
    shadow_destinations, shadow_ids = _split_destination_evidence(
        shadowtls_users or {},
    )
    evidence = TrafficEvidence(
        source_ports={"anytls": anytls_ports},
        sources={
            "mieru": mieru_users,
            "hysteria2": hysteria2_users or {},
        },
        destinations={
            "trusttunnel": trust_destinations,
            "shadowtls": shadow_destinations,
        },
        connection_ids={
            "trusttunnel": trust_ids,
            "shadowtls": shadow_ids,
        },
    )
    return apply_connection_snapshot(state, connections, evidence)


def _fetch_connections(port: int, secret: str) -> list[dict[str, Any]]:
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/connections",
    )
    if secret:
        request.add_header("Authorization", f"Bearer {secret}")
    with urllib.request.urlopen(request, timeout=5) as response:
        data = json.loads(response.read().decode("utf-8"))
    connections = data.get("connections", [])
    return connections if isinstance(connections, list) else []


def _log_summary(
    state: AppState,
    *,
    counters_updated: bool,
) -> None:
    active = state.install.get("traffic_connection_counters", {})
    active_records = [
        record
        for record in active.values()
        if int(record.get("missed_polls", 0)) == 0
    ]
    attributed = sum(
        bool(record.get("user")) and record.get("protocol") != "unknown"
        for record in active_records
    )
    active_bytes = sum(
        max(0, int(record.get("upload", 0)))
        + max(0, int(record.get("download", 0)))
        for record in active_records
    )
    _write_log(
        "Traffic snapshot: "
        f"connections={len(active_records)}, attributed={attributed}, "
        f"active_bytes={active_bytes}, "
        f"counters_updated={str(counters_updated).lower()}",
    )


_POLL_INTERVAL = 2.0
_ACTIVE_FLUSH_INTERVAL = 20.0
_IDLE_HEARTBEAT_INTERVAL = 45.0
_CONFIG_REFRESH_INTERVAL = 10.0
_FLUSH_BYTES_THRESHOLD = 100 * 1024 * 1024


def _needs_journal_evidence(connections: Sequence[Mapping[str, Any]]) -> bool:
    return any(
        not str((conn.get("metadata") or {}).get("user") or "")
        for conn in connections
    )


def _merge_evidence(
    items: Sequence[TrafficEvidence],
    awg_sources: Mapping[str, str],
) -> TrafficEvidence:
    if not items:
        return replace(
            evidence_from_journal(()),
            source_addresses={"amneziawg": dict(awg_sources)},
        )
    if len(items) == 1:
        return replace(
            items[0],
            source_addresses={"amneziawg": dict(awg_sources)},
        )
    source_ports: dict[str, dict[str, str]] = {}
    sources: dict[str, dict[tuple[str, str], str]] = {}
    destinations: dict[str, dict[tuple[str, str], str | None]] = {}
    connection_ids: dict[str, dict[str, str]] = {}
    for item in items:
        for proto, port_map in item.source_ports.items():
            source_ports.setdefault(proto, {}).update(port_map)
        for proto, src_map in item.sources.items():
            sources.setdefault(proto, {}).update(src_map)
        for proto, dst_map in item.destinations.items():
            destinations.setdefault(proto, {}).update(dst_map)
        for proto, id_map in item.connection_ids.items():
            connection_ids.setdefault(proto, {}).update(id_map)
    return TrafficEvidence(
        source_ports=source_ports,
        source_addresses={"amneziawg": dict(awg_sources)},
        sources=sources,
        destinations=destinations,
        connection_ids=connection_ids,
    )


@dataclass
class _TrafficBuffer:
    """In-memory connection buffer to avoid disk fsync on every 2s poll."""

    by_id: dict[str, dict[str, Any]] = field(default_factory=dict)
    archived: list[dict[str, Any]] = field(default_factory=list)
    evidences: list[TrafficEvidence] = field(default_factory=list)
    known_totals: dict[str, int] = field(default_factory=dict)
    approx_delta: int = 0

    def has_pending(self) -> bool:
        return bool(self.by_id or self.archived or self.approx_delta > 0)

    def record(
        self,
        connections: Sequence[dict[str, Any]],
        evidence: TrafficEvidence | None,
    ) -> None:
        if evidence is not None:
            self.evidences.append(evidence)
        for conn in connections:
            cid = str(conn.get("id") or "")
            if not cid:
                continue
            total = max(0, int(conn.get("upload", 0))) + max(
                0, int(conn.get("download", 0)),
            )
            prev = self.by_id.get(cid)
            if prev is not None:
                prev_total = max(0, int(prev.get("upload", 0))) + max(
                    0, int(prev.get("download", 0)),
                )
            else:
                prev_total = self.known_totals.get(cid, 0)
            if prev is not None and total < prev_total:
                self.archived.append(prev)
                self.approx_delta += total
            elif total > prev_total:
                self.approx_delta += total - prev_total
            self.by_id[cid] = dict(conn)

    def flush_into(
        self,
        state: AppState,
        live_connections: Sequence[dict[str, Any]],
        awg_sources: Mapping[str, str],
    ) -> bool:
        live_ids = {
            str(conn.get("id") or "")
            for conn in live_connections
            if conn.get("id")
        }
        closed = [
            *self.archived,
            *(
                conn
                for cid, conn in self.by_id.items()
                if cid not in live_ids
            ),
        ]
        evidence = _merge_evidence(self.evidences, awg_sources)
        updated = False
        if closed:
            updated = apply_connection_snapshot(state, closed, evidence)
        if apply_connection_snapshot(state, live_connections, evidence):
            updated = True
        self.known_totals = {
            cid: (
                max(0, int(conn.get("upload", 0)))
                + max(0, int(conn.get("download", 0)))
            )
            for conn in live_connections
            if (cid := str(conn.get("id") or ""))
        }
        self.by_id.clear()
        self.archived.clear()
        self.evidences.clear()
        self.approx_delta = 0
        return updated


def _install_stop_signals(flag: list[bool]) -> None:
    def _handle(_signum: int, _frame: Any) -> None:
        flag[0] = True

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handle)
        except (ValueError, OSError):
            pass


def _flush_state(
    buffer: _TrafficBuffer,
    connections: Sequence[dict[str, Any]],
) -> tuple[AppState, bool]:
    def account(latest: AppState) -> bool:
        return buffer.flush_into(
            latest,
            connections,
            _awg_source_addresses(latest),
        )

    return update_state(account)


def run_daemon() -> None:
    """Poll Clash API every 2s, batching disk state writes cleanly."""
    stop_requested = [False]
    _install_stop_signals(stop_requested)
    buffer = _TrafficBuffer()
    state: AppState | None = None
    last_config_at = 0.0
    last_summary_at = 0.0
    last_api_error_at = 0.0
    last_persisted_at: float | None = None
    counters_updated = False
    last_connections: list[dict[str, Any]] = []

    while not stop_requested[0]:
        try:
            now_mono = time.monotonic()
            if state is None or (now_mono - last_config_at) >= _CONFIG_REFRESH_INTERVAL:
                state = load_state()
                last_config_at = now_mono
            if not state.network.clash_api_enabled:
                time.sleep(15)
                continue
            try:
                connections = _fetch_connections(
                    state.network.clash_api_port,
                    state.network.clash_api_secret,
                )
            except urllib.error.URLError as exc:
                if now_mono - last_api_error_at >= 60:
                    _write_log(f"Clash API unavailable: {exc}")
                    last_api_error_at = now_mono
                time.sleep(10)
                continue
            except Exception as exc:
                _write_log(f"API query error: {exc}")
                time.sleep(10)
                continue

            last_connections = connections
            has_tracked = bool(state.install.get("traffic_connection_counters"))
            evidence = (
                collect_traffic_evidence(HOST)
                if _needs_journal_evidence(connections)
                else None
            )
            buffer.record(connections, evidence)

            active_window = bool(connections or has_tracked or buffer.has_pending())
            interval = _ACTIVE_FLUSH_INTERVAL if active_window else _IDLE_HEARTBEAT_INTERVAL
            should_flush = (
                last_persisted_at is None
                or buffer.approx_delta >= _FLUSH_BYTES_THRESHOLD
                or (now_mono - last_persisted_at) >= interval
            )
            if should_flush:
                state, counters_updated = _flush_state(buffer, connections)
                last_persisted_at = now_mono
                last_config_at = now_mono
            else:
                counters_updated = False

            if now_mono - last_summary_at >= 300:
                _log_summary(state, counters_updated=counters_updated)
                last_summary_at = now_mono
        except Exception as exc:
            _write_log(f"General error: {exc}")
        time.sleep(_POLL_INTERVAL)

    if buffer.has_pending():
        try:
            _flush_state(buffer, last_connections)
        except Exception as exc:
            _write_log(f"Shutdown flush error: {exc}")


if __name__ == "__main__":
    try:
        run_daemon()
    except Exception as exc:
        print(f"Traffic daemon fatal error: {exc}", file=sys.stderr)
        sys.exit(1)
