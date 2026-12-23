"""Administrative AntiDPI operations over explicit state/runtime ports."""

from __future__ import annotations

import copy
import ipaddress
from typing import Any

from hydra.contracts.coercion import as_int as _as_int
from hydra.plugins.antidpi.firewall import SET_V4, SET_V6
from hydra.plugins.antidpi.labels import (
    address_details as project_address_details,
    management_projection,
)
from hydra.plugins.antidpi.model import (
    active_bans,
    expire_bans,
    record_ban_failure,
    record_manual_ban,
    record_unban,
)
from hydra.plugins.antidpi.runtime import AntiDPIStateCorruptError
from hydra.plugins.context import PluginStateAccess


def _is_permanent(metadata: object) -> bool:
    """Return True only for the JSON boolean ``true`` of a manual ban."""
    if not isinstance(metadata, dict):
        return False
    return isinstance(metadata.get("permanent"), bool) and metadata["permanent"]


def banned_inside(
    data: dict,
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    *,
    now: float,
) -> list[str]:
    """Return active bans that a newly trusted network now covers."""
    matches = []
    for address in active_bans(data, now=now):
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        if parsed.version == network.version and parsed in network:
            matches.append(address)
    return sorted(matches)


def management_snapshot(plugin: Any) -> dict:
    """Return bounded detector evidence without mutating runtime state."""
    try:
        with plugin._state_lock():
            data = plugin._state_store().load()
    except AntiDPIStateCorruptError as exc:
        return {
            "degraded": True,
            "state_error": str(exc),
            "ban_rows": [],
            "history": [],
        }
    return management_projection(data, now=plugin._clock())


def address_details(plugin: Any, address: str) -> dict:
    """Return the exact, untruncated evidence for one address."""
    try:
        parsed = ipaddress.ip_address(
            str(address).strip().strip("[]"),
        )
    except ValueError:
        return {"valid": False}
    try:
        with plugin._state_lock():
            data = plugin._state_store().load()
    except AntiDPIStateCorruptError as exc:
        return {"valid": True, "degraded": True, "state_error": str(exc)}
    return project_address_details(
        data,
        parsed.compressed,
        now=plugin._clock(),
    )


def recent_logs(plugin: Any, *, limit: int = 50) -> list[str]:
    result = plugin._command(
        [
            "journalctl",
            "-u",
            "hydra-antidpi",
            "-n",
            str(max(1, min(_as_int(limit, 50), 200))),
            "--no-pager",
            "-o",
            "short-iso",
        ],
        text=True,
    )
    output = str(
        getattr(result, "stdout", "") or getattr(result, "stderr", "") or "",
    ).strip()
    return output.splitlines()


def add_whitelist(
    plugin: Any,
    *,
    state: PluginStateAccess,
    network: str,
) -> bool:
    del state
    parsed = ipaddress.ip_network(network, strict=False)
    normalized = str(parsed)
    with plugin._state_lock():
        data = plugin._state_store().load()
        values = data.get("whitelist", [])
        if not isinstance(values, list):
            values = []
        already_present = normalized in values
        if not already_present:
            values.append(normalized)
            data["whitelist"] = values
            plugin._state_store().save(data)
        covered = banned_inside(data, parsed, now=plugin._clock())
    failed = [address for address in covered if not plugin.unban(address)]
    if failed:
        plugin._fail(
            "Whitelist сохранён, но блокировки не сняты: " + ", ".join(failed[:8]),
        )
        return False
    return not already_present


def remove_whitelist(
    plugin: Any,
    *,
    state: PluginStateAccess,
    network: str,
) -> bool:
    del state
    normalized = str(ipaddress.ip_network(network, strict=False))
    with plugin._state_lock():
        data = plugin._state_store().load()
        values = data.get("whitelist", [])
        if not isinstance(values, list) or normalized not in values:
            return False
        values.remove(normalized)
        data["whitelist"] = values
        plugin._state_store().save(data)
    return True


def unban_address(
    plugin: Any,
    *,
    state: PluginStateAccess,
    address: str,
) -> bool:
    del state
    return plugin.unban(address)


def cleanup_honeypot_duplicates(plugin: Any) -> int:
    """Drop AntiDPI ownership for addresses already owned by Honeypot."""
    honeypot_bans: set[str] = set()
    try:
        for item in plugin._honeypot_bans():
            try:
                honeypot_bans.add(ipaddress.ip_address(str(item).strip().strip("[]")).compressed)
            except ValueError:
                continue
    except Exception:
        return 0
    try:
        with plugin._state_lock():
            antidpi_bans = set(active_bans(plugin._state_store().load()))
    except (AntiDPIStateCorruptError, OSError, RuntimeError):
        return 0
    removed = 0
    for address in sorted(antidpi_bans & honeypot_bans):
        if plugin.unban(address):
            removed += 1
    return removed


def release_whitelisted_bans(plugin: Any) -> int:
    """Drop active bans that the configured whitelist now covers."""
    with plugin._state_lock():
        data = plugin._state_store().load()
        covered = []
        for address in active_bans(data, now=plugin._clock()):
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if plugin._is_whitelisted(parsed, data):
                covered.append(address)
    released = 0
    for address in covered:
        if plugin.unban(address):
            released += 1
    remaining = plugin.whitelisted_bans()
    if remaining:
        plugin._fail(
            "Whitelist-covered bans remain enforced: " + ", ".join(remaining[:8]),
        )
    return released


def whitelisted_bans(plugin: Any) -> list[str]:
    """Return active bans that must be released before restoration."""
    with plugin._state_lock():
        data = plugin._state_store().load()
        covered = []
        for address in active_bans(data, now=plugin._clock()):
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if plugin._is_whitelisted(parsed, data):
                covered.append(address)
        return sorted(covered)


def record_reconciliation(plugin: Any, failed: list[str]) -> bool:
    """Persist the last collector reconciliation outcome for operators."""
    try:
        with plugin._state_lock():
            data = plugin._state_store().load()
            data["reconciliation"] = {
                "ok": not failed,
                "at": plugin._clock(),
                "failed": [str(item)[:80] for item in failed[:8]],
            }
            plugin._state_store().save(data)
        return True
    except (OSError, RuntimeError):
        return False


def record_collector_heartbeat(plugin: Any) -> bool:
    """Persist collector liveness so health can detect a stuck worker."""
    try:
        with plugin._state_lock():
            data = plugin._state_store().load()
            data["collector_heartbeat_at"] = plugin._clock()
            plugin._state_store().save(data)
        return True
    except (OSError, RuntimeError):
        return False


def journal_cursor(plugin: Any) -> str:
    """Return the last journal record committed with detector state."""
    try:
        with plugin._state_lock():
            return str(
                plugin._state_store().load().get("journal_cursor", ""),
            )[:4096]
    except (OSError, RuntimeError):
        return ""


def clear_journal_cursor(plugin: Any) -> None:
    """Drop a stale journal cursor from persisted AntiDPI state."""
    try:
        with plugin._state_lock():
            data = plugin._state_store().load()
            if data.pop("journal_cursor", None) is not None:
                plugin._state_store().save(data)
    except (AntiDPIStateCorruptError, OSError, RuntimeError):
        return


def unban(plugin: Any, raw: str) -> bool:
    """Remove an address from ipset and persistent evidence atomically."""
    try:
        address = ipaddress.ip_address(str(raw).strip().strip("[]"))
    except ValueError:
        return False
    name = SET_V6 if address.version == 6 else SET_V4
    with plugin._state_lock():
        result = plugin._command(
            ["ipset", "del", name, address.compressed],
            text=True,
        )
        detail = str(
            getattr(result, "stderr", "") or getattr(result, "stdout", "") or "",
        ).lower()
        if getattr(result, "returncode", 1) != 0 and "not in set" not in detail:
            return False
        data = plugin._state_store().load()
        record_unban(data, address.compressed, now=plugin._clock())
        plugin._state_store().save(data)
    return True


def manual_ban(plugin: Any, raw: str, *, source: str = "manual") -> dict:
    """Permanently block an address until an administrator unbans it."""
    try:
        address = ipaddress.ip_address(str(raw).strip().strip("[]"))
    except ValueError:
        return {"ok": False, "error": "invalid_ip"}
    if not plugin._ensure_sets() or not plugin._ensure_rules():
        return {"ok": False, "error": "firewall_error"}
    timestamp = plugin._clock()
    compressed = address.compressed
    with plugin._state_lock():
        data = plugin._state_store().load()
        if plugin._is_whitelisted(address, data):
            return {"ok": False, "error": "whitelisted"}
        expire_bans(data, now=timestamp)
        current = active_bans(data, now=timestamp).get(compressed)
        if isinstance(current, dict) and _is_permanent(current):
            return {
                "ok": True,
                "already_active": True,
                "remaining": 0,
                **current,
            }
        previous = copy.deepcopy(data)
        metadata = record_manual_ban(
            data,
            compressed,
            source=source,
            timestamp=timestamp,
            current=current if isinstance(current, dict) else None,
        )
        plugin._state_store().save(data)
        if not plugin._add_firewall_ban(address, duration=0):
            data.clear()
            data.update(previous)
            record_ban_failure(data, compressed, now=timestamp)
            plugin._state_store().save(data)
            return {"ok": False, "error": "firewall_error"}
        return {"ok": True, "already_active": False, **metadata}


def sync_host_whitelist(
    plugin: Any,
    state: PluginStateAccess | None = None,
) -> list[str]:
    """Persist every known VPS address in the AntiDPI whitelist."""
    configured = state.network.server_ip if state is not None else ""
    addresses = list(plugin._host_addresses((configured,)))
    with plugin._state_lock():
        data = plugin._state_store().load()
        values = data.get("whitelist", [])
        if not isinstance(values, list):
            values = []
        changed = False
        for address in addresses:
            if address not in values:
                values.append(address)
                changed = True
        data["whitelist"] = values
        if changed:
            plugin._state_store().save(data)
    return addresses
