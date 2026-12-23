"""NaiveProxy structured access-log parsing and cursor-aware traffic ingestion."""
from __future__ import annotations

import gzip
import json
from collections.abc import Callable
from pathlib import Path

from hydra.core.state_models import User
from hydra.plugins.context import PluginStateAccess


def access_log_directions(data: dict) -> tuple[int, int]:
    """Return client Rx/Tx from a structured Caddy access-log record."""
    try:
        rx = max(0, int(data.get("size", 0)))
    except (TypeError, ValueError):
        rx = 0
    try:
        tx = max(0, int(data.get("bytes_read", 0)))
    except (TypeError, ValueError):
        tx = 0
    return rx, tx


def access_log_bytes(data: dict) -> int:
    rx, tx = access_log_directions(data)
    return rx + tx


def _access_log_paths(log_dir: Path) -> list[Path]:
    try:
        return sorted(
            log_dir.glob("access.log*"),
            key=lambda path: path.stat().st_mtime_ns,
        )
    except OSError:
        return []


def _non_negative_int(value: object) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _merge_line(
    line: str,
    users: dict[str, User],
    protocol: str,
) -> None:
    try:
        data = json.loads(line)
        if not isinstance(data, dict):
            return
        username = data.get("user_id") or data.get("user")
        user = users.get(username)
        rx, tx = access_log_directions(data)
    except (json.JSONDecodeError, TypeError, ValueError):
        return
    if user is None or not (rx or tx):
        return

    stats = user.credentials.setdefault(protocol, {})
    stats["traffic_used_bytes"] = _non_negative_int(stats.get("traffic_used_bytes", 0)) + rx + tx
    stats["traffic_rx_bytes"] = _non_negative_int(stats.get("traffic_rx_bytes", 0)) + rx
    stats["traffic_tx_bytes"] = _non_negative_int(stats.get("traffic_tx_bytes", 0)) + tx


def _ingest_path(
    path: Path,
    users: dict[str, User],
    cursors: dict,
    protocol: str,
) -> None:
    stat = path.stat()
    compressed = path.suffix == ".gz"
    if compressed:
        key = f"gz:{path.name}:{stat.st_mtime_ns}:{stat.st_size}"
        if cursors.get(key) == "done":
            return
        handle = gzip.open(
            path,
            "rt",
            encoding="utf-8",
            errors="replace",
        )
        start = 0
    else:
        key = f"inode:{stat.st_dev}:{stat.st_ino}"
        start = _non_negative_int(cursors.get(key, 0))
        if start > stat.st_size:
            start = 0
        handle = path.open(
            "r",
            encoding="utf-8",
            errors="replace",
        )

    with handle:
        if start:
            handle.seek(start)
        for line in handle:
            _merge_line(line, users, protocol)
        cursors[key] = "done" if compressed else handle.tell()


def ingest_access_logs(
    state: PluginStateAccess,
    log_dir: Path,
    derive_username: Callable[[User], str],
    cursors: dict,
    *,
    protocol: str = "naive",
) -> None:
    """Merge unread rotated access records using persisted inode cursors."""
    users = {derive_username(user): user for user in state.users}
    for path in _access_log_paths(log_dir):
        try:
            _ingest_path(path, users, cursors, protocol)
        except OSError:
            continue

    if len(cursors) > 128:
        for key in list(cursors)[:-128]:
            cursors.pop(key, None)


def read_traffic(
    state: PluginStateAccess,
    *,
    log_dir: Path,
    derive_username: Callable[[User], str],
    installed: bool,
) -> dict[str, int]:
    log_file = log_dir / "access.log"
    if not installed or not log_file.exists():
        return {}

    usernames = {derive_username(user): user.email for user in state.users}
    result: dict[str, int] = {}
    try:
        with log_file.open(
            "r",
            encoding="utf-8",
            errors="replace",
        ) as handle:
            for line in handle:
                try:
                    data = json.loads(line)
                    username = data.get("user_id") or data.get("user")
                    email = usernames.get(username)
                    if email:
                        result[email] = result.get(email, 0) + access_log_bytes(data)
                except Exception:
                    continue
    except Exception:
        return result
    return result


def _collect_recent_records(
    lines,
    *,
    cutoff: float,
    usernames: dict[str, str],
    grouped: dict[str, dict],
) -> None:
    for line in lines:
        try:
            data = json.loads(line)
            timestamp = float(data.get("ts", 0))
        except (json.JSONDecodeError, TypeError, ValueError):
            continue
        if timestamp < cutoff:
            continue

        username = data.get("user_id") or data.get("user")
        email = usernames.get(username)
        if not email:
            continue
        request = data.get("request", {})
        method = request.get("method", "") if isinstance(request, dict) else ""
        if method and method != "CONNECT":
            continue

        rx, tx = access_log_directions(data)
        row = grouped.setdefault(
            email,
            {
                "email": email,
                "online": False,
                "rx": 0,
                "tx": 0,
                "connections": 0,
                "last_handshake": int(timestamp),
                "activity_kind": "recent",
            },
        )
        row["rx"] += rx
        row["tx"] += tx
        row["connections"] += 1
        row["last_handshake"] = max(row["last_handshake"], int(timestamp))


def recent_connections(
    state: PluginStateAccess,
    *,
    log_dir: Path,
    derive_username: Callable[[User], str],
    now: float,
    window_seconds: int = 300,
) -> list[dict]:
    """Return completed authenticated CONNECT requests in the window."""
    cutoff = now - max(1, window_seconds)
    usernames = {derive_username(user): user.email for user in state.users}
    grouped: dict[str, dict] = {}
    for path in _access_log_paths(log_dir):
        try:
            if path.stat().st_mtime < cutoff:
                continue
            opener = gzip.open if path.suffix == ".gz" else open
            with opener(
                path,
                "rt",
                encoding="utf-8",
                errors="replace",
            ) as handle:
                _collect_recent_records(
                    handle,
                    cutoff=cutoff,
                    usernames=usernames,
                    grouped=grouped,
                )
        except OSError:
            continue
    return list(grouped.values())


__all__ = [
    "access_log_bytes",
    "access_log_directions",
    "ingest_access_logs",
    "read_traffic",
    "recent_connections",
]
