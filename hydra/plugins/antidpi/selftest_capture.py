"""External AntiDPI capture helpers with injected host/state boundaries."""

from __future__ import annotations

import json
import os
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path

from hydra.core.state_models import AppState
from hydra.plugins.antidpi.adapters import (
    decode_log_message,
    parse_protocol_line,
)
from hydra.utils.commands import CommandError


def all_journal(
    since: float,
    until: float,
    *,
    host,
    journal_units: dict[str, tuple[str, ...]],
) -> list[dict]:
    units = sorted(
        {
            "hydra-antidpi",
            "hydra-source-relay",
            "caddy-l4",
            "caddy-naive",
            *[unit for owners in journal_units.values() for unit in owners],
        },
    )
    base = [
        "journalctl",
        "--no-pager",
        "-o",
        "json",
        f"--since=@{since:.3f}",
        f"--until=@{until:.3f}",
    ]
    command = list(base)
    for unit in units:
        command.extend(("-u", unit))
    records = []
    for journal_command in (command, [*base, "-k"]):
        try:
            result = host.run(
                journal_command,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, CommandError):
            continue
        for line in result.stdout.splitlines():
            try:
                record = json.loads(line)
            except (TypeError, ValueError):
                continue
            if isinstance(record, dict):
                normalized = dict(record)
                normalized["MESSAGE"] = decode_log_message(
                    record.get("MESSAGE", ""),
                )
                records.append(normalized)
    return records


def all_new_log_lines(
    before: dict[Path, int],
) -> dict[str, list[str]]:
    result = {}
    for path, offset in before.items():
        try:
            with path.open(
                "r",
                encoding="utf-8",
                errors="replace",
            ) as handle:
                if path.stat().st_size >= offset:
                    handle.seek(offset)
                lines = handle.read(8 * 1024 * 1024).splitlines()
        except OSError:
            lines = []
        if lines:
            result[str(path)] = lines[-50000:]
    return result


def runtime_diagnostics(
    *,
    host,
) -> dict:
    """Collect the firewall and socket state AntiScan actually owns."""
    commands = {
        "input_rules_v4": ["iptables", "-S", "INPUT"],
        "input_rules_v6": ["ip6tables", "-S", "INPUT"],
        "udp_sockets": ["ss", "-lunp"],
        "tcp_sockets": ["ss", "-ltnp"],
    }
    output = {}
    for label, command in commands.items():
        result = host.run(
            command,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        output[label] = {
            "returncode": result.returncode,
            "stdout": (result.stdout or "")[-100_000:],
            "stderr": (result.stderr or "")[-10_000:],
        }
    return {"commands": output}


def capture_event_summary(records: list[dict]) -> list[dict]:
    """Summarize normalized evidence observed inside one capture window."""
    counts: dict[tuple[str, str, str, str], int] = {}
    for record in records:
        message = decode_log_message(record.get("MESSAGE", ""))
        service = str(
            record.get("_SYSTEMD_UNIT", "") or record.get("SYSLOG_IDENTIFIER", ""),
        )
        event = parse_protocol_line(service, message)
        if not event:
            continue
        address, details = event
        key = (
            address,
            str(details.get("protocol", "unknown")),
            str(details.get("kind", "unknown")),
            str(details.get("source", "unknown")),
        )
        counts[key] = counts.get(key, 0) + 1
    return [
        {
            "ip": ip,
            "protocol": protocol,
            "kind": kind,
            "source": source,
            "count": count,
        }
        for (ip, protocol, kind, source), count in sorted(
            counts.items(),
            key=lambda item: (-item[1], item[0]),
        )
    ]


def _as_int(value: object, default: int = 0) -> int:
    """Return an integer from untrusted persisted state, or ``default``."""
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return default
    if isinstance(value, str):
        try:
            return int(value.strip())
        except (TypeError, ValueError):
            return default
    return default


def runtime_delta(before: dict, after: dict) -> dict:
    def scalar(name: str) -> int:
        return max(
            0,
            _as_int(after.get(name, 0)) - _as_int(before.get(name, 0)),
        )

    def counters(name: str) -> dict[str, int]:
        old = before.get(name, {}) if isinstance(before.get(name), dict) else {}
        new = after.get(name, {}) if isinstance(after.get(name), dict) else {}
        growth = {str(key): _as_int(value) - _as_int(old.get(key, 0)) for key, value in new.items()}
        return {key: value for key, value in growth.items() if value > 0}

    old_notifications = before.get("notification_stats", {})
    new_notifications = after.get("notification_stats", {})
    if not isinstance(old_notifications, dict):
        old_notifications = {}
    if not isinstance(new_notifications, dict):
        new_notifications = {}
    return {
        "events": scalar("events"),
        "sources": counters("source_counts"),
        "signals": counters("signal_counts"),
        "notifications": {
            key: max(
                0,
                _as_int(new_notifications.get(key, 0)) - _as_int(old_notifications.get(key, 0)),
            )
            for key in ("attempted", "delivered", "failed")
        },
    }


def write_capture_archive(
    archive: Path,
    *,
    report: dict,
    records: list[dict],
    logs: dict[str, list[str]],
    redact: Callable[[str], str],
) -> None:
    with tempfile.TemporaryDirectory(
        prefix="hydra-antidpi-capture-",
    ) as temp_name:
        root = Path(temp_name) / "hydra-antidpi-capture"
        root.mkdir(parents=True)
        (root / "report.json").write_text(
            redact(json.dumps(report, ensure_ascii=False, indent=2)),
            encoding="utf-8",
        )
        (root / "journal.jsonl").write_text(
            redact(
                "\n".join(json.dumps(item, ensure_ascii=False) for item in records),
            ),
            encoding="utf-8",
        )
        for index, (path, lines) in enumerate(logs.items(), 1):
            label = Path(path).name.replace(".", "-")
            (root / f"log-{index}-{label}.log").write_text(
                redact("\n".join(lines)),
                encoding="utf-8",
            )
        (root / "README.txt").write_text(
            "External AntiDPI capture. Runtime credentials are automatically "
            "redacted.\nReview the archive before sharing.\n",
            encoding="utf-8",
        )
        archive.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".capture-", suffix=".tar.gz", dir=str(archive.parent))
        tmp_path = Path(tmp_name)
        try:
            os.close(fd)
            tmp_path.chmod(0o600)
            with tarfile.open(tmp_path, "w:gz") as bundle:
                bundle.add(root, arcname=root.name)
            tmp_path.replace(archive)
        finally:
            tmp_path.unlink(missing_ok=True)
