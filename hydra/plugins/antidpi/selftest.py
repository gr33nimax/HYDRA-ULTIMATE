"""AntiDPI diagnostic self-tests, reporting, and archive orchestration."""

from __future__ import annotations

import json
import os
import platform
import re
import tarfile
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hydra import __version__
from hydra.contracts.coercion import as_float as _as_float
from hydra.core.host import HOST
from hydra.core.sni_router import (
    DECOY_LOG,
    TRUSTTUNNEL_LOG,
    VLESS_CDN_DECOY_LOG,
    get_effective_port,
)
from hydra.core.state_models import AppState
from hydra.plugins.antidpi.model import (
    NAIVE_ACCESS_LOG,
    decode_log_message,
    normalize_decoy_record,
    parse_protocol_line,
)
from hydra.plugins.antidpi.selftest_probes import (
    JOURNAL_UNITS,
    PAYLOADS,
    SUPPORTED_PROTOCOLS,
    ClientConfigProvider,
    Target,
    all_journal,
    all_new_log_lines,
    capture_event_summary,
    client_environment,
    invalid_client_config,
    native_client_probe,
    native_naive_probe,
    probe,
    runtime_delta,
    runtime_diagnostics,
    targets,
    write_capture_archive,
)
from hydra.utils.commands import CommandError

# Access logs owned by the decoy surfaces AntiScan still inspects.
LOG_PATHS = (
    DECOY_LOG,
    VLESS_CDN_DECOY_LOG,
    TRUSTTUNNEL_LOG,
    NAIVE_ACCESS_LOG,
)
_PAYLOADS = PAYLOADS
RuntimeSnapshotReader = Callable[[], dict]

SENSITIVE_KEY = re.compile(
    r"pass|token|secret|private|psk|uuid|key"
    r"|authorization|cookie|credential",
    re.IGNORECASE,
)


def environment(
    host,
    *,
    version: str,
    journal_units: dict[str, tuple[str, ...]],
) -> dict:
    units = sorted(
        {
            "hydra-antidpi",
            "hydra-awg-antidpi-debug",
            "caddy-l4",
            *[unit for unit_group in journal_units.values() for unit in unit_group],
        },
    )
    services = {}
    for unit in units:
        try:
            result = host.run(
                ["systemctl", "is-active", unit],
                capture_output=True,
                text=True,
                timeout=5,
            )
            services[unit] = result.stdout.strip() or "unknown"
        except (OSError, CommandError):
            services[unit] = "unknown"
    binaries = {}
    for name in ("sing-box", "awg", "caddy-l4", "caddy-naive"):
        executable = host.which(name)
        if not executable:
            continue
        try:
            result = host.run(
                [executable, "version"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            output = (result.stdout or result.stderr or "").strip().splitlines()
            binaries[name] = " | ".join(output[:3])[:500] if output else "unknown"
        except (OSError, CommandError):
            binaries[name] = "unknown"
    return {
        "hydra_version": version,
        "kernel": platform.release(),
        "python": platform.python_version(),
        "services": services,
        "binaries": binaries,
    }


def relevant_journal_record(
    protocol: str,
    record: dict,
    *,
    journal_units: dict[str, tuple[str, ...]],
) -> bool:
    text = str(record.get("MESSAGE", ""))
    lowered = text.lower()
    if "hydra-antidpi-selftest" in lowered or "__hydra_antidpi_selftest__" in lowered:
        return True
    local_peer = "127.0.0.1" in lowered or "[::1]" in lowered or " ::1" in lowered
    if not local_peer:
        return False
    unit = str(record.get("_SYSTEMD_UNIT", "")).lower()
    if protocol == "amneziawg":
        return any(
            token in lowered
            for token in (
                "amnezia",
                "wireguard",
                "awg",
                "handshake",
                "invalid mac",
            )
        )
    if unit.startswith("sing-box"):
        return protocol in lowered
    return any(owner in unit for owner in journal_units[protocol])


def journal(
    protocol: str,
    since: float,
    until: float,
    *,
    host,
    journal_units: dict[str, tuple[str, ...]],
) -> list[dict]:
    base = [
        "journalctl",
        "--no-pager",
        "-o",
        "json",
        f"--since=@{since:.3f}",
        f"--until=@{until:.3f}",
    ]
    command = list(base)
    for unit in journal_units[protocol]:
        command.extend(("-u", unit))
    commands = [command]
    if protocol == "amneziawg":
        commands.append([*base, "-k"])
    records = []
    for journal_command in commands:
        try:
            result = host.run(
                journal_command,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, CommandError):
            continue
        for line in result.stdout.splitlines():
            try:
                record = json.loads(line)
            except (TypeError, ValueError):
                continue
            if not isinstance(record, dict):
                continue
            normalized = dict(record)
            normalized["MESSAGE"] = decode_log_message(
                record.get("MESSAGE", ""),
            )
            if relevant_journal_record(
                protocol,
                normalized,
                journal_units=journal_units,
            ):
                records.append(normalized)
    return records


def offsets(paths: tuple[Path, ...]) -> dict[Path, int]:
    result = {}
    for path in paths:
        try:
            result[path] = path.stat().st_size
        except OSError:
            result[path] = 0
    return result


def new_log_lines(before: dict[Path, int]) -> dict[str, list[str]]:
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
                lines = [
                    line
                    for line in handle.read().splitlines()
                    if ("HYDRA-ANTIDPI-SELFTEST" in line.upper() or "__hydra_antidpi_selftest__" in line.lower())
                ]
        except OSError:
            lines = []
        if lines:
            result[str(path)] = lines
    return result


def secret_values(state: AppState) -> set[str]:
    secrets: set[str] = set()

    def visit(value: object, key: str = "") -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                visit(child, str(child_key))
        elif isinstance(value, (list, tuple)):
            for child in value:
                visit(child, key)
        elif SENSITIVE_KEY.search(key) and isinstance(value, str) and len(value) >= 6:
            secrets.add(value)

    visit(asdict(state))
    return secrets


def _scrub(node: object) -> object:
    """Structurally remove values of sensitive keys from parsed JSON."""
    if isinstance(node, dict):
        return {
            str(key): "[REDACTED]" if SENSITIVE_KEY.search(str(key)) else _scrub(value) for key, value in node.items()
        }
    if isinstance(node, list):
        return [_scrub(item) for item in node]
    return node


def _redact_json_text(text: str) -> str | None:
    """Return the structurally scrubbed serialization, if text is JSON."""
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        return None
    return json.dumps(_scrub(parsed), ensure_ascii=False)


def redactor(state: AppState) -> Callable[[str], str]:
    secrets = sorted(secret_values(state), key=len, reverse=True)
    substitutions = (
        (
            re.compile(
                r"(?i)(authorization\s*[:=]\s*)(?!\"?\[REDACTED\])[^\r\n\"]+",
            ),
            r"\1[REDACTED]",
        ),
        (
            re.compile(
                r"(?i)((?:password|passwd|token|secret|private_key|psk"
                r"|cookie)\s*[\"']?\s*[:=]\s*)"
                r"(?!\"?\[REDACTED\])"
                r"(?:\"[^\"]*\"|'[^']*'|[^\s,}\]]+)",
            ),
            r"\1[REDACTED]",
        ),
        (
            re.compile(r"(?i)(://[^:/\s]+:)[^@/\s]+@"),
            r"\1[REDACTED]@",
        ),
    )

    def redact(text: str) -> str:
        result = str(text)
        structured = _redact_json_text(result)
        if structured is None:
            result = "\n".join(_redact_json_text(line) or line for line in result.split("\n"))
        else:
            result = structured
        for secret in secrets:
            result = result.replace(secret, "[REDACTED]")
        for pattern, replacement in substitutions:
            result = pattern.sub(replacement, result)
        return result

    return redact


def record_summary(protocol: str, records: list[dict]) -> dict:
    pairs = [(record, str(record.get("MESSAGE", ""))) for record in records if record.get("MESSAGE")]
    native_matches = []
    contextual_matches = []
    for record, message in pairs:
        unit = str(record.get("_SYSTEMD_UNIT", ""))
        if match := parse_protocol_line(unit, message):
            native_matches.append(
                {"unit": unit, "ip": match[0], "event": match[1]},
            )
        if match := parse_protocol_line(protocol, message):
            contextual_matches.append(
                {"unit": unit, "ip": match[0], "event": match[1]},
            )
    return {
        "journal_records": len(records),
        "journal_messages": len(pairs),
        "current_filter_matches": native_matches,
        "protocol_context_matches": contextual_matches,
    }


def log_filter_matches(
    protocol: str,
    logs: dict[str, list[str]],
) -> list[dict]:
    """Replay captured decoy access-log lines through the scanner-path filter."""
    del protocol
    normalizer = normalize_decoy_record
    matches = []
    for path, lines in logs.items():
        for line in lines:
            try:
                record = json.loads(line)
            except (TypeError, ValueError):
                continue
            if match := normalizer(record):
                matches.append(
                    {"unit": path, "ip": match[0], "event": match[1]},
                )
    return matches


def archive_path(output: str | None, *, kind: str, stamp: str) -> Path:
    """Resolve where a diagnostic bundle is written, creating its parent."""
    if output:
        archive = Path(output)
        if archive.is_dir():
            archive = archive / f"hydra-antidpi-{kind}-{stamp}.tar.gz"
        archive.parent.mkdir(parents=True, exist_ok=True)
        return archive
    private_dir = Path(tempfile.mkdtemp(prefix=f"hydra-antidpi-{kind}-"))
    return private_dir / f"hydra-antidpi-{kind}-{stamp}.tar.gz"


def write_selftest_archive(
    archive: Path,
    *,
    report: dict,
    raw: dict[str, dict[str, object]],
    redact: Callable[[str], str],
    full: bool,
) -> None:
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="hydra-antidpi-selftest-",
    ) as temp_name:
        root = Path(temp_name) / "hydra-antidpi-selftest"
        (root / "journal").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "report.json").write_text(
            redact(json.dumps(report, ensure_ascii=False, indent=2)),
            encoding="utf-8",
        )
        mode = "malformed packets plus temporary invalid native clients" if full else "malformed packets"
        (root / "README.txt").write_text(
            "HYDRA AntiDPI native self-test\n"
            f"Mode: {mode}.\n"
            "No credentials, persistent configs, firewall rules, or services "
            "were changed.\n"
            "A Snell record here proves the parser, the journal filter and the "
            "archive see the same rejection.  It does not prove that the "
            "record can ban: Snell is not an enforcement input while a "
            "rejection cannot be told apart from stale client credentials.\n"
            "Local probes cannot validate external source IP attribution, "
            "firewall enforcement, or Telegram delivery.\n"
            "The bundle is automatically redacted, but review it before "
            "sharing.\n",
            encoding="utf-8",
        )
        _write_raw_selftest(root, raw, redact)
        fd, tmp_name = tempfile.mkstemp(prefix=".selftest-", suffix=".tar.gz", dir=str(archive.parent))
        tmp_path = Path(tmp_name)
        try:
            os.close(fd)
            tmp_path.chmod(0o600)
            with tarfile.open(tmp_path, "w:gz") as bundle:
                bundle.add(root, arcname=root.name)
            tmp_path.replace(archive)
        finally:
            tmp_path.unlink(missing_ok=True)


def _write_raw_selftest(
    root: Path,
    raw: dict[str, dict[str, object]],
    redact: Callable[[str], str],
) -> None:
    for protocol, captured in raw.items():
        records = captured.get("journal")
        journal_text = "\n".join(
            json.dumps(record, ensure_ascii=False) for record in (records if isinstance(records, list) else [])
        )
        (root / "journal" / f"{protocol}.jsonl").write_text(
            redact(journal_text),
            encoding="utf-8",
        )
        logs = captured.get("logs")
        log_map = logs if isinstance(logs, dict) else {}
        for index, (path, lines) in enumerate(log_map.items(), 1):
            label = Path(path).name.replace(".", "-")
            body = "\n".join(str(line) for line in lines) if isinstance(lines, list) else ""
            (root / "logs" / f"{protocol}-{index}-{label}.log").write_text(
                redact(body),
                encoding="utf-8",
            )


def _is_linux_host() -> bool:
    return os.name == "posix" and Path("/proc").exists()


def _environment() -> dict:
    return environment(
        HOST,
        version=__version__,
        journal_units=JOURNAL_UNITS,
    )


def _targets(state: AppState, protocol: str) -> list[Target]:
    return targets(
        state,
        protocol,
        effective_port=get_effective_port,
    )


def _probe(
    target: Target,
    timeout: float = 0.8,
    extra_payloads: tuple[bytes, ...] = (),
) -> list[dict]:
    return probe(target, timeout, extra_payloads)


def _invalid_client_config(
    state: AppState,
    protocol: str,
    listen_port: int,
    *,
    protocols: ClientConfigProvider | None = None,
) -> tuple[dict | None, str]:
    return invalid_client_config(
        state,
        protocol,
        listen_port,
        protocols=protocols,
    )


def _client_environment() -> dict[str, str]:
    return client_environment()


def _native_client_probe(
    state: AppState,
    protocol: str,
    *,
    protocols: ClientConfigProvider | None = None,
) -> dict:
    def build(
        app_state: AppState,
        name: str,
        port: int,
        provider: ClientConfigProvider | None,
    ) -> tuple[dict | None, str]:
        return _invalid_client_config(
            app_state,
            name,
            port,
            protocols=provider,
        )

    return native_client_probe(
        state,
        protocol,
        protocols=protocols,
        host=HOST,
        config_builder=build,
    )


def _native_naive_probe(state: AppState) -> dict:
    return native_naive_probe(state, host=HOST)


def _journal(protocol: str, since: float, until: float) -> list[dict]:
    return journal(
        protocol,
        since,
        until,
        host=HOST,
        journal_units=JOURNAL_UNITS,
    )


def _relevant_journal_record(protocol: str, record: dict) -> bool:
    return relevant_journal_record(
        protocol,
        record,
        journal_units=JOURNAL_UNITS,
    )


def _offsets() -> dict[Path, int]:
    return offsets(LOG_PATHS)


def _new_log_lines(before: dict[Path, int]) -> dict[str, list[str]]:
    return new_log_lines(before)


def _redactor(state: AppState) -> Callable[[str], str]:
    return redactor(state)


def _record_summary(protocol: str, records: list[dict]) -> dict:
    return record_summary(protocol, records)


def _log_filter_matches(
    protocol: str,
    logs: dict[str, list[str]],
    state: AppState | None = None,
) -> list[dict]:
    del state
    return log_filter_matches(protocol, logs)


def _protocol_report(enabled: bool) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "targets": [],
        "probes": [],
        "logs": {},
        "coverage": {
            "malformed_probe_sent": False,
            "native_client_probe_sent": False,
            "native_log_observed": False,
            "filter_match": False,
            "external_source_attribution": False,
            "firewall_enforcement": False,
            "telegram_delivery": False,
        },
    }


def _exercise_protocol(
    state: AppState,
    protocol: str,
    *,
    wait_seconds: float,
    full: bool,
    protocols: ClientConfigProvider | None,
    redact: Callable[[str], str],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    plugin_state = state.protocols.get(protocol)
    item = _protocol_report(bool(plugin_state and plugin_state.enabled))
    coverage: dict[str, Any] = item["coverage"]
    if not item["enabled"]:
        item["status"] = "skipped_disabled"
        return item, None
    protocol_targets = _targets(state, protocol)
    item["targets"] = [asdict(target) for target in protocol_targets]
    if not protocol_targets:
        item["status"] = "skipped_no_target"
        return item, None
    before = _offsets()
    since = time.time() - 0.05
    for target in protocol_targets:
        item["probes"].extend(_probe(target))
    coverage["malformed_probe_sent"] = bool(item["probes"])
    if full:
        native_client = _safe_native_probe(
            state,
            protocol,
            protocols=protocols,
        )
        if native_client.get("client_log"):
            native_client["client_log"] = redact(
                str(native_client["client_log"]),
            )
        item["native_client"] = native_client
        coverage["native_client_probe_sent"] = bool(
            native_client.get("triggered"),
        )
    time.sleep(max(0.0, min(_as_float(wait_seconds), 10.0)))
    records = _journal(protocol, since, time.time() + 0.05)
    logs = _new_log_lines(before)
    item.update(_record_summary(protocol, records))
    item["current_filter_matches"].extend(
        _log_filter_matches(protocol, logs, state),
    )
    item["logs"] = {path: len(lines) for path, lines in logs.items()}
    coverage["native_log_observed"] = bool(records or logs)
    coverage["filter_match"] = bool(
        item.get("current_filter_matches") or item.get("protocol_context_matches"),
    )
    if coverage["filter_match"]:
        item["status"] = "filter_match"
    elif records or logs:
        item["status"] = "native_log_unmatched"
    else:
        item["status"] = "no_native_log_output"
    return item, {"journal": records, "logs": logs}


def _safe_native_probe(
    state: AppState,
    protocol: str,
    *,
    protocols: ClientConfigProvider | None,
) -> dict:
    try:
        return _native_client_probe(
            state,
            protocol,
            protocols=protocols,
        )
    except Exception as exc:
        return {
            "status": "client_error",
            "started": False,
            "triggered": False,
            "error_type": exc.__class__.__name__,
        }


def _coverage_summary(report: dict) -> dict:
    enabled_items = [item for item in report["protocols"].values() if item.get("enabled")]
    return {
        "enabled_protocols": len(enabled_items),
        "native_logs": sum(bool(item["coverage"]["native_log_observed"]) for item in enabled_items),
        "filter_matches": sum(bool(item["coverage"]["filter_match"]) for item in enabled_items),
        "native_clients_executed": sum(bool(item["coverage"]["native_client_probe_sent"]) for item in enabled_items),
        "external_test_required": [
            "source attribution from a non-whitelisted public IP",
            "ipset/firewall enforcement from that same IP",
            "Telegram delivery for an actual ALERT or BAN event",
        ],
    }


def run_selftest(
    state: AppState,
    output: str | None = None,
    wait_seconds: float = 2.0,
    *,
    full: bool = False,
    protocols: ClientConfigProvider | None = None,
) -> dict:
    """Probe enabled transports and write a redacted diagnostic archive."""
    if not _is_linux_host():
        raise RuntimeError("AntiDPI selftest must run on the HYDRA Linux host")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = archive_path(output, kind="selftest", stamp=stamp)
    redact = _redactor(state)
    report = {
        "schema": 2,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "safe_local_test": True,
        "mode": "full" if full else "malformed",
        "warning": (
            "Loopback probes test native logging and filters; they "
            "intentionally do not test external source attribution, "
            "firewall bans, or Telegram delivery."
        ),
        "environment": _environment(),
        "protocols": {},
    }
    raw = {}
    for protocol in SUPPORTED_PROTOCOLS:
        item, captured = _exercise_protocol(
            state,
            protocol,
            wait_seconds=wait_seconds,
            full=full,
            protocols=protocols,
            redact=redact,
        )
        report["protocols"][protocol] = item
        if captured is not None:
            raw[protocol] = captured
    report["coverage"] = _coverage_summary(report)
    write_selftest_archive(
        archive,
        report=report,
        raw=raw,
        redact=redact,
        full=full,
    )
    captured_count = sum(
        1 for item in report["protocols"].values() if item.get("status") in {"filter_match", "native_log_unmatched"}
    )
    return {
        "ok": True,
        "archive": str(archive),
        "captured_protocols": captured_count,
        "report": report,
    }


def _all_journal(since: float, until: float) -> list[dict]:
    return all_journal(
        since,
        until,
        host=HOST,
        journal_units=JOURNAL_UNITS,
    )


def _all_new_log_lines(
    before: dict[Path, int],
) -> dict[str, list[str]]:
    return all_new_log_lines(before)


def _runtime_diagnostics() -> dict:
    return runtime_diagnostics(host=HOST)


def _capture_event_summary(records: list[dict]) -> list[dict]:
    return capture_event_summary(records)


def _runtime_delta(before: dict, after: dict) -> dict:
    return runtime_delta(before, after)


def capture_external_tests(
    state: AppState,
    output: str | None = None,
    seconds: float = 120.0,
    *,
    runtime_snapshot: RuntimeSnapshotReader | None = None,
) -> dict:
    """Capture external tests using an injected public runtime snapshot."""
    if not _is_linux_host():
        raise RuntimeError("AntiDPI capture must run on the HYDRA Linux host")
    if runtime_snapshot is None:
        raise ValueError("runtime_snapshot is required")
    duration = max(10.0, min(_as_float(seconds), 600.0))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = archive_path(output, kind="capture", stamp=stamp)
    redact = _redactor(state)
    before = _offsets()
    runtime_before = runtime_snapshot()
    since = time.time()
    print(
        f"AntiDPI capture active for {duration:.0f}s. Run invalid-password clients now from an external IP...",
        flush=True,
    )
    time.sleep(duration)
    until = time.time()
    records = _all_journal(since - 0.1, until + 0.1)
    logs = _all_new_log_lines(before)
    runtime = runtime_snapshot()
    report = {
        "schema": 3,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": "external_capture",
        "duration_seconds": round(until - since, 3),
        "environment": _environment(),
        "journal_records": len(records),
        "log_lines": {path: len(lines) for path, lines in logs.items()},
        "antidpi_runtime": runtime,
        "capture_delta": _runtime_delta(runtime_before, runtime),
        "observed_events": _capture_event_summary(records),
        "runtime_diagnostics": _runtime_diagnostics(),
    }
    write_capture_archive(
        archive,
        report=report,
        records=records,
        logs=logs,
        redact=redact,
    )
    return {
        "ok": True,
        "archive": str(archive),
        "duration_seconds": duration,
    }
