"""Targets, network/native probes, and external capture helpers for AntiDPI self-tests."""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import tarfile
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from hydra.contracts.coercion import as_int as _as_int
from hydra.core.state_models import AppState, User
from hydra.plugins.antidpi.model import decode_log_message, parse_protocol_line
from hydra.utils.commands import CommandError

SUPPORTED_PROTOCOLS = ("snell",)
JOURNAL_UNITS = {
    "snell": ("sing-box",),
}


@dataclass(frozen=True)
class Target:
    transport: str
    port: int
    host: str = "127.0.0.1"
    sni: str = ""


def targets(
    state: AppState,
    protocol: str,
    *,
    effective_port: Callable[[str, AppState], int],
) -> list[Target]:
    """Return local endpoints that exercise one enabled protocol parser."""
    del effective_port
    if protocol != "snell":
        return []
    plugin_state = state.protocols.get(protocol)
    config = plugin_state.config if plugin_state else {}
    ports = {_as_int((user.credentials.get("snell") or {}).get("port", 0)) for user in state.users if not user.blocked}
    ports.discard(0)
    if not ports:
        if plugin_state is not None:
            ports.add(_as_int(plugin_state.port))
        if not ports and isinstance(config, dict):
            ports.add(_as_int(config.get("port", 0)))
    ports.discard(0)
    return [Target("tcp", port) for port in sorted(ports)[:3]]


PAYLOADS = (
    b"HYDRA-ANTIDPI-SELFTEST\r\n",
    b"GET /__hydra_antidpi_selftest__ HTTP/1.1\r\nHost: invalid.local\r\nConnection: close\r\n\r\n",
    (
        b"CONNECT selftest.invalid:443 HTTP/1.1\r\n"
        b"Host: selftest.invalid:443\r\n"
        b"Proxy-Authorization: Basic aW52YWxpZDppbnZhbGlk\r\n"
        b"Connection: close\r\n\r\n"
    ),
    b"\x16\x03\x03\x00\x08INVALID!",
    b"\x00\xff\x00\xffHYDRA-INVALID-HANDSHAKE",
)
SINGBOX_CLIENT_PROTOCOLS = {
    "anytls",
    "trusttunnel",
    "shadowtls",
    "hysteria2",
    "mieru",
    "naive",
    "snell",
    "vless",
}


class ClientConfigProvider(Protocol):
    """Public protocol boundary needed by the diagnostic client."""

    def client_config(
        self,
        state: AppState,
        name: str,
        user: User,
        **parameters: object,
    ) -> str: ...


class ProbeHost(Protocol):
    """Runtime dependencies the probes need from the host adapter."""

    def which(self, executable: str) -> str | None:
        """Return the resolved path of an executable, or ``None``."""
        ...

    def run(
        self,
        args: Sequence[object],
        **options: Any,
    ) -> "subprocess.CompletedProcess[str]":
        """Run one command under the host's timeout and redaction policy."""
        ...

    def popen(
        self,
        args: Sequence[object],
        **options: Any,
    ) -> "subprocess.Popen[str]":
        """Start one child process under the host's policy."""
        ...


def probe(
    target: Target,
    timeout: float = 0.8,
    extra_payloads: tuple[bytes, ...] = (),
) -> list[dict]:
    """Send bounded malformed payloads to one local target."""
    results = []
    for payload in (*PAYLOADS, *extra_payloads):
        started = time.monotonic()
        error = ""
        try:
            if target.transport == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(timeout)
                    sock.sendto(payload, (target.host, target.port))
            else:
                with socket.create_connection(
                    (target.host, target.port),
                    timeout=timeout,
                ) as raw:
                    stream = raw
                    if target.transport == "tls":
                        context = ssl.create_default_context()
                        context.check_hostname = False
                        context.verify_mode = ssl.CERT_NONE
                        stream = context.wrap_socket(
                            raw,
                            server_hostname=target.sni,
                        )
                    stream.sendall(payload)
                    try:
                        stream.recv(256)
                    except (OSError, TimeoutError):
                        pass
        except (OSError, ssl.SSLError) as exc:
            error = f"{exc.__class__.__name__}: {exc}"
        results.append(
            {
                "transport": target.transport,
                "host": target.host,
                "port": target.port,
                "sni": target.sni,
                "payload_bytes": len(payload),
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "error": error,
            },
        )
    return results


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        try:
            return int(listener.getsockname()[1])
        except (TypeError, ValueError, IndexError, OSError):
            return 0


def invalid_client_config(
    state: AppState,
    protocol: str,
    listen_port: int,
    *,
    protocols: ClientConfigProvider | None,
) -> tuple[dict | None, str]:
    """Build an ephemeral invalid client through the public protocol service."""
    if protocol not in SINGBOX_CLIENT_PROTOCOLS:
        return None, "native_client_unavailable"
    if protocols is None:
        return None, "protocol_service_unavailable"
    user = next(
        (candidate for candidate in state.users if not candidate.blocked),
        None,
    )
    if user is None:
        return None, "no_unblocked_user"
    try:
        config = json.loads(protocols.client_config(state, protocol, user))
    except (TypeError, ValueError) as exc:
        return None, f"invalid_generated_config: {exc}"
    except Exception as exc:
        return None, f"client_generation_failed: {exc.__class__.__name__}"
    if not isinstance(config, dict) or not isinstance(
        config.get("outbounds"),
        list,
    ):
        return None, "client_config_unavailable"
    changed = _invalidate_outbounds(config, protocol)
    if not changed:
        return None, "credential_field_unavailable"
    config["inbounds"] = [
        {
            "type": "mixed",
            "tag": "hydra-selftest-in",
            "listen": "127.0.0.1",
            "listen_port": listen_port,
        },
    ]
    config.setdefault("log", {})["level"] = "debug"
    return config, "ready"


def _invalidate_outbounds(config: dict, protocol: str) -> bool:
    changed = False
    accepted_types = {protocol} if protocol != "shadowtls" else {"shadowtls", "trojan"}
    for outbound in config["outbounds"]:
        if not isinstance(outbound, dict) or outbound.get("type") not in accepted_types:
            continue
        outbound["server"] = "127.0.0.1"
        for field in ("password", "username", "psk", "uuid"):
            if field in outbound:
                outbound[field] = f"HYDRA-INVALID-{field.upper()}"
                changed = True
        tls = outbound.get("tls")
        if isinstance(tls, dict):
            tls["insecure"] = True
    return changed


def socks_trigger(port: int) -> str:
    try:
        with socket.create_connection(
            ("127.0.0.1", port),
            timeout=1.5,
        ) as stream:
            stream.sendall(b"\x05\x01\x00")
            if stream.recv(2) != b"\x05\x00":
                return "SOCKS negotiation rejected"
            stream.sendall(b"\x05\x01\x00\x01\x01\x01\x01\x01\x00\x50")
            stream.settimeout(2.0)
            stream.recv(32)
        return ""
    except (OSError, TimeoutError) as exc:
        return f"{exc.__class__.__name__}: {exc}"


def client_environment() -> dict[str, str]:
    environment = dict(os.environ)
    environment["ENABLE_DEPRECATED_LEGACY_DNS_SERVERS"] = "true"
    environment["ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER"] = "true"
    return environment


def native_client_probe(
    state: AppState,
    protocol: str,
    *,
    protocols: ClientConfigProvider | None,
    host: ProbeHost,
    config_builder: Callable[
        [AppState, str, int, ClientConfigProvider | None],
        tuple[dict | None, str],
    ],
) -> dict:
    if protocol == "naive":
        return native_naive_probe(state, host=host)
    executable = host.which("sing-box")
    if not executable:
        return {"status": "missing_sing_box", "started": False}
    listen_port = free_tcp_port()
    config, status = config_builder(
        state,
        protocol,
        listen_port,
        protocols,
    )
    if config is None:
        return {"status": status, "started": False}
    return _run_native_client(
        executable,
        config,
        listen_port,
        protocol=protocol,
        host=host,
    )


def _run_native_client(
    executable: str,
    config: dict,
    listen_port: int,
    *,
    protocol: str,
    host: ProbeHost,
) -> dict:
    with tempfile.TemporaryDirectory(
        prefix=f"hydra-{protocol}-client-",
    ) as temp_name:
        path = Path(temp_name) / "client.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        path.chmod(0o600)
        environment = client_environment()
        check = host.run(
            [executable, "check", "-c", str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            env=environment,
        )
        if check.returncode != 0:
            detail = (check.stderr or check.stdout or "config check failed").strip()[-1000:]
            return {
                "status": "config_rejected",
                "started": False,
                "client_log": detail,
            }
        process = host.popen(
            [executable, "run", "-c", str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=environment,
        )
        return _drive_native_client(process, listen_port)


def _drive_native_client(process, listen_port: int) -> dict:
    trigger_error = "client listener did not start"
    triggered = False
    output = ""
    try:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and process.poll() is None:
            trigger_error = socks_trigger(listen_port)
            if not trigger_error.startswith("ConnectionRefusedError"):
                triggered = True
                break
            time.sleep(0.05)
        time.sleep(0.5)
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            output, _ = process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate(timeout=2)
    return {
        "status": "executed" if triggered else "client_failed",
        "started": True,
        "triggered": triggered,
        "returncode": process.returncode,
        "trigger_error": trigger_error,
        "client_log": str(output or "")[-2000:],
    }


def native_naive_probe(state: AppState, *, host: ProbeHost) -> dict:
    """Exercise Caddy Naive directly when sing-box lacks its client."""
    executable = host.which("curl")
    domain = str(state.network.domain or "").strip()
    if not executable:
        return {
            "status": "missing_curl",
            "started": False,
            "triggered": False,
        }
    if not domain:
        return {
            "status": "missing_domain",
            "started": False,
            "triggered": False,
        }
    result = host.run(
        [
            executable,
            "--silent",
            "--show-error",
            "--output",
            "/dev/null",
            "--max-time",
            "5",
            "--proxy-insecure",
            "--resolve",
            f"{domain}:443:127.0.0.1",
            "--proxy",
            f"https://HYDRA-INVALID:HYDRA-INVALID@{domain}:443",
            "http://selftest.invalid/__hydra_antidpi_selftest__",
        ],
        capture_output=True,
        text=True,
        timeout=8,
    )
    return {
        "status": "executed",
        "started": True,
        "triggered": True,
        "returncode": result.returncode,
        "client_log": str(result.stderr or result.stdout or "")[-1000:],
    }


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
