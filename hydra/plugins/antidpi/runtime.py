"""Injected systemd, host runtime adapter, and state persistence for AntiDPI."""

# audit: allow-generated-runtime-subprocess
from __future__ import annotations

import copy
import ipaddress
import json
import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from hydra.contracts.coercion import as_int as _as_int
from hydra.core.install_layout import python_executable
from hydra.plugins.antidpi.firewall import SET_V4, SET_V6, FirewallAdapter
from hydra.plugins.antidpi.model import ban_duration, expire_bans

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows development hosts
    fcntl = None

# AmneziaWG kernel debug hooks owned by earlier versions. AntiScan does not
# observe AmneziaWG at all, so these names survive only to switch the hooks
# back off on an upgraded host.
AWG_DEBUG_FUNCTIONS = (
    "wg_receive_handshake_packet",
    "wg_noise_handshake_consume_initiation",
    "prepare_awg_message",
)


def empty_state() -> dict:
    """Return a fresh backward-compatible runtime state."""
    return {
        "banned": {},
        "scores": {},
        "events": 0,
        "whitelist": [],
        "history": [],
        "ban_counts": {},
    }


class AntiDPIStateCorruptError(RuntimeError):
    """The persisted AntiDPI state was quarantined and needs recovery."""


def load_cursor(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()[:4096]
    except OSError:
        return ""


def store_cursor(path: Path, cursor: str) -> None:
    cursor = cursor.strip()[:4096]
    try:
        if not cursor:
            path.unlink(missing_ok=True)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(cursor + "\n", encoding="utf-8")
        temporary.replace(path)
    except OSError:
        pass


@contextmanager
def lock_state_file(path: Path) -> Iterator[None]:
    """Serialize read-modify-write operations for one state path."""
    if fcntl is None:
        yield
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_file = path.with_suffix(".lock").open("w", encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"could not lock AntiDPI state: {exc}") from exc
    try:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
        except OSError as exc:
            raise RuntimeError(f"could not lock AntiDPI state: {exc}") from exc
        try:
            yield
        finally:
            try:
                fcntl.flock(lock_file, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        try:
            lock_file.close()
        except OSError:
            pass


class AntiDPIStateStore:
    """Small explicit store used by the plugin and diagnostic composition."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            if self.degraded():
                raise AntiDPIStateCorruptError(
                    "AntiDPI state is quarantined; restore a valid state file",
                )
            return empty_state()
        except OSError:
            raise
        except ValueError:
            self._quarantine_corrupt()
            raise AntiDPIStateCorruptError(
                "AntiDPI state is corrupt and was quarantined",
            )
        if isinstance(data, dict):
            return data
        self._quarantine_corrupt()
        raise AntiDPIStateCorruptError(
            "AntiDPI state root is not an object and was quarantined",
        )

    def degraded(self) -> bool:
        """Return whether a quarantined state awaits explicit recovery."""
        return not self.path.exists() and any(
            self.path.parent.glob(f"{self.path.name}.corrupt-*")
        )

    def _quarantine_corrupt(self) -> None:
        try:
            quarantine = self.path.with_name(
                f"{self.path.name}.corrupt-{time.time_ns()}",
            )
            self.path.replace(quarantine)
        except OSError:
            pass

    def save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".json.tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        temporary.replace(self.path)

    def snapshot(self) -> dict:
        """Return a detached state view suitable for application queries."""
        return copy.deepcopy(self.load())


def _is_true(value: object) -> bool:
    """Return True only for the JSON boolean ``true``."""
    return isinstance(value, bool) and value


class HostCommands(Protocol):
    def which(self, executable: str) -> str | None:
        """Return the resolved path of an executable, or ``None``."""
        ...


CommandRunner = Callable[..., object]
FailureReporter = Callable[[str], bool]


@dataclass(frozen=True)
class RuntimePaths:
    state: Path
    script: Path
    service: Path
    awg_debug_service: Path
    awg_debug_controls: tuple[Path, ...]
    project_root: Path


class AntiDPIRuntime(FirewallAdapter):
    """Privileged AntiDPI operations behind injected host ports."""

    def __init__(
        self,
        *,
        run: CommandRunner,
        host: HostCommands,
        fail: FailureReporter,
        paths: RuntimePaths,
    ) -> None:
        super().__init__(run=run, fail=fail)
        self.host = host
        self.paths = paths

    def install_dependencies(self, missing: list[str]) -> None:
        packages = []
        if any(name in missing for name in ("ipset", "iptables", "ip6tables")):
            packages.extend(("ipset", "iptables"))
        for command, timeout in (
            (["apt-get", "install", "-y", "-qq", *packages], 180),
            (["dnf", "install", "-y", "-q", *packages], 180),
            (["yum", "install", "-y", "-q", *packages], 180),
            (["apk", "add", "--no-cache", *packages], 180),
            (["pacman", "-S", "--noconfirm", *packages], 180),
        ):
            if not packages or self.host.which(command[0]) is None:
                continue
            result = self.run(command, text=True, timeout=timeout)
            if getattr(result, "returncode", 1) == 0:
                return
            self.fail(
                self.result_error(
                    result,
                    "установка firewall dependencies",
                ),
            )

    def remove_awg_debug_artifacts(self) -> bool:
        """Undo the AmneziaWG debug service owned by earlier versions."""
        control = next(
            (path for path in self.paths.awg_debug_controls if path.exists()),
            None,
        )
        if control is not None:
            try:
                control.write_text(
                    "".join(f"module amneziawg func {name} -p\n" for name in AWG_DEBUG_FUNCTIONS),
                    encoding="utf-8",
                )
            except OSError:
                pass
        service = self.paths.awg_debug_service
        self.run(["systemctl", "disable", "--now", service.name])
        try:
            service.unlink(missing_ok=True)
        except OSError:
            return False
        self.run(["systemctl", "daemon-reload"])
        return not service.exists()

    def restore_bans(self, store: AntiDPIStateStore) -> bool:
        now = time.time()
        with lock_state_file(store.path):
            data = store.load()
            banned = data.get("banned", {})
            if not isinstance(banned, dict):
                return False
            ok = True
            for raw, metadata in list(banned.items()):
                restored = self._restore_one(raw, metadata, now=now)
                if restored is None:
                    banned.pop(raw, None)
                else:
                    ok = restored and ok
            data["banned"] = banned
            expire_bans(data, now=now)
            store.save(data)
            return ok

    def _restore_one(
        self,
        raw: str,
        metadata: object,
        *,
        now: float,
    ) -> bool | None:
        try:
            address = ipaddress.ip_address(raw)
            mapping = metadata if isinstance(metadata, dict) else {}
            banned_at = float(mapping.get("at", 0))
            duration = ban_duration(metadata)
        except (ValueError, TypeError):
            return None
        permanent = _is_true(mapping.get("permanent"))
        remaining = 0 if permanent else _as_int(duration - max(0, now - banned_at))
        if not permanent and remaining <= 0:
            return None
        set_name = SET_V6 if address.version == 6 else SET_V4
        result = self.run(
            [
                "ipset",
                "add",
                set_name,
                address.compressed,
                "timeout",
                str(remaining),
                "-exist",
            ],
            text=True,
        )
        if getattr(result, "returncode", 1) != 0:
            self.fail(self.result_error(result, f"восстановление бана {address.compressed}"))
            return False
        return True

    def write_service(self) -> None:
        self.paths.script.parent.mkdir(parents=True, exist_ok=True)
        wrapper = (
            "#!/usr/bin/env python3\n"
            "import sys\n"
            f"sys.path.insert(0, {str(self.paths.project_root)!r})\n"
            "from hydra.entrypoints.antidpi_agent import main\n"
            "main()\n"
        )
        self.paths.script.write_text(wrapper, encoding="utf-8")
        self.paths.script.chmod(0o755)
        self.paths.service.parent.mkdir(parents=True, exist_ok=True)
        self.paths.service.write_text(
            self._service_unit(),
            encoding="utf-8",
        )

    def _service_unit(self) -> str:
        executable = python_executable(self.paths.project_root)
        return f"""[Unit]
Description=HYDRA Anti-DPI probe detector
After=network-online.target caddy-l4.service
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
WorkingDirectory={self.paths.project_root}
ExecStart={executable} {self.paths.script}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
# iptables serializes host-wide updates through /run/xtables.lock.
ReadWritePaths=/var/lib/hydra /var/log/caddy-l4 /run
# AF_INET/AF_INET6 are required for outbound Telegram HTTPS notifications.
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
# The ipset match extension opens a netlink socket while iptables parses
# `-m set --match-set`.  With CAP_NET_ADMIN alone every -C and -I fails with
# "Can't open socket to ipset", so reconciliation reports a failure and a lost
# DROP rule could never be re-installed.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
"""
