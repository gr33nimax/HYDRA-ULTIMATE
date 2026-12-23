"""Fail2ban: защита SSH и блокировка повторных нарушителей."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path

from hydra.contracts import BackupResource
from hydra.core.host import HOST
from hydra.core.state_models import get_protocol
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.utils.net import host_ip_addresses


F2B_BIN = Path("/usr/bin/fail2ban-client")
JAIL_DIR = Path("/etc/fail2ban/jail.d")
FILTER_DIR = Path("/etc/fail2ban/filter.d")
F2B_LOG = Path("/var/log/fail2ban.log")
AWG_DEBUG_SERVICE = Path("/etc/systemd/system/hydra-awg-fail2ban-debug.service")
ANTIDPI_AWG_DEBUG_SERVICE = Path(
    "/etc/systemd/system/hydra-awg-antidpi-debug.service",
)
AWG_DYNAMIC_DEBUG_PATHS = (
    Path("/sys/kernel/debug/dynamic_debug/control"),
    Path("/proc/dynamic_debug/control"),
)
AWG_LEGACY_NOISY_DEBUG_FUNCTIONS = ("prepare_awg_message",)
_OWNED_FILTERS = (
    "hydra-anytls",
    "hydra-mieru",
    "hydra-trusttunnel",
    "hydra-trusttunnel-quic",
    "hydra-naive",
    "hydra-awg",
    "hydra-portscan",
)
_OWNED_JAILS = (
    "hydra-anytls",
    "hydra-mieru",
    "hydra-trusttunnel",
    "hydra-trusttunnel-quic",
    "hydra-naive",
    "hydra-awg",
    "hydra-sshd",
    "hydra-recidive",
    "hydra-portscan",
)
_OVERRIDABLE_OPTIONS = frozenset({"enabled", "bantime", "findtime", "maxretry"})
_PORTSCAN_RULE = [
    "-p", "tcp", "--syn",
    "-m", "hashlimit", "--hashlimit-above", "15/minute",
    "--hashlimit-burst", "15", "--hashlimit-mode", "srcip",
    "--hashlimit-name", "hydra_portscan",
    "-m", "comment", "--comment", "hydra-portscan-log",
    "-j", "LOG", "--log-prefix", "HYDRA-PORTSCAN ", "--log-level", "4",
]


def _run(
    command: list[str],
    *,
    timeout: int = 20,
    text: bool = False,
) -> subprocess.CompletedProcess:
    try:
        return HOST.run(command, timeout=timeout, text=text)
    except Exception as exc:
        return subprocess.CompletedProcess(
            command,
            1,
            stdout="" if text else b"",
            stderr=str(exc),
        )


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


class Fail2banPlugin(BasePlugin):
    last_error = ""
    meta = PluginMeta(
        name="fail2ban",
        description=(
            "Fail2ban: защита SSH и блокировка повторных нарушителей"
        ),
        category=PluginCategory.SECURITY,
        version="2.3.0",
        required_commands=("systemctl", "iptables"),
        commands=(
            "add_whitelist",
            "remove_whitelist",
            "reset_jails",
            "set_jail_enabled",
            "set_jail_options",
        ),
        queries=("jail_options", "recent_logs"),
        actions=("clear_logs",),
        backup_resources=(
            BackupResource("/etc/fail2ban", "tree"),
            BackupResource(str(AWG_DEBUG_SERVICE), "file"),
            BackupResource(str(ANTIDPI_AWG_DEBUG_SERVICE), "file"),
        ),
    )

    @staticmethod
    def clear_logs() -> tuple[bool, str]:
        """Truncate Fail2ban logs without exposing host paths to the UI."""
        cleared: list[str] = []
        errors: list[str] = []
        for path in (F2B_LOG, Path(f"{F2B_LOG}.1")):
            if not path.exists():
                continue
            try:
                HOST.atomic_write(path, "")
                cleared.append(str(path))
            except Exception as exc:
                errors.append(f"{path.name}: {exc}")
        if errors:
            return False, "; ".join(errors)
        if not cleared:
            return True, "Лог-файлы не найдены"
        return True, f"Очищено: {', '.join(cleared)}"

    def install(self) -> bool:
        if not self._installed():
            update = _run(["apt-get", "update", "-qq"], timeout=180)
            if update.returncode != 0:
                return False
            installed = _run(
                ["apt-get", "install", "-y", "-qq", "fail2ban"],
                timeout=180,
            )
            if installed.returncode != 0 or not self._installed():
                return False
        if not self._write_jails(None):
            return False
        if not self._remove_legacy_portscan_rule():
            return False
        enabled = _run(["systemctl", "enable", "--now", "fail2ban"])
        return enabled.returncode == 0 and self.status().running

    def uninstall(self) -> bool:
        if not self._cleanup_legacy_awg_debug():
            return False
        if not self._remove_legacy_portscan_rule():
            return False
        _run(["systemctl", "disable", "--now", "fail2ban"])
        self._remove_owned_configuration()
        removed = _run(
            ["apt-get", "remove", "-y", "-qq", "fail2ban"],
            timeout=120,
        )
        return removed.returncode == 0 or not self._installed()

    @staticmethod
    def _filters() -> dict[str, str]:
        return {}

    def jail_options(
        self,
        state: PluginStateAccess | None,
    ) -> dict[str, dict[str, str]]:
        jails: dict[str, dict[str, str]] = {
            "hydra-sshd": {
                "enabled": "true",
                "filter": "sshd",
                "backend": "systemd",
                "maxretry": "5",
                "findtime": "600",
                "bantime": "3600",
            },
            "hydra-recidive": {
                "enabled": str(F2B_LOG.exists()).lower(),
                "filter": "recidive",
                "logpath": str(F2B_LOG),
                "maxretry": "3",
                "findtime": "86400",
                "bantime": "604800",
                "banaction": "%(banaction_allports)s",
            },
        }
        if state is not None:
            config = get_protocol(state, "fail2ban").config
            overrides = config.get("jails", {})
            if isinstance(overrides, dict):
                for jail, values in overrides.items():
                    if jail not in jails or not isinstance(values, dict):
                        continue
                    for option, value in values.items():
                        if option == "enabled" and isinstance(value, bool):
                            jails[jail][option] = str(value).lower()
                        elif option in {"bantime", "findtime", "maxretry"}:
                            candidate = str(value)
                            if candidate.isdigit() and int(candidate) > 0:
                                jails[jail][option] = candidate
        return jails

    def set_jail_options(
        self,
        *,
        state: PluginStateAccess,
        jail: str,
        bantime: str,
        findtime: str,
        maxretry: str,
    ) -> bool:
        """Update one supported jail through the desired-state contract."""
        if jail not in self.jail_options(state):
            raise ValueError(f"unsupported fail2ban jail: {jail}")
        values = {
            "bantime": str(bantime),
            "findtime": str(findtime),
            "maxretry": str(maxretry),
        }
        if any(not value.isdigit() or int(value) < 1 for value in values.values()):
            raise ValueError("jail timing values must be positive integers")
        config = get_protocol(state, "fail2ban").config
        current = config.setdefault("jails", {}).setdefault(jail, {})
        if all(current.get(key) == value for key, value in values.items()):
            return False
        current.update(values)
        return True

    def set_jail_enabled(
        self,
        *,
        state: PluginStateAccess,
        jail: str,
        enabled: bool,
    ) -> bool:
        """Enable or disable one supported jail in desired state."""
        if jail not in self.jail_options(state):
            raise ValueError(f"unsupported fail2ban jail: {jail}")
        config = get_protocol(state, "fail2ban").config
        current = config.setdefault("jails", {}).setdefault(jail, {})
        value = bool(enabled)
        if current.get("enabled") is value:
            return False
        current["enabled"] = value
        return True

    def add_whitelist(self, *, state: PluginStateAccess, network: str) -> bool:
        """Add a validated address or network to desired state."""
        normalized = (
            str(ipaddress.ip_network(network, strict=False))
            if "/" in network
            else str(ipaddress.ip_address(network))
        )
        values = get_protocol(state, "fail2ban").config.setdefault(
            "whitelist",
            [],
        )
        if normalized in values:
            return False
        values.append(normalized)
        return True

    def remove_whitelist(
        self,
        *,
        state: PluginStateAccess,
        network: str,
    ) -> bool:
        """Remove one address or network from desired state."""
        values = get_protocol(state, "fail2ban").config.setdefault(
            "whitelist",
            [],
        )
        try:
            target = (
                str(ipaddress.ip_network(network, strict=False))
                if "/" in network
                else str(ipaddress.ip_address(network))
            )
        except ValueError:
            target = network
        if target in values:
            values.remove(target)
            return True
        if network in values:
            values.remove(network)
            return True
        return False

    def reset_jails(self, *, state: PluginStateAccess) -> bool:
        """Drop custom jail overrides; the next apply restores defaults."""
        config = get_protocol(state, "fail2ban").config
        config.pop("jails", None)
        return True

    @staticmethod
    def _valid_whitelist(state: PluginStateAccess | None) -> list[str]:
        result = ["127.0.0.1/8", "::1"]
        ssh_connection = os.environ.get("SSH_CONNECTION", "").split()
        candidates: list[object] = []
        if ssh_connection:
            candidates.append(ssh_connection[0])
        if state is not None:
            candidates.extend(host_ip_addresses((state.network.server_ip,)))
            configured = get_protocol(state, "fail2ban").config.get(
                "whitelist",
                [],
            )
            if isinstance(configured, list):
                candidates.extend(configured)
        else:
            candidates.extend(host_ip_addresses())
        loopback_v4 = ipaddress.ip_network("127.0.0.0/8")
        loopback_v6 = ipaddress.ip_network("::1/128")
        for value in candidates:
            try:
                raw = str(value)
                parsed = (
                    ipaddress.ip_network(raw, strict=False)
                    if "/" in raw
                    else ipaddress.ip_address(raw)
                )
            except ValueError:
                continue
            candidate_net = (
                parsed
                if "/" in str(parsed)
                else ipaddress.ip_network(parsed)
            )
            if (candidate_net.version == 4 and candidate_net.subnet_of(loopback_v4)) or (
                candidate_net.version == 6 and candidate_net.subnet_of(loopback_v6)
            ):
                continue
            normalized = str(parsed)
            if normalized not in result:
                result.append(normalized)
        return result

    @staticmethod
    def _persisted_whitelist() -> list[str]:
        """Read the effective ignoreip values generated for Fail2ban."""
        path = JAIL_DIR / "00-hydra-defaults.local"
        if not path.exists():
            return []
        try:
            content = path.read_text(encoding="utf-8")
        except OSError:
            return []
        values: list[str] = []
        for line in content.splitlines():
            if not re.match(
                r"^\s*ignoreip\s*=",
                line,
                flags=re.IGNORECASE,
            ):
                continue
            for value in line.split("=", 1)[1].split():
                try:
                    normalized = (
                        str(ipaddress.ip_network(value, strict=False))
                        if "/" in value
                        else str(ipaddress.ip_address(value))
                    )
                except ValueError:
                    continue
                if normalized not in values:
                    values.append(normalized)
        return values

    @classmethod
    def effective_whitelist(
        cls,
        state: PluginStateAccess | None,
    ) -> list[str]:
        """Return the union of configured, automatic and on-disk ignoreip."""
        result = cls._valid_whitelist(state)
        for value in cls._persisted_whitelist():
            if value not in result:
                result.append(value)
        return result

    def _write_jails(self, state: PluginStateAccess | None = None) -> bool:
        self.last_error = ""
        JAIL_DIR.mkdir(parents=True, exist_ok=True)
        FILTER_DIR.mkdir(parents=True, exist_ok=True)
        contents: dict[Path, str] = {
            JAIL_DIR / "00-hydra-defaults.local": (
                f"[DEFAULT]\nignoreip = {' '.join(self._valid_whitelist(state))}\n"
            ),
            JAIL_DIR / "zz-hydra-disable-default-sshd.local": "[sshd]\nenabled = false\n",
        }
        for name, content in self._filters().items():
            contents[FILTER_DIR / f"{name}.conf"] = content
        jail_options = self.jail_options(state)
        for name, options in jail_options.items():
            body = "\n".join(f"{key} = {value}" for key, value in options.items())
            contents[JAIL_DIR / f"{name}.local"] = f"[{name}]\n{body}\n"
        obsolete_paths = tuple(
            JAIL_DIR / f"{name}.local"
            for name in (
                "hydra-anytls", "hydra-trusttunnel", "hydra-trusttunnel-quic",
                "hydra-naive", "hydra-singbox", "hydra-mieru", "hydra-portscan",
            )
        ) + tuple(
            FILTER_DIR / f"{name}.conf"
            for name in (
                "hydra-anytls", "hydra-trusttunnel", "hydra-trusttunnel-quic",
                "hydra-naive", "sing-box", "awg-invalid", "hydra-mieru",
                "hydra-portscan",
            )
        )
        backups: dict[Path, bytes | None] = {}
        try:
            for path, content in contents.items():
                backups[path] = path.read_bytes() if path.exists() else None
                _atomic_write(path, content)
            for path in obsolete_paths:
                if path not in backups:
                    backups[path] = path.read_bytes() if path.exists() else None
                path.unlink(missing_ok=True)
            client = shutil.which("fail2ban-client") or str(F2B_BIN)
            check = _run([client, "-t"], timeout=30, text=True)
            if check.returncode != 0:
                raise RuntimeError(
                    check.stderr or check.stdout or "fail2ban configuration test failed",
                )
        except Exception as exc:
            self.last_error = " ".join(str(exc).split())[:600]
            for path, original in backups.items():
                try:
                    if original is None:
                        path.unlink(missing_ok=True)
                    else:
                        temporary = path.with_name(
                            f".{path.name}.{os.getpid()}.rollback",
                        )
                        temporary.write_bytes(original)
                        temporary.replace(path)
                except OSError:
                    pass
            return False
        legacy_sshd = JAIL_DIR / "sshd.local"
        try:
            if legacy_sshd.read_text(encoding="utf-8") == "[sshd]\nenabled = false\n":
                legacy_sshd.unlink()
        except OSError:
            pass
        if state is not None:
            config = get_protocol(state, "fail2ban").config
            overrides = config.get("jails")
            if isinstance(overrides, dict):
                for name in (
                    "hydra-anytls", "hydra-trusttunnel", "hydra-trusttunnel-quic",
                    "hydra-naive", "hydra-mieru", "hydra-awg", "hydra-portscan",
                ):
                    overrides.pop(name, None)
                if not overrides:
                    config.pop("jails", None)
        return True

    @staticmethod
    def _remove_owned_configuration() -> None:
        (JAIL_DIR / "00-hydra-defaults.local").unlink(missing_ok=True)
        (JAIL_DIR / "zz-hydra-disable-default-sshd.local").unlink(missing_ok=True)
        for name in _OWNED_JAILS:
            (JAIL_DIR / f"{name}.local").unlink(missing_ok=True)
        for name in _OWNED_FILTERS:
            (FILTER_DIR / f"{name}.conf").unlink(missing_ok=True)
        legacy_sshd = JAIL_DIR / "sshd.local"
        try:
            if legacy_sshd.read_text(encoding="utf-8") == "[sshd]\nenabled = false\n":
                legacy_sshd.unlink()
        except OSError:
            pass

    def _installed(self) -> bool:
        return F2B_BIN.exists() or shutil.which("fail2ban-client") is not None

    @staticmethod
    def _awg_dynamic_debug_control() -> Path | None:
        return next((path for path in AWG_DYNAMIC_DEBUG_PATHS if path.exists()), None)

    def _cleanup_legacy_awg_debug(self) -> bool:
        """Remove the obsolete Fail2ban AWG debug owner without fighting AntiDPI."""
        control = self._awg_dynamic_debug_control()
        if control is None and not AWG_DEBUG_SERVICE.exists():
            return True
        if control is not None:
            try:
                control.write_text(
                    "\n".join(
                        f"module amneziawg func {function} -p"
                        for function in AWG_LEGACY_NOISY_DEBUG_FUNCTIONS
                    )
                    + "\n",
                    encoding="utf-8",
                )
            except OSError as exc:
                self.last_error = f"Не удалось убрать legacy AmneziaWG debug: {exc}"
                return False
        _run(["systemctl", "disable", "--now", "hydra-awg-fail2ban-debug.service"])
        AWG_DEBUG_SERVICE.unlink(missing_ok=True)
        _run(["systemctl", "daemon-reload"])
        if ANTIDPI_AWG_DEBUG_SERVICE.exists():
            _run(["systemctl", "try-restart", "hydra-awg-antidpi-debug.service"])
        return True

    @staticmethod
    def _remove_legacy_portscan_rule() -> bool:
        """Remove the pre-AntiDPI port-scan LOG rule during upgrades."""
        if shutil.which("iptables") is None:
            return True
        check = _run(["iptables", "-C", "INPUT", *_PORTSCAN_RULE])
        for _ in range(32):
            if check.returncode != 0:
                return True
            if _run(["iptables", "-D", "INPUT", *_PORTSCAN_RULE]).returncode != 0:
                return False
            check = _run(["iptables", "-C", "INPUT", *_PORTSCAN_RULE])
        return True

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        return ConfigFragment()

    def restore_defaults(self, state: PluginStateAccess) -> bool:
        """Restore generated jail defaults without changing service state."""
        if not self._installed():
            self.last_error = "fail2ban-client не найден"
            return False
        protocol = get_protocol(state, "fail2ban")
        marker = object()
        previous_jails = protocol.config.pop("jails", marker)
        was_running = self.status().running
        if not self._write_jails(state):
            if previous_jails is not marker:
                protocol.config["jails"] = previous_jails
            return False
        applied = self._cleanup_legacy_awg_debug()
        if applied:
            applied = self._remove_legacy_portscan_rule()
            if not applied:
                self.last_error = (
                    "Не удалось удалить устаревшее правило portscan из iptables"
                )
        if applied and was_running:
            reload_result = _run(["fail2ban-client", "reload"], timeout=20)
            if reload_result.returncode != 0 or not self.status().running:
                restart = _run(["systemctl", "restart", "fail2ban"], timeout=30)
                applied = restart.returncode == 0 and self.status().running
                if not applied:
                    detail = (
                        restart.stderr
                        or restart.stdout
                        or "служба не перешла в active"
                    )
                    self.last_error = " ".join(str(detail).split())[:600]
        if applied:
            return True
        if previous_jails is not marker:
            protocol.config["jails"] = previous_jails
        self._write_jails(state)
        self._cleanup_legacy_awg_debug()
        if was_running:
            _run(["fail2ban-client", "reload"], timeout=20)
        return False

    def apply(self, state: PluginStateAccess) -> bool:
        if not self._installed() or not self._write_jails(state):
            return False
        if not self._cleanup_legacy_awg_debug():
            return False
        if not self._remove_legacy_portscan_rule():
            return False
        reload_result = _run(["fail2ban-client", "reload"], timeout=20)
        if reload_result.returncode != 0 or not self.status().running:
            restart = _run(["systemctl", "restart", "fail2ban"], timeout=30)
            if restart.returncode != 0:
                return False
        return self.status().running

    def snapshot(self, state: PluginStateAccess):
        def collect(directory: Path, prefixes: tuple[str, ...]):
            result = {}
            if directory.exists():
                for path in directory.iterdir():
                    if path.is_file() and path.name.startswith(prefixes):
                        result[str(path)] = path.read_bytes()
            return result

        return {
            "jails": collect(JAIL_DIR, _OWNED_JAILS),
            "filters": collect(FILTER_DIR, _OWNED_FILTERS),
            "awg_service": (
                AWG_DEBUG_SERVICE.read_bytes()
                if AWG_DEBUG_SERVICE.exists()
                else None
            ),
            "running": self.status().running,
        }

    def rollback(self, state: PluginStateAccess, snapshot) -> bool:
        previous = snapshot or {}
        for directory, key, prefixes in (
            (JAIL_DIR, "jails", _OWNED_JAILS),
            (FILTER_DIR, "filters", _OWNED_FILTERS),
        ):
            directory.mkdir(parents=True, exist_ok=True)
            for path in directory.iterdir():
                if path.is_file() and path.name.startswith(prefixes):
                    path.unlink(missing_ok=True)
            for name, content in previous.get(key, {}).items():
                path = Path(name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
        service = previous.get("awg_service")
        if service is None:
            AWG_DEBUG_SERVICE.unlink(missing_ok=True)
        else:
            AWG_DEBUG_SERVICE.parent.mkdir(parents=True, exist_ok=True)
            AWG_DEBUG_SERVICE.write_bytes(service)
        result = (
            _run(["fail2ban-client", "reload"], timeout=20)
            if previous.get("running")
            else _run(["systemctl", "stop", "fail2ban"])
        )
        return result.returncode == 0

    def status(self, state: PluginStateAccess | None = None) -> PluginStatus:
        installed = self._installed()
        running = False
        banned = 0
        if installed:
            active = _run(["systemctl", "is-active", "fail2ban"], text=True)
            running = active.returncode == 0 and active.stdout.strip() == "active"
            if running:
                overall = _run(
                    ["fail2ban-client", "status"],
                    timeout=10,
                    text=True,
                )
                match = re.search(r"Jail list:\s*(.*)", overall.stdout)
                if match:
                    for jail in (
                        item.strip() for item in match.group(1).split(",")
                    ):
                        if not jail:
                            continue
                        detail = _run(
                            ["fail2ban-client", "status", jail],
                            timeout=10,
                            text=True,
                        )
                        current = re.search(
                            r"Currently banned:\s*(\d+)",
                            detail.stdout,
                        )
                        if current:
                            banned += int(current.group(1))
        return PluginStatus(
            installed=installed,
            enabled=running,
            running=running,
            info={"banned_ips": banned},
        )

    def recent_logs(self, *, limit: int = 5000) -> list[str]:
        """Return recent Fail2ban records without leaking its log path."""
        bounded = max(1, min(int(limit), 10000))
        try:
            lines = F2B_LOG.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
            if lines:
                return lines[-bounded:]
        except OSError:
            pass
        result = _run(
            ["journalctl", "-u", "fail2ban", "-n", str(bounded), "--no-pager", "-o", "short-iso"],
            timeout=15,
            text=True,
        )
        return str(result.stdout or "").splitlines()

    def traffic(self, state: PluginStateAccess) -> dict[str, int]:
        return {}

    def on_enable(self, state: PluginStateAccess) -> None:
        """Central apply renders the effective runtime whitelist."""

    def on_disable(self, state: PluginStateAccess) -> None:
        if not self._cleanup_legacy_awg_debug():
            raise RuntimeError("AmneziaWG dynamic debug could not be disabled")
        if not self._remove_legacy_portscan_rule():
            raise RuntimeError("Fail2ban port-scan log rule could not be removed")
        stopped = _run(["systemctl", "stop", "fail2ban"])
        if stopped.returncode != 0:
            raise RuntimeError("Fail2ban could not be stopped")
