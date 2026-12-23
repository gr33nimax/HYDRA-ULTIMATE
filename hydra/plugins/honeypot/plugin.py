"""Honeypot: TCP-ловушка с проверяемым IPv4/IPv6 firewall-баном."""
# audit: allow-generated-runtime-subprocess
from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import shutil
import subprocess
import textwrap
import time
from pathlib import Path

from hydra.contracts import BackupResource
from hydra.core.host import HOST
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.utils.net import host_ip_addresses


HONEYPOT_SCRIPT = Path("/usr/local/bin/hydra-honeypot.py")
HONEYPOT_SERVICE = Path("/etc/systemd/system/hydra-honeypot.service")
HONEYPOT_STATE = Path("/var/lib/hydra/honeypot.json")
HONEYPOT_LOG = Path("/var/log/hydra-honeypot.log")
HONEYPOT_LOGROTATE = Path("/etc/logrotate.d/hydra-honeypot")
HONEYPOT_PORT = 9999
_FW_COMMENT = "hydra-honeypot-ban"
_PORT_COMMENT = "hydra-honeypot-port"
_SCRIPT_TEMPLATE = textwrap.dedent("""\
    #!/usr/bin/env python3
    import fcntl
    import ipaddress
    import json
    import os
    import socket
    import subprocess
    import time
    from contextlib import contextmanager
    from datetime import datetime, timezone
    from pathlib import Path

    PORT = __PORT__
    WHITELIST = [ipaddress.ip_network(item, strict=False) for item in __WHITELIST__]
    LOG = Path(__LOG__)
    STATE = Path(__STATE__)
    STATE_LOCK = STATE.with_suffix(".lock")
    COMMENT = __COMMENT__
    LOG.parent.mkdir(parents=True, exist_ok=True)
    STATE.parent.mkdir(parents=True, exist_ok=True)

    def log(message):
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with LOG.open("a", encoding="utf-8") as handle:
            handle.write(f"[{timestamp}] {message}\\n")

    @contextmanager
    def state_lock():
        with STATE_LOCK.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def load_state():
        try:
            return json.loads(STATE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"port": PORT, "whitelist": __WHITELIST__, "banned": {}}

    def save_state(data):
        temporary = STATE.with_name(f".{STATE.name}.{os.getpid()}.tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        temporary.replace(STATE)

    def firewall_spec(ip):
        address = ipaddress.ip_address(ip)
        binary = "ip6tables" if address.version == 6 else "iptables"
        spec = ["-s", ip, "-m", "comment", "--comment", COMMENT, "-j", "DROP"]
        return binary, spec

    def ensure_firewall_ban(ip):
        binary, spec = firewall_spec(ip)
        try:
            check = subprocess.run(
                [binary, "-C", "INPUT", *spec], timeout=10,
                capture_output=True, check=False,
            )
            if check.returncode == 0:
                return True, binary
            result = subprocess.run(
                [binary, "-I", "INPUT", "1", *spec], timeout=10,
                capture_output=True, check=False,
            )
            return result.returncode == 0, binary
        except (OSError, subprocess.TimeoutExpired):
            return False, binary

    def _ban_locked(ip):
        data = load_state()
        if ip in data.setdefault("banned", {}):
            ok, backend = ensure_firewall_ban(ip)
            log(f"VERIFY {ip} backend={backend} result={'OK' if ok else 'FAIL'}")
            return ok
        ok, backend = ensure_firewall_ban(ip)
        log(f"BAN {ip} backend={backend} result={'OK' if ok else 'FAIL'}")
        if not ok:
            return False
        data["banned"][ip] = {
            "banned_at": datetime.now(timezone.utc).isoformat(),
            "source": "honeypot",
            "backend": backend,
        }
        save_state(data)
        return True

    def ban(ip):
        with state_lock():
            return _ban_locked(ip)

    with state_lock():
        for existing_ip in list(load_state().get("banned", {})):
            ok, backend = ensure_firewall_ban(existing_ip)
            log(f"RESTORE {existing_ip} backend={backend} result={'OK' if ok else 'FAIL'}")

    def open_listener():
        if socket.has_ipv6:
            try:
                srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                except OSError:
                    pass
                srv.bind(("::", PORT))
                return srv
            except OSError:
                try:
                    srv.close()
                except Exception:
                    pass
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", PORT))
        return srv

    server = open_listener()
    server.listen(64)
    server.settimeout(5)
    log(f"Honeypot listening on TCP/{PORT}")

    while True:
        try:
            connection, peer = server.accept()
            connection.close()
            ip = peer[0].removeprefix("::ffff:")
            address = ipaddress.ip_address(ip)
            if any(address in network for network in WHITELIST):
                log(f"SKIP {ip} (whitelist)")
                continue
            log(f"CONNECT {ip}:{peer[1]}")
            ban(ip)
        except socket.timeout:
            continue
        except Exception as exc:
            log(f"ERROR {type(exc).__name__}: {exc}")
            time.sleep(1)
""")


def _run(
    command: list[str],
    *,
    text: bool = False,
    timeout: int = 20,
) -> subprocess.CompletedProcess:
    try:
        return HOST.run(command, text=text, timeout=timeout)
    except Exception as exc:
        return subprocess.CompletedProcess(
            command,
            1,
            stdout="" if text else b"",
            stderr=str(exc),
        )


class HoneypotPlugin(BasePlugin):
    last_error = ""
    meta = PluginMeta(
        name="honeypot",
        description=(
            "Honeypot: TCP-ловушка с проверяемым IPv4/IPv6 firewall-баном"
        ),
        category=PluginCategory.SECURITY,
        version="2.1.0",
        central_apply=False,
        required_commands=("python3", "systemctl"),
        commands=(
            "set_port",
            "add_whitelist",
            "remove_whitelist",
            "unban_address",
        ),
        queries=("management_snapshot", "recent_logs"),
        actions=("unban",),
        backup_resources=(
            BackupResource(str(HONEYPOT_SERVICE), "file"),
            BackupResource(str(HONEYPOT_LOGROTATE), "file"),
        ),
    )

    def install(self) -> bool:
        return (
            shutil.which("python3") is not None
            and shutil.which("systemctl") is not None
        )

    def uninstall(self) -> bool:
        config = self._load_state()
        ok = self._remove_service(close_port=True)
        for ip in list(config.get("banned", {})):
            ok = self._unban_ip(ip) and ok
        if ok:
            HONEYPOT_STATE.unlink(missing_ok=True)
        HONEYPOT_LOGROTATE.unlink(missing_ok=True)
        return ok

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        return ConfigFragment()

    def snapshot(self, state: PluginStateAccess):
        def read(path: Path):
            return path.read_bytes() if path.exists() else None

        return {
            "script": read(HONEYPOT_SCRIPT),
            "service": read(HONEYPOT_SERVICE),
            "logrotate": read(HONEYPOT_LOGROTATE),
            "state": read(HONEYPOT_STATE),
            "port": int(self._load_state().get("port", HONEYPOT_PORT)),
            "running": self.status().running,
        }

    def rollback(self, state: PluginStateAccess, snapshot) -> bool:
        from hydra.utils import firewall

        previous = snapshot or {}
        current_port = int(self._load_state().get("port", HONEYPOT_PORT))
        prev_port = previous.get("port")
        for key, path in (
            ("script", HONEYPOT_SCRIPT),
            ("service", HONEYPOT_SERVICE),
            ("logrotate", HONEYPOT_LOGROTATE),
            ("state", HONEYPOT_STATE),
        ):
            content = previous.get(key)
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(path.suffix + ".rollback")
                tmp.write_bytes(content)
                tmp.replace(path)
        _run(["systemctl", "daemon-reload"])
        if previous.get("service") is None:
            firewall.close_tcp(current_port, _PORT_COMMENT)
        elif prev_port is not None and int(prev_port) != current_port:
            firewall.close_tcp(current_port, _PORT_COMMENT)
            if not firewall.port_is_open("tcp", int(prev_port)):
                firewall.open_tcp(int(prev_port), _PORT_COMMENT)
        if previous.get("running"):
            result = _run(["systemctl", "restart", "hydra-honeypot"])
            return result.returncode == 0
        if previous.get("service") is not None:
            result = _run(["systemctl", "stop", "hydra-honeypot"])
            return result.returncode == 0
        return True

    def apply(self, state: PluginStateAccess) -> bool:
        from hydra.utils import firewall

        config = self._load_state()
        self._sync_host_whitelist(config, state)
        port = int(config["port"])
        previous_port = None
        try:
            service_text = HONEYPOT_SERVICE.read_text(encoding="utf-8")
            match = re.search(
                r"Description=Hydra Honeypot Port (\d+)",
                service_text,
            )
            if match:
                previous_port = int(match.group(1))
        except OSError:
            pass
        previous_script = None
        try:
            previous_script = HONEYPOT_SCRIPT.read_bytes()
        except OSError:
            pass
        if not self.status().running:
            return self._install_service(port, config["whitelist"])
        if previous_port is not None and previous_port != port:
            if not self._install_service(port, config["whitelist"]):
                return False
            firewall.close_tcp(previous_port, _PORT_COMMENT)
        else:
            self._write_script(port, config["whitelist"])
        try:
            if (
                previous_script is not None
                and previous_port in (None, port)
                and HONEYPOT_SCRIPT.read_bytes() == previous_script
            ):
                return True
        except OSError:
            pass
        restarted = _run(["systemctl", "restart", "hydra-honeypot"])
        if restarted.returncode != 0 or not self._wait_until_stably_running():
            self.last_error = self._service_diagnostics()
            return False
        self.last_error = ""
        return True

    def _service_diagnostics(self) -> str:
        result = _run(
            ["journalctl", "-u", "hydra-honeypot", "-n", "8", "--no-pager", "-o", "cat"],
            text=True,
        )
        lines = [
            line.strip()
            for line in str(result.stdout or result.stderr or "").splitlines()
            if line.strip()
        ]
        return " | ".join(lines[-3:])[:600] or "служба не перешла в active"

    def _wait_until_stably_running(self) -> bool:
        for _ in range(10):
            if self.status().running:
                time.sleep(1)
                if self.status().running:
                    return True
            time.sleep(0.2)
        return False

    def status(self, state: PluginStateAccess | None = None) -> PluginStatus:
        result = _run(["systemctl", "is-active", "hydra-honeypot"], text=True)
        active = result.returncode == 0 and result.stdout.strip() == "active"
        runtime_state = self._load_state()
        return PluginStatus(
            installed=HONEYPOT_SCRIPT.exists(),
            enabled=active,
            running=active,
            port=runtime_state.get("port", HONEYPOT_PORT),
            info={"banned_ips": len(runtime_state.get("banned", {}))},
        )

    @staticmethod
    def _normalize_whitelist(values: list[object]) -> list[str]:
        result = ["127.0.0.0/8", "::1/128"]
        for value in values:
            try:
                network = ipaddress.ip_network(str(value), strict=False)
            except ValueError:
                try:
                    address = ipaddress.ip_address(str(value))
                    network = ipaddress.ip_network(
                        f"{address}/{address.max_prefixlen}",
                    )
                except ValueError:
                    continue
            normalized = str(network)
            if normalized not in result:
                result.append(normalized)
        return result

    def _sync_host_whitelist(
        self,
        config: dict,
        state: PluginStateAccess,
    ) -> list[str]:
        """Persist all VPS addresses before generating the honeypot service."""
        current = config.get("whitelist", [])
        if not isinstance(current, list):
            current = []
        effective = self._normalize_whitelist(
            [*current, *host_ip_addresses((state.network.server_ip,))],
        )
        if effective != current:
            config["whitelist"] = effective
            self._save_state(config)
        return effective

    def _write_script(self, port: int, whitelist: list[str]) -> None:
        normalized = self._normalize_whitelist(whitelist)
        script = (
            _SCRIPT_TEMPLATE.replace("__PORT__", str(int(port)))
            .replace("__WHITELIST__", repr(normalized))
            .replace("__LOG__", repr(str(HONEYPOT_LOG)))
            .replace("__STATE__", repr(str(HONEYPOT_STATE)))
            .replace("__COMMENT__", repr(_FW_COMMENT))
        )
        HONEYPOT_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
        HONEYPOT_SCRIPT.write_text(script, encoding="utf-8")
        HONEYPOT_SCRIPT.chmod(0o750)

    def _install_service(self, port: int, whitelist: list[str]) -> bool:
        from hydra.utils import firewall

        self.last_error = ""
        self._write_script(port, whitelist)
        HONEYPOT_STATE.parent.mkdir(parents=True, exist_ok=True)
        HONEYPOT_LOG.parent.mkdir(parents=True, exist_ok=True)
        port_was_open = firewall.port_is_open("tcp", port)
        if not port_was_open:
            firewall.open_tcp(port, _PORT_COMMENT)
        python_binary = shutil.which("python3") or "/usr/bin/python3"
        service = textwrap.dedent(f"""            [Unit]
            Description=Hydra Honeypot Port {port}
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            ExecStart={python_binary} {HONEYPOT_SCRIPT}
            Restart=on-failure
            RestartSec=5
            User=root
            NoNewPrivileges=true
            PrivateTmp=true
            ProtectHome=true
            ProtectSystem=strict
            ReadWritePaths=/var/lib/hydra /var/log
            RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK
            CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
            AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
            StandardOutput=journal
            StandardError=journal

            [Install]
            WantedBy=multi-user.target
        """)
        HONEYPOT_SERVICE.parent.mkdir(parents=True, exist_ok=True)
        HONEYPOT_SERVICE.write_text(service, encoding="utf-8")
        HONEYPOT_LOGROTATE.write_text(
            f"{HONEYPOT_LOG} {{\n  weekly\n  rotate 8\n  compress\n"
            "  missingok\n  notifempty\n  copytruncate\n}\n",
            encoding="utf-8",
        )
        daemon_reload = _run(["systemctl", "daemon-reload"])
        if daemon_reload.returncode != 0:
            self.last_error = str(
                daemon_reload.stderr or daemon_reload.stdout or "systemctl daemon-reload failed",
            )
            if not port_was_open:
                firewall.close_tcp(port, _PORT_COMMENT)
            return False
        enabled = _run(["systemctl", "enable", "--now", "hydra-honeypot"])
        if enabled.returncode == 0 and self._wait_until_stably_running():
            return True
        self.last_error = self._service_diagnostics()
        _run(["systemctl", "disable", "--now", "hydra-honeypot"])
        if not port_was_open:
            firewall.close_tcp(port, _PORT_COMMENT)
        return False

    def _remove_service(self, *, close_port: bool = True) -> bool:
        from hydra.utils import firewall

        config = self._load_state()
        _run(["systemctl", "disable", "--now", "hydra-honeypot"])
        HONEYPOT_SERVICE.unlink(missing_ok=True)
        HONEYPOT_SCRIPT.unlink(missing_ok=True)
        _run(["systemctl", "daemon-reload"])
        if close_port:
            firewall.close_tcp(
                int(config.get("port", HONEYPOT_PORT)),
                _PORT_COMMENT,
            )
        return not self.status().running

    def unban(self, raw: str) -> bool:
        try:
            address = ipaddress.ip_address(str(raw).strip().strip("[]")).compressed
        except ValueError:
            return False
        config = self._load_state()
        if address not in config.get("banned", {}):
            return False
        return self._unban_ip(address)

    def _unban_ip(self, ip: str) -> bool:
        config = self._load_state()
        metadata = config.get("banned", {}).get(ip, {})
        backend = metadata.get("backend", "ufw")
        if backend == "ufw":
            result = _run(["ufw", "delete", "deny", "from", ip, "to", "any"])
        else:
            binary = (
                "ip6tables"
                if ipaddress.ip_address(ip).version == 6
                else "iptables"
            )
            spec = ["-s", ip, "-m", "comment", "--comment", _FW_COMMENT, "-j", "DROP"]
            check = _run([binary, "-C", "INPUT", *spec])
            result = (
                _run([binary, "-D", "INPUT", *spec])
                if check.returncode == 0
                else subprocess.CompletedProcess([binary], 0)
            )
        if result.returncode != 0:
            return False
        config.setdefault("banned", {}).pop(ip, None)
        self._save_state(config)
        return True

    def management_snapshot(self) -> dict:
        """Return plugin-owned configuration and evidence for management UI."""
        return copy.deepcopy(self._load_state())

    def recent_logs(self, *, limit: int = 30) -> list[str]:
        try:
            return HONEYPOT_LOG.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()[-max(1, min(int(limit), 200)):]
        except OSError:
            return []

    def set_port(self, *, state: PluginStateAccess, port: int) -> bool:
        port = int(port)
        if not 1 <= port <= 65535:
            return False
        for name, protocol in state.protocols.items():
            if name == self.meta.name or not protocol or not protocol.enabled:
                continue
            if protocol.port == port:
                return False
            cfg = getattr(protocol, "config", {})
            if isinstance(cfg, dict) and port in {
                cfg.get("dtls_port"),
                cfg.get("wg_port"),
            }:
                return False
        net = getattr(state, "network", None)
        if net is not None and port in {
            getattr(net, "dnscrypt_port", 0),
            getattr(net, "tproxy_port", 0),
        }:
            return False
        config = self._load_state()
        if int(config.get("port", HONEYPOT_PORT)) == port:
            return False
        config["port"] = port
        self._save_state(config)
        own = state.protocols.get(self.meta.name)
        if own is not None:
            own.port = port
        return True

    def add_whitelist(self, *, state: PluginStateAccess, network: str) -> bool:
        normalized = str(ipaddress.ip_network(network, strict=False))
        config = self._load_state()
        values = self._normalize_whitelist(config.get("whitelist", []))
        if normalized in values:
            return False
        values.append(normalized)
        config["whitelist"] = values
        self._save_state(config)
        return True

    def remove_whitelist(
        self,
        *,
        state: PluginStateAccess,
        network: str,
    ) -> bool:
        normalized = str(ipaddress.ip_network(network, strict=False))
        if normalized in ("127.0.0.0/8", "::1/128"):
            return False
        config = self._load_state()
        values = self._normalize_whitelist(config.get("whitelist", []))
        if normalized not in values:
            return False
        values.remove(normalized)
        config["whitelist"] = values
        self._save_state(config)
        return True

    def unban_address(self, *, state: PluginStateAccess, address: str) -> bool:
        return self.unban(address)

    def _load_state(self) -> dict:
        default = {
            "banned": {},
            "port": HONEYPOT_PORT,
            "whitelist": ["127.0.0.0/8", "::1/128"],
        }
        if HONEYPOT_STATE.exists():
            try:
                loaded = json.loads(HONEYPOT_STATE.read_text(encoding="utf-8"))
                loaded["whitelist"] = self._normalize_whitelist(
                    loaded.get("whitelist", []),
                )
                loaded.setdefault("banned", {})
                loaded.setdefault("port", HONEYPOT_PORT)
                return loaded
            except (OSError, json.JSONDecodeError, TypeError):
                pass
        return default

    def banned_addresses(self) -> set[str]:
        """Return addresses currently owned by the Honeypot ban store."""
        banned = self._load_state().get("banned", {})
        return set(banned) if isinstance(banned, dict) else set()

    def _save_state(self, data: dict) -> None:
        HONEYPOT_STATE.parent.mkdir(parents=True, exist_ok=True)
        data["whitelist"] = self._normalize_whitelist(data.get("whitelist", []))
        temporary = HONEYPOT_STATE.with_name(
            f".{HONEYPOT_STATE.name}.{os.getpid()}.tmp",
        )
        try:
            temporary.write_text(
                json.dumps(data, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            temporary.chmod(0o600)
            temporary.replace(HONEYPOT_STATE)
        finally:
            temporary.unlink(missing_ok=True)

    def traffic(self, state: PluginStateAccess) -> dict[str, int]:
        return {}

    def on_enable(self, state: PluginStateAccess) -> None:
        config = self._load_state()
        self._sync_host_whitelist(config, state)
        if not self._install_service(config["port"], config["whitelist"]):
            detail = f": {self.last_error}" if self.last_error else ""
            raise RuntimeError(f"Honeypot не удалось запустить{detail}")

    def on_disable(self, state: PluginStateAccess) -> None:
        if not self._remove_service(close_port=True):
            raise RuntimeError("Honeypot не удалось остановить")
