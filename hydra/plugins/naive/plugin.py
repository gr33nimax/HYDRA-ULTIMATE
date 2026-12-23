"""NaiveProxy plugin: Caddy + forwardproxy, Chromium HTTP/2 & QUIC fingerprint."""
from __future__ import annotations

import copy
import os
import shutil
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

from hydra.contracts import BackupResource
from hydra.core.host import HOST
from hydra.core.state_models import AppState, User
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.plugins.decoy_support import DecoyThemeSupport
from hydra.utils.downloader import download_github_asset, verify_elf
from hydra.utils.format_ru import format_bytes as _format_bytes
from hydra.utils.tls import resolve_tls_material

from . import access_logs, configuration
from .configuration import (
    BIN_PATH,
    CADDYFILE,
    CFG_DIR,
    DATA_DIR,
    DEFAULT_PORT,
    FAKE_SITE_DIR,
    GITHUB_REPO,
    LOG_DIR,
    NaiveRuntimeLayout,
    SERVICE_FILE,
    SERVICE_NAME,
    build_module,
    derive_password,
    derive_username,
    normalize_uot,
    render_caddyfile,
    serialize_client_config,
    serialize_client_link,
    transport_mode,
    uot_enabled,
    write_probe,
)


def _accounting_rule(*, protocol: str, chain: str, port: int) -> list[str]:
    inbound = chain == "INPUT"
    direction = "rx" if inbound else "tx"
    protocol_suffix = "-udp" if protocol == "udp" else ""
    return [
        "iptables",
        "-I",
        chain,
        "1",
        "-p",
        protocol,
        "--dport" if inbound else "--sport",
        str(port),
        "-m",
        "comment",
        "--comment",
        f"naive-{direction}{protocol_suffix}",
    ]


def _socket_remote_counts(output: str, *, accepted_ports: set[int]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local_port_text = parts[2].split(":")[-1]
        if not local_port_text.isdigit() or int(local_port_text) not in accepted_ports:
            continue
        remote_parts = parts[3].split(":")
        remote_ip = ":".join(remote_parts[:-1]).strip("[]")
        counts[remote_ip] = counts.get(remote_ip, 0) + 1
    return counts


def _counter_bytes(output: str, marker: str) -> int:
    total = 0
    for line in output.splitlines():
        if marker not in line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            total += int(parts[1])
    return total


class NaivePlugin(DecoyThemeSupport, BasePlugin):
    """Coordinate NaiveProxy lifecycle, configuration, profiles, and telemetry."""

    decoy_default_theme = "landing"

    meta = PluginMeta(
        name="naive",
        description="NaiveProxy: Caddy + forwardproxy, Chromium HTTP/2 fingerprint",
        category=PluginCategory.TRANSPORT,
        version="2.0.0",
        needs_domain=True,
        required_commands=("systemctl",),
        commands=("set_domain", "set_transport", "set_decoy_theme", "set_uot"),
        queries=("recent_connections",),
        tls_domain_source="network",
        config_defaults=(
            ("network", "tcp"),
            ("decoy_theme", "landing"),
            ("uot", True),
        ),
        connection_source="recent_connections",
        backup_resources=(
            BackupResource(str(CFG_DIR), "tree"),
            BackupResource(str(SERVICE_FILE), "file"),
        ),
    )

    def __init__(self) -> None:
        self._pending_cfg: str | None = None
        self._binary_replaced: bool = False

    @staticmethod
    def _runtime_layout() -> NaiveRuntimeLayout:
        """Resolve module-level constants at call time for test patchability."""
        return NaiveRuntimeLayout(
            binary=BIN_PATH,
            config_dir=CFG_DIR,
            caddyfile=CADDYFILE,
            log_dir=LOG_DIR,
            data_dir=DATA_DIR,
            fake_site_dir=FAKE_SITE_DIR,
            service_file=SERVICE_FILE,
            service_name=SERVICE_NAME,
            default_port=DEFAULT_PORT,
            github_repo=GITHUB_REPO,
        )

    @staticmethod
    def _host_backend():
        return HOST

    @staticmethod
    def _download_asset(repository: str, pattern: str, destination: Path) -> bool:
        return download_github_asset(repository, pattern, destination)

    @staticmethod
    def _verify_binary(path: Path) -> bool:
        return verify_elf(path)

    @staticmethod
    def _resolve_tls_material(domain: str, config: dict) -> tuple[str, str]:
        return resolve_tls_material(domain, config)

    def _installed(self) -> bool:
        layout = self._runtime_layout()
        return layout.binary.is_file() and layout.service_file.is_file()

    def _built_for_uot(self) -> bool | None:
        layout = self._runtime_layout()
        if not layout.binary.is_file():
            return None
        with tempfile.TemporaryDirectory(prefix="hydra-naive-probe-") as directory:
            probe = Path(directory) / "Caddyfile"
            write_probe(probe, True)
            return not self._validate_caddy(probe, binary=layout.binary)

    def _download_binary(
        self,
        config_path: Path | None = None,
        *,
        uot: bool = True,
    ) -> bool:
        from hydra.core import sni_router, sni_router_install

        host = self._host_backend()
        layout = self._runtime_layout()
        settings = replace(
            sni_router._install_settings(),
            binary=layout.binary,
            caddy_version="v2.10.2",
        )
        existed = layout.binary.exists()
        layout.binary.parent.mkdir(parents=True, exist_ok=True)
        print(f"  Собираю caddy-naive {'с поддержкой UoT' if uot else 'без UoT'}...")
        with tempfile.TemporaryDirectory(prefix="hydra-naive-") as directory:
            probe = Path(directory) / "Caddyfile"
            write_probe(probe, uot)
            success = sni_router_install.install(
                None,
                settings,
                host,
                force=True,
                installed=lambda: False,
                forward_proxy=True,
                forward_proxy_module=build_module(uot),
                layer4=False,
                ensure_go=lambda: sni_router_install.ensure_modern_go(
                    settings,
                    host,
                    official_digest=sni_router._official_go_digest,
                ),
                build=lambda args, env: sni_router_install.run_caddy_build(
                    args,
                    env,
                    host=host,
                    timeout=settings.build_timeout,
                ),
                validate=lambda binary: not self._validate_caddy(
                    config_path or probe,
                    binary=binary,
                ),
            )
        if success and existed:
            self._binary_replaced = True
        return success

    def install(self) -> bool:
        layout = self._runtime_layout()
        if self._installed():
            return True
        if not layout.binary.is_file():
            print("  Устанавливаю caddy-naive...")
            if not self._download_binary():
                print("  Не удалось установить caddy-naive.")
                return False
        self._install_service()
        return self._installed()

    def uninstall(self) -> bool:
        layout = self._runtime_layout()
        host = self._host_backend()
        host.run(["systemctl", "stop", layout.service_name], capture_output=True)
        host.run(["systemctl", "disable", layout.service_name], capture_output=True)
        if layout.service_file.exists():
            layout.service_file.unlink()
        host.run(["systemctl", "daemon-reload"], capture_output=True)
        host.run(["systemctl", "reset-failed"], capture_output=True)

        if layout.binary.exists():
            layout.binary.unlink()
        for directory in (layout.config_dir, layout.log_dir, layout.data_dir):
            if directory.exists():
                try:
                    shutil.rmtree(directory, ignore_errors=True)
                except OSError:
                    continue
        return True

    def _install_service(self) -> None:
        from hydra.core.decoy import DECOY_DIRS

        layout = self._runtime_layout()
        decoy_dir = DECOY_DIRS.get("naive", layout.fake_site_dir)
        decoy_dir.mkdir(parents=True, exist_ok=True)
        layout.service_file.write_text(
            "[Unit]\n"
            "Description=NaiveProxy (caddy-forwardproxy-naive)\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n"
            "\n"
            "[Service]\n"
            "Type=notify\n"
            f"ExecStart={layout.binary} run "
            f"--config {layout.caddyfile} --adapter caddyfile\n"
            "ExecReload=/bin/kill -USR1 $MAINPID\n"
            "Restart=on-failure\n"
            "RestartSec=1\n"
            "TimeoutStopSec=5\n"
            f'Environment="XDG_DATA_HOME={layout.data_dir}"\n'
            f'Environment="XDG_CONFIG_HOME={layout.data_dir}"\n'
            "LimitNOFILE=1048576\n"
            f"ReadWritePaths={layout.config_dir} {layout.log_dir} "
            f"{decoy_dir} {layout.data_dir}\n"
            "AmbientCapabilities=CAP_NET_BIND_SERVICE\n"
            "NoNewPrivileges=true\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n",
        )
        host = self._host_backend()
        host.run(["systemctl", "daemon-reload"], capture_output=True)
        host.run(["systemctl", "enable", layout.service_name], capture_output=True)

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        from hydra.core.sni_router import get_effective_port, get_internal_port

        domain = state.network.domain
        protocol = state.protocols.get("naive")
        if not domain:
            self._pending_cfg = None
            if protocol is not None and protocol.enabled:
                raise ValueError("TLS-сертификат NaiveProxy требует домен")
            return ConfigFragment()

        users = [
            {
                "username": self._derive_username(user),
                "password": self._derive_password(user.uuid),
            }
            for user in state.users
            if not user.blocked
        ]
        config = protocol.config if protocol and protocol.config else {}
        cert_file, key_file = self._resolve_certs(domain, protocol)
        if not cert_file or not key_file:
            self._pending_cfg = None
            if protocol is not None and protocol.enabled:
                raise ValueError(
                    f"TLS-сертификат для NaiveProxy {domain} не подготовлен",
                )
            return ConfigFragment()

        port = get_effective_port("naive", cast(AppState, state))
        self._pending_cfg = self._build_caddyfile(
            domain=domain,
            port=port,
            users=users,
            fake_site_dir=str(self._runtime_layout().fake_site_dir),
            cert_file=cert_file,
            key_file=key_file,
            decoy_url=str(config.get("decoy_url", "")),
            accept_proxy_protocol=port == get_internal_port("naive"),
            uot=uot_enabled(state),
        )
        return ConfigFragment()

    def set_uot(self, state: PluginStateAccess, uot: object) -> bool:
        """Validate and update the desired UDP-over-TCP (UoT) mode."""
        value = normalize_uot(uot)
        if value is None:
            raise ValueError(
                "\u041d\u0435\u043a\u043e\u0440\u0440\u0435\u043a\u0442\u043d\u043e\u0435 \u0437\u043d\u0430\u0447\u0435\u043d\u0438\u0435 UoT: \u043e\u0436\u0438\u0434\u0430\u0435\u0442\u0441\u044f \u0432\u043a\u043b/\u0432\u044b\u043a\u043b"
            )
        protocol = state.protocols.get("naive")
        if protocol is None:
            return False
        if bool(protocol.config.get("uot", True)) == value:
            return False
        protocol.config["uot"] = value
        return True

    def set_transport(self, state: PluginStateAccess, network: str) -> bool:
        """Validate and update the desired TCP/QUIC transport."""
        if network not in ("tcp", "quic", "both"):
            return False

        protocol = state.protocols.get("naive")
        if protocol is None:
            return False
        if network == protocol.config.get("network", "tcp"):
            return True

        if network in ("quic", "both"):
            from hydra.core.sni_router import get_quic_owner

            try:
                prospective_state = copy.deepcopy(state)
                prospective_state.protocols["naive"].config["network"] = network
                get_quic_owner(cast(AppState, prospective_state))
            except ValueError:
                return False
        protocol.config["network"] = network
        return True

    def set_domain(self, state: PluginStateAccess, domain: str) -> bool:
        """Validate and update the shared NaiveProxy TLS domain."""
        normalized = str(domain or "").strip().lower().rstrip(".")
        if not normalized or "://" in normalized or any(character.isspace() for character in normalized):
            raise ValueError(
                "Некорректный домен NaiveProxy: укажите имя без схемы и пробелов",
            )
        state.network.domain = normalized
        return True

    def on_enable(self, state: PluginStateAccess) -> None:
        protocol = state.protocols.get("naive")
        if protocol is None:
            raise ValueError("NaiveProxy configuration is missing")

        domain = str(state.network.domain or "").strip()
        if not domain:
            raise ValueError(
                "Домен NaiveProxy не настроен; задайте network.domain перед включением",
            )
        cert_file, key_file = self._resolve_certs(domain, protocol)
        if not cert_file or not key_file:
            raise ValueError(
                f"TLS-сертификат для домена {domain} не подготовлен",
            )

        network = protocol.config.get("network", "tcp")
        if network in ("quic", "both"):
            from hydra.core.sni_router import get_quic_owner

            get_quic_owner(cast(AppState, state), prospective="naive")

    def _resolve_certs(self, domain: str, protocol) -> tuple[str, str]:
        config = protocol.config if protocol is not None and protocol.config else {}
        return self._resolve_tls_material(domain, config)

    def _build_caddyfile(
        self,
        domain: str,
        port: int,
        users: list[dict],
        probe_secret: str = "",
        fake_site_dir: str = "/var/www/naive-fake",
        cert_file: str = "",
        key_file: str = "",
        decoy_url: str = "",
        accept_proxy_protocol: bool = False,
        uot: bool = True,
    ) -> str:
        del probe_secret, decoy_url
        from hydra.core.decoy import DECOY_DIRS

        layout = self._runtime_layout()
        return render_caddyfile(
            domain=domain,
            port=port,
            users=users,
            decoy_dir=DECOY_DIRS.get("naive", Path(fake_site_dir)),
            log_dir=layout.log_dir,
            cert_file=cert_file,
            key_file=key_file,
            accept_proxy_protocol=accept_proxy_protocol,
            uot=uot,
        )

    def snapshot(self, state: PluginStateAccess) -> dict[str, Any]:
        del state
        self._binary_replaced = False
        layout = self._runtime_layout()
        runtime = self._host_backend().run(
            ["systemctl", "is-active", layout.service_name],
            capture_output=True,
            text=True,
        )
        return {
            "config": layout.caddyfile.read_bytes() if layout.caddyfile.exists() else None,
            "service": layout.service_file.read_bytes() if layout.service_file.exists() else None,
            "running": runtime.returncode == 0 and runtime.stdout.strip() == "active",
        }

    def rollback(self, state: PluginStateAccess, snapshot) -> bool:
        del state
        layout = self._runtime_layout()
        previous = snapshot or {}
        if getattr(self, "_binary_replaced", False):
            from hydra.core.sni_router_install import restore_previous_binary

            if not restore_previous_binary(layout.binary):
                return False
            self._binary_replaced = False
        for key, path in (
            ("config", layout.caddyfile),
            ("service", layout.service_file),
        ):
            content = previous.get(key)
            if content is None:
                path.unlink(missing_ok=True)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix(path.suffix + ".rollback")
            temporary.write_bytes(content)
            temporary.replace(path)

        host = self._host_backend()
        host.run(["systemctl", "daemon-reload"], capture_output=True)
        action = "restart" if previous.get("running") else "stop"
        result = host.run(
            ["systemctl", action, layout.service_name],
            capture_output=True,
        )
        return result.returncode == 0

    def _write_and_validate_caddy(self, state: PluginStateAccess, layout: NaiveRuntimeLayout) -> bool:
        fd, pending_name = tempfile.mkstemp(
            prefix=f".{layout.caddyfile.name}.",
            suffix=".pending",
            dir=layout.caddyfile.parent,
        )
        os.close(fd)
        pending = Path(pending_name)
        try:
            assert self._pending_cfg is not None
            pending.write_text(self._pending_cfg)
            pending.chmod(0o640)
            desired_uot = uot_enabled(state)
            built_uot = self._built_for_uot()
            if built_uot is not None and built_uot != desired_uot:
                if not self._download_binary(pending, uot=desired_uot):
                    print("  Не удалось собрать caddy-naive для выбранного режима UoT")
                    return False
            error = self._validate_caddy(pending)
            if error and (
                built_uot is None
                or not layout.binary.exists()
                or "forward_proxy" in error.lower()
                or "unrecognized directive" in error.lower()
            ):
                if self._download_binary(pending, uot=desired_uot):
                    error = self._validate_caddy(pending)
            if error:
                print(f"  Caddyfile validation error: {error}")
                return False
            pending.replace(layout.caddyfile)
            return True
        finally:
            pending.unlink(missing_ok=True)

    def apply(self, state: PluginStateAccess) -> bool:
        if not self._pending_cfg:
            self.configure(state)
        if not self._pending_cfg:
            return False

        layout = self._runtime_layout()
        layout.config_dir.mkdir(parents=True, exist_ok=True)
        layout.log_dir.mkdir(parents=True, exist_ok=True)
        layout.data_dir.mkdir(parents=True, exist_ok=True)
        self._create_fake_site(state)
        if not self._write_and_validate_caddy(state, layout):
            return False

        host = self._host_backend()
        enabled = host.run(["systemctl", "enable", layout.service_name], capture_output=True)
        action = "restart" if getattr(self, "_binary_replaced", False) else "reload-or-restart"
        restarted = host.run(["systemctl", action, layout.service_name], capture_output=True)
        if enabled.returncode != 0 or restarted.returncode != 0:
            return False

        protocol = state.protocols.get("naive")
        network = str(protocol.config.get("network", "tcp") if protocol is not None else "tcp")
        from hydra.core.sni_router import get_effective_port

        if get_effective_port("naive", cast(AppState, state)) == layout.default_port:
            self._sync_transport_firewall(network)
        else:
            self._sync_transport_firewall(network, add_accounting=False)
        time.sleep(2)
        return True

    def on_disable(self, state: PluginStateAccess) -> None:
        del state
        from hydra.utils.firewall import close_tcp, close_udp

        layout = self._runtime_layout()
        self._host_backend().run(["systemctl", "stop", layout.service_name], capture_output=True)
        close_tcp(layout.default_port, "naive")
        close_udp(layout.default_port, "naive-quic")
        self._remove_iptables_rules()

    def _sync_transport_firewall(self, network: str, *, add_accounting: bool = True) -> None:
        from hydra.utils.firewall import close_udp, open_tcp, open_udp

        layout = self._runtime_layout()
        port = layout.default_port
        open_tcp(port, "naive")
        if network in ("quic", "both"):
            open_udp(port, "naive-quic")
        else:
            close_udp(port, "naive-quic")

        self._remove_iptables_rules()
        if not add_accounting:
            return
        host = self._host_backend()
        protocols = ("tcp", "udp") if network in ("quic", "both") else ("tcp",)
        for protocol in protocols:
            for chain in ("INPUT", "OUTPUT"):
                host.run(
                    _accounting_rule(protocol=protocol, chain=chain, port=port),
                    capture_output=True,
                )

    def _remove_iptables_rules(self) -> None:
        host = self._host_backend()
        for chain in ("INPUT", "OUTPUT"):
            result = host.run(
                ["iptables", "-S", chain],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                continue
            for line in result.stdout.splitlines():
                if "naive-" not in line:
                    continue
                parts = line.split()
                if parts and parts[0] == "-A":
                    parts[0] = "-D"
                    host.run(["iptables", *parts], capture_output=True)

    def _create_fake_site(self, state: PluginStateAccess) -> None:
        from hydra.core.decoy import ensure_decoy_site

        ensure_decoy_site(
            "naive",
            self.decoy_theme(state),
            domain=str(getattr(state.network, "domain", "")),
        )

    def _validate_caddy(
        self,
        config_path: Path | None = None,
        *,
        binary: Path | None = None,
    ) -> str | None:
        layout = self._runtime_layout()
        result = self._host_backend().run(
            [
                str(binary or layout.binary),
                "validate",
                "--config",
                str(config_path or layout.caddyfile),
                "--adapter",
                "caddyfile",
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return (result.stderr or result.stdout or f"Caddy exited with code {result.returncode}")[:4000]
        return None

    def on_user_add(self, user: User, state: PluginStateAccess) -> None:
        del state
        credentials = user.credentials.setdefault("naive", {})
        credentials["username"] = self._derive_username(user)
        credentials["password"] = self._derive_password(user.uuid)

    def on_user_remove(self, user: User, state: PluginStateAccess) -> None:
        del user, state

    def on_user_block(self, user: User, state: PluginStateAccess) -> None:
        del user, state

    @staticmethod
    def _derive_username(user: User) -> str:
        return derive_username(user)

    @staticmethod
    def _derive_password(uuid: str) -> str:
        return derive_password(uuid)

    def generate_client_config(self, user: User, state: PluginStateAccess) -> str:
        domain = state.network.domain
        if not domain:
            return ""
        layout = self._runtime_layout()
        return serialize_client_config(
            domain=domain,
            port=layout.default_port,
            username=self._derive_username(user),
            password=self._derive_password(user.uuid),
            network=transport_mode(state),
            uot=uot_enabled(state),
        )

    def client_link(self, user: User, state: PluginStateAccess) -> str:
        domain = state.network.domain
        if not domain:
            return ""
        layout = self._runtime_layout()
        return serialize_client_link(
            domain=domain,
            port=layout.default_port,
            username=self._derive_username(user),
            password=self._derive_password(user.uuid),
            quic=transport_mode(state) == "quic",
            uot=uot_enabled(state),
        )

    def client_links(self, user: User, state: PluginStateAccess) -> list[str]:
        domain = state.network.domain
        if not domain:
            return []

        layout = self._runtime_layout()
        username = self._derive_username(user)
        password = self._derive_password(user.uuid)
        mode = transport_mode(state)
        uot = uot_enabled(state)
        links: list[str] = []
        if mode in ("tcp", "both"):
            links.append(
                serialize_client_link(
                    domain=domain,
                    port=layout.default_port,
                    username=username,
                    password=password,
                    quic=False,
                    uot=uot,
                ),
            )
        if mode in ("quic", "both"):
            links.append(
                serialize_client_link(
                    domain=domain,
                    port=layout.default_port,
                    username=username,
                    password=password,
                    quic=True,
                    uot=uot,
                ),
            )
        return links

    def status(self, state: PluginStateAccess | None = None) -> PluginStatus:
        layout = self._runtime_layout()
        installed = self._installed()
        running = False
        if installed:
            result = self._host_backend().run(
                ["systemctl", "is-active", layout.service_name],
                capture_output=True,
                text=True,
            )
            running = result.stdout.strip() == "active"

        info: dict[str, str] = {}
        effective_port = layout.default_port
        protocol = state.protocols.get("naive") if state is not None else None
        if state is not None:
            try:
                from hydra.core.sni_router import get_effective_port

                effective_port = get_effective_port("naive", cast(AppState, state))
                if protocol is not None and protocol.config:
                    mode = protocol.config.get("network", "tcp")
                    labels = {
                        "tcp": "HTTP/2 (TCP)",
                        "quic": "QUIC (UDP)",
                        "both": "HTTP/2 + QUIC",
                    }
                    info["Транспорт"] = labels.get(mode, str(mode))
            except Exception:
                pass
        if installed and running:
            try:
                total_traffic = (
                    sum(self.traffic(state).values())
                    if state is not None and effective_port != layout.default_port
                    else self._get_total_traffic()
                )
                info["Общий трафик"] = _format_bytes(total_traffic)
            except Exception:
                pass

        enabled = bool(protocol and protocol.enabled) if state is not None else layout.caddyfile.exists()
        return PluginStatus(
            installed=installed,
            enabled=enabled,
            running=running,
            port=effective_port,
            info=info,
        )

    def connected_clients(self, state: PluginStateAccess | None = None) -> list[dict]:
        if not shutil.which("ss"):
            return []

        layout = self._runtime_layout()
        effective_port = layout.default_port
        if state is not None:
            from hydra.core.sni_router import get_effective_port

            effective_port = get_effective_port("naive", cast(AppState, state))
        accepted_ports = {effective_port}
        host = self._host_backend()
        counts: dict[str, int] = {}
        for protocol in ("-t", "-u"):
            result = host.run(
                ["ss", protocol, "-H", "-n", "state", "established"],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                continue
            for address, count in _socket_remote_counts(
                result.stdout,
                accepted_ports=accepted_ports,
            ).items():
                counts[address] = counts.get(address, 0) + count

        direct_443 = effective_port == layout.default_port
        rx_bytes = self._iptables_counter("INPUT", "naive-rx") if direct_443 else 0
        tx_bytes = self._iptables_counter("OUTPUT", "naive-tx") if direct_443 else 0
        client_count = len(counts)
        now = int(time.time())
        return [
            {
                "online": True,
                "email": f"{address} ({count} Conn)",
                "rx": rx_bytes // client_count if client_count else 0,
                "tx": tx_bytes // client_count if client_count else 0,
                "last_handshake": now,
            }
            for address, count in counts.items()
        ]

    def _iptables_counter(self, chain: str, marker: str) -> int:
        result = self._host_backend().run(
            ["iptables", "-t", "filter", "-L", chain, "-n", "-v", "-x"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return 0
        return _counter_bytes(result.stdout, marker)

    def _get_total_traffic(self) -> int:
        return self._iptables_counter("INPUT", "naive-") + self._iptables_counter("OUTPUT", "naive-")

    def traffic(self, state: PluginStateAccess) -> dict[str, int]:
        if any(
            isinstance(user.credentials.get(self.meta.name), dict)
            and "traffic_used_bytes" in user.credentials.get(self.meta.name, {})
            for user in state.users
        ):
            return super().traffic(state)
        return access_logs.read_traffic(
            state,
            log_dir=self._runtime_layout().log_dir,
            derive_username=self._derive_username,
            installed=self._installed(),
        )

    def ingest_traffic(self, state: PluginStateAccess, cursors: dict) -> None:
        access_logs.ingest_access_logs(
            state,
            self._runtime_layout().log_dir,
            self._derive_username,
            cursors,
        )

    def recent_connections(self, state: PluginStateAccess, window_seconds: int = 300) -> list[dict]:
        return access_logs.recent_connections(
            state,
            log_dir=self._runtime_layout().log_dir,
            derive_username=self._derive_username,
            now=time.time(),
            window_seconds=window_seconds,
        )


__all__ = [
    "BIN_PATH",
    "CADDYFILE",
    "CFG_DIR",
    "DATA_DIR",
    "DEFAULT_PORT",
    "FAKE_SITE_DIR",
    "GITHUB_REPO",
    "LOG_DIR",
    "NaivePlugin",
    "NaiveRuntimeLayout",
    "SERVICE_FILE",
    "SERVICE_NAME",
    "configuration",
]
