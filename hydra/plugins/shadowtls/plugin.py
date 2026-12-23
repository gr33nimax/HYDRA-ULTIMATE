"""ShadowTLS v3 + Trojan plugin (sing-box inbound)."""
from __future__ import annotations

import ipaddress
import json
import shutil
import socket
import ssl
import subprocess  # noqa: F401  # Historical module monkeypatch seam.
import time
import urllib.parse
from pathlib import Path  # noqa: F401  # Historical module monkeypatch seam.

from hydra.core.host import HOST
from hydra.core.state_models import User
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.utils.crypto import derive_hex_key
from hydra.utils.format_ru import format_bytes as _format_bytes
from hydra.utils.net import public_ip


SHADOWTLS_SNI_PRESETS = (
    ("www.google.com", "Проверенный · Google"),
    ("www.microsoft.com", "Международный · Microsoft"),
    ("www.adobe.com", "Международный · Adobe"),
    ("ya.ru", "Россия · Яндекс"),
    ("vk.ru", "Россия · ВКонтакте"),
    ("max.ru", "Россия · MAX"),
    ("dzen.ru", "Россия · Дзен"),
    ("rutube.ru", "Россия · Rutube"),
    ("www.ozon.ru", "Россия · Ozon"),
)


def _iptables_counter(host, *, chain: str, marker: str) -> int:
    result = host.run(
        [
            "iptables",
            "-t",
            "filter",
            "-L",
            chain,
            "-n",
            "-v",
            "-x",
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return 0

    total = 0
    for line in result.stdout.splitlines():
        if marker not in line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            total += int(parts[1])
    return total


def _connected_ips(socket_table: str, *, effective_port: int) -> dict[str, int]:
    ip_counts: dict[str, int] = {}
    for line in socket_table.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local_port_text = parts[2].split(":")[-1]
        if not local_port_text.isdigit():
            continue
        if int(local_port_text) != effective_port:
            continue
        remote_parts = parts[3].split(":")
        remote_ip = ":".join(remote_parts[:-1]).strip("[]")
        ip_counts[remote_ip] = ip_counts.get(remote_ip, 0) + 1
    return ip_counts


class ShadowTLSPlugin(BasePlugin):
    meta = PluginMeta(
        name="shadowtls",
        description=(
            "ShadowTLS v3 + Trojan: TLS-camouflaged tunnel "
            "(sing-box inbound)"
        ),
        category=PluginCategory.TRANSPORT,
        version="1.0.0",
        needs_domain=False,
        commands=("set_handshake_sni",),
        connection_source="tracked",
    )

    def install(self) -> bool:
        from hydra.core.singbox import is_installed

        return is_installed()

    def uninstall(self) -> bool:
        return True

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        """Build paired ShadowTLS and Trojan inbounds without side effects."""
        protocol = state.protocols.get("shadowtls")
        handshake_sni = (
            protocol.config.get("handshake_sni", "")
            if protocol and protocol.config
            else ""
        )
        if not handshake_sni:
            return ConfigFragment()
        handshake_sni = self._validate_handshake_sni(handshake_sni, state)

        stls_users, trojan_users = self._active_users(state)
        if not stls_users:
            return ConfigFragment()

        from hydra.core.sni_router import get_effective_port, needs_mux

        listen_port = get_effective_port("shadowtls", state)
        listen = "127.0.0.1" if needs_mux(state) else "::"
        shadowtls_inbound = {
            "type": "shadowtls",
            "tag": "shadowtls-in",
            "listen": listen,
            "listen_port": listen_port,
            "version": 3,
            "users": stls_users,
            "handshake": {
                "server": handshake_sni,
                "server_port": 443,
            },
            "strict_mode": True,
            "detour": "shadowtls-trojan-in",
        }
        trojan_inbound = {
            "type": "trojan",
            "tag": "shadowtls-trojan-in",
            "users": trojan_users,
        }
        return ConfigFragment(inbounds=[shadowtls_inbound, trojan_inbound])

    def _active_users(
        self,
        state: PluginStateAccess,
    ) -> tuple[list[dict], list[dict]]:
        stls_users = []
        trojan_users = []
        for user in state.users:
            if user.blocked:
                continue
            username = self._derive_username(user)
            stls_users.append(
                {
                    "name": username,
                    "password": self._derive_stls_password(user.uuid),
                }
            )
            trojan_users.append(
                {
                    "name": username,
                    "password": self._derive_trojan_password(user.uuid),
                }
            )
        return stls_users, trojan_users

    def apply(self, state: PluginStateAccess) -> bool:
        return True

    def on_user_add(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> None:
        user.credentials.setdefault("shadowtls", {})
        credentials = user.credentials["shadowtls"]
        credentials["username"] = self._derive_username(user)
        credentials["stls_password"] = self._derive_stls_password(user.uuid)
        credentials["trojan_password"] = self._derive_trojan_password(user.uuid)

    def on_user_remove(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> None:
        pass

    def on_user_block(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> None:
        pass

    def generate_client_config(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> str:
        protocol = state.protocols.get("shadowtls")
        handshake_sni = (
            protocol.config.get("handshake_sni", "")
            if protocol and protocol.config
            else ""
        )
        if not handshake_sni:
            return ""

        username = self._derive_username(user)
        stls_password = self._derive_stls_password(user.uuid)
        trojan_password = self._derive_trojan_password(user.uuid)
        server = self._server_ip(state)
        outbound_trojan = {
            "type": "trojan",
            "tag": f"shadowtls-trojan-{username}",
            "server": server,
            "server_port": 443,
            "password": trojan_password,
            "detour": f"shadowtls-{username}",
        }
        outbound_stls = {
            "type": "shadowtls",
            "tag": f"shadowtls-{username}",
            "server": server,
            "server_port": 443,
            "version": 3,
            "password": stls_password,
            "tls": {
                "enabled": True,
                "server_name": handshake_sni,
                "utls": {
                    "enabled": True,
                    "fingerprint": "chrome",
                },
            },
        }
        profile = {
            "log": {"level": "info"},
            "dns": {
                "servers": [
                    {"tag": "google", "address": "8.8.8.8"},
                    {
                        "tag": "local",
                        "address": "1.1.1.1",
                        "detour": "direct",
                    },
                ],
            },
            "outbounds": [
                outbound_trojan,
                outbound_stls,
                {"type": "direct", "tag": "direct"},
            ],
            "route": {"final": outbound_trojan["tag"]},
        }
        return json.dumps(profile, indent=2)

    def client_link(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> str:
        protocol = state.protocols.get("shadowtls")
        handshake_sni = (
            protocol.config.get("handshake_sni", "")
            if protocol and protocol.config
            else ""
        )
        if not handshake_sni:
            return ""

        stls_password = self._derive_stls_password(user.uuid)
        trojan_password = self._derive_trojan_password(user.uuid)
        tag = urllib.parse.quote(self._derive_username(user), safe="")
        host = self._url_host(self._server_ip(state))
        options = f"host={handshake_sni};password={stls_password};version=3"
        encoded_options = urllib.parse.quote(options, safe="")
        return (
            f"trojan://{trojan_password}@{host}:443"
            f"?plugin=shadow-tls&plugin-opts={encoded_options}#{tag}"
        )

    def on_enable(self, state: PluginStateAccess) -> None:
        protocol = state.protocols.get("shadowtls")
        if not protocol:
            raise ValueError("ShadowTLS configuration is missing")

        handshake_sni = str(protocol.config.get("handshake_sni", "")).strip()
        if not handshake_sni:
            raise ValueError(
                "SNI ShadowTLS не настроен; "
                "задайте handshake_sni перед включением",
            )
        self._validate_handshake_sni(handshake_sni, state)

        from hydra.core.sni_router import get_effective_port
        from hydra.utils.firewall import open_tcp

        open_tcp(443, "shadowtls")
        self._remove_iptables_rules()
        if get_effective_port("shadowtls", state) == 443:
            self._add_iptables_rules()

    def set_handshake_sni(
        self,
        state: PluginStateAccess,
        value: str,
    ) -> bool:
        """Validate and update desired state without persistence side effects."""
        handshake_sni = self._validate_handshake_sni(value, state)
        self._probe_handshake_sni(handshake_sni)
        protocol = state.protocols.get("shadowtls")
        if protocol is None:
            return False
        protocol.config["handshake_sni"] = handshake_sni
        return True

    def on_disable(self, state: PluginStateAccess) -> None:
        from hydra.utils.firewall import close_tcp

        del state
        self._remove_iptables_rules()
        close_tcp(443, "shadowtls")

    def status(
        self,
        state: PluginStateAccess | None = None,
    ) -> PluginStatus:
        """Observe runtime using only explicitly supplied desired state."""
        from hydra.core.singbox import is_installed, is_running

        installed = is_installed()
        protocol = state.protocols.get("shadowtls") if state is not None else None
        enabled = bool(protocol and protocol.enabled)
        effective_port = 443
        if state is not None:
            try:
                from hydra.core.sni_router import get_effective_port

                effective_port = get_effective_port("shadowtls", state)
            except Exception:
                pass
        info = {}
        if installed and enabled:
            try:
                try:
                    total = self._get_total_traffic(state)
                except TypeError:
                    total = self._get_total_traffic()
                info["Общий трафик"] = _format_bytes(total)
            except Exception:
                pass
        return PluginStatus(
            installed=installed,
            enabled=enabled,
            running=installed and is_running() and enabled,
            port=effective_port,
            info=info,
        )

    def traffic(self, state: PluginStateAccess) -> dict[str, int]:
        result = {}
        for user in state.users:
            used = user.credentials.get("shadowtls", {}).get(
                "traffic_used_bytes",
                0,
            )
            if used > 0:
                result[user.email] = used
        return result

    def connected_clients(
        self,
        state: PluginStateAccess | None = None,
    ) -> list[dict]:
        """Read socket and firewall counters without persistence access."""
        if not shutil.which("ss"):
            return []

        effective_port = 443
        if state is not None:
            try:
                from hydra.core.sni_router import get_effective_port

                effective_port = get_effective_port("shadowtls", state)
            except Exception:
                pass

        result = HOST.run(
            ["ss", "-t", "-H", "-n", "state", "established"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return []

        ip_counts = _connected_ips(result.stdout, effective_port=effective_port)
        direct_443 = effective_port == 443
        rx_bytes = (
            _iptables_counter(HOST, chain="INPUT", marker="shadowtls-rx")
            if direct_443
            else 0
        )
        tx_bytes = (
            _iptables_counter(HOST, chain="OUTPUT", marker="shadowtls-tx")
            if direct_443
            else 0
        )
        client_count = len(ip_counts)
        timestamp = int(time.time())
        return [
            {
                "online": True,
                "email": f"{remote_ip} ({count} TCP)",
                "rx": rx_bytes // client_count if client_count > 0 else 0,
                "tx": tx_bytes // client_count if client_count > 0 else 0,
                "last_handshake": timestamp,
            }
            for remote_ip, count in ip_counts.items()
        ]

    @staticmethod
    def _derive_username(user: User) -> str:
        return user.email

    @staticmethod
    def _derive_stls_password(uuid: str) -> str:
        return derive_hex_key("shadowtls-pass", uuid)

    @staticmethod
    def _derive_trojan_password(uuid: str) -> str:
        return derive_hex_key("shadowtls-pass", uuid)

    @staticmethod
    def _normalized_host(value: str) -> str:
        return value.strip().rstrip(".").lower()

    def _validate_handshake_sni(
        self,
        value: str,
        state: PluginStateAccess,
    ) -> str:
        handshake_sni = self._normalized_host(value)
        if not handshake_sni:
            raise ValueError("SNI домен обязателен для маскировки ShadowTLS!")

        own_hosts = {
            self._normalized_host(state.network.domain),
            self._normalized_host(state.network.sub_domain),
            self._normalized_host(state.network.server_ip),
        }
        for name, protocol in state.protocols.items():
            if name == "shadowtls" or not protocol.enabled:
                continue
            own_hosts.add(self._normalized_host(protocol.config.get("domain", "")))

        own_hosts.discard("")
        if handshake_sni in own_hosts:
            raise ValueError(
                f"SNI {handshake_sni} принадлежит этому серверу. "
                "Для ShadowTLS укажите сторонний TLS 1.3 домен, "
                "иначе возникает циклическое подключение."
            )
        return handshake_sni

    @staticmethod
    def _probe_handshake_sni(
        handshake_sni: str,
        timeout: float = 6.0,
    ) -> None:
        """Verify that the target completes a valid TLS 1.3 handshake."""
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        try:
            with socket.create_connection(
                (handshake_sni, 443),
                timeout=timeout,
            ) as raw, context.wrap_socket(
                raw,
                server_hostname=handshake_sni,
            ) as tls:
                if tls.version() != "TLSv1.3":
                    raise ValueError(f"SNI {handshake_sni} не согласовал TLS 1.3")
        except ValueError:
            raise
        except (OSError, ssl.SSLError) as exc:
            raise ValueError(
                f"SNI {handshake_sni} недоступен с этого VPS "
                f"по TLS 1.3: {exc}"
            ) from exc

    @staticmethod
    def _server_ip(state: PluginStateAccess) -> str:
        value = (state.network.server_ip or public_ip()).strip()
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError(
                "Для ShadowTLS не удалось определить публичный IP сервера"
            ) from exc

    @staticmethod
    def _url_host(value: str) -> str:
        address = ipaddress.ip_address(value)
        return f"[{address}]" if getattr(address, "version") == 6 else str(address)

    def _remove_iptables_rules(self) -> None:
        for chain in ("INPUT", "OUTPUT"):
            result = HOST.run(
                ["iptables", "-S", chain],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                continue
            for line in result.stdout.splitlines():
                if "shadowtls-" not in line:
                    continue
                parts = line.split()
                if parts and parts[0] == "-A":
                    parts[0] = "-D"
                    HOST.run(["iptables"] + parts, capture_output=True)

    def _add_iptables_rules(self) -> None:
        HOST.run(
            [
                "iptables",
                "-I",
                "INPUT",
                "1",
                "-p",
                "tcp",
                "--dport",
                "443",
                "-m",
                "comment",
                "--comment",
                "shadowtls-rx",
            ],
            capture_output=True,
        )
        HOST.run(
            [
                "iptables",
                "-I",
                "OUTPUT",
                "1",
                "-p",
                "tcp",
                "--sport",
                "443",
                "-m",
                "comment",
                "--comment",
                "shadowtls-tx",
            ],
            capture_output=True,
        )

    def _get_total_traffic(self, state: PluginStateAccess | None = None) -> int:
        if state is not None:
            from hydra.core.sni_router import get_effective_port

            if get_effective_port("shadowtls", state) != 443:
                return sum(self.traffic(state).values())
        return _iptables_counter(HOST, chain="INPUT", marker="shadowtls-") + _iptables_counter(
            HOST, chain="OUTPUT", marker="shadowtls-"
        )


__all__ = ["SHADOWTLS_SNI_PRESETS", "ShadowTLSPlugin"]
