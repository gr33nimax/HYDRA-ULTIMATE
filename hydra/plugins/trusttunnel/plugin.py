"""TrustTunnel: AdGuard HTTP/2 and QUIC obfuscated tunnel plugin (sing-box inbound)."""
from __future__ import annotations

import base64
import json
import shutil
import time

from hydra.core.configuration_names import _unique_configuration_tag, resolve_configuration_name
from hydra.core.host import HOST
from hydra.core.state_models import PluginState, User
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.plugins.decoy_support import DecoyThemeSupport
from hydra.utils.crypto import derive_hex_key
from hydra.utils.format_ru import format_bytes as _format_bytes
from hydra.utils.tls import resolve_tls_material


VALID_TRANSPORTS = {"tcp", "quic", "both"}
DEFAULT_TRANSPORT = "tcp"

# Historical module-level seams kept for callers and focused monkeypatches.
_VALID_TRANSPORTS = VALID_TRANSPORTS
_DEFAULT_TRANSPORT = DEFAULT_TRANSPORT


def _varint(value: int) -> bytes:
    if not 0 <= value < 2**62:
        raise ValueError("TrustTunnel TLV integer is out of range")
    for size, limit, prefix in (
        (1, 2**6, 0),
        (2, 2**14, 0x4000),
        (4, 2**30, 0x80000000),
        (8, 2**62, 0xC000000000000000),
    ):
        if value < limit:
            return (prefix | value).to_bytes(size, "big")
    raise AssertionError("unreachable")


def _tlv(tag: int, value: bytes) -> bytes:
    return _varint(tag) + _varint(len(value)) + value


def _deep_link(
    *,
    hostname: str,
    address: str,
    username: str,
    password: str,
    upstream_protocol: str,
    name: str,
) -> str:
    """Encode the official ``tt://?<base64url-TLV>`` endpoint URI."""
    protocol = {"h2": 1, "h3": 2}[upstream_protocol]
    fields = (
        (0x00, _varint(1)),
        (0x01, hostname.encode("utf-8")),
        (0x05, username.encode("utf-8")),
        (0x06, password.encode("utf-8")),
        (0x02, address.encode("utf-8")),
        (0x09, _varint(protocol)),
        (0x0C, name.encode("utf-8")),
    )
    payload = b"".join(_tlv(tag, value) for tag, value in fields)
    return "tt://?" + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _link_for_transport(
    *,
    user: User,
    state: PluginStateAccess,
    domain: str,
    username: str,
    password: str,
    quic: bool,
) -> str:
    del state
    suffix = " TrustTunnel QUIC" if quic else " TrustTunnel"
    return _deep_link(
        hostname=domain,
        address=f"{domain}:443",
        username=username,
        password=password,
        upstream_protocol="h3" if quic else "h2",
        name=resolve_configuration_name(
            key=f"trusttunnel:{'quic' if quic else 'tcp'}",
            default=f"{username}{suffix}",
            global_names={},
            user_names=user.configuration_name_overrides,
        ),
    )


def _build_client_outbound(
    server: str,
    domain: str,
    username: str,
    password: str,
    quic: bool,
) -> dict:
    outbound = {
        "type": "trusttunnel",
        "tag": f"trusttunnel{'-quic' if quic else ''}-{username}",
        "server": server,
        "server_port": 443,
        "username": username,
        "password": password,
        "tls": {
            "enabled": True,
            "server_name": domain,
            "alpn": ["h3" if quic else "h2"],
        },
    }
    if quic:
        outbound["quic"] = True
    return outbound


def _split_endpoint(endpoint: str) -> tuple[str, int | None]:
    endpoint = endpoint.strip()
    if endpoint.startswith("[") and "]:" in endpoint:
        host, _, port = endpoint[1:].partition("]:")
    else:
        host, separator, port = endpoint.rpartition(":")
        if not separator:
            return endpoint.strip("[]"), None
    return host.strip("[]"), int(port) if port.isdigit() else None


class TrustTunnelPlugin(DecoyThemeSupport, BasePlugin):
    decoy_default_theme = "docs"
    meta = PluginMeta(
        name="trusttunnel",
        description=(
            "TrustTunnel: HTTP/2 and QUIC obfuscated tunnel "
            "(sing-box inbound)"
        ),
        category=PluginCategory.TRANSPORT,
        version="2.1.0",
        needs_domain=True,
        commands=("set_transport", "set_decoy_theme"),
        tls_domain_source="protocol",
        config_defaults=(
            ("transport", "tcp"),
            ("decoy_theme", "docs"),
        ),
        connection_source="tracked",
    )

    def install(self) -> bool:
        from hydra.core.singbox import is_installed

        return is_installed()

    def uninstall(self) -> bool:
        return True

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        """Build the desired TrustTunnel inbounds without runtime side effects."""
        protocol = state.protocols.get("trusttunnel")
        domain = (
            protocol.config.get("domain", "")
            if protocol and protocol.config
            else ""
        )
        if not domain:
            return ConfigFragment()

        users = self._active_users(state)
        if not users:
            return ConfigFragment()

        cert_file, key_file = self._resolve_certs(domain, protocol)
        if not cert_file or not key_file:
            return ConfigFragment()

        selected_transport = self._transport(protocol)
        if selected_transport in ("quic", "both"):
            from hydra.core.sni_router import get_quic_owner

            get_quic_owner(state)

        from hydra.core.sni_router import get_effective_port, needs_mux

        listen_port = get_effective_port("trusttunnel", state)
        behind_mux = needs_mux(state)
        inbounds = []
        if selected_transport in ("tcp", "both"):
            inbounds.append(
                self._build_tcp_inbound(
                    domain,
                    cert_file,
                    key_file,
                    users,
                    listen_port,
                    behind_mux,
                )
            )
        if selected_transport in ("quic", "both"):
            inbounds.append(
                self._build_quic_inbound(
                    domain,
                    cert_file,
                    key_file,
                    users,
                    listen_port,
                    behind_mux,
                )
            )
        return ConfigFragment(inbounds=inbounds)

    def _active_users(self, state: PluginStateAccess) -> list[dict]:
        users = []
        for user in state.users:
            if user.blocked:
                continue
            users.append(
                {
                    "name": self._derive_username(user),
                    "password": self._derive_password(user.uuid),
                }
            )
        return users

    @staticmethod
    def _build_tcp_inbound(
        domain: str,
        cert_file: str,
        key_file: str,
        users: list[dict],
        listen_port: int,
        behind_mux: bool,
    ) -> dict:
        """Build the HTTP/2 TCP inbound."""
        return {
            "type": "trusttunnel",
            "tag": "trusttunnel-in",
            "listen": "127.0.0.1" if behind_mux else "::",
            "listen_port": listen_port,
            "network": "tcp",
            "users": users,
            "tls": {
                "enabled": True,
                "server_name": domain,
                "certificate_path": cert_file,
                "key_path": key_file,
                "alpn": ["h2"],
            },
        }

    @staticmethod
    def _build_quic_inbound(
        domain: str,
        cert_file: str,
        key_file: str,
        users: list[dict],
        listen_port: int,
        behind_mux: bool,
    ) -> dict:
        """Build the UDP form understood by the extended sing-box core."""
        return {
            "type": "trusttunnel",
            "tag": "trusttunnel-quic-in",
            "listen": "127.0.0.1" if behind_mux else "::",
            "listen_port": listen_port,
            "network": "udp",
            "users": users,
            "tls": {
                "enabled": True,
                "server_name": domain,
                "certificate_path": cert_file,
                "key_path": key_file,
                "alpn": ["h3"],
            },
        }

    def apply(self, state: PluginStateAccess) -> bool:
        return True

    def on_user_add(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> None:
        user.credentials.setdefault("trusttunnel", {})
        user.credentials["trusttunnel"]["username"] = self._derive_username(user)
        user.credentials["trusttunnel"]["password"] = self._derive_password(user.uuid)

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
        protocol = state.protocols.get("trusttunnel")
        domain = (
            protocol.config.get("domain", "")
            if protocol and protocol.config
            else ""
        )
        if not domain:
            return ""

        username = self._derive_username(user)
        password = self._derive_password(user.uuid)
        selected_transport = self._transport(protocol)
        outbounds = []
        if selected_transport in ("tcp", "both"):
            outbound = self._build_client_outbound(
                domain, domain, username, password, False,
            )
            outbound["tag"] = resolve_configuration_name(
                key="trusttunnel:tcp",
                default=outbound["tag"],
                global_names={},
                user_names=user.configuration_name_overrides,
            )
            outbounds.append(outbound)
        if selected_transport in ("quic", "both"):
            outbound = self._build_client_outbound(
                domain, domain, username, password, True,
            )
            outbound["tag"] = resolve_configuration_name(
                key="trusttunnel:quic",
                default=outbound["tag"],
                global_names={},
                user_names=user.configuration_name_overrides,
            )
            outbounds.append(outbound)

        tags = {"direct"}
        for outbound in outbounds:
            outbound["tag"] = _unique_configuration_tag(outbound["tag"], tags)
            tags.add(outbound["tag"])
        direct_out = {"type": "direct", "tag": "direct"}
        final_tag = outbounds[0]["tag"] if outbounds else "direct"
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
            "outbounds": outbounds + [direct_out],
            "route": {"final": final_tag},
        }
        return json.dumps(profile, indent=2)

    @staticmethod
    def _build_client_outbound(
        server: str,
        domain: str,
        username: str,
        password: str,
        quic: bool,
    ) -> dict:
        return _build_client_outbound(server, domain, username, password, quic)

    def client_link(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> str:
        """Return the primary deep link; TCP remains primary for ``both``."""
        protocol = state.protocols.get("trusttunnel")
        domain = protocol.config.get("domain", "") if protocol and protocol.config else ""
        if not domain:
            return ""
        return _link_for_transport(
            user=user,
            state=state,
            domain=domain,
            username=self._derive_username(user),
            password=self._derive_password(user.uuid),
            quic=self._transport(protocol) == "quic",
        )

    def client_links(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> list[str]:
        protocol = state.protocols.get("trusttunnel")
        domain = (
            protocol.config.get("domain", "")
            if protocol and protocol.config
            else ""
        )
        if not domain:
            return []

        username = self._derive_username(user)
        password = self._derive_password(user.uuid)
        selected_transport = self._transport(protocol)
        links = []
        if selected_transport in ("tcp", "both"):
            links.append(
                _link_for_transport(
                    user=user,
                    state=state,
                    domain=domain,
                    username=username,
                    password=password,
                    quic=False,
                )
            )
        if selected_transport in ("quic", "both"):
            links.append(
                _link_for_transport(
                    user=user,
                    state=state,
                    domain=domain,
                    username=username,
                    password=password,
                    quic=True,
                )
            )
        return links

    def on_enable(self, state: PluginStateAccess) -> None:
        protocol = state.protocols.get("trusttunnel")
        if not protocol:
            raise ValueError("TrustTunnel configuration is missing")

        selected_transport = self._transport(protocol)
        domain = str(protocol.config.get("domain", "")).strip()
        if not domain:
            raise ValueError(
                "Домен TrustTunnel не настроен; задайте "
                "protocols.trusttunnel.config.domain перед включением",
            )

        errors = self.validate_config(
            state,
            require_cert=False,
            prospective_enable=True,
        )
        if errors:
            raise ValueError("; ".join(errors))

        cert_file, key_file = self._resolve_certs(domain, protocol)
        if not cert_file or not key_file:
            raise ValueError(
                f"TLS material for {domain} must be prepared "
                "by the application service"
            )

        from hydra.utils.firewall import open_tcp

        open_tcp(443, "trusttunnel")
        if selected_transport in ("quic", "both"):
            from hydra.utils.firewall import open_udp

            open_udp(443, "udp-quic-mux")
        self._remove_iptables_rules()

    def on_disable(self, state: PluginStateAccess) -> None:
        from hydra.core.sni_router import get_quic_owner
        from hydra.utils.firewall import close_tcp, close_udp

        self._remove_iptables_rules()
        close_tcp(443, "trusttunnel")
        if get_quic_owner(state) in (None, "trusttunnel"):
            close_udp(443, "udp-quic-mux")

    def status(
        self,
        state: PluginStateAccess | None = None,
    ) -> PluginStatus:
        """Observe runtime using only the explicitly supplied desired state."""
        from hydra.core.singbox import is_installed

        installed = is_installed()
        protocol = state.protocols.get("trusttunnel") if state is not None else None
        enabled = bool(protocol and protocol.enabled)
        info = {}
        health_report: dict[str, object] | None = None
        if installed and enabled and state is not None:
            try:
                info["Общий трафик"] = _format_bytes(self._get_total_traffic(state))
            except Exception:
                pass
            try:
                health_report = self.health(state)
                errors = health_report.get("errors", [])
                if errors:
                    info["Проверка"] = str(errors[0])
            except Exception:
                health_report = None

        effective_port = 443
        if state is not None:
            try:
                from hydra.core.sni_router import get_effective_port

                effective_port = get_effective_port("trusttunnel", state)
            except Exception:
                pass
        return PluginStatus(
            installed=installed,
            enabled=enabled,
            running=bool(
                installed
                and enabled
                and health_report
                and health_report.get("ok")
            ),
            port=effective_port,
            info=info,
        )

    def traffic(self, state: PluginStateAccess) -> dict[str, int]:
        result = {}
        for user in state.users:
            used = user.credentials.get("trusttunnel", {}).get(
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
        """Read socket tables; never load desired state implicitly."""
        if not shutil.which("ss"):
            return []

        effective_port = 443
        protocol = None
        if state is not None:
            protocol = state.protocols.get("trusttunnel")
            try:
                from hydra.core.sni_router import get_effective_port

                effective_port = get_effective_port("trusttunnel", state)
            except Exception:
                pass

        selected_transport = self._transport(protocol)
        counts: dict[tuple[str, str], int] = {}
        if selected_transport in ("tcp", "both"):
            self._collect_ss_clients(
                ["ss", "-t", "-H", "-n", "state", "established"],
                effective_port,
                "TCP",
                counts,
            )
        if selected_transport in ("quic", "both"):
            self._collect_ss_clients(
                ["ss", "-u", "-H", "-n"],
                effective_port,
                "QUIC",
                counts,
            )

        timestamp = int(time.time())
        return [
            {
                "online": True,
                "email": f"{remote_ip} ({kind}, {count} Conns)",
                "rx": 0,
                "tx": 0,
                "last_handshake": timestamp,
            }
            for (kind, remote_ip), count in counts.items()
        ]

    @staticmethod
    def _transport(ps: PluginState | None) -> str:
        value = (
            ps.config.get("transport", DEFAULT_TRANSPORT)
            if ps and ps.config
            else DEFAULT_TRANSPORT
        )
        return value if value in VALID_TRANSPORTS else DEFAULT_TRANSPORT

    def validate_config(
        self,
        state: PluginStateAccess,
        require_cert: bool = True,
        prospective_enable: bool = False,
    ) -> list[str]:
        """Return desired-state errors without changing runtime or persistence."""
        protocol = state.protocols.get("trusttunnel")
        if not protocol:
            return ["состояние TrustTunnel отсутствует"]

        errors = []
        configured_transport = protocol.config.get("transport", DEFAULT_TRANSPORT)
        if configured_transport not in VALID_TRANSPORTS:
            errors.append(f"неизвестный транспорт: {configured_transport}")

        domain = protocol.config.get("domain", "").strip()
        if not domain:
            errors.append("домен TrustTunnel не задан")
        else:
            naive = state.protocols.get("naive")
            if naive and naive.enabled and state.network.domain == domain:
                errors.append(f"домен {domain} уже используется NaiveProxy")
            anytls = state.protocols.get("anytls")
            if anytls and anytls.enabled and anytls.config.get("domain") == domain:
                errors.append(f"домен {domain} уже используется anytls")

        if require_cert and domain:
            cert_file, key_file = self._resolve_certs(domain, protocol)
            if not cert_file or not key_file:
                errors.append(f"TLS-сертификат для {domain} не найден")

        if self._transport(protocol) in ("quic", "both"):
            try:
                from hydra.core.sni_router import get_quic_owner

                get_quic_owner(
                    state,
                    prospective="trusttunnel" if prospective_enable else None,
                )
            except ValueError as exc:
                errors.append(str(exc))
        return errors

    def health(self, state: PluginStateAccess) -> dict[str, object]:
        protocol = state.protocols.get("trusttunnel")
        errors = self.validate_config(state)
        report: dict[str, object] = {
            "ok": not errors,
            "transport": self._transport(protocol),
            "errors": errors,
            "singbox": False,
            "caddy_l4": False,
        }
        try:
            from hydra.core.singbox import is_running

            report["singbox"] = is_running()
        except Exception:
            pass
        try:
            result = HOST.run(
                ["systemctl", "is-active", "--quiet", "caddy-l4"],
                capture_output=True,
            )
            report["caddy_l4"] = result.returncode == 0
        except OSError:
            pass
        report["ok"] = bool(report["ok"] and report["singbox"] and report["caddy_l4"])
        return report

    def set_transport(
        self,
        state: PluginStateAccess,
        transport: str,
    ) -> bool:
        """Update desired transport, rolling back the in-memory value on error."""
        if transport not in VALID_TRANSPORTS:
            return False
        protocol = state.protocols.get("trusttunnel")
        if protocol is None:
            return False

        previous = protocol.config.get("transport")
        protocol.config["transport"] = transport
        errors = self.validate_config(state, require_cert=protocol.enabled)
        if not errors:
            return True
        if previous is None:
            protocol.config.pop("transport", None)
        else:
            protocol.config["transport"] = previous
        return False

    @staticmethod
    def _split_endpoint(endpoint: str) -> tuple[str, int | None]:
        return _split_endpoint(endpoint)

    def _collect_ss_clients(
        self,
        cmd: list[str],
        port: int,
        kind: str,
        counts: dict[tuple[str, str], int],
    ) -> None:
        try:
            result = HOST.run(cmd, capture_output=True, text=True)
        except OSError:
            return
        if result.returncode != 0:
            return
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            _, local_port = self._split_endpoint(parts[-2])
            remote_host, _ = self._split_endpoint(parts[-1])
            if local_port != port or not remote_host or remote_host == "*":
                continue
            key = (kind, remote_host)
            counts[key] = counts.get(key, 0) + 1

    @staticmethod
    def _derive_username(user: User) -> str:
        return user.email

    @staticmethod
    def _derive_password(uuid: str) -> str:
        return derive_hex_key("trusttunnel-pass", uuid)

    def _resolve_certs(
        self,
        domain: str,
        ps,
    ) -> tuple[str, str]:
        config = ps.config if ps and ps.config else {}
        return resolve_tls_material(domain, config)

    def _remove_iptables_rules(self) -> None:
        """Remove obsolete port-wide accounting rules."""
        for chain in ("INPUT", "OUTPUT"):
            result = HOST.run(
                ["iptables", "-S", chain],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                continue
            for line in result.stdout.splitlines():
                if "trusttunnel-" not in line:
                    continue
                parts = line.split()
                if parts and parts[0] == "-A":
                    parts[0] = "-D"
                    HOST.run(["iptables"] + parts, capture_output=True)

    @staticmethod
    def _get_total_traffic(state: PluginStateAccess) -> int:
        return sum(
            int(user.credentials.get("trusttunnel", {}).get("traffic_used_bytes", 0))
            for user in state.users
        )


__all__ = ["DEFAULT_TRANSPORT", "VALID_TRANSPORTS", "TrustTunnelPlugin"]
