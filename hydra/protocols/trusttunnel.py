"""TrustTunnel protocol driver (TCP plain h2c behind Caddy or direct QUIC)."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_domain, validate_port
from hydra.protocols.crypto import derive_secret


class TrustTunnelDriver(ProtocolDriver):
    id = "trusttunnel"
    label = "TrustTunnel"
    cardinality = "multi"
    transport = "mixed"
    default_port = 443
    needs_domain = True
    supports_hot_sync = True
    uses_caddy = True

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec(
                "mode",
                "Режим",
                "select",
                default="tcp",
                options=(
                    {"value": "tcp", "label": "TCP (HTTP/2)"},
                    {"value": "quic", "label": "QUIC (UDP)"},
                    {"value": "both", "label": "TCP + QUIC"},
                ),
            ),
            FieldSpec(
                "congestion_controller",
                "Congestion Controller",
                "select",
                default="bbr",
                advanced=True,
                options=(
                    {"value": "bbr", "label": "bbr"},
                    {"value": "cubic", "label": "cubic"},
                ),
            ),
            FieldSpec("cert_path", "TLS сертификат (опц.)", "file", default="", advanced=True),
            FieldSpec("key_path", "TLS ключ (опц.)", "file", default="", advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        validate_domain(domain, required=True)
        mode = str(settings.get("mode") or "tcp")
        if mode not in ("tcp", "quic", "both"):
            raise ValueError(f"unsupported trusttunnel mode: {mode}")

    def _users_payload(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        return [
            {"name": u.name, "password": derive_secret(u.uuid, f"trusttunnel:{ib.id}")}
            for u in users
        ]

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        cert_path = str(ib.settings.get("cert_path") or f"{ctx.cert_dir}/{ib.domain}/fullchain.pem")
        key_path = str(ib.settings.get("key_path") or f"{ctx.cert_dir}/{ib.domain}/privkey.pem")
        mode = str(ib.settings.get("mode") or "tcp")
        behind_caddy = ib.listen_port == 443 and ib.internal_port is not None

        inbounds: list[dict[str, Any]] = []
        tcp_ports: list[int] = []
        udp_ports: list[int] = []
        caddy_route = None

        if mode in ("tcp", "both"):
            tcp_doc: dict[str, Any] = {
                "type": "trusttunnel",
                "tag": ib.tag,
                "listen": "127.0.0.1" if behind_caddy else "0.0.0.0",
                "listen_port": ib.internal_port if behind_caddy else ib.listen_port,
                "network": ["tcp"],
                "users": self._users_payload(ib, users),
                "tls": {
                    "enabled": True,
                    "server_name": ib.domain,
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
            }
            if behind_caddy:
                tcp_doc["proxy_protocol_trusted"] = list(ctx.trusted_proxies)
                caddy_route = {
                    "mode": "passthrough",
                    "inbound_id": ib.id,
                    "sni": ib.domain,
                    "upstream": f"127.0.0.1:{ib.internal_port}",
                    "proxy_protocol": "v2",
                }
            else:
                tcp_ports.append(ib.listen_port)
            inbounds.append(tcp_doc)

        if mode in ("quic", "both"):
            quic_tag = ib.tag if mode == "quic" else f"{ib.tag}-quic"
            quic_doc: dict[str, Any] = {
                "type": "trusttunnel",
                "tag": quic_tag,
                "listen": "0.0.0.0",
                "listen_port": ib.listen_port,
                "network": ["udp"],
                "users": self._users_payload(ib, users),
                "congestion_controller": str(ib.settings.get("congestion_controller") or "bbr"),
                "tls": {
                    "enabled": True,
                    "server_name": ib.domain,
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
            }
            inbounds.append(quic_doc)
            udp_ports.append(ib.listen_port)

        return ServerRender(
            inbounds=tuple(inbounds),
            caddy_route=caddy_route,
            tcp_ports=tuple(tcp_ports),
            udp_ports=tuple(udp_ports),
        )

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._users_payload(ib, users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        password = derive_secret(user.uuid, f"trusttunnel:{ib.id}")
        server = ib.domain or node.host
        mode = str(ib.settings.get("mode") or "tcp")
        out: list[EndpointSpec] = []
        if mode in ("tcp", "both"):
            out.append(EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={"username": user.name, "password": password, "sni": ib.domain, "quic": False},
                singbox_outbound={
                    "type": "trusttunnel",
                    "tag": ib.tag,
                    "server": server,
                    "server_port": ib.listen_port,
                    "username": user.name,
                    "password": password,
                    "tls": {"enabled": True, "server_name": ib.domain},
                },
            ))
        if mode in ("quic", "both"):
            tag = ib.tag if mode == "quic" else f"{ib.tag}-quic"
            out.append(EndpointSpec(
                kind=self.id,
                tag=tag,
                name=f"{node.name} · {ib.name} (QUIC)",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={"username": user.name, "password": password, "sni": ib.domain, "quic": True},
                singbox_outbound={
                    "type": "trusttunnel",
                    "tag": tag,
                    "server": server,
                    "server_port": ib.listen_port,
                    "username": user.name,
                    "password": password,
                    "quic": True,
                    "tls": {"enabled": True, "server_name": ib.domain},
                },
            ))
        return out


register(TrustTunnelDriver())
