"""Native Hydracore NaiveProxy protocol driver (zero caddy-naive sidecar)."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_domain, validate_port
from hydra.protocols.crypto import derive_secret


class NaiveDriver(ProtocolDriver):
    id = "naive"
    label = "NaiveProxy"
    cardinality = "multi"
    transport = "mixed"
    default_port = 443
    needs_domain = True
    supports_hot_sync = True
    uses_caddy = True

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec(
                "network",
                "Сеть",
                "select",
                default="tcp+udp",
                options=(
                    {"value": "tcp", "label": "TCP (HTTP/2)"},
                    {"value": "tcp+udp", "label": "TCP + QUIC (HTTP/3)"},
                ),
            ),
            FieldSpec("udp_over_tcp", "UDP over TCP (UoT)", "bool", default=True),
            FieldSpec(
                "quic_congestion_control",
                "QUIC CC",
                "select",
                default="bbr",
                advanced=True,
                options=(
                    {"value": "bbr", "label": "bbr"},
                    {"value": "cubic", "label": "cubic"},
                    {"value": "reno", "label": "reno"},
                ),
            ),
            FieldSpec("cert_path", "TLS сертификат (опц.)", "file", default="", advanced=True),
            FieldSpec("key_path", "TLS ключ (опц.)", "file", default="", advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        validate_domain(domain, required=True)

    def _users_payload(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        return [
            {"username": u.name, "password": derive_secret(u.uuid, f"naive:{ib.id}")}
            for u in users
        ]

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        cert_path = str(ib.settings.get("cert_path") or f"{ctx.cert_dir}/{ib.domain}/fullchain.pem")
        key_path = str(ib.settings.get("key_path") or f"{ctx.cert_dir}/{ib.domain}/privkey.pem")
        net_mode = str(ib.settings.get("network") or "tcp+udp")
        enable_quic = net_mode == "tcp+udp"
        behind_caddy = ib.listen_port == 443 and ib.internal_port is not None

        inbound_doc: dict[str, Any] = {
            "type": "naive",
            "tag": ib.tag,
            "listen": "127.0.0.1" if behind_caddy and not enable_quic else "0.0.0.0",
            "listen_port": ib.internal_port if behind_caddy and not enable_quic else ib.listen_port,
            "network": ["tcp", "udp"] if enable_quic else ["tcp"],
            "users": self._users_payload(ib, users),
            "udp_over_tcp": bool(ib.settings.get("udp_over_tcp", True)),
            "quic_congestion_control": str(ib.settings.get("quic_congestion_control") or "bbr"),
            "tls": {
                "enabled": True,
                "server_name": ib.domain,
                "certificate_path": cert_path,
                "key_path": key_path,
            },
        }
        caddy_route = None
        tcp_ports: list[int] = []
        udp_ports: list[int] = []
        if behind_caddy and not enable_quic:
            inbound_doc["proxy_protocol_trusted"] = list(ctx.trusted_proxies)
            caddy_route = {
                "mode": "passthrough",
                "inbound_id": ib.id,
                "sni": ib.domain,
                "upstream": f"127.0.0.1:{ib.internal_port}",
                "proxy_protocol": "v2",
            }
        else:
            tcp_ports.append(ib.listen_port)
            if enable_quic:
                udp_ports.append(ib.listen_port)
        return ServerRender(
            inbounds=(inbound_doc,),
            caddy_route=caddy_route,
            tcp_ports=tuple(tcp_ports),
            udp_ports=tuple(udp_ports),
        )

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._users_payload(ib, users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        password = derive_secret(user.uuid, f"naive:{ib.id}")
        server = ib.domain or node.host
        uot = bool(ib.settings.get("udp_over_tcp", True))
        enable_quic = str(ib.settings.get("network") or "tcp+udp") == "tcp+udp"
        outbound: dict[str, Any] = {
            "type": "naive",
            "tag": ib.tag,
            "server": server,
            "server_port": ib.listen_port,
            "username": user.name,
            "password": password,
            "tls": {"enabled": True, "server_name": ib.domain},
        }
        if enable_quic:
            outbound["quic"] = True
        if uot:
            outbound["udp_over_tcp"] = {"enabled": True, "version": 2}
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={"username": user.name, "password": password, "sni": ib.domain, "uot": uot, "quic": enable_quic},
                singbox_outbound=outbound,
            ),
        ]


register(NaiveDriver())
