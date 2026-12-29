"""ShadowTLS v3 + Trojan detour driver with separate derived passwords."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_domain, validate_port
from hydra.protocols.crypto import derive_secret


class ShadowTLSDriver(ProtocolDriver):
    id = "shadowtls"
    label = "ShadowTLS"
    cardinality = "multi"
    transport = "tcp"
    default_port = 443
    needs_domain = False
    supports_hot_sync = True
    uses_caddy = True

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("handshake_server", "Handshake SNI", "domain", default="www.microsoft.com", required=True),
            FieldSpec("handshake_port", "Порт handshake", "number", default=443, advanced=True),
            FieldSpec("strict_mode", "Strict mode", "bool", default=True, advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        validate_domain(str(settings.get("handshake_server") or ""), required=True)
        validate_port(int(settings.get("handshake_port") or 443))

    def _stls_users(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        return [
            {"name": u.name, "password": derive_secret(u.uuid, f"shadowtls-outer:{ib.id}")}
            for u in users
        ]

    def _trojan_users(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        return [
            {"name": u.name, "password": derive_secret(u.uuid, f"shadowtls-trojan:{ib.id}")}
            for u in users
        ]

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        sni = str(ib.settings["handshake_server"])
        hs_port = int(ib.settings.get("handshake_port") or 443)
        behind_caddy = ib.listen_port == 443 and ib.internal_port is not None
        trojan_tag = f"{ib.tag}-trojan"

        outer: dict[str, Any] = {
            "type": "shadowtls",
            "tag": ib.tag,
            "listen": "127.0.0.1" if behind_caddy else "0.0.0.0",
            "listen_port": ib.internal_port if behind_caddy else ib.listen_port,
            "version": 3,
            "strict_mode": bool(ib.settings.get("strict_mode", True)),
            "users": self._stls_users(ib, users),
            "handshake": {"server": sni, "server_port": hs_port},
            "detour": trojan_tag,
        }
        inner: dict[str, Any] = {
            "type": "trojan",
            "tag": trojan_tag,
            "users": self._trojan_users(ib, users),
        }
        if behind_caddy:
            outer["proxy_protocol_trusted"] = list(ctx.trusted_proxies)
            caddy_route = {
                "mode": "passthrough",
                "inbound_id": ib.id,
                "sni": sni,
                "upstream": f"127.0.0.1:{ib.internal_port}",
                "proxy_protocol": "v2",
            }
            return ServerRender(inbounds=(outer, inner), caddy_route=caddy_route)
        return ServerRender(inbounds=(outer, inner), tcp_ports=(ib.listen_port,))

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._stls_users(ib, users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        sni = str(ib.settings["handshake_server"])
        server = node.host or ib.domain or sni
        outer_pw = derive_secret(user.uuid, f"shadowtls-outer:{ib.id}")
        trojan_pw = derive_secret(user.uuid, f"shadowtls-trojan:{ib.id}")
        outbound = {
            "type": "trojan",
            "tag": ib.tag,
            "server": server,
            "server_port": ib.listen_port,
            "password": trojan_pw,
            "detour": f"{ib.tag}-stls",
        }
        stls_outbound = {
            "type": "shadowtls",
            "tag": f"{ib.tag}-stls",
            "server": server,
            "server_port": ib.listen_port,
            "version": 3,
            "password": outer_pw,
            "tls": {"enabled": True, "server_name": sni},
        }
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={
                    "sni": sni,
                    "shadowtls_password": outer_pw,
                    "trojan_password": trojan_pw,
                    "detour_outbound": stls_outbound,
                },
                singbox_outbound=outbound,
            ),
        ]


register(ShadowTLSDriver())
