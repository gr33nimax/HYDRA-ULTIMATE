"""AnyTLS protocol driver."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_domain, validate_port
from hydra.protocols.crypto import derive_secret

_DEFAULT_PADDING = [
    "stop=8",
    "0=30-30",
    "1=100-400",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
    "3=9-9,500-1000",
    "4=500-1000",
    "5=500-1000",
    "6=500-1000",
    "7=500-1000",
]


class AnyTLSDriver(ProtocolDriver):
    id = "anytls"
    label = "AnyTLS"
    cardinality = "multi"
    transport = "tcp"
    default_port = 443
    needs_domain = True
    supports_hot_sync = True
    uses_caddy = True

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec(
                "padding_profile",
                "Профиль паддинга",
                "select",
                default="default",
                options=(
                    {"value": "default", "label": "Стандартный"},
                    {"value": "minimal", "label": "Минимальный"},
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
            {"name": u.name, "password": derive_secret(u.uuid, f"anytls:{ib.id}")}
            for u in users
        ]

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        cert_path = str(ib.settings.get("cert_path") or f"{ctx.cert_dir}/{ib.domain}/fullchain.pem")
        key_path = str(ib.settings.get("key_path") or f"{ctx.cert_dir}/{ib.domain}/privkey.pem")
        behind_caddy = ib.listen_port == 443 and ib.internal_port is not None
        padding = ["stop=2", "0=30-60", "1=100-200"] if ib.settings.get("padding_profile") == "minimal" else list(_DEFAULT_PADDING)

        inbound_doc: dict[str, Any] = {
            "type": "anytls",
            "tag": ib.tag,
            "listen": "127.0.0.1" if behind_caddy else "0.0.0.0",
            "listen_port": ib.internal_port if behind_caddy else ib.listen_port,
            "users": self._users_payload(ib, users),
            "padding_scheme": padding,
            "tls": {
                "enabled": True,
                "server_name": ib.domain,
                "certificate_path": cert_path,
                "key_path": key_path,
            },
        }
        if behind_caddy:
            inbound_doc["proxy_protocol_trusted"] = list(ctx.trusted_proxies)
            caddy_route = {
                "mode": "passthrough",
                "inbound_id": ib.id,
                "sni": ib.domain,
                "upstream": f"127.0.0.1:{ib.internal_port}",
                "proxy_protocol": "v2",
            }
            return ServerRender(inbounds=(inbound_doc,), caddy_route=caddy_route)
        return ServerRender(inbounds=(inbound_doc,), tcp_ports=(ib.listen_port,))

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._users_payload(ib, users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        password = derive_secret(user.uuid, f"anytls:{ib.id}")
        server = ib.domain or node.host
        outbound = {
            "type": "anytls",
            "tag": ib.tag,
            "server": server,
            "server_port": ib.listen_port,
            "password": password,
            "tls": {"enabled": True, "server_name": ib.domain},
        }
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={"password": password, "sni": ib.domain},
                singbox_outbound=outbound,
            ),
        ]


register(AnyTLSDriver())
