"""Native Hydracore CSQTT (DTLS 1.2 + SRTP L3 tunnel) protocol driver."""

from __future__ import annotations

import ipaddress
from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_port
from hydra.protocols.crypto import derive_secret


class CSQTTDriver(ProtocolDriver):
    id = "csqtt"
    label = "CSQTT"
    cardinality = "multi"
    transport = "udp"
    default_port = 56443
    needs_domain = False
    supports_hot_sync = True
    uses_caddy = False

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("subnet", "IPv4 подсеть", "text", default="10.66.67.1/24", required=True),
            FieldSpec("ipv6_subnet", "IPv6 подсеть", "text", default="fd66:0067::1/120", advanced=True),
            FieldSpec("dns", "DNS для TUNCONF", "text", default="1.1.1.1", advanced=True),
            FieldSpec("mtu", "MTU", "number", default=1500, advanced=True),
            FieldSpec("max_workers", "Макс. воркеров", "number", default=64, advanced=True),
            FieldSpec("idle_timeout", "Idle timeout", "text", default="60s", advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        iface4 = ipaddress.ip_interface(str(settings.get("subnet") or "10.66.67.1/24"))
        if iface4.version != 4 or iface4.network.prefixlen > 30:
            raise ValueError("csqtt subnet must be IPv4 /30 or larger")
        if settings.get("ipv6_subnet"):
            iface6 = ipaddress.ip_interface(str(settings["ipv6_subnet"]))
            if iface6.version != 6 or iface6.network.prefixlen > 126:
                raise ValueError("csqtt ipv6_subnet must be IPv6 /126 or larger")
        mtu = int(settings.get("mtu") or 1500)
        if not 576 <= mtu <= 2048:
            raise ValueError("csqtt mtu must be 576..2048")
        mw = int(settings.get("max_workers") or 64)
        if not 1 <= mw <= 512:
            raise ValueError("csqtt max_workers must be 1..512")

    def _users_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for u in users:
            creds = ctx.creds_for(u.id, ib.id)
            item: dict[str, Any] = {
                "name": u.name,
                "password": str(creds.get("password") or derive_secret(u.uuid, f"csqtt:{ib.id}")),
            }
            if creds.get("ip"):
                item["ip"] = str(creds["ip"])
            if creds.get("max_workers"):
                item["max_workers"] = int(creds["max_workers"])
            out.append(item)
        return out

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        inbound_doc: dict[str, Any] = {
            "type": "csqtt",
            "tag": ib.tag,
            "listen": "0.0.0.0",
            "listen_port": ib.listen_port,
            "subnet": str(ib.settings.get("subnet") or "10.66.67.1/24"),
            "ipv6_subnet": str(ib.settings.get("ipv6_subnet") or "fd66:0067::1/120"),
            "dns": str(ib.settings.get("dns") or "1.1.1.1"),
            "mtu": int(ib.settings.get("mtu") or 1500),
            "max_workers": int(ib.settings.get("max_workers") or 64),
            "idle_timeout": str(ib.settings.get("idle_timeout") or "60s"),
            "users": self._users_payload(ib, users, ctx),
        }
        return ServerRender(inbounds=(inbound_doc,), udp_ports=(ib.listen_port,))

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._users_payload(ib, users, ctx)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        creds = ctx.creds_for(user.id, ib.id)
        password = str(creds.get("password") or derive_secret(user.uuid, f"csqtt:{ib.id}"))
        server = node.host or ib.domain
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={
                    "password": password,
                    "dns": str(ib.settings.get("dns") or "1.1.1.1"),
                    "mtu": int(ib.settings.get("mtu") or 1500),
                },
                singbox_outbound={},
            ),
        ]


register(CSQTTDriver())
