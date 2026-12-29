"""Mieru protocol driver with configurable port range and transport."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_port_range
from hydra.protocols.crypto import derive_secret


class MieruDriver(ProtocolDriver):
    id = "mieru"
    label = "Mieru"
    cardinality = "multi"
    transport = "mixed"
    default_port = 2012
    needs_domain = False
    supports_hot_sync = False
    uses_caddy = False

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("port_range", "Порт или диапазон", "text", default="2012-2022", required=True),
            FieldSpec(
                "transport",
                "Транспорт",
                "select",
                default="TCP",
                options=(
                    {"value": "TCP", "label": "TCP"},
                    {"value": "UDP", "label": "UDP"},
                ),
            ),
            FieldSpec("mtu", "MTU", "number", default=1400, advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port_range(str(settings.get("port_range") or str(port or self.default_port)))
        tr = str(settings.get("transport") or "TCP").upper()
        if tr not in ("TCP", "UDP"):
            raise ValueError(f"unsupported mieru transport: {tr}")

    def _users_payload(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        return [
            {"name": u.name, "password": derive_secret(u.uuid, f"mieru:{ib.id}")}
            for u in users
        ]

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        raw_range = str(ib.settings.get("port_range") or str(ib.listen_port or self.default_port))
        start, end = validate_port_range(raw_range)
        transport = str(ib.settings.get("transport") or "TCP").upper()
        inbound_doc: dict[str, Any] = {
            "type": "mieru",
            "tag": ib.tag,
            "listen": "0.0.0.0",
            "transport": transport,
            "users": self._users_payload(ib, users),
        }
        if start == end:
            inbound_doc["listen_port"] = start
            port_spec: int | tuple[int, int] = start
        else:
            inbound_doc["listen_ports"] = [f"{start}-{end}"]
            port_spec = (start, end)
        mtu = int(ib.settings.get("mtu") or 0)
        if mtu > 0 and transport == "UDP":
            inbound_doc["mtu"] = mtu
        tcp_ports: tuple[int | tuple[int, int], ...] = (port_spec,) if transport == "TCP" else ()
        udp_ports: tuple[int | tuple[int, int], ...] = (port_spec,) if transport == "UDP" else ()
        return ServerRender(inbounds=(inbound_doc,), tcp_ports=tcp_ports, udp_ports=udp_ports)

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        raw_range = str(ib.settings.get("port_range") or str(ib.listen_port or self.default_port))
        start, end = validate_port_range(raw_range)
        transport = str(ib.settings.get("transport") or "TCP").upper()
        password = derive_secret(user.uuid, f"mieru:{ib.id}")
        server = node.host or ib.domain
        outbound: dict[str, Any] = {
            "type": "mieru",
            "tag": ib.tag,
            "server": server,
            "transport": transport,
            "username": user.name,
            "password": password,
        }
        if start == end:
            outbound["server_port"] = start
        else:
            outbound["server_ports"] = [f"{start}-{end}"]
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=start,
                node_id=node.id,
                params={"port_range": f"{start}-{end}" if start != end else str(start), "transport": transport, "username": user.name, "password": password},
                singbox_outbound=outbound,
            ),
        ]


register(MieruDriver())
