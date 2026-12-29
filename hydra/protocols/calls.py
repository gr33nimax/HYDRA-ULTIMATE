"""Native Hydracore VK Calls (RoomPool) protocol driver."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_port
from hydra.protocols.crypto import derive_secret


class CallsDriver(ProtocolDriver):
    id = "calls"
    label = "VK Calls"
    cardinality = "singleton"
    transport = "udp"
    default_port = 56002
    needs_domain = False
    supports_hot_sync = True
    uses_caddy = False

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("obfs_password", "Пароль обфускации", "secret", required=True, generator="password"),
            FieldSpec("pool_size", "Размер пула комнат", "number", default=4, help="1..8 активных комнат"),
            FieldSpec("rotate_hours", "Интервал ротации (ч)", "number", default=6, advanced=True),
            FieldSpec("probe_minutes", "Интервал проверки (мин)", "number", default=2, advanced=True),
            FieldSpec("max_sessions", "Макс. сессий", "number", default=64, advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        if not settings.get("obfs_password"):
            raise ValueError("calls requires obfs_password")
        pool_size = int(settings.get("pool_size") or 4)
        if not 1 <= pool_size <= 8:
            raise ValueError("calls pool_size must be 1..8")
        rotate_h = int(settings.get("rotate_hours") or 6)
        if not 1 <= rotate_h <= 24:
            raise ValueError("calls rotate_hours must be 1..24")

    def _users_payload(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        return [
            {"name": u.name, "password": derive_secret(u.uuid, f"calls:{ib.id}")}
            for u in users
        ]

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        pool_size = int(ib.settings.get("pool_size") or 4)
        rotate_h = int(ib.settings.get("rotate_hours") or 6)
        probe_m = int(ib.settings.get("probe_minutes") or 2)
        inbound_doc: dict[str, Any] = {
            "type": "call",
            "tag": ib.tag,
            "platform": "vk",
            "mode": "vk_parasite",
            "listen": "0.0.0.0",
            "listen_port": ib.listen_port,
            "obfs_password": str(ib.settings["obfs_password"]),
            "max_sessions": int(ib.settings.get("max_sessions") or 64),
            "users": self._users_payload(ib, users),
            "room_pool": {
                "enabled": True,
                "size": pool_size,
                "refresh_interval": f"{rotate_h}h",
                "probe_interval": f"{probe_m}m",
            },
        }
        return ServerRender(inbounds=(inbound_doc,), udp_ports=(ib.listen_port,))

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._users_payload(ib, users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        password = derive_secret(user.uuid, f"calls:{ib.id}")
        server = node.host or ib.domain
        links: list[str] = []
        if ib.tag in ctx.calls_join_links:
            links = [str(link).strip() for link in ctx.calls_join_links[ib.tag] if str(link).strip()]
        else:
            raw_list = ib.settings.get("join_links")
            if isinstance(raw_list, list):
                links = [str(link).strip() for link in raw_list if str(link).strip()]
            elif ib.settings.get("join_link"):
                links = [str(ib.settings["join_link"]).strip()]
        outbound: dict[str, Any] = {
            "type": "call",
            "tag": ib.tag,
            "server": server,
            "server_port": ib.listen_port,
            "platform": "vk",
            "mode": "vk_parasite",
            "obfs_password": str(ib.settings["obfs_password"]),
            "user": user.name,
            "password": password,
        }
        if len(links) > 1:
            outbound["join_links"] = links
        elif len(links) == 1:
            outbound["join_link"] = links[0]
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={
                    "obfs_password": str(ib.settings["obfs_password"]),
                    "password": password,
                    "join_link": links[0] if links else "",
                    "join_links": links,
                    "healthy": bool(links),
                },
                singbox_outbound=outbound,
            ),
        ]


register(CallsDriver())
