"""Native Hydracore Snell 5 / 6 protocol driver."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_port
from hydra.protocols.crypto import derive_secret


class SnellDriver(ProtocolDriver):
    id = "snell"
    label = "Snell"
    cardinality = "singleton"
    transport = "tcp"
    default_port = 18443
    needs_domain = False
    supports_hot_sync = True
    uses_caddy = False

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec(
                "version",
                "Поколение",
                "select",
                default=5,
                options=(
                    {"value": "5", "label": "Snell 5"},
                    {"value": "6", "label": "Snell 6"},
                ),
            ),
            FieldSpec("psk", "PSK", "secret", required=True, generator="password"),
            FieldSpec(
                "obfs_mode",
                "Obfs (Snell 5)",
                "select",
                default="http",
                options=(
                    {"value": "none", "label": "none"},
                    {"value": "http", "label": "http"},
                    {"value": "tls", "label": "tls"},
                ),
            ),
            FieldSpec(
                "mode",
                "Режим (Snell 6)",
                "select",
                default="default",
                advanced=True,
                options=(
                    {"value": "default", "label": "default"},
                    {"value": "unshaped", "label": "unshaped"},
                    {"value": "unsafe-raw", "label": "unsafe-raw"},
                ),
            ),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        ver = int(settings.get("version") or 5)
        if ver not in (5, 6):
            raise ValueError(f"unsupported snell version: {ver}")
        if not settings.get("psk"):
            raise ValueError("snell requires psk")

    def _users_payload(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        return [
            {"name": u.name, "userkey": derive_secret(u.uuid, f"snell:{ib.id}")}
            for u in users
        ]

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        ver = int(ib.settings.get("version") or 5)
        inbound_doc: dict[str, Any] = {
            "type": "snell",
            "tag": ib.tag,
            "version": ver,
            "listen": "0.0.0.0",
            "listen_port": ib.listen_port,
            "psk": str(ib.settings["psk"]),
            "users": self._users_payload(ib, users),
        }
        if ver == 5:
            inbound_doc["obfs_mode"] = str(ib.settings.get("obfs_mode") or "http")
        else:
            inbound_doc["mode"] = str(ib.settings.get("mode") or "default")
        return ServerRender(inbounds=(inbound_doc,), tcp_ports=(ib.listen_port,))

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._users_payload(ib, users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        ver = int(ib.settings.get("version") or 5)
        userkey = derive_secret(user.uuid, f"snell:{ib.id}")
        server = node.host or ib.domain
        client_ver = 4 if ver == 5 else 6
        outbound: dict[str, Any] = {
            "type": "snell",
            "tag": ib.tag,
            "version": client_ver,
            "server": server,
            "server_port": ib.listen_port,
            "psk": str(ib.settings["psk"]),
            "userkey": userkey,
        }
        params: dict[str, Any] = {
            "version": ver,
            "psk": str(ib.settings["psk"]),
            "userkey": userkey,
        }
        if ver == 5:
            obfs = str(ib.settings.get("obfs_mode") or "http")
            outbound["obfs_mode"] = obfs
            params["obfs_mode"] = obfs
        else:
            mode = str(ib.settings.get("mode") or "default")
            outbound["mode"] = mode
            params["mode"] = mode
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params=params,
                singbox_outbound=outbound,
            ),
        ]


register(SnellDriver())
