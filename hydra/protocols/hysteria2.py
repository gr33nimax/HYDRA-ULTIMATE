"""Hysteria2 protocol driver."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_domain, validate_port
from hydra.protocols.crypto import derive_secret


class Hysteria2Driver(ProtocolDriver):
    id = "hysteria2"
    label = "Hysteria2"
    cardinality = "multi"
    transport = "udp"
    default_port = 8443
    needs_domain = True
    supports_hot_sync = True
    uses_caddy = False

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("up_mbps", "Лимит ↑ (Мбит/с)", "number", default=0, help="0 = без ограничения (BBR)"),
            FieldSpec("down_mbps", "Лимит ↓ (Мбит/с)", "number", default=0, help="0 = без ограничения (BBR)"),
            FieldSpec("obfs_password", "Пароль обфускации Salamander", "secret", default="", generator="password"),
            FieldSpec("ignore_client_bandwidth", "Игнорировать лимит клиента", "bool", default=True, advanced=True),
            FieldSpec(
                "bbr_profile",
                "Профиль BBR",
                "select",
                default="standard",
                advanced=True,
                options=(
                    {"value": "standard", "label": "standard"},
                    {"value": "conservative", "label": "conservative"},
                    {"value": "aggressive", "label": "aggressive"},
                ),
            ),
            FieldSpec("cert_path", "TLS сертификат (опц.)", "file", default="", advanced=True),
            FieldSpec("key_path", "TLS ключ (опц.)", "file", default="", advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        validate_domain(domain, required=True)
        for key in ("up_mbps", "down_mbps"):
            val = int(settings.get(key) or 0)
            if val < 0:
                raise ValueError(f"{key} must be >= 0")

    def _users_payload(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        return [
            {"name": u.name, "password": derive_secret(u.uuid, f"hysteria2:{ib.id}")}
            for u in users
        ]

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        cert_path = str(ib.settings.get("cert_path") or f"{ctx.cert_dir}/{ib.domain}/fullchain.pem")
        key_path = str(ib.settings.get("key_path") or f"{ctx.cert_dir}/{ib.domain}/privkey.pem")
        inbound_doc: dict[str, Any] = {
            "type": "hysteria2",
            "tag": ib.tag,
            "listen": "0.0.0.0",
            "listen_port": ib.listen_port,
            "users": self._users_payload(ib, users),
            "ignore_client_bandwidth": bool(ib.settings.get("ignore_client_bandwidth", True)),
            "bbr_profile": str(ib.settings.get("bbr_profile") or "standard"),
            "tls": {
                "enabled": True,
                "server_name": ib.domain,
                "certificate_path": cert_path,
                "key_path": key_path,
            },
        }
        up = int(ib.settings.get("up_mbps") or 0)
        down = int(ib.settings.get("down_mbps") or 0)
        if up > 0:
            inbound_doc["up_mbps"] = up
        if down > 0:
            inbound_doc["down_mbps"] = down
        obfs_pw = str(ib.settings.get("obfs_password") or "")
        if obfs_pw:
            inbound_doc["obfs"] = {"type": "salamander", "password": obfs_pw}
        return ServerRender(inbounds=(inbound_doc,), udp_ports=(ib.listen_port,))

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._users_payload(ib, users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        password = derive_secret(user.uuid, f"hysteria2:{ib.id}")
        server = ib.domain or node.host
        outbound: dict[str, Any] = {
            "type": "hysteria2",
            "tag": ib.tag,
            "server": server,
            "server_port": ib.listen_port,
            "password": password,
            "tls": {"enabled": True, "server_name": ib.domain},
        }
        params: dict[str, Any] = {"password": password, "sni": ib.domain}
        obfs_pw = str(ib.settings.get("obfs_password") or "")
        if obfs_pw:
            outbound["obfs"] = {"type": "salamander", "password": obfs_pw}
            params["obfs"] = "salamander"
            params["obfs_password"] = obfs_pw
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


register(Hysteria2Driver())
