"""Native Hydracore MTProxy driver (FakeTLS + built-in Go WS bridge)."""

from __future__ import annotations

from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_domain, validate_port
from hydra.protocols.crypto import derive_hex, mtproxy_faketls_secret


class MTProxyDriver(ProtocolDriver):
    id = "mtproxy"
    label = "MTProto"
    cardinality = "singleton"
    transport = "tcp"
    default_port = 443
    needs_domain = False
    supports_hot_sync = True
    uses_caddy = True

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("domain_fronting_host", "Домен маскировки FakeTLS", "domain", default="www.cloudflare.com", required=True),
            FieldSpec(
                "web_mode",
                "Режим WEB-моста (tg://webproxy)",
                "select",
                default="off",
                options=(
                    {"value": "off", "label": "Выключен (только FakeTLS)"},
                    {"value": "hybrid", "label": "Hybrid (FakeTLS + WEB)"},
                    {"value": "web-only", "label": "Только WEB"},
                ),
            ),
            FieldSpec("web_domain", "Домен WEB-моста", "domain", default="", advanced=True),
            FieldSpec("ws_path", "WS-путь", "text", default="/ws", advanced=True),
            FieldSpec("web_internal_port", "Внутренний порт WS-моста", "number", default=0, advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        mode = str(settings.get("web_mode") or "off")
        if mode not in ("off", "hybrid", "web-only"):
            raise ValueError(f"unsupported mtproxy web_mode: {mode}")
        if mode in ("off", "hybrid"):
            validate_domain(str(settings.get("domain_fronting_host") or ""), required=True)
        if mode in ("hybrid", "web-only"):
            validate_domain(str(settings.get("web_domain") or ""), required=True)
            ws_path = str(settings.get("ws_path") or "/ws")
            if not ws_path.startswith("/"):
                raise ValueError("mtproxy ws_path must start with '/'")

    def _users_payload(self, ib: Inbound, users: list[User]) -> list[dict[str, Any]]:
        mode = str(ib.settings.get("web_mode") or "off")
        front_host = str(ib.settings.get("domain_fronting_host") or "www.cloudflare.com")
        out: list[dict[str, Any]] = []
        for u in users:
            if mode == "web-only":
                secret = f"dd{derive_hex(u.uuid, f'mtproxy-web:{ib.id}', 16)}"
            else:
                secret = mtproxy_faketls_secret(u.uuid, front_host)
            out.append({"name": u.name, "secret": secret})
        return out

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        mode = str(ib.settings.get("web_mode") or "off")
        front_host = str(ib.settings.get("domain_fronting_host") or "www.cloudflare.com")
        behind_caddy = ib.listen_port == 443 and ib.internal_port is not None

        inbound_doc: dict[str, Any] = {
            "type": "mtproxy",
            "tag": ib.tag,
            "listen": "127.0.0.1" if behind_caddy else "0.0.0.0",
            "listen_port": ib.internal_port if behind_caddy else ib.listen_port,
            "domain_fronting_host": front_host,
            "domain_fronting_port": 443,
            "users": self._users_payload(ib, users),
        }
        if behind_caddy:
            inbound_doc["proxy_protocol_trusted"] = list(ctx.trusted_proxies)

        caddy_route = None
        if mode != "off":
            web_port = int(ib.settings.get("web_internal_port") or (ib.internal_port + 1 if ib.internal_port else 20888))
            web_domain = str(ib.settings.get("web_domain") or "")
            ws_path = str(ib.settings.get("ws_path") or "/ws")
            inbound_doc["web"] = {
                "mode": mode,
                "listen": "127.0.0.1",
                "listen_port": web_port,
                "domain": web_domain,
                "ws_path": ws_path,
                "trusted_proxies": list(ctx.trusted_proxies),
            }
            caddy_route = {
                "mode": "mtproxy_bundle",
                "inbound_id": ib.id,
                "faketls": {
                    "mode": "passthrough",
                    "sni": front_host,
                    "upstream": f"127.0.0.1:{ib.internal_port}",
                    "proxy_protocol": "v2",
                } if behind_caddy and mode == "hybrid" else None,
                "web": {
                    "mode": "tls_http",
                    "domain": web_domain,
                    "path": ws_path,
                    "upstream": f"127.0.0.1:{web_port}",
                    "transport": "http",
                },
            }
        elif behind_caddy:
            caddy_route = {
                "mode": "passthrough",
                "inbound_id": ib.id,
                "sni": front_host,
                "upstream": f"127.0.0.1:{ib.internal_port}",
                "proxy_protocol": "v2",
            }
        tcp_ports: tuple[int, ...] = () if behind_caddy else (ib.listen_port,)
        return ServerRender(inbounds=(inbound_doc,), caddy_route=caddy_route, tcp_ports=tcp_ports)

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": self._users_payload(ib, users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        mode = str(ib.settings.get("web_mode") or "off")
        front_host = str(ib.settings.get("domain_fronting_host") or "www.cloudflare.com")
        server = node.host or front_host
        secret = (
            f"dd{derive_hex(user.uuid, f'mtproxy-web:{ib.id}', 16)}"
            if mode == "web-only"
            else mtproxy_faketls_secret(user.uuid, front_host)
        )
        out: list[EndpointSpec] = []
        if mode in ("off", "hybrid"):
            out.append(EndpointSpec(
                kind="mtproxy",
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={"secret": secret, "domain": front_host, "scheme": "tg://proxy"},
                singbox_outbound={},
            ))
        if mode in ("hybrid", "web-only"):
            web_domain = str(ib.settings.get("web_domain") or "")
            ws_path = str(ib.settings.get("ws_path") or "/ws")
            out.append(EndpointSpec(
                kind="mtproxy_web",
                tag=f"{ib.tag}-web",
                name=f"{node.name} · {ib.name} (WEB)",
                server=web_domain,
                port=443,
                node_id=node.id,
                params={"secret": secret, "domain": web_domain, "ws_path": ws_path, "scheme": "tg://webproxy"},
                singbox_outbound={},
            ))
        return out


register(MTProxyDriver())
