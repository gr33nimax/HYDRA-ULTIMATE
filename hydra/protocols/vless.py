"""VLESS drivers: vless_reality, vless_xhttp, vless_cdn."""

from __future__ import annotations

from typing import Any

from hydra.decoy.themes.registry import THEMES, THEME_NAMES
from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, register, validate_domain, validate_port

_DECOY_OPTIONS = tuple({"value": name, "label": THEMES[name].label} for name in THEME_NAMES)


def _vless_users(users: list[User], flow: str = "") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for u in users:
        item: dict[str, Any] = {"name": u.name, "uuid": u.uuid}
        if flow:
            item["flow"] = flow
        out.append(item)
    return out


class VLessRealityDriver(ProtocolDriver):
    id = "vless_reality"
    label = "VLESS Reality"
    cardinality = "multi"
    transport = "tcp"
    default_port = 443
    needs_domain = False
    supports_hot_sync = True
    uses_caddy = True

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("handshake_server", "Маскировка (SNI)", "domain", default="www.microsoft.com", required=True),
            FieldSpec("handshake_port", "Порт маскировки", "number", default=443, advanced=True),
            FieldSpec(
                "fingerprint",
                "Fingerprint",
                "select",
                default="chrome",
                options=(
                    {"value": "chrome", "label": "Chrome"},
                    {"value": "firefox", "label": "Firefox"},
                    {"value": "safari", "label": "Safari"},
                    {"value": "edge", "label": "Edge"},
                ),
            ),
            FieldSpec("private_key", "Private Key", "secret", required=True, generator="reality_keys"),
            FieldSpec("public_key", "Public Key", "text", required=True, generator="reality_keys"),
            FieldSpec("short_id", "Short ID", "secret", required=True, generator="short_id"),
            FieldSpec("flow", "Flow", "select", default="xtls-rprx-vision", advanced=True, options=(
                {"value": "xtls-rprx-vision", "label": "xtls-rprx-vision"},
                {"value": "", "label": "Без flow"},
            )),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        validate_domain(str(settings.get("handshake_server") or ""), required=True)
        validate_port(int(settings.get("handshake_port") or 443))
        if not settings.get("private_key") or not settings.get("public_key"):
            raise ValueError("vless_reality requires private_key and public_key")
        sid = str(settings.get("short_id") or "")
        if not sid or len(sid) % 2 != 0 or len(sid) > 16:
            raise ValueError("vless_reality short_id must be even-length hex (2..16 chars)")
        int(sid, 16)

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        sni = str(ib.settings["handshake_server"])
        hs_port = int(ib.settings.get("handshake_port") or 443)
        flow = str(ib.settings.get("flow", "xtls-rprx-vision"))
        behind_caddy = ib.listen_port == 443 and ib.internal_port is not None
        listen = "127.0.0.1" if behind_caddy else "0.0.0.0"
        port = ib.internal_port if behind_caddy else ib.listen_port

        inbound_doc: dict[str, Any] = {
            "type": "vless",
            "tag": ib.tag,
            "listen": listen,
            "listen_port": port,
            "users": _vless_users(users, flow=flow),
            "tls": {
                "enabled": True,
                "server_name": sni,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": sni, "server_port": hs_port},
                    "private_key": str(ib.settings["private_key"]),
                    "short_id": [str(ib.settings["short_id"])],
                },
            },
        }
        if behind_caddy:
            inbound_doc["proxy_protocol_trusted"] = list(ctx.trusted_proxies)

        caddy_route = None
        tcp_ports: tuple[int, ...] = ()
        if behind_caddy:
            caddy_route = {
                "mode": "passthrough",
                "inbound_id": ib.id,
                "sni": sni,
                "upstream": f"127.0.0.1:{ib.internal_port}",
                "proxy_protocol": "v2",
            }
        else:
            tcp_ports = (ib.listen_port,)
        return ServerRender(inbounds=(inbound_doc,), caddy_route=caddy_route, tcp_ports=tcp_ports)

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        flow = str(ib.settings.get("flow", "xtls-rprx-vision"))
        return ib.tag, {"users": _vless_users(users, flow=flow)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        sni = str(ib.settings["handshake_server"])
        fp = str(ib.settings.get("fingerprint") or "chrome")
        flow = str(ib.settings.get("flow", "xtls-rprx-vision"))
        server = node.host or ib.domain or sni
        outbound: dict[str, Any] = {
            "type": "vless",
            "tag": ib.tag,
            "server": server,
            "server_port": ib.listen_port,
            "uuid": user.uuid,
            "tls": {
                "enabled": True,
                "server_name": sni,
                "utls": {"enabled": True, "fingerprint": fp},
                "reality": {
                    "enabled": True,
                    "public_key": str(ib.settings["public_key"]),
                    "short_id": str(ib.settings["short_id"]),
                },
            },
        }
        if flow:
            outbound["flow"] = flow
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=server,
                port=ib.listen_port,
                node_id=node.id,
                params={
                    "uuid": user.uuid,
                    "security": "reality",
                    "sni": sni,
                    "fp": fp,
                    "pbk": str(ib.settings["public_key"]),
                    "sid": str(ib.settings["short_id"]),
                    "flow": flow,
                    "type": "tcp",
                },
                singbox_outbound=outbound,
            ),
        ]


class VLessXHTTPDriver(ProtocolDriver):
    id = "vless_xhttp"
    label = "VLESS XHTTP"
    cardinality = "multi"
    transport = "tcp"
    default_port = 443
    needs_domain = True
    supports_hot_sync = True
    uses_caddy = True

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("path", "Путь", "text", default="/xhttp", required=True),
            FieldSpec(
                "mode",
                "Режим XHTTP",
                "select",
                default="auto",
                options=(
                    {"value": "auto", "label": "auto"},
                    {"value": "stream-one", "label": "stream-one"},
                    {"value": "stream-up", "label": "stream-up"},
                    {"value": "packet-up", "label": "packet-up"},
                ),
            ),
            FieldSpec("decoy_theme", "Сайт-заглушка", "select", default="landing", options=_DECOY_OPTIONS),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        validate_domain(domain, required=True)
        path = str(settings.get("path") or "")
        if not path.startswith("/"):
            raise ValueError("vless_xhttp path must start with '/'")
        theme = str(settings.get("decoy_theme") or "landing")
        if theme not in THEMES:
            raise ValueError(f"unknown decoy theme: {theme}")

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        path = str(ib.settings.get("path") or "/xhttp")
        mode = str(ib.settings.get("mode") or "auto")
        if ib.internal_port is None:
            raise ValueError(f"inbound {ib.id} requires internal_port behind caddy-l4")
        inbound_doc: dict[str, Any] = {
            "type": "vless",
            "tag": ib.tag,
            "listen": "127.0.0.1",
            "listen_port": ib.internal_port,
            "users": _vless_users(users),
            "transport": {
                "type": "xhttp",
                "host": ib.domain,
                "path": path,
                "mode": mode,
                "x_padding_bytes": "100-1000",
                "trusted_x_forwarded_for": list(ctx.trusted_proxies),
            },
        }
        caddy_route = {
            "mode": "tls_http",
            "inbound_id": ib.id,
            "domain": ib.domain,
            "path": path,
            "upstream": f"127.0.0.1:{ib.internal_port}",
            "transport": "h2c",
            "decoy": {
                "kind": "static",
                "theme": str(ib.settings.get("decoy_theme") or "landing"),
                "root": f"{ctx.decoy_dir}/{ib.id}",
            },
        }
        return ServerRender(inbounds=(inbound_doc,), caddy_route=caddy_route)

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": _vless_users(users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        path = str(ib.settings.get("path") or "/xhttp")
        mode = str(ib.settings.get("mode") or "auto")
        server = ib.domain or node.host
        outbound: dict[str, Any] = {
            "type": "vless",
            "tag": ib.tag,
            "server": server,
            "server_port": ib.listen_port,
            "uuid": user.uuid,
            "tls": {"enabled": True, "server_name": ib.domain},
            "transport": {"type": "xhttp", "host": ib.domain, "path": path, "mode": mode, "x_padding_bytes": "100-1000"},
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
                    "uuid": user.uuid,
                    "security": "tls",
                    "sni": ib.domain,
                    "host": ib.domain,
                    "path": path,
                    "mode": mode,
                    "type": "xhttp",
                },
                singbox_outbound=outbound,
            ),
        ]


class VLessCDNDriver(ProtocolDriver):
    id = "vless_cdn"
    label = "VLESS + CDN"
    cardinality = "multi"
    transport = "tcp"
    default_port = 443
    needs_domain = True
    supports_hot_sync = True
    uses_caddy = True

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec("cdn_host", "CDN-домен", "domain", required=True),
            FieldSpec("path", "Путь", "text", default="/api/v1/stream", required=True),
            FieldSpec("decryption", "VLESS Decryption", "secret", default="", advanced=True),
            FieldSpec("encryption", "VLESS Encryption", "secret", default="", advanced=True),
            FieldSpec(
                "decoy_kind",
                "Режим заглушки",
                "select",
                default="static",
                options=(
                    {"value": "static", "label": "Статический сайт"},
                    {"value": "webcam", "label": "Живая вебкамера (HLS)"},
                ),
            ),
            FieldSpec("decoy_theme", "Тема сайта-заглушки", "select", default="landing", options=_DECOY_OPTIONS),
            FieldSpec("webcam_source", "URL камеры (RTSP/HTTP)", "text", default="", advanced=True),
            FieldSpec("hls_time", "Длина сегмента (с)", "number", default=4, advanced=True),
            FieldSpec("list_size", "Окно сегментов", "number", default=5, advanced=True),
            FieldSpec("idle_timeout", "Таймаут сна камеры (с)", "number", default=90, advanced=True),
            FieldSpec("weather_city", "Город / координаты (опц.)", "text", default="", advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        validate_domain(domain, required=True)
        validate_domain(str(settings.get("cdn_host") or ""), required=True)
        path = str(settings.get("path") or "")
        if not path.startswith("/"):
            raise ValueError("vless_cdn path must start with '/'")
        decoy_kind = str(settings.get("decoy_kind") or "static")
        if decoy_kind not in ("static", "webcam"):
            raise ValueError(f"unsupported decoy_kind: {decoy_kind}")
        if decoy_kind == "static":
            theme = str(settings.get("decoy_theme") or "landing")
            if theme not in THEMES:
                raise ValueError(f"unknown decoy theme: {theme}")
        else:
            if not str(settings.get("webcam_source") or "").strip():
                raise ValueError("vless_cdn webcam mode requires webcam_source")

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        path = str(ib.settings.get("path") or "/api/v1/stream")
        if ib.internal_port is None:
            raise ValueError(f"inbound {ib.id} requires internal_port behind caddy-l4")
        inbound_doc: dict[str, Any] = {
            "type": "vless",
            "tag": ib.tag,
            "listen": "127.0.0.1",
            "listen_port": ib.internal_port,
            "users": _vless_users(users),
            "transport": {
                "type": "xhttp",
                "host": str(ib.settings["cdn_host"]),
                "path": path,
                "mode": "packet-up",
                "x_padding_bytes": "100-1000",
                "trusted_x_forwarded_for": list(ctx.trusted_proxies),
            },
        }
        if ib.settings.get("decryption"):
            inbound_doc["decryption"] = str(ib.settings["decryption"])

        decoy_kind = str(ib.settings.get("decoy_kind") or "static")
        if decoy_kind == "webcam":
            decoy: dict[str, Any] = {
                "kind": "webcam",
                "upstream": f"{ctx.webcam_internal_base.rstrip('/')}/{ib.id}",
            }
        else:
            decoy = {
                "kind": "static",
                "theme": str(ib.settings.get("decoy_theme") or "landing"),
                "root": f"{ctx.decoy_dir}/{ib.id}",
            }
        caddy_route = {
            "mode": "tls_http",
            "inbound_id": ib.id,
            "domain": ib.domain,
            "path": path,
            "upstream": f"127.0.0.1:{ib.internal_port}",
            "transport": "h2c",
            "decoy": decoy,
        }
        return ServerRender(inbounds=(inbound_doc,), caddy_route=caddy_route)

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"users": _vless_users(users)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        cdn_host = str(ib.settings["cdn_host"])
        path = str(ib.settings.get("path") or "/api/v1/stream")
        outbound: dict[str, Any] = {
            "type": "vless",
            "tag": ib.tag,
            "server": cdn_host,
            "server_port": 443,
            "uuid": user.uuid,
            "tls": {"enabled": True, "server_name": cdn_host},
            "transport": {"type": "xhttp", "host": cdn_host, "path": path, "mode": "packet-up", "x_padding_bytes": "100-1000"},
        }
        if ib.settings.get("encryption"):
            outbound["encryption"] = str(ib.settings["encryption"])
        return [
            EndpointSpec(
                kind=self.id,
                tag=ib.tag,
                name=f"{node.name} · {ib.name}",
                server=cdn_host,
                port=443,
                node_id=node.id,
                params={
                    "uuid": user.uuid,
                    "security": "tls",
                    "sni": cdn_host,
                    "host": cdn_host,
                    "path": path,
                    "mode": "packet-up",
                    "type": "xhttp",
                    "encryption": str(ib.settings.get("encryption") or ""),
                },
                singbox_outbound=outbound,
            ),
        ]


register(VLessRealityDriver())
register(VLessXHTTPDriver())
register(VLessCDNDriver())
