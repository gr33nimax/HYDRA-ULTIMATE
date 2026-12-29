"""Flexible multi-profile AmneziaWG (2.0 / 3.0 / 3.1) driver."""

from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass
from typing import Any

from hydra.models import EndpointSpec, FieldSpec, Inbound, Node, RenderContext, ServerRender, User
from hydra.protocols import ProtocolDriver, parse_range_str, register, validate_port
from hydra.protocols.crypto import generate_preshared_key, generate_x25519_keypair


@dataclass(frozen=True)
class Strategy:
    label: str
    jc_range: tuple[int, int]
    jmin_range: tuple[int, int]
    jmax_delta_range: tuple[int, int]
    s1_range: tuple[int, int]
    s2_range: tuple[int, int]
    s3_range: tuple[int, int]
    s4_range: tuple[int, int]
    i1_mode: str


@dataclass(frozen=True)
class CarrierOverride:
    label: str
    base_strategy: str
    jc_range: tuple[int, int] | None = None
    jmin_range: tuple[int, int] | None = None
    jmax_delta_range: tuple[int, int] | None = None
    s1_range: tuple[int, int] | None = None
    s2_range: tuple[int, int] | None = None
    i1_mode: str | None = None


STRATEGIES: dict[str, Strategy] = {
    "wired": Strategy("Проводной интернет", (4, 8), (40, 100), (80, 300), (20, 120), (20, 120), (0, 0), (4, 8), "random"),
    "mobile": Strategy("Мобильный интернет", (3, 3), (30, 50), (20, 80), (15, 80), (15, 80), (0, 0), (2, 6), "random"),
    "stealth": Strategy("Максимальная обфускация", (5, 8), (40, 120), (100, 400), (50, 150), (50, 150), (8, 55), (8, 24), "random"),
    "low_latency": Strategy("Низкая задержка", (2, 3), (20, 40), (10, 30), (5, 15), (5, 15), (0, 0), (0, 0), "random"),
}

CARRIER_OVERRIDES: dict[str, CarrierOverride] = {
    "none": CarrierOverride("Без оператора", "wired"),
    "tele2": CarrierOverride("Tele2", "mobile", jc_range=(3, 3), jmax_delta_range=(20, 80), i1_mode="random"),
    "mts": CarrierOverride("МТС", "mobile", jc_range=(3, 3), i1_mode="random"),
    "megafon": CarrierOverride("Мегафон", "mobile", jc_range=(3, 3), i1_mode="absent"),
    "yota": CarrierOverride("Yota", "mobile", jc_range=(3, 3), jmax_delta_range=(20, 80), i1_mode="random"),
    "beeline": CarrierOverride("Билайн", "wired"),
}


def generate_awg_preset(
    *,
    generation: str = "3.0",
    strategy: str = "wired",
    carrier: str = "none",
    seed: int | None = None,
) -> dict[str, Any]:
    """Generate complete AmneziaWG directive dict for generation 2.0, 3.0, or 3.1."""
    rng = random.Random(seed)
    ov = CARRIER_OVERRIDES.get(carrier, CARRIER_OVERRIDES["none"])
    strat_name = ov.base_strategy if carrier != "none" and strategy == "wired" else strategy
    st = STRATEGIES.get(strat_name, STRATEGIES["wired"])

    jc_r = ov.jc_range or st.jc_range
    jmin_r = ov.jmin_range or st.jmin_range
    jmax_d = ov.jmax_delta_range or st.jmax_delta_range
    s1_r = ov.s1_range or st.s1_range
    s2_r = ov.s2_range or st.s2_range
    i1_mode = ov.i1_mode or st.i1_mode

    jmin = rng.randint(*jmin_r)
    jmax = min(1280, jmin + rng.randint(*jmax_d))
    base = 100_000_000
    h1 = rng.randint(base, base + 200_000_000)
    h2 = rng.randint(h1 + 1000, h1 + 200_000_000)
    h3 = rng.randint(h2 + 1000, h2 + 200_000_000)
    h4 = rng.randint(h3 + 1000, h3 + 200_000_000)

    out: dict[str, Any] = {
        "generation": generation,
        "strategy": strat_name,
        "carrier": carrier,
        "jc": rng.randint(*jc_r),
        "jmin": jmin,
        "jmax": jmax,
        "s1": rng.randint(*s1_r),
        "s2": rng.randint(*s2_r),
        "s3": rng.randint(*st.s3_range),
        "s4": rng.randint(*st.s4_range),
        "h1": f"{h1}-{h1 + rng.randint(10, 500)}",
        "h2": f"{h2}-{h2 + rng.randint(10, 500)}",
        "h3": f"{h3}-{h3 + rng.randint(10, 500)}",
        "h4": f"{h4}-{h4 + rng.randint(10, 500)}",
        "i1": "" if i1_mode == "absent" else f"<r {rng.randint(16, 48)}>",
    }
    if generation in ("3.0", "3.1"):
        out["header_protection_key"] = generate_preshared_key()
        out["content_padding_addition"] = "16-64"
        out["rekey_after_time"] = "110-130"
        out["rekey_timeout"] = "4-6"
        out["reject_after_time"] = "170-190"
        out["keepalive_timeout"] = "8-12"
        out["max_handshake_attempts"] = 20
    if generation == "3.1":
        out["random_trailers"] = True
        out["disable_cookies"] = False
    return out


def _range_obj(pair: tuple[int, int] | None) -> str | None:
    if pair is None:
        return None
    return f"{pair[0]}-{pair[1]}"


class AmneziaWGDriver(ProtocolDriver):
    id = "amneziawg"
    label = "AmneziaWG"
    cardinality = "multi"
    transport = "udp"
    default_port = 51820
    needs_domain = False
    supports_hot_sync = True
    uses_caddy = False

    def fields(self) -> list[FieldSpec]:
        return [
            FieldSpec(
                "generation",
                "Поколение",
                "select",
                default="3.0",
                options=(
                    {"value": "2.0", "label": "AWG 2.0"},
                    {"value": "3.0", "label": "AWG 3.0"},
                    {"value": "3.1", "label": "AWG 3.1"},
                ),
            ),
            FieldSpec(
                "strategy",
                "Пресет",
                "select",
                default="wired",
                options=tuple({"value": k, "label": v.label} for k, v in STRATEGIES.items()),
            ),
            FieldSpec(
                "carrier",
                "Оператор",
                "select",
                default="none",
                options=tuple({"value": k, "label": v.label} for k, v in CARRIER_OVERRIDES.items()),
            ),
            FieldSpec("subnet", "Подсеть (шлюз/префикс)", "text", default="10.8.0.1/24", required=True),
            FieldSpec("private_key", "Private Key сервера", "secret", required=True, generator="wg_keys"),
            FieldSpec("public_key", "Public Key сервера", "text", required=True, generator="wg_keys"),
            FieldSpec("mtu", "MTU", "number", default=1280),
            FieldSpec("client_dns", "DNS клиента", "text", default="1.1.1.1, 8.8.8.8", advanced=True),
            FieldSpec("allowed_ips", "AllowedIPs клиента", "text", default="0.0.0.0/0, ::/0", advanced=True),
            FieldSpec("persistent_keepalive", "PersistentKeepalive", "number", default=25, advanced=True),
            FieldSpec("jc", "Jc", "number", default=4, advanced=True),
            FieldSpec("jmin", "Jmin", "number", default=40, advanced=True),
            FieldSpec("jmax", "Jmax", "number", default=160, advanced=True),
            FieldSpec("s1", "S1", "number", default=32, advanced=True),
            FieldSpec("s2", "S2", "number", default=48, advanced=True),
            FieldSpec("s3", "S3", "number", default=0, advanced=True),
            FieldSpec("s4", "S4", "number", default=4, advanced=True),
            FieldSpec("h1", "H1", "text", default="100000000-100000100", advanced=True),
            FieldSpec("h2", "H2", "text", default="200000000-200000100", advanced=True),
            FieldSpec("h3", "H3", "text", default="300000000-300000100", advanced=True),
            FieldSpec("h4", "H4", "text", default="400000000-400000100", advanced=True),
            FieldSpec("i1", "I1", "text", default="", advanced=True),
            FieldSpec("header_protection_key", "HeaderProtectionKey (3.0+)", "secret", default="", generator="psk", advanced=True),
            FieldSpec("content_padding_addition", "ContentPaddingAddition (3.0+)", "text", default="", advanced=True),
            FieldSpec("rekey_after_time", "RekeyAfterTime (3.0+)", "text", default="", advanced=True),
            FieldSpec("rekey_timeout", "RekeyTimeout (3.0+)", "text", default="", advanced=True),
            FieldSpec("reject_after_time", "RejectAfterTime (3.0+)", "text", default="", advanced=True),
            FieldSpec("keepalive_timeout", "KeepaliveTimeout (3.0+)", "text", default="", advanced=True),
            FieldSpec("max_handshake_attempts", "MaxHandshakeAttempts (3.0+)", "number", default=0, advanced=True),
            FieldSpec("random_trailers", "RandomTrailers (3.1)", "bool", default=False, advanced=True),
            FieldSpec("disable_cookies", "DisableCookies (3.1)", "bool", default=False, advanced=True),
        ]

    def validate(self, settings: dict[str, Any], port: int, domain: str) -> None:
        validate_port(port)
        gen = str(settings.get("generation") or "3.0")
        if gen not in ("2.0", "3.0", "3.1"):
            raise ValueError(f"unsupported AmneziaWG generation: {gen}")
        if not settings.get("private_key") or not settings.get("public_key"):
            raise ValueError("amneziawg requires private_key and public_key")
        iface = ipaddress.ip_interface(str(settings.get("subnet") or "10.8.0.1/24"))
        if iface.version != 4 or iface.network.prefixlen > 30:
            raise ValueError("amneziawg subnet must be IPv4 /30 or larger")
        mtu = int(settings.get("mtu") or 1280)
        if not 576 <= mtu <= 1500:
            raise ValueError("amneziawg mtu must be 576..1500")
        jc = int(settings.get("jc") or 0)
        jmin = int(settings.get("jmin") or 0)
        jmax = int(settings.get("jmax") or 0)
        if not 0 <= jc <= 128:
            raise ValueError("amneziawg jc must be 0..128")
        if jmin < 0 or jmax < 0 or jmin > jmax:
            raise ValueError("amneziawg jmin/jmax invalid")
        for s_key in ("s1", "s2", "s3", "s4"):
            val = int(settings.get(s_key) or 0)
            if not 0 <= val <= 65535:
                raise ValueError(f"amneziawg {s_key} must be 0..65535")
        for h_key in ("h1", "h2", "h3", "h4"):
            parse_range_str(settings.get(h_key), f"amneziawg {h_key}", min_val=1, max_val=2_147_483_647)
        for r_key in ("content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout"):
            parse_range_str(settings.get(r_key), f"amneziawg {r_key}", min_val=0, max_val=86400)
        attempts = int(settings.get("max_handshake_attempts") or 0)
        if not 0 <= attempts <= 128:
            raise ValueError("amneziawg max_handshake_attempts must be 0..128")

    def ensure_user_creds(
        self,
        ib: Inbound,
        user: User,
        existing: dict[str, Any],
        all_existing: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if existing.get("private_key") and existing.get("public_key") and existing.get("ip"):
            return dict(existing)
        iface = ipaddress.ip_interface(str(ib.settings.get("subnet") or "10.8.0.1/24"))
        gw = iface.ip
        used = {str(gw)}
        for c in all_existing:
            if c.get("ip"):
                used.add(str(c["ip"]))
        assigned = ""
        for host in iface.network.hosts():
            if str(host) not in used:
                assigned = str(host)
                break
        if not assigned:
            raise ValueError(f"amneziawg subnet {iface} exhausted")
        priv, pub = generate_x25519_keypair(urlsafe=False)
        return {
            "private_key": priv,
            "public_key": pub,
            "preshared_key": generate_preshared_key(),
            "ip": assigned,
        }

    def _build_amnezia(self, settings: dict[str, Any]) -> dict[str, Any]:
        gen = str(settings.get("generation") or "3.0")
        amz: dict[str, Any] = {
            "jc": int(settings.get("jc") or 0),
            "jmin": int(settings.get("jmin") or 0),
            "jmax": int(settings.get("jmax") or 0),
            "s1": int(settings.get("s1") or 0),
            "s2": int(settings.get("s2") or 0),
            "s3": int(settings.get("s3") or 0),
            "s4": int(settings.get("s4") or 0),
        }
        for h_key in ("h1", "h2", "h3", "h4"):
            rng_s = _range_obj(parse_range_str(settings.get(h_key), h_key, min_val=1, max_val=2_147_483_647))
            if rng_s:
                amz[h_key] = rng_s
        if settings.get("i1"):
            amz["i1"] = str(settings["i1"])
        for i_key in ("i2", "i3", "i4", "i5"):
            if settings.get(i_key):
                amz[i_key] = str(settings[i_key])
        if gen in ("3.0", "3.1"):
            if settings.get("header_protection_key"):
                amz["header_protection_key"] = str(settings["header_protection_key"])
            for r_key in ("content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout"):
                rng_s = _range_obj(parse_range_str(settings.get(r_key), r_key, min_val=0, max_val=86400))
                if rng_s:
                    amz[r_key] = rng_s
            if int(settings.get("max_handshake_attempts") or 0) > 0:
                amz["max_handshake_attempts"] = int(settings["max_handshake_attempts"])
        if gen == "3.1":
            if settings.get("random_trailers"):
                amz["random_trailers"] = True
            if settings.get("disable_cookies"):
                amz["disable_cookies"] = True
        return amz

    def _peers_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> list[dict[str, Any]]:
        peers: list[dict[str, Any]] = []
        for u in users:
            creds = ctx.creds_for(u.id, ib.id)
            if not creds.get("public_key") or not creds.get("ip"):
                continue
            peer: dict[str, Any] = {
                "name": u.name,
                "public_key": str(creds["public_key"]),
                "allowed_ips": [f"{creds['ip']}/32"],
            }
            if creds.get("preshared_key"):
                peer["pre_shared_key"] = str(creds["preshared_key"])
            peers.append(peer)
        return peers

    def render_server(self, ib: Inbound, users: list[User], ctx: RenderContext) -> ServerRender:
        ep: dict[str, Any] = {
            "type": "wireguard",
            "tag": ib.tag,
            "mtu": int(ib.settings.get("mtu") or 1280),
            "address": [str(ib.settings.get("subnet") or "10.8.0.1/24")],
            "private_key": str(ib.settings["private_key"]),
            "listen_port": ib.listen_port,
            "peers": self._peers_payload(ib, users, ctx),
            "amnezia": self._build_amnezia(ib.settings),
        }
        return ServerRender(endpoints=(ep,), udp_ports=(ib.listen_port,))

    def render_sync_payload(self, ib: Inbound, users: list[User], ctx: RenderContext) -> tuple[str, dict[str, Any]]:
        return ib.tag, {"peers": self._peers_payload(ib, users, ctx)}

    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderContext) -> list[EndpointSpec]:
        creds = ctx.creds_for(user.id, ib.id)
        if not creds.get("private_key") or not creds.get("ip"):
            return []
        server = node.host or ib.domain
        dns = str(ib.settings.get("client_dns") or "1.1.1.1, 8.8.8.8")
        allowed_ips = [x.strip() for x in str(ib.settings.get("allowed_ips") or "0.0.0.0/0, ::/0").split(",") if x.strip()]
        keepalive = int(ib.settings.get("persistent_keepalive") or 25)
        mtu = int(ib.settings.get("mtu") or 1280)
        amz = self._build_amnezia(ib.settings)
        peer: dict[str, Any] = {
            "address": server,
            "port": ib.listen_port,
            "public_key": str(ib.settings["public_key"]),
            "allowed_ips": allowed_ips,
            "persistent_keepalive_interval": keepalive,
        }
        if creds.get("preshared_key"):
            peer["pre_shared_key"] = str(creds["preshared_key"])
        outbound = {
            "type": "wireguard",
            "tag": ib.tag,
            "mtu": mtu,
            "address": [f"{creds['ip']}/32"],
            "private_key": str(creds["private_key"]),
            "peers": [peer],
            "amnezia": amz,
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
                    "generation": str(ib.settings.get("generation") or "3.0"),
                    "private_key": str(creds["private_key"]),
                    "server_public_key": str(ib.settings["public_key"]),
                    "preshared_key": str(creds.get("preshared_key") or ""),
                    "address": f"{creds['ip']}/32",
                    "dns": dns,
                    "allowed_ips": allowed_ips,
                    "persistent_keepalive": keepalive,
                    "mtu": mtu,
                    "amnezia": amz,
                },
                singbox_outbound=outbound,
            ),
        ]


register(AmneziaWGDriver())
