"""Unified single-URL subscription engine with Hydra JWE default and zero reverse URI parsing."""

from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import html
import json
import os
import re
import struct
import time
import urllib.parse
import zlib
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from hydra.db import Database
from hydra.models import EndpointSpec, RenderContext, User, UserDevice
from hydra.nodes import render_cascade_endpoints_for_user
from hydra.protocols import get_driver

HYDRA_SUB_API_VERSION = "hydra.io/subscription"
HYDRA_SUB_KIND = "Subscription"
HYDRA_SUB_MEDIA_TYPE = "application/vnd.hydra.subscription+json"
HYDRA_JWE_MEDIA_TYPE = "application/jose+json"
HYDRA_JWE_PROTECTED_JSON = (
    '{"alg":"dir","enc":"A256GCM","typ":"hydra-subscription+jwe",'
    '"cty":"application/vnd.hydra.subscription+json"}'
)

_ID_SANITIZE_RE = re.compile(r"[^A-Za-z0-9._:-]+")
_MAX_RESOURCES = 64
_MAX_SEQUENCE = 9_007_199_254_740_991

_AWG_OBFS_MAP: tuple[tuple[str, str], ...] = (
    ("jc", "Jc"),
    ("jmin", "Jmin"),
    ("jmax", "Jmax"),
    ("s1", "S1"),
    ("s2", "S2"),
    ("s3", "S3"),
    ("s4", "S4"),
    ("h1", "H1"),
    ("h2", "H2"),
    ("h3", "H3"),
    ("h4", "H4"),
    ("i1", "I1"),
    ("i2", "I2"),
    ("i3", "I3"),
    ("i4", "I4"),
    ("i5", "I5"),
)
_AWG_GEN_MAP: tuple[tuple[str, str], ...] = (
    ("header_protection_key", "HeaderProtectionKey"),
    ("content_padding_addition", "ContentPaddingAddition"),
    ("rekey_after_time", "RekeyAfterTime"),
    ("rekey_timeout", "RekeyTimeout"),
    ("reject_after_time", "RejectAfterTime"),
    ("keepalive_timeout", "KeepaliveTimeout"),
    ("max_handshake_attempts", "MaxHandshakeAttempts"),
    ("random_trailers", "RandomTrailers"),
    ("disable_cookies", "DisableCookies"),
)


@dataclass
class SubscriptionResponse:
    status_code: int
    body: str
    content_type: str
    headers: dict[str, str] = field(default_factory=dict)
    fmt: str = "jwe"


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    cleaned = text.strip()
    return base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))


def _sanitize_id(raw: str, fallback: str = "item") -> str:
    cleaned = _ID_SANITIZE_RE.sub("-", str(raw or "")).strip("-._:")
    if not cleaned:
        cleaned = fallback
    if not cleaned[0].isalnum():
        cleaned = f"x-{cleaned}"
    return cleaned[:128]


def _rfc3339_utc(ts: int) -> str:
    return datetime.datetime.fromtimestamp(int(ts), tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def build_subscription_url(user: User, sub_domain: str) -> str:
    """Return the single universal subscription link containing #hydra-key fragment."""
    host = str(sub_domain or "").strip().rstrip("/")
    if not host:
        return f"/sub/{user.uuid}#hydra-key={user.jwe_key}"
    if host.startswith("https://") or host.startswith("http://"):
        origin = host
    else:
        origin = f"https://{host}"
    return f"{origin}/sub/{user.uuid}#hydra-key={user.jwe_key}"


def _base_headers(user: User, *, profile_title: str, update_interval_hours: int) -> dict[str, str]:
    title_b64 = base64.b64encode(profile_title.encode("utf-8")).decode("ascii")
    expire = int(user.expires_at) if user.expires_at else 0
    userinfo = f"upload=0; download={int(user.used_bytes)}; total={int(user.quota_bytes)}; expire={expire}"
    return {
        "Profile-Title": f"base64:{title_b64}",
        "Subscription-Userinfo": userinfo,
        "Profile-Update-Interval": str(max(1, int(update_interval_hours))),
        "Cache-Control": "no-store",
    }


def encrypt_hydra_jwe(plaintext: str, jwe_key_b64url: str) -> str:
    """Encrypt plaintext JSON into strict flattened Hydra Subscription JWE (dir + A256GCM)."""
    key = _b64u_decode(jwe_key_b64url)
    if len(key) != 32:
        raise ValueError("hydra-key must decode to exactly 32 bytes")
    protected_b64 = _b64u_encode(HYDRA_JWE_PROTECTED_JSON.encode("ascii"))
    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    sealed = aesgcm.encrypt(iv, plaintext.encode("utf-8"), protected_b64.encode("ascii"))
    ciphertext, tag = sealed[:-16], sealed[-16:]
    envelope = {
        "protected": protected_b64,
        "encrypted_key": "",
        "iv": _b64u_encode(iv),
        "ciphertext": _b64u_encode(ciphertext),
        "tag": _b64u_encode(tag),
    }
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))


def decrypt_hydra_jwe(envelope_json: str, jwe_key_b64url: str) -> str:
    """Decrypt and authenticate a flattened Hydra Subscription JWE envelope."""
    envelope = json.loads(envelope_json)
    if envelope.get("encrypted_key", None) != "":
        raise ValueError("invalid JWE encrypted_key")
    protected_b64 = str(envelope["protected"])
    header = json.loads(_b64u_decode(protected_b64).decode("utf-8"))
    if (
        header.get("alg") != "dir"
        or header.get("enc") != "A256GCM"
        or header.get("typ") != "hydra-subscription+jwe"
        or header.get("cty") != HYDRA_SUB_MEDIA_TYPE
    ):
        raise ValueError("unsupported JWE protected header")
    key = _b64u_decode(jwe_key_b64url)
    if len(key) != 32:
        raise ValueError("hydra-key must decode to exactly 32 bytes")
    iv = _b64u_decode(str(envelope["iv"]))
    ciphertext = _b64u_decode(str(envelope["ciphertext"]))
    tag = _b64u_decode(str(envelope["tag"]))
    plaintext = AESGCM(key).decrypt(iv, ciphertext + tag, protected_b64.encode("ascii"))
    return plaintext.decode("utf-8")


def detect_client_format(user_agent: str, accept: str, explicit_format: str = "") -> str:
    """Resolve response format; defaults to 'jwe' for HydraBox and any unknown client."""
    exp = str(explicit_format or "").strip().lower()
    if exp in {"jwe", "hydrabox"}:
        return "jwe"
    if exp in {"clash", "mihomo", "flclash", "stash"}:
        return "clash"
    if exp in {"singbox", "sing-box", "sfa", "hiddify", "karing"}:
        return "singbox"
    if exp in {"uri", "links", "base64", "happ", "shadowrocket", "nekobox", "throne"}:
        return "uri"
    if exp in {"html", "portal"}:
        return "html"

    ua = str(user_agent or "").lower()
    acc = str(accept or "").lower()

    if "hydrabox" in ua or HYDRA_JWE_MEDIA_TYPE in acc or HYDRA_SUB_MEDIA_TYPE in acc:
        return "jwe"
    if any(tok in ua for tok in ("clash", "flclash", "mihomo", "stash")):
        return "clash"
    if any(tok in ua for tok in ("sing-box", "singbox", "sfa/", "hiddify", "karing")):
        return "singbox"
    if any(tok in ua for tok in ("happ", "shadowrocket", "nekobox", "nekoray", "throne", "v2ray")):
        return "uri"
    if "text/html" in acc:
        return "html"
    return "jwe"


def collect_user_endpoints(
    db: Database,
    user: User,
    *,
    calls_join_links: dict[str, tuple[str, ...]] | None = None,
) -> list[EndpointSpec]:
    """Build EndpointSpec list strictly for one user (O(1) in total user count)."""
    nodes = {n.id: n for n in db.list_nodes() if n.in_subscription}
    if not nodes:
        return []
    disallowed = db.list_disallowed_inbound_ids(user.id)
    user_creds = db.list_user_creds(user.id)
    join_links_map = calls_join_links or {}
    endpoints: list[EndpointSpec] = []

    for ib in db.list_inbounds(enabled_only=True):
        if ib.id in disallowed:
            continue
        node = nodes.get(ib.node_id)
        if node is None:
            continue
        driver = get_driver(ib.protocol)
        ctx = RenderContext(node=node, user_creds=user_creds, calls_join_links=join_links_map)
        for ep in driver.render_endpoints(ib, user, node, ctx):
            # Include VK Calls only when healthy RoomPool links exist.
            if ep.kind == "calls" and not (ep.params.get("join_link") or ep.params.get("join_links")):
                continue
            endpoints.append(ep)
    endpoints.extend(
        render_cascade_endpoints_for_user(
            db,
            user,
            disallowed=disallowed,
            user_creds=user_creds,
            calls_join_links=join_links_map,
        ),
    )
    return endpoints


def _issuer_origin(sub_domain: str, endpoints: list[EndpointSpec]) -> str:
    host = str(sub_domain or "").strip().rstrip("/")
    if host.startswith("https://"):
        parsed = urllib.parse.urlsplit(host)
        if parsed.hostname:
            return f"https://{parsed.netloc}"
    if host and "://" not in host:
        return f"https://{host}"
    for ep in endpoints:
        if ep.server:
            return f"https://{ep.server}"
    return "https://hydra.local"


def build_hydra_subscription_document(
    user: User,
    endpoints: list[EndpointSpec],
    *,
    sub_domain: str = "",
    profile_title: str = "HYDRA",
    update_interval_hours: int = 12,
    sequence: int = 1,
    now: int | None = None,
) -> dict[str, Any]:
    """Build strict plaintext Hydra Subscription JSON matching libbox validator."""
    ts = int(time.time()) if now is None else int(now)
    seq = max(0, min(_MAX_SEQUENCE, int(sequence)))
    resources: list[dict[str, Any]] = []
    profiles: list[dict[str, Any]] = []
    required_core_features: set[str] = set()
    used_res_ids: set[str] = set()
    used_prof_ids: set[str] = set()

    for idx, ep in enumerate(endpoints):
        if len(resources) >= _MAX_RESOURCES:
            break
        ob = copy.deepcopy(ep.singbox_outbound)
        if not ob or not ob.get("type") or not ob.get("tag"):
            continue
        ob_type = str(ob["type"])
        tag = str(ob["tag"])
        base_id = _sanitize_id(f"{ep.node_id}-{tag}", f"res-{idx}")
        res_id = base_id
        suffix = 1
        while res_id in used_res_ids:
            res_id = _sanitize_id(f"{base_id}-{suffix}", f"res-{idx}-{suffix}")
            suffix += 1
        used_res_ids.add(res_id)

        prof_id = res_id
        psfx = 1
        while prof_id in used_prof_ids:
            prof_id = _sanitize_id(f"{res_id}-p{psfx}", f"prof-{idx}-{psfx}")
            psfx += 1
        used_prof_ids.add(prof_id)

        if ob_type == "wireguard":
            document: dict[str, Any] = {"endpoints": [ob]}
            permissions = ["network.endpoint.wireguard"]
            section = "endpoints"
            if str(ep.params.get("generation") or "") in ("3.0", "3.1"):
                required_core_features.add("amnezia-3")
        else:
            outbounds = [ob]
            detour_ob = ep.params.get("detour_outbound")
            if isinstance(detour_ob, dict) and detour_ob.get("type") and detour_ob.get("tag"):
                outbounds.append(copy.deepcopy(detour_ob))
            document = {"outbounds": outbounds}
            permissions = ["network.outbound"]
            section = "outbounds"
            transport = ob.get("transport")
            if isinstance(transport, dict) and transport.get("type") == "xhttp":
                required_core_features.add("xhttp")
            if ob.get("encryption"):
                required_core_features.add("vless-encryption")
            if ob_type == "call":
                required_core_features.add("call")
                if ob.get("platform") == "vk" and ob.get("mode") == "vk_parasite":
                    required_core_features.add("call_vk_parasite")

        resources.append({
            "id": res_id,
            "format": "sing-box-json",
            "requested_permissions": permissions,
            "document": document,
        })
        profiles.append({
            "id": prof_id,
            "resource": res_id,
            "name": ep.name or tag,
            "entrypoint": {"section": section, "tag": tag},
            "enabled": True,
        })

    if not profiles:
        raise ValueError("subscription has no compatible active profiles")

    created_ts = int(user.created_at) if user.created_at else ts
    issued_at = _rfc3339_utc(created_ts)
    validity: dict[str, str] = {"issued_at": issued_at}
    if user.expires_at and int(user.expires_at) > created_ts:
        validity["expires_at"] = _rfc3339_utc(int(user.expires_at))

    return {
        "api_version": HYDRA_SUB_API_VERSION,
        "kind": HYDRA_SUB_KIND,
        "identity": {
            "issuer": _issuer_origin(sub_domain, endpoints),
            "id": user.uuid,
            "channel": "stable",
            "sequence": seq,
        },
        "validity": validity,
        "display": {"name": {"default": f"{profile_title} — {user.name}"}},
        "requirements": {
            "core": {
                "id": "io.hydrabox.hydracore",
                "api_version": 2,
                "remote_policy": 2,
                "features": sorted(required_core_features),
            },
            "client": {
                "subscription_contract": 2,
                "min_version": "0.4.0-beta.1",
                "features": [
                    "automatic-permissions",
                    "multi-resource",
                    "secure-storage",
                    "subscription-jwe",
                ],
            },
        },
        "update": {
            "minimum_interval_seconds": max(300, min(2_592_000, int(update_interval_hours) * 3600)),
        },
        "resources": resources,
        "profiles": profiles,
        "default_profile": profiles[0]["id"],
    }


def render_hydra_jwe(
    user: User,
    endpoints: list[EndpointSpec],
    *,
    sub_domain: str = "",
    profile_title: str = "HYDRA",
    update_interval_hours: int = 12,
    sequence: int = 1,
    now: int | None = None,
) -> str:
    doc = build_hydra_subscription_document(
        user,
        endpoints,
        sub_domain=sub_domain,
        profile_title=profile_title,
        update_interval_hours=update_interval_hours,
        sequence=sequence,
        now=now,
    )
    plaintext = json.dumps(doc, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return encrypt_hydra_jwe(plaintext, user.jwe_key)


# --- Individual protocol exporters (AWG / MTProxy / CSQTT) ---


def render_awg_conf(ep: EndpointSpec) -> str:
    """Render native AmneziaWG .conf directly from EndpointSpec."""
    p = ep.params
    amz = dict(p.get("amnezia") or {})
    dns = str(p.get("dns") or "1.1.1.1, 8.8.8.8")
    allowed = p.get("allowed_ips") or ["0.0.0.0/0", "::/0"]
    allowed_str = ", ".join(allowed) if isinstance(allowed, list) else str(allowed)
    keepalive = int(p.get("persistent_keepalive") or 25)
    mtu = int(p.get("mtu") or 1280)

    lines = [
        "[Interface]",
        f"PrivateKey = {p['private_key']}",
        f"Address = {p['address']}",
        f"DNS = {dns}",
        f"MTU = {mtu}",
    ]
    for src_key, ini_key in _AWG_OBFS_MAP:
        val = amz.get(src_key)
        if val not in (None, ""):
            lines.append(f"{ini_key} = {val}")
    for src_key, ini_key in _AWG_GEN_MAP:
        val = amz.get(src_key)
        if val in (None, ""):
            continue
        if isinstance(val, bool):
            lines.append(f"{ini_key} = {'on' if val else 'off'}")
        else:
            lines.append(f"{ini_key} = {val}")
    lines.extend([
        "",
        "[Peer]",
        f"PublicKey = {p['server_public_key']}",
    ])
    if p.get("preshared_key"):
        lines.append(f"PresharedKey = {p['preshared_key']}")
    lines.extend([
        f"AllowedIPs = {allowed_str}",
        f"Endpoint = {_format_host_port(ep.server, ep.port)}",
        f"PersistentKeepalive = {keepalive}",
        "",
    ])
    return "\n".join(lines)


def _format_host_port(host: str, port: int) -> str:
    h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{h}:{port}"


def render_awg_wg_uri(ep: EndpointSpec) -> str:
    """Render wg:// URI with full AmneziaWG directives."""
    p = ep.params
    amz = dict(p.get("amnezia") or {})
    pairs: list[tuple[str, str]] = [
        ("private_key", str(p["private_key"])),
        ("local_address", str(p["address"])),
        ("enable_amnezia", "true"),
    ]
    for src_key, _ in (*_AWG_OBFS_MAP, *_AWG_GEN_MAP):
        val = amz.get(src_key)
        if val in (None, ""):
            continue
        if isinstance(val, bool):
            pairs.append((src_key, "true" if val else "false"))
        else:
            pairs.append((src_key, str(val)))
    pairs.append(("public_key", str(p["server_public_key"])))
    if p.get("preshared_key"):
        pairs.append(("pre_shared_key", str(p["preshared_key"])))
    pairs.append(("persistent_keepalive_interval", str(int(p.get("persistent_keepalive") or 25))))
    query = "&".join(f"{k}={urllib.parse.quote(v, safe=':,.-/<> ')}" for k, v in pairs)
    frag = urllib.parse.quote(ep.name or ep.tag, safe="")
    return f"wg://{_format_host_port(ep.server, ep.port)}?{query}#{frag}"


def render_awg_vpn_uri(ep: EndpointSpec) -> str:
    """Render official AmneziaVPN vpn:// link (qCompress: BE len + zlib level 8 + base64url)."""
    p = ep.params
    amz = dict(p.get("amnezia") or {})
    conf = render_awg_conf(ep)
    inner: dict[str, Any] = {
        "allowed_ips": p.get("allowed_ips") or ["0.0.0.0/0", "::/0"],
        "client_ip": str(p["address"]),
        "client_priv_key": str(p["private_key"]),
        "config": conf,
        "hostName": ep.server,
        "mtu": str(int(p.get("mtu") or 1280)),
        "persistent_keep_alive": str(int(p.get("persistent_keepalive") or 25)),
        "port": ep.port,
        "server_pub_key": str(p["server_public_key"]),
    }
    if p.get("preshared_key"):
        inner["psk_key"] = str(p["preshared_key"])
    for src_key, ini_key in _AWG_OBFS_MAP:
        val = amz.get(src_key)
        if val not in (None, ""):
            inner[ini_key] = str(val)
    for src_key, ini_key in _AWG_GEN_MAP:
        val = amz.get(src_key)
        if val in (None, ""):
            continue
        inner[ini_key] = ("on" if val else "off") if isinstance(val, bool) else str(val)
    outer = {
        "containers": [
            {
                "awg": {
                    "isThirdPartyConfig": True,
                    "last_config": json.dumps(inner, ensure_ascii=False, separators=(",", ":")),
                    "port": str(ep.port),
                    "transport_proto": "udp",
                },
                "container": "amnezia-awg",
            },
        ],
        "defaultContainer": "amnezia-awg",
        "description": ep.name or ep.tag,
        "hostName": ep.server,
    }
    payload = json.dumps(outer, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = struct.pack(">I", len(payload)) + zlib.compress(payload, level=8)
    return f"vpn://{_b64u_encode(compressed)}"


def render_awg_sn_uri(ep: EndpointSpec) -> str:
    """Render sn://awg link for AmneziaWG 2.0 compatible importers."""
    p = ep.params
    amz = dict(p.get("amnezia") or {})
    qs: dict[str, str] = {
        "server": ep.server,
        "port": str(ep.port),
        "pk": str(p["private_key"]),
        "pub": str(p["server_public_key"]),
        "ip": str(p["address"]),
        "mtu": str(int(p.get("mtu") or 1280)),
        "dns": str(p.get("dns") or "1.1.1.1, 8.8.8.8"),
    }
    if p.get("preshared_key"):
        qs["psk"] = str(p["preshared_key"])
    for src_key in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1"):
        val = amz.get(src_key)
        if val not in (None, ""):
            qs[src_key] = str(val)
    frag = urllib.parse.quote(ep.name or ep.tag, safe="")
    return f"sn://awg?{urllib.parse.urlencode(qs)}#{frag}"


def render_mtproxy_uri(ep: EndpointSpec) -> str:
    p = ep.params
    if ep.kind == "mtproxy_web":
        qs = urllib.parse.urlencode({
            "server": str(p.get("domain") or ep.server),
            "port": str(ep.port),
            "secret": str(p["secret"]),
            "path": str(p.get("ws_path") or "/ws"),
        })
        return f"tg://webproxy?{qs}"
    qs = urllib.parse.urlencode({
        "server": ep.server,
        "port": str(ep.port),
        "secret": str(p["secret"]),
    })
    return f"tg://proxy?{qs}"


def render_csqtt_config(ep: EndpointSpec) -> dict[str, Any]:
    return {
        "name": ep.name or ep.tag,
        "server": ep.server,
        "port": ep.port,
        "password": str(ep.params.get("password") or ""),
        "dns": str(ep.params.get("dns") or "1.1.1.1"),
        "mtu": int(ep.params.get("mtu") or 1500),
    }


def _endpoint_to_uri(ep: EndpointSpec) -> str | None:
    p = ep.params
    frag = urllib.parse.quote(ep.name or ep.tag, safe="")
    hostport = _format_host_port(ep.server, ep.port)
    if ep.kind == "vless_reality":
        qs = urllib.parse.urlencode({
            "encryption": "none",
            "security": "reality",
            "type": "tcp",
            "sni": str(p.get("sni") or ""),
            "fp": str(p.get("fp") or "chrome"),
            "pbk": str(p.get("pbk") or ""),
            "sid": str(p.get("sid") or ""),
            **({"flow": str(p["flow"])} if p.get("flow") else {}),
        })
        return f"vless://{p['uuid']}@{hostport}?{qs}#{frag}"
    if ep.kind in ("vless_xhttp", "vless_cdn"):
        q_dict = {
            "encryption": str(p.get("encryption") or "none"),
            "security": "tls",
            "type": "xhttp",
            "sni": str(p.get("sni") or ep.server),
            "host": str(p.get("host") or ep.server),
            "path": str(p.get("path") or "/"),
            "mode": str(p.get("mode") or "auto"),
        }
        return f"vless://{p['uuid']}@{hostport}?{urllib.parse.urlencode(q_dict)}#{frag}"
    if ep.kind == "hysteria2":
        q_dict = {"sni": str(p.get("sni") or ep.server)}
        if p.get("obfs"):
            q_dict["obfs"] = str(p["obfs"])
            q_dict["obfs-password"] = str(p.get("obfs_password") or "")
        return f"hysteria2://{urllib.parse.quote(str(p['password']), safe='')}@{hostport}?{urllib.parse.urlencode(q_dict)}#{frag}"
    if ep.kind == "anytls":
        qs = urllib.parse.urlencode({"sni": str(p.get("sni") or ep.server)})
        return f"anytls://{urllib.parse.quote(str(p['password']), safe='')}@{hostport}?{qs}#{frag}"
    if ep.kind == "naive":
        u = urllib.parse.quote(str(p["username"]), safe="")
        pw = urllib.parse.quote(str(p["password"]), safe="")
        scheme = "naive+quic" if p.get("quic") else "naive+https"
        return f"{scheme}://{u}:{pw}@{hostport}#{frag}"
    if ep.kind == "amneziawg":
        return render_awg_wg_uri(ep)
    if ep.kind in ("mtproxy", "mtproxy_web"):
        return render_mtproxy_uri(ep)
    return None


def render_uri_list(endpoints: list[EndpointSpec], *, base64_encode: bool = True) -> str:
    """Render URI subscription list directly from EndpointSpec (zero reverse parsing)."""
    uris = [u for ep in endpoints if (u := _endpoint_to_uri(ep))]
    joined = "\n".join(uris)
    if not base64_encode:
        return joined
    return base64.b64encode(joined.encode("utf-8")).decode("ascii")


def _endpoint_to_clash_proxy(ep: EndpointSpec) -> dict[str, Any] | None:
    p = ep.params
    name = ep.name or ep.tag
    if ep.kind == "vless_reality":
        proxy: dict[str, Any] = {
            "name": name,
            "type": "vless",
            "server": ep.server,
            "port": ep.port,
            "uuid": str(p["uuid"]),
            "tls": True,
            "servername": str(p.get("sni") or ""),
            "client-fingerprint": str(p.get("fp") or "chrome"),
            "reality-opts": {
                "public-key": str(p.get("pbk") or ""),
                "short-id": str(p.get("sid") or ""),
            },
            "udp": True,
        }
        if p.get("flow"):
            proxy["flow"] = str(p["flow"])
        return proxy
    if ep.kind in ("vless_xhttp", "vless_cdn"):
        return {
            "name": name,
            "type": "vless",
            "server": ep.server,
            "port": ep.port,
            "uuid": str(p["uuid"]),
            "tls": True,
            "servername": str(p.get("sni") or ep.server),
            "network": "xhttp",
            "xhttp-opts": {
                "host": str(p.get("host") or ep.server),
                "path": str(p.get("path") or "/"),
                "mode": str(p.get("mode") or "auto"),
            },
            "udp": True,
        }
    if ep.kind == "hysteria2":
        hy: dict[str, Any] = {
            "name": name,
            "type": "hysteria2",
            "server": ep.server,
            "port": ep.port,
            "password": str(p["password"]),
            "sni": str(p.get("sni") or ep.server),
        }
        if p.get("obfs"):
            hy["obfs"] = str(p["obfs"])
            hy["obfs-password"] = str(p.get("obfs_password") or "")
        return hy
    if ep.kind == "anytls":
        return {
            "name": name,
            "type": "anytls",
            "server": ep.server,
            "port": ep.port,
            "password": str(p["password"]),
            "sni": str(p.get("sni") or ep.server),
            "udp": True,
        }
    if ep.kind == "amneziawg":
        amz = dict(p.get("amnezia") or {})
        addr = str(p["address"]).split("/", 1)[0]
        wg: dict[str, Any] = {
            "name": name,
            "type": "wireguard",
            "server": ep.server,
            "port": ep.port,
            "ip": addr,
            "public-key": str(p["server_public_key"]),
            "private-key": str(p["private_key"]),
            "mtu": int(p.get("mtu") or 1280),
            "udp": True,
            "amnezia-wg-option": {k: v for k, v in amz.items() if v not in (None, "")},
        }
        if p.get("preshared_key"):
            wg["pre-shared-key"] = str(p["preshared_key"])
        return wg
    if ep.kind == "snell":
        sn: dict[str, Any] = {
            "name": name,
            "type": "snell",
            "server": ep.server,
            "port": ep.port,
            "psk": str(p["psk"]),
            "version": int(p.get("version") or 5),
        }
        if p.get("obfs_mode") and p["obfs_mode"] != "none":
            sn["obfs-opts"] = {"mode": str(p["obfs_mode"])}
        return sn
    if ep.kind == "mieru":
        return {
            "name": name,
            "type": "mieru",
            "server": ep.server,
            "port-range": str(p.get("port_range") or ep.port),
            "transport": str(p.get("transport") or "TCP"),
            "username": str(p["username"]),
            "password": str(p["password"]),
        }
    if ep.kind == "shadowtls":
        return {
            "name": name,
            "type": "trojan",
            "server": ep.server,
            "port": ep.port,
            "password": str(p["trojan_password"]),
            "sni": str(p.get("sni") or ""),
            "plugin": "shadow-tls",
            "plugin-opts": {
                "host": str(p.get("sni") or ""),
                "password": str(p["shadowtls_password"]),
                "version": 3,
            },
            "udp": True,
        }
    return None


def render_clash(endpoints: list[EndpointSpec], *, profile_title: str = "HYDRA") -> str:
    """Render Mihomo / Clash Meta config as valid JSON (subset of YAML 1.2)."""
    proxies = [px for ep in endpoints if (px := _endpoint_to_clash_proxy(ep))]
    names = [px["name"] for px in proxies]
    doc = {
        "mixed-port": 7890,
        "mode": "rule",
        "log-level": "warning",
        "dns": {"enable": True, "enhanced-mode": "fake-ip", "nameserver": ["https://1.1.1.1/dns-query"]},
        "proxies": proxies,
        "proxy-groups": [
            {"name": profile_title, "type": "select", "proxies": ["Auto", *names, "DIRECT"] if names else ["DIRECT"]},
            {"name": "Auto", "type": "url-test", "url": "https://www.gstatic.com/generate_204", "interval": 300, "proxies": names or ["DIRECT"]},
        ],
        "rules": [f"MATCH,{profile_title}"],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def render_singbox(endpoints: list[EndpointSpec], *, profile_title: str = "HYDRA") -> str:
    """Render full Sing-Box / Hiddify / Karing / SFA client JSON directly from EndpointSpec."""
    outbounds: list[dict[str, Any]] = []
    wg_endpoints: list[dict[str, Any]] = []
    selectable_tags: list[str] = []
    seen_tags: set[str] = set()

    for ep in endpoints:
        ob = copy.deepcopy(ep.singbox_outbound)
        if not ob or not ob.get("type") or not ob.get("tag"):
            continue
        tag = str(ob["tag"])
        if ob["type"] == "wireguard":
            if tag not in seen_tags:
                wg_endpoints.append(ob)
                seen_tags.add(tag)
                selectable_tags.append(tag)
            continue
        if tag not in seen_tags:
            outbounds.append(ob)
            seen_tags.add(tag)
            selectable_tags.append(tag)
        detour = ep.params.get("detour_outbound")
        if isinstance(detour, dict) and detour.get("tag") and detour["tag"] not in seen_tags:
            outbounds.append(copy.deepcopy(detour))
            seen_tags.add(str(detour["tag"]))

    header_outbounds: list[dict[str, Any]] = [
        {"type": "selector", "tag": profile_title, "outbounds": ["auto", *selectable_tags, "direct"] if selectable_tags else ["direct"]},
        {"type": "urltest", "tag": "auto", "outbounds": selectable_tags or ["direct"]},
    ]
    doc: dict[str, Any] = {
        "log": {"level": "warn"},
        "dns": {
            "servers": [{"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "tls": {"enabled": True, "server_name": "cloudflare-dns.com"}}],
            "final": "dns-remote",
            "strategy": "ipv4_only",
        },
        "outbounds": [*header_outbounds, *outbounds, {"type": "direct", "tag": "direct"}],
        "route": {"final": profile_title, "default_domain_resolver": "dns-remote"},
    }
    if wg_endpoints:
        doc["endpoints"] = wg_endpoints
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def export_individual_configs(endpoints: list[EndpointSpec]) -> list[dict[str, Any]]:
    """Build per-endpoint downloadable/copyable snippets for the panel 'Отдельные конфиги' drawer."""
    items: list[dict[str, Any]] = []
    for ep in endpoints:
        if ep.kind == "amneziawg":
            formats: dict[str, Any] = {
                "conf": render_awg_conf(ep),
                "wg_uri": render_awg_wg_uri(ep),
                "vpn_uri": render_awg_vpn_uri(ep),
            }
            if str(ep.params.get("generation") or "2.0") == "2.0":
                formats["sn_uri"] = render_awg_sn_uri(ep)
            items.append({"kind": ep.kind, "tag": ep.tag, "name": ep.name, "formats": formats})
        elif ep.kind in ("mtproxy", "mtproxy_web"):
            items.append({"kind": ep.kind, "tag": ep.tag, "name": ep.name, "formats": {"uri": render_mtproxy_uri(ep)}})
        elif ep.kind == "csqtt":
            items.append({"kind": ep.kind, "tag": ep.tag, "name": ep.name, "formats": {"json": render_csqtt_config(ep)}})
        else:
            uri = _endpoint_to_uri(ep)
            if uri:
                items.append({"kind": ep.kind, "tag": ep.tag, "name": ep.name, "formats": {"uri": uri}})
    return items


def render_client_portal_html(
    user: User,
    *,
    sub_url_base: str,
    profile_title: str = "HYDRA",
    endpoint_count: int = 0,
    endpoints: list[EndpointSpec] | None = None,
    now: int | None = None,
) -> str:
    """Swiss Graphite minimal HTML portal; JS reads #hydra-key locally without sending it to server."""
    ts = int(time.time()) if now is None else int(now)
    safe_title = html.escape(profile_title, quote=True)
    safe_name = html.escape(user.name, quote=True)
    safe_base = html.escape(sub_url_base, quote=True)
    used_gb = user.used_bytes / (1024 ** 3)
    quota_label = "Безлимит" if user.quota_bytes <= 0 else f"{user.quota_bytes / (1024 ** 3):.1f} ГБ"
    if user.expires_at:
        days_left = max(0, (int(user.expires_at) - ts) // 86400)
        exp_label = f"{days_left} дн."
    else:
        exp_label = "Бессрочно"

    awg_downloads: list[dict[str, str]] = []
    for ep in endpoints or []:
        if ep.kind == "amneziawg":
            safe_tag = re.sub(r"[^A-Za-z0-9._-]+", "-", ep.tag or ep.name).strip("-") or "hydra-awg"
            awg_downloads.append({
                "name": ep.name or ep.tag,
                "filename": f"{safe_tag}.conf",
                "content": render_awg_conf(ep),
            })
    awg_section = ""
    if awg_downloads:
        btns = "".join(
            f"<button type=\"button\" class=\"btn awg-dl\" data-idx=\"{i}\">"
            f"<span>{html.escape(item['name'], quote=True)}</span><span>.conf</span></button>"
            for i, item in enumerate(awg_downloads)
        )
        awg_section = f"<div class=\"section-label\">AmneziaWG (прямое скачивание)</div><div class=\"btns\">{btns}</div>"

    return (
        "<!doctype html>\n"
        "<html lang=\"ru\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{safe_title} — Подписка</title>"
        "<style>"
        "*{box-sizing:border-box}body{margin:0;background:#f4f5f6;color:#111315;"
        "font:14px/1.5 -apple-system,BlinkMacSystemFont,'Inter','Segoe UI',sans-serif;padding:32px 16px}"
        ".wrap{max-width:560px;margin:0 auto;background:#fff;border:1px solid #dcdfe4;border-radius:8px;padding:24px}"
        "h1{margin:0 0 4px;font-size:20px;font-weight:600;letter-spacing:-0.01em}"
        ".sub{color:#5d6470;font-size:13px;margin:0 0 20px}"
        ".grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:18px}"
        ".stat{border:1px solid #e6e8ec;border-radius:6px;padding:12px}"
        ".k{color:#5d6470;font-size:11px;text-transform:uppercase;letter-spacing:.04em}"
        ".v{font-size:16px;font-weight:600;margin-top:4px;font-variant-numeric:tabular-nums}"
        ".url-box{display:flex;gap:8px;margin-bottom:16px}"
        ".url-in{flex:1;min-width:0;padding:8px 10px;border:1px solid #dcdfe4;border-radius:6px;"
        "font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;background:#f8f9fa;color:#111315}"
        ".section-label{font-size:11px;color:#5d6470;text-transform:uppercase;letter-spacing:.04em;margin:16px 0 8px}"
        ".btns{display:grid;gap:8px}"
        "a.btn,button.btn{display:flex;justify-content:space-between;align-items:center;width:100%;"
        "padding:10px 14px;border:1px solid #dcdfe4;border-radius:6px;background:#fff;color:#111315;"
        "text-decoration:none;font:inherit;font-weight:500;cursor:pointer;text-align:left}"
        "button.btn.sm{width:auto;padding:8px 12px;white-space:nowrap;font-size:13px}"
        "a.btn.primary,button.btn.primary{background:#111315;color:#fff;border-color:#111315}"
        ".qr-wrap{margin-top:12px;padding:12px;border:1px solid #e6e8ec;border-radius:6px;text-align:center;display:none}"
        ".qr-wrap.open{display:block}"
        ".hint{font-size:12px;color:#5d6470;margin-top:8px}"
        "</style></head><body><main class=\"wrap\">"
        f"<h1>{safe_title}</h1><p class=\"sub\">{safe_name} · Активных подключений: {endpoint_count}</p>"
        "<div class=\"grid\">"
        f"<div class=\"stat\"><div class=\"k\">Трафик</div><div class=\"v\">{used_gb:.2f} ГБ</div></div>"
        f"<div class=\"stat\"><div class=\"k\">Лимит</div><div class=\"v\">{quota_label}</div></div>"
        f"<div class=\"stat\"><div class=\"k\">Срок</div><div class=\"v\">{exp_label}</div></div>"
        "</div>"
        "<div class=\"url-box\">"
        "<input id=\"sub-url\" class=\"url-in\" readonly value=\"\">"
        "<button id=\"copy-btn\" type=\"button\" class=\"btn sm\">Копировать</button>"
        "</div>"
        "<div class=\"btns\">"
        "<a id=\"hydrabox\" class=\"btn primary\" href=\"#\"><span>Открыть в HydraBox</span><span>JWE</span></a>"
        f"<a class=\"btn\" href=\"happ://add/{safe_base}\"><span>Happ</span><span>URI</span></a>"
        f"<a class=\"btn\" href=\"clash://install-config?url={urllib.parse.quote(sub_url_base, safe='')}\"><span>Clash / Mihomo</span><span>YAML</span></a>"
        f"<a class=\"btn\" href=\"sub://{base64.b64encode(sub_url_base.encode()).decode().rstrip('=')}\"><span>Shadowrocket</span><span>URI</span></a>"
        "<button id=\"qr-toggle\" type=\"button\" class=\"btn\"><span>Показать ссылку для переноса</span><span>#key</span></button>"
        "</div>"
        "<div id=\"qr-box\" class=\"qr-wrap\">"
        "<div id=\"qr-code\" style=\"font:12px/1.4 ui-monospace,monospace;word-break:break-all\"></div>"
        "<div class=\"hint\">Ключ #hydra-key остаётся в браузере и не отправляется на сервер.</div>"
        "</div>"
        f"{awg_section}"
        "</main><script>"
        f"const base={json.dumps(sub_url_base)};"
        f"const awgFiles={json.dumps(awg_downloads, ensure_ascii=False)};"
        "const full=base+(window.location.hash||'');"
        "document.getElementById('sub-url').value=full;"
        "document.getElementById('hydrabox').href='hydrabox://install?url='+encodeURIComponent(full);"
        "document.getElementById('qr-code').textContent=full;"
        "document.getElementById('copy-btn').addEventListener('click',async function(){"
        "try{await navigator.clipboard.writeText(full);this.textContent='Скопировано';}"
        "catch(_){const i=document.getElementById('sub-url');i.select();document.execCommand('copy');this.textContent='Скопировано';}"
        "setTimeout(()=>{this.textContent='Копировать';},1600);});"
        "document.getElementById('qr-toggle').addEventListener('click',function(){"
        "document.getElementById('qr-box').classList.toggle('open');});"
        "document.querySelectorAll('.awg-dl').forEach(function(btn){"
        "btn.addEventListener('click',function(){"
        "const item=awgFiles[Number(btn.getAttribute('data-idx'))];if(!item)return;"
        "const blob=new Blob([item.content],{type:'text/plain;charset=utf-8'});"
        "const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=item.filename;"
        "document.body.appendChild(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},250);"
        "});});"
        "</script></body></html>\n"
    )


def _hash_hwid(raw_hwid: str) -> str:
    return hashlib.sha256(raw_hwid.strip().encode("utf-8")).hexdigest()[:32]


def serve_subscription(
    db: Database,
    user_uuid: str,
    *,
    user_agent: str = "",
    accept: str = "",
    explicit_format: str = "",
    hwid: str = "",
    device_model: str = "",
    device_os: str = "",
    client_ip: str = "",
    calls_join_links: dict[str, tuple[str, ...]] | None = None,
    now: int | None = None,
) -> SubscriptionResponse:
    """Serve GET /sub/{token} with O(1) rendering, Hydra JWE default, and zero writes on 403/no-HWID."""
    ts = int(time.time()) if now is None else int(now)
    user = db.get_user_by_uuid(user_uuid)
    if user is None or not user.is_usable(ts):
        return SubscriptionResponse(
            status_code=403,
            body='{"error":"subscription inactive"}',
            content_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    sub_cfg = db.get_setting("subscriptions", {})
    sub_domain = str(sub_cfg.get("domain") or "").strip()
    profile_title = str(sub_cfg.get("profile_title") or "HYDRA").strip() or "HYDRA"
    interval_h = int(sub_cfg.get("update_interval_hours") or 12)
    fmt = detect_client_format(user_agent, accept, explicit_format)
    headers = _base_headers(user, profile_title=profile_title, update_interval_hours=interval_h)

    raw_hwid = str(hwid or "").strip()
    if fmt == "jwe" and user.hwid_limit > 0:
        if not raw_hwid:
            return SubscriptionResponse(
                status_code=403,
                body='{"error":"hwid required"}',
                content_type="application/json",
                headers=headers,
                fmt=fmt,
            )
        h_hash = _hash_hwid(raw_hwid)
        existing = db.get_device(user.id, h_hash)
        if existing is None:
            if db.count_devices(user.id) >= user.hwid_limit:
                return SubscriptionResponse(
                    status_code=403,
                    body='{"error":"device limit exceeded"}',
                    content_type="application/json",
                    headers=headers,
                    fmt=fmt,
                )
            db.upsert_device(
                UserDevice(
                    user_id=user.id,
                    hwid_hash=h_hash,
                    model=device_model[:80],
                    os=device_os[:80],
                    app=user_agent[:80],
                    ip=client_ip[:64],
                    first_seen_at=ts,
                    last_seen_at=ts,
                ),
            )
        else:
            db.upsert_device(
                UserDevice(
                    user_id=user.id,
                    hwid_hash=h_hash,
                    model=device_model[:80] or existing.model,
                    os=device_os[:80] or existing.os,
                    app=user_agent[:80] or existing.app,
                    ip=client_ip[:64] or existing.ip,
                    first_seen_at=existing.first_seen_at,
                    last_seen_at=ts,
                ),
            )
    elif raw_hwid and fmt != "html":
        h_hash = _hash_hwid(raw_hwid)
        existing = db.get_device(user.id, h_hash)
        if existing is None and user.hwid_limit > 0 and db.count_devices(user.id) >= user.hwid_limit:
            return SubscriptionResponse(
                status_code=403,
                body='{"error":"device limit exceeded"}',
                content_type="application/json",
                headers=headers,
                fmt=fmt,
            )
        db.upsert_device(
            UserDevice(
                user_id=user.id,
                hwid_hash=h_hash,
                model=device_model[:80] or (existing.model if existing else ""),
                os=device_os[:80] or (existing.os if existing else ""),
                app=user_agent[:80] or (existing.app if existing else ""),
                ip=client_ip[:64] or (existing.ip if existing else ""),
                first_seen_at=existing.first_seen_at if existing else ts,
                last_seen_at=ts,
            ),
        )

    endpoints = collect_user_endpoints(db, user, calls_join_links=calls_join_links)
    if fmt == "html":
        base_url = f"https://{sub_domain}/sub/{user.uuid}" if sub_domain else f"/sub/{user.uuid}"
        html_body = render_client_portal_html(
            user,
            sub_url_base=base_url,
            profile_title=profile_title,
            endpoint_count=len(endpoints),
            endpoints=endpoints,
            now=ts,
        )
        return SubscriptionResponse(200, html_body, "text/html; charset=utf-8", headers, fmt="html")
    if fmt == "clash":
        return SubscriptionResponse(200, render_clash(endpoints, profile_title=profile_title), "text/yaml; charset=utf-8", headers, fmt="clash")
    if fmt == "singbox":
        return SubscriptionResponse(200, render_singbox(endpoints, profile_title=profile_title), "application/json; charset=utf-8", headers, fmt="singbox")
    if fmt == "uri":
        return SubscriptionResponse(200, render_uri_list(endpoints, base64_encode=True), "text/plain; charset=utf-8", headers, fmt="uri")

    # Default: Hydra JWE (even for unknown UAs / curl / scanners).
    seq = db.get_subscription_sequence()
    try:
        jwe_body = render_hydra_jwe(
            user,
            endpoints,
            sub_domain=sub_domain,
            profile_title=profile_title,
            update_interval_hours=interval_h,
            sequence=seq,
            now=ts,
        )
    except ValueError as exc:
        return SubscriptionResponse(
            status_code=404,
            body=json.dumps({"error": str(exc)}),
            content_type="application/json",
            headers=headers,
            fmt="jwe",
        )
    return SubscriptionResponse(200, jwe_body, HYDRA_JWE_MEDIA_TYPE, headers, fmt="jwe")
