"""Routing outbounds, ordered rules, native Hydracore DNS (incl. sdns), and dry-run tester."""

from __future__ import annotations

import ipaddress
from typing import Any

from hydra.models import RoutingOutbound, RoutingRule

DNS_PRESETS: dict[str, dict[str, Any]] = {
    "cloudflare": {"server": "1.1.1.1", "tls_server_name": "cloudflare-dns.com", "path": "/dns-query"},
    "quad9": {"server": "9.9.9.9", "tls_server_name": "dns.quad9.net", "path": "/dns-query"},
    "adguard": {"server": "94.140.14.14", "tls_server_name": "dns.adguard-dns.com", "path": "/dns-query"},
    # Verified public DNSCrypt v2 stamps from DNSCrypt/dnscrypt-resolvers (v3/public-resolvers.md).
    "quad9_dnscrypt": {
        "stamp": "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0",
    },
    "adguard_dnscrypt": {
        "stamp": "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20",
    },
}

VALID_DNS_MODES = frozenset({"https", "tls", "quic", "sdns"})
VALID_DNS_STRATEGIES = frozenset({"ipv4_only", "prefer_ipv4", "prefer_ipv6", "ipv6_only", ""})
VALID_MATCH_TYPES = frozenset({
    "domain",
    "domain_suffix",
    "domain_keyword",
    "ip_cidr",
    "rule_set",
    "protocol",
    "port",
    "inbound",
})

BUILTIN_RULE_SETS: dict[str, dict[str, str]] = {
    "geosite-ru": {
        "label": "Домены RU (GeoSite)",
        "kind": "geosite",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
    },
    "geoip-ru": {
        "label": "IP RU (GeoIP)",
        "kind": "geoip",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
    },
    "geosite-category-ads-all": {
        "label": "Реклама и трекеры",
        "kind": "geosite",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
    },
    "geosite-openai": {
        "label": "OpenAI / ChatGPT",
        "kind": "geosite",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs",
    },
    "geosite-youtube": {
        "label": "YouTube",
        "kind": "geosite",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs",
    },
    "geosite-telegram": {
        "label": "Telegram (домены)",
        "kind": "geosite",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-telegram.srs",
    },
    "geoip-telegram": {
        "label": "Telegram (IP)",
        "kind": "geoip",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-telegram.srs",
    },
    "geosite-private": {
        "label": "Локальные домены",
        "kind": "geosite",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs",
    },
    "geoip-private": {
        "label": "Локальные IP (LAN)",
        "kind": "geoip",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-private.srs",
    },
    "geosite-cn": {
        "label": "Домены CN (GeoSite)",
        "kind": "geosite",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
    },
    "geoip-cn": {
        "label": "IP CN (GeoIP)",
        "kind": "geoip",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
    },
}


def render_dns(dns_settings: dict[str, Any]) -> dict[str, Any]:
    mode = str(dns_settings.get("mode") or "https").lower()
    if mode not in VALID_DNS_MODES:
        raise ValueError(f"unsupported dns mode: {mode}")
    strategy = str(dns_settings.get("strategy") or "ipv4_only")
    if strategy not in VALID_DNS_STRATEGIES:
        raise ValueError(f"unsupported dns strategy: {strategy}")

    preset_key = str(dns_settings.get("preset") or ("quad9_dnscrypt" if mode == "sdns" else "cloudflare"))
    preset = DNS_PRESETS.get(preset_key, {})

    if mode == "sdns":
        stamp = str(dns_settings.get("stamp") or preset.get("stamp") or "").strip()
        if not stamp.startswith("sdns://"):
            raise ValueError("sdns DNS mode requires a stamp starting with sdns://")
        main_server: dict[str, Any] = {
            "type": "sdns",
            "tag": "dns-main",
            "stamp": stamp,
        }
    else:
        server = str(dns_settings.get("server") or preset.get("server") or "1.1.1.1").strip()
        default_port = {"https": 443, "tls": 853, "quic": 853}[mode]
        port = int(dns_settings.get("server_port") or default_port)
        sni = str(dns_settings.get("tls_server_name") or preset.get("tls_server_name") or server).strip()
        main_server = {
            "type": mode,
            "tag": "dns-main",
            "server": server,
            "server_port": port,
            "tls": {"enabled": True, "server_name": sni},
        }
        if mode == "https":
            main_server["path"] = str(dns_settings.get("path") or preset.get("path") or "/dns-query")

    dns_doc: dict[str, Any] = {
        "servers": [
            main_server,
            {"type": "local", "tag": "dns-local"},
        ],
        "final": "dns-main",
    }
    if strategy:
        dns_doc["strategy"] = strategy
    return dns_doc


def _resolve_rule_set_url(tag: str, custom_rule_sets: dict[str, str] | None = None) -> str | None:
    if custom_rule_sets and tag in custom_rule_sets:
        return str(custom_rule_sets[tag]).strip()
    builtin = BUILTIN_RULE_SETS.get(tag)
    return builtin["url"] if builtin else None


def _validate_rule(
    rule: RoutingRule,
    outbound_map: dict[str, RoutingOutbound],
    extra_outbound_ids: set[str] | None = None,
    custom_rule_sets: dict[str, str] | None = None,
) -> None:
    if rule.match_type not in VALID_MATCH_TYPES:
        raise ValueError(f"rule {rule.label!r}: unsupported match_type {rule.match_type!r}")
    val = rule.match_value.strip()
    if not val:
        raise ValueError(f"rule {rule.label!r}: empty match_value")
    if rule.match_type == "ip_cidr":
        for item in val.split(","):
            ipaddress.ip_network(item.strip(), strict=False)
    elif rule.match_type == "port":
        for item in val.split(","):
            p = int(item.strip())
            if not 1 <= p <= 65535:
                raise ValueError(f"rule {rule.label!r}: invalid port {p}")
    elif rule.match_type == "rule_set":
        for item in val.split(","):
            tag = item.strip()
            if tag and not _resolve_rule_set_url(tag, custom_rule_sets):
                raise ValueError(f"rule {rule.label!r}: unknown rule_set {tag!r}")
    if extra_outbound_ids and rule.outbound_id in extra_outbound_ids:
        return
    target = outbound_map.get(rule.outbound_id)
    if target is None:
        raise ValueError(f"rule {rule.label!r}: unknown outbound {rule.outbound_id!r}")
    if not target.enabled:
        raise ValueError(f"rule {rule.label!r}: outbound {rule.outbound_id!r} is disabled")


def validate_routing(
    outbounds: list[RoutingOutbound],
    rules: list[RoutingRule],
    dns_settings: dict[str, Any],
    *,
    extra_outbound_ids: set[str] | None = None,
    custom_rule_sets: dict[str, str] | None = None,
) -> None:
    render_dns(dns_settings)
    ob_map = {ob.id: ob for ob in outbounds}
    if "direct" not in ob_map or not ob_map["direct"].enabled:
        raise ValueError("routing requires an enabled 'direct' outbound")
    for rule in rules:
        if rule.enabled:
            _validate_rule(
                rule,
                ob_map,
                extra_outbound_ids=extra_outbound_ids,
                custom_rule_sets=custom_rule_sets,
            )


def render_outbounds_and_endpoints(
    outbounds: list[RoutingOutbound],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rendered_outbounds: list[dict[str, Any]] = []
    rendered_endpoints: list[dict[str, Any]] = []

    for ob in outbounds:
        if not ob.enabled:
            continue
        if ob.type == "direct":
            rendered_outbounds.append({"type": "direct", "tag": ob.id})
        elif ob.type == "block":
            # Route rules emit {"action": "reject"} directly in sing-box 1.14.
            continue
        elif ob.type == "warp":
            mode = str(ob.settings.get("mode") or "masque").lower()
            address = str(ob.settings.get("address") or "162.159.198.1")
            port = int(ob.settings.get("port") or (2408 if mode == "wireguard" else 443))
            raw_profile = ob.settings.get("profile")
            profile: dict[str, Any] = dict(raw_profile) if isinstance(raw_profile, dict) else {}
            license_key = str(ob.settings.get("license_key") or "").strip()
            if license_key:
                profile["license_key"] = license_key
            if mode in ("masque", "masque_h2"):
                doc: dict[str, Any] = {
                    "type": "masque",
                    "tag": ob.id,
                    "address": address,
                    "port": port,
                    "use_http2": mode == "masque_h2" or bool(ob.settings.get("use_http2", False)),
                }
                if profile:
                    doc["profile"] = profile
                rendered_outbounds.append(doc)
            elif mode == "wireguard":
                ep_doc: dict[str, Any] = {
                    "type": "warp",
                    "tag": ob.id,
                    "address": address,
                    "port": port,
                }
                if profile:
                    ep_doc["profile"] = profile
                rendered_endpoints.append(ep_doc)
            else:
                raise ValueError(f"unsupported warp mode: {mode}")
        elif ob.type == "wireguard":
            ep_doc = {"type": "wireguard", "tag": ob.id}
            ep_doc.update(ob.settings)
            rendered_endpoints.append(ep_doc)
        else:
            raise ValueError(f"unsupported routing outbound type: {ob.type}")

    if not any(o.get("tag") == "direct" for o in rendered_outbounds):
        rendered_outbounds.insert(0, {"type": "direct", "tag": "direct"})
    return rendered_outbounds, rendered_endpoints


def render_route(
    outbounds: list[RoutingOutbound],
    rules: list[RoutingRule],
    dns_settings: dict[str, Any],
    *,
    extra_outbound_ids: set[str] | None = None,
    custom_rule_sets: dict[str, str] | None = None,
) -> dict[str, Any]:
    validate_routing(
        outbounds,
        rules,
        dns_settings,
        extra_outbound_ids=extra_outbound_ids,
        custom_rule_sets=custom_rule_sets,
    )
    ob_map = {ob.id: ob for ob in outbounds}
    rendered_rules: list[dict[str, Any]] = []
    rule_sets: list[dict[str, Any]] = []
    seen_rs: set[str] = set()

    for rule in sorted((r for r in rules if r.enabled), key=lambda x: (x.priority, x.id)):
        target = ob_map.get(rule.outbound_id)
        values = [v.strip() for v in rule.match_value.split(",") if v.strip()]
        entry: dict[str, Any] = {}
        if rule.match_type == "domain":
            entry["domain"] = values
        elif rule.match_type == "domain_suffix":
            entry["domain_suffix"] = values
        elif rule.match_type == "domain_keyword":
            entry["domain_keyword"] = values
        elif rule.match_type == "ip_cidr":
            entry["ip_cidr"] = values
        elif rule.match_type == "rule_set":
            entry["rule_set"] = values
            for tag in values:
                if tag in seen_rs:
                    continue
                url = _resolve_rule_set_url(tag, custom_rule_sets)
                if url:
                    seen_rs.add(tag)
                    rule_sets.append({
                        "type": "remote",
                        "tag": tag,
                        "format": "binary",
                        "url": url,
                        "download_detour": "direct",
                    })
        elif rule.match_type == "protocol":
            entry["protocol"] = values
        elif rule.match_type == "port":
            entry["port"] = [int(v) for v in values]
        elif rule.match_type == "inbound":
            entry["inbound"] = values

        if target is not None and target.type == "block":
            entry["action"] = "reject"
        elif target is not None:
            entry["outbound"] = target.id
        else:
            entry["outbound"] = rule.outbound_id
        rendered_rules.append(entry)

    route_doc: dict[str, Any] = {
        "rules": rendered_rules,
        "final": "direct",
        "default_domain_resolver": "dns-main",
    }
    if rule_sets:
        route_doc["rule_set"] = rule_sets
    return route_doc


def test_routing(
    target: str,
    rules: list[RoutingRule],
    outbounds: list[RoutingOutbound],
) -> dict[str, Any]:
    """Evaluate a domain or IP against ordered enabled routing rules."""
    cleaned = target.strip().lower()
    ob_map = {ob.id: ob for ob in outbounds}
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        target_ip = ipaddress.ip_address(cleaned)
    except ValueError:
        target_ip = None

    for rule in sorted((r for r in rules if r.enabled), key=lambda x: (x.priority, x.id)):
        ob = ob_map.get(rule.outbound_id)
        if ob is None or not ob.enabled:
            continue
        values = [v.strip().lower() for v in rule.match_value.split(",") if v.strip()]
        matched = False
        if rule.match_type == "domain" and target_ip is None:
            matched = cleaned in values
        elif rule.match_type == "domain_suffix" and target_ip is None:
            matched = any(cleaned == s.lstrip(".") or cleaned.endswith("." + s.lstrip(".")) for s in values)
        elif rule.match_type == "domain_keyword" and target_ip is None:
            matched = any(kw in cleaned for kw in values)
        elif rule.match_type == "ip_cidr" and target_ip is not None:
            for raw_net in values:
                try:
                    if target_ip in ipaddress.ip_network(raw_net, strict=False):
                        matched = True
                        break
                except ValueError:
                    continue
        if matched:
            return {
                "target": target,
                "matched": True,
                "outbound_id": ob.id,
                "outbound_name": ob.name,
                "rule_id": rule.id,
                "rule_label": rule.label,
            }

    direct = ob_map.get("direct")
    return {
        "target": target,
        "matched": False,
        "outbound_id": "direct",
        "outbound_name": direct.name if direct else "Direct",
        "rule_id": None,
        "rule_label": "default",
    }
