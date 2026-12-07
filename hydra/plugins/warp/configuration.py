import copy
import ipaddress
import json
import re
from pathlib import Path
from typing import Callable

from hydra.plugins.base import ConfigFragment
from hydra.plugins.context import PluginStateAccess
from hydra.plugins.warp.constants import RU_TLD_SOURCE, is_granular_source
from hydra.plugins.warp.masque_scan import PROBE_PORT, endpoint_value
from hydra.plugins.warp.route_validation import validate_route_targets

ParsedProfile = dict[str, dict[str, str]]
EndpointParser = Callable[[str], tuple[str, int] | None]


def normalize_config(
    source: dict,
    *,
    default_domains: list[str],
) -> dict:
    config = copy.deepcopy(source)
    if "local_lists" not in config and "list_targets" not in config:
        if "domains" not in config and "ips" not in config:
            config.setdefault("local_lists", {})["default"] = {
                "domains": default_domains.copy(),
                "ips": [],
            }
            config.setdefault("list_targets", {})["local:default"] = "warp"

    old_domains = config.pop("domains", None)
    old_ips = config.pop("ips", None)
    if old_domains is not None or old_ips is not None:
        default_list = config.setdefault("local_lists", {}).setdefault(
            "default",
            {"domains": [], "ips": []},
        )
        if old_domains:
            default_list["domains"] = list(set(default_list["domains"] + old_domains))
        if old_ips:
            default_list["ips"] = list(set(default_list["ips"] + old_ips))
        config.setdefault("list_targets", {}).setdefault("local:default", "warp")

    enabled_external = config.pop("enabled_external_lists", None)
    if enabled_external is not None:
        targets = config.setdefault("list_targets", {})
        for key in enabled_external:
            targets.setdefault(f"ext:{key}", "warp")
    return config


def read_custom_profiles(
    profiles_dir: Path,
    *,
    parse_config: Callable[[str], ParsedProfile | None],
) -> list[tuple[str, ParsedProfile]]:
    profiles = []
    for path in sorted(profiles_dir.glob("*.conf")):
        if path.is_symlink() or not path.is_file():
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", path.stem):
            continue
        try:
            parsed = parse_config(path.read_text(encoding="utf-8", errors="replace"))
            if parsed:
                profiles.append((path.stem, parsed))
        except Exception as exc:
            from hydra.core.singbox import _log

            _log("ERROR", f"Failed to parse warp profile {path}: {exc}")
    return profiles


def _addresses(
    raw: str,
    *,
    validate_ip: Callable[[str], bool],
) -> list[str]:
    result = []
    for value in raw.split(","):
        address = value.strip()
        if address and validate_ip(address):
            result.append(address if "/" in address else address + ("/128" if ":" in address else "/32"))
    return result


def _amnezia_parameters(interface: dict[str, str]) -> dict[str, object]:
    result: dict[str, object] = {}
    integer_keys = ("s1", "s2", "s3", "s4", "jc", "jmin", "jmax")
    for key in integer_keys:
        if key in interface:
            try:
                result[key] = int(interface[key])
            except ValueError:
                pass
    for key in ("h1", "h2", "h3", "h4"):
        if key not in interface:
            continue
        raw = interface[key].strip()
        if not raw:
            continue
        if re.fullmatch(r"\d+", raw):
            result[key] = int(raw)
        elif re.fullmatch(r"\d+-\d+", raw):
            result[key] = raw
    for key in ("i1", "i2", "i3", "i4", "i5"):
        if key in interface and interface[key].strip():
            result[key] = interface[key].strip()
    return result


def render_custom_profile(
    name: str,
    parsed: ParsedProfile,
    *,
    parse_endpoint: EndpointParser,
    validate_ip: Callable[[str], bool],
    resolve_host: Callable[[str], str],
) -> tuple[dict, dict] | None:
    target = parse_endpoint(parsed["peer"].get("endpoint", ""))
    if target is None:
        return None
    host, port = target
    try:
        server_ip = resolve_host(host)
    except Exception:
        server_ip = host
    addresses = _addresses(
        parsed["interface"].get("address", ""),
        validate_ip=validate_ip,
    )
    try:
        mtu = int(parsed["interface"].get("mtu", 1280))
    except ValueError:
        return None
    allowed_ips = _addresses(
        parsed["peer"].get("allowedips", "0.0.0.0/0, ::/0"),
        validate_ip=validate_ip,
    )
    if not addresses or not allowed_ips or not 576 <= mtu <= 65535:
        return None

    tag = f"warp_{name}"
    peer_entry: dict[str, object] = {
        "address": server_ip,
        "port": port,
        "public_key": parsed["peer"].get("publickey", ""),
        "allowed_ips": allowed_ips,
    }
    psk = parsed["peer"].get("presharedkey", "").strip()
    if psk:
        peer_entry["pre_shared_key"] = psk
    endpoint = {
        "type": "wireguard",
        "tag": f"{tag}_ep",
        "address": addresses,
        "private_key": parsed["interface"].get("privatekey", ""),
        "mtu": mtu,
        "peers": [peer_entry],
    }
    amnezia = _amnezia_parameters(parsed["interface"])
    if amnezia:
        endpoint["amnezia"] = amnezia
    outbound = {"type": "selector", "tag": tag, "outbounds": [f"{tag}_ep"]}
    return endpoint, outbound


WARP_OUTBOUND_TAG = "warp_masque"


def render_default_outbound(endpoint: dict | None = None) -> tuple[dict, dict]:
    """Render the native Cloudflare WARP outbound.

    The core registers its own device through the Cloudflare API and speaks
    MASQUE (HTTP/3 CONNECT-IP) to it, so no external profile is involved.
    """
    outbound: dict[str, object] = {"type": "masque", "tag": WARP_OUTBOUND_TAG}
    if endpoint is not None:
        outbound.update(endpoint_value(endpoint.get("address"), endpoint.get("port")))
    selector = {"type": "selector", "tag": "warp", "outbounds": [WARP_OUTBOUND_TAG]}
    return outbound, selector


def load_external_rules(cache: Path) -> dict:
    if not cache.exists():
        return {}
    try:
        data = json.loads(cache.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def render_route_rules(
    config: dict,
    external_rules: dict,
    destinations: set[str],
    *,
    russia_suffixes: list[str],
    validate_domain: Callable[[str], bool],
    validate_ip: Callable[[str], bool],
) -> list[dict]:
    domains: set[tuple[str, str]] = set()
    ips: set[tuple[str, str]] = set()
    local_lists = config.get("local_lists", {})
    validate_route_targets(config.get("list_targets", {}), destinations)
    for list_key, target in config.get("list_targets", {}).items():
        if not target or target == "none":
            continue
        if list_key.startswith("ext:"):
            name = list_key.split(":", 1)[1]
            if not is_granular_source(name):
                raise ValueError(f"WARP source {name} is no longer supported; choose individual services")
            cached = external_rules.get(name)
            if not isinstance(cached, dict) or not cached.get("domains") and not cached.get("ips"):
                raise ValueError(f"WARP source {name} is missing or empty in rule cache")
        source_domains, source_ips = _list_entries(list_key, local_lists, external_rules)
        if list_key == f"ext:{RU_TLD_SOURCE}":
            source_domains = [*source_domains, *russia_suffixes]
        domains.update(
            (item.strip().lower(), target)
            for item in source_domains
            if isinstance(item, str) and validate_domain(item.strip())
        )
        ips.update((item.strip(), target) for item in source_ips if isinstance(item, str) and validate_ip(item.strip()))

    # First matching route wins: narrow suffix/CIDR before broad, direct on ties.
    domain_order = sorted(domains, key=lambda pair: (-pair[0].count("."), -len(pair[0]), pair[1] != "direct", pair))
    ip_order = sorted(
        ips, key=lambda pair: (-ipaddress.ip_network(pair[0], strict=False).prefixlen, pair[1] != "direct", pair)
    )
    result = []
    for field, entries in (("domain_suffix", domain_order), ("ip_cidr", ip_order)):
        for value, target in entries:
            if result and field in result[-1] and result[-1]["outbound"] == target:
                result[-1][field].append(value)
            else:
                result.append({field: [value], "outbound": target})
    return result


def _list_entries(
    list_key: str,
    local_lists: dict,
    external_rules: dict,
) -> tuple[list, list]:
    if list_key.startswith("local:"):
        values = local_lists.get(list_key.split(":", 1)[1], {})
        return values.get("domains", []), values.get("ips", [])
    if list_key.startswith("ext:"):
        name = list_key.split(":", 1)[1]
        values = external_rules.get(name, {})
        return values.get("domains", []), values.get("ips", [])
    return [], []


def configure_warp(
    state: PluginStateAccess,
    *,
    profiles_dir: Path,
    external_cache: Path,
    default_domains: list[str],
    russia_suffixes: list[str],
    parse_config: Callable[[str], ParsedProfile | None],
    parse_endpoint: EndpointParser,
    validate_domain: Callable[[str], bool],
    validate_ip: Callable[[str], bool],
    resolve_host: Callable[[str], str],
) -> ConfigFragment:
    protocol = state.protocols.get("warp")
    config = normalize_config(
        protocol.config if protocol else {},
        default_domains=default_domains,
    )
    endpoints, outbounds = [], []
    selected = config.get("masque_endpoint")
    if selected is not None and not isinstance(selected, dict):
        raise ValueError("MASQUE: некорректный выбранный адрес")
    destinations = {"direct"}
    for name, parsed in read_custom_profiles(
        profiles_dir,
        parse_config=parse_config,
    ):
        rendered = render_custom_profile(
            name,
            parsed,
            parse_endpoint=parse_endpoint,
            validate_ip=validate_ip,
            resolve_host=resolve_host,
        )
        if rendered:
            endpoint, outbound = rendered
            endpoints.append(endpoint)
            outbounds.append(outbound)
            destinations.add(outbound["tag"])

    destinations.add("warp")

    rules = render_route_rules(
        config,
        load_external_rules(external_cache),
        destinations,
        russia_suffixes=russia_suffixes,
        validate_domain=validate_domain,
        validate_ip=validate_ip,
    )
    if not rules and selected is None:
        return ConfigFragment()
    inbounds = []
    if selected is not None or any(rule.get("outbound") == "warp" for rule in rules):
        outbound, selector = render_default_outbound(selected)
        outbounds.extend((outbound, selector))
    if selected is not None:
        inbounds.append({"type": "socks", "tag": "warp-probe-in", "listen": "127.0.0.1", "listen_port": PROBE_PORT})
        rules.insert(0, {"inbound": ["warp-probe-in"], "outbound": "warp"})
    return ConfigFragment(
        inbounds=inbounds,
        outbounds=outbounds,
        endpoints=endpoints,
        route_rules=rules,
    )
