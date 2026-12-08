"""Cloudflare WARP (MASQUE) enhancement plugin: selective tunneling through Cloudflare."""

from __future__ import annotations

import contextlib
import copy
import ipaddress
import json
import re
import socket
from datetime import datetime
from pathlib import Path
from typing import Callable

from hydra.core.host import HOST
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    HealthResult,
    MaintenanceTask,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.plugins.warp import masque_scan, routing
from hydra.plugins.warp.masque_scan import PROBE_PORT, endpoint_value


WARP_EXTERNAL_CACHE = Path("/var/lib/hydra/warp_external.json")
WARP_PROFILES_DIR = Path("/etc/hydra/warp_profiles")
WARP_CATALOG_CACHE = Path("/var/lib/hydra/warp_catalog.json")
RUSSIA_TLD_SUFFIXES = [".ru", ".su", ".рф", ".xn--p1ai"]

LEGACY_WGCF_PATHS = (
    Path("/usr/local/bin/wgcf"),
    Path("/etc/wireguard/wgcf-profile.conf"),
    Path("/etc/wireguard/wgcf-account.toml"),
    Path("/var/log/hydra/warp_install.log"),
)

DEFAULT_WARP_DOMAINS = [
    "openai.com",
    "claude.ai",
    "anthropic.com",
    "chatgpt.com",
    "sora.com",
    "gemini.google.com",
    "bard.google.com",
]

WARP_MAINTENANCE_TASKS = (
    MaintenanceTask(
        action="update_external_rules",
        due_query="external_rules_update_due",
        enabled_flag="sync_warp_enabled",
        title="🔄 Автообновление списков WARP",
        description="Раз в 24 часа скачивать свежие правила WARP",
        apply_on_success=True,
    ),
)

ParsedProfile = dict[str, dict[str, str]]
EndpointParser = Callable[[str], tuple[str, int] | None]

WARP_OUTBOUND_TAG = "warp_masque"

_LABEL_RE = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_TLD_RE = re.compile(r"(?:xn--[a-zA-Z0-9-]{1,59}|[a-zA-Z0-9-]*[a-zA-Z][a-zA-Z0-9-]*)")
_AMNEZIA_KEYS = {"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}


def is_ip_or_cidr(token: str) -> bool:
    try:
        if "/" in token:
            ipaddress.ip_network(token, strict=False)
        else:
            ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def is_valid_domain(token: str) -> bool:
    """Accept a domain or a domain suffix, including IDN and punycode forms."""
    if not token or len(token) > 253:
        return False
    leading_dot = token.startswith(".")
    try:
        body = token.removeprefix(".").encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return False
    normalized = f".{body}" if leading_dot else body
    if not body or len(normalized) > 253:
        return False
    labels = body.split(".")
    if leading_dot and len(labels) == 1:
        return 2 <= len(labels[0]) <= 63 and _TLD_RE.fullmatch(labels[0]) is not None
    if len(labels) < 2:
        return False
    if any(_LABEL_RE.fullmatch(label) is None for label in labels):
        return False
    return 2 <= len(labels[-1]) <= 63 and _TLD_RE.fullmatch(labels[-1]) is not None


def parse_endpoint(raw_endpoint: str) -> tuple[str, int] | None:
    """Parse WireGuard host:port, including bracketed IPv6 addresses."""
    value = raw_endpoint.strip()
    if value.startswith("["):
        match = re.fullmatch(r"\[([^]]+)]:(\d+)", value)
        if not match:
            return None
        host, port_text = match.groups()
    else:
        if value.count(":") != 1:
            return None
        host, port_text = value.rsplit(":", 1)
    host = host.strip()
    if not host or any(ch.isspace() for ch in host):
        return None
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    return host, port


def parse_wg_conf(text: str) -> dict | None:
    """Parse the shared WireGuard/AmneziaWG subset used by the plugin."""
    result: dict[str, dict[str, str]] = {"interface": {}, "peer": {}}
    current_section: str | None = None
    peer_seen = False
    skip_section = False
    for raw_line in text.splitlines():
        line = re.sub(r"[#;].*$", "", raw_line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            if section == "peer":
                if peer_seen:
                    skip_section = True
                    continue
                peer_seen = True
            skip_section = False
            current_section = section
            continue
        if skip_section or current_section not in result or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        key = key.lower()
        current = result[current_section]
        if key in {"address", "allowedips"} and current.get(key):
            current[key] += f", {value}"
        else:
            current[key] = value

    if not all(result["interface"].get(k) for k in {"privatekey", "address"}):
        return None
    if not all(result["peer"].get(k) for k in {"publickey", "endpoint"}):
        return None
    return result


def external_rules_update_due(
    cache: Path,
    *,
    enabled_keys: tuple[str, ...] = (),
    forced: bool = False,
) -> bool:
    """Treat missing, stale, malformed, or incomplete caches as due."""
    if forced or not cache.exists():
        return True
    try:
        data = json.loads(cache.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return True
        timestamp = data.get("updated_at") or data.get("last_attempt_at")
        if not timestamp:
            return True
        value = datetime.fromisoformat(str(timestamp))
        now = datetime.now(value.tzinfo) if value.tzinfo else datetime.now()
        threshold = 86400 if data.get("updated_at") else 3600
        if (now - value).total_seconds() >= threshold:
            return True
    except (OSError, TypeError, ValueError):
        return True
    return any(key not in data for key in enabled_keys)


def remove_legacy_install(paths: tuple[Path, ...]) -> list[str]:
    """Delete the files an older release installed; report what was removed."""
    removed = []
    for path in paths:
        with contextlib.suppress(OSError):
            path.unlink()
            removed.append(str(path))
    return removed


def manager_observation(profiles_dir: Path) -> dict[str, object]:
    profiles_dir.mkdir(parents=True, exist_ok=True)
    profiles: list[dict[str, object]] = []
    for path in sorted(profiles_dir.glob("*.conf")):
        if path.is_symlink() or not path.is_file():
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", path.stem):
            continue
        is_amnezia = False
        h4_warning = False
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            in_interface = False
            for raw_line in content.splitlines():
                line = re.sub(r"[#;].*$", "", raw_line).strip()
                if not line:
                    continue
                if line.startswith("[") and line.endswith("]"):
                    in_interface = line[1:-1].strip().lower() == "interface"
                    continue
                if not in_interface or "=" not in line:
                    continue
                key, value = (part.strip() for part in line.split("=", 1))
                key_l = key.lower()
                if key_l in _AMNEZIA_KEYS:
                    is_amnezia = True
                if key_l == "h4" and value.isdigit() and int(value) > 255:
                    h4_warning = True
        except Exception:
            pass
        profiles.append(
            {
                "name": path.stem,
                "is_amnezia": is_amnezia,
                "h4_warning": h4_warning,
            }
        )
    return {
        "profile_directory": str(profiles_dir),
        "profiles": profiles,
    }


def delete_local_profile(profiles_dir: Path, *, name: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        raise ValueError("invalid WARP profile name")
    path = profiles_dir / f"{name}.conf"
    existed = path.exists()
    path.unlink(missing_ok=True)
    return existed


def normalize_config(source: dict, *, default_domains: list[str]) -> dict:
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


def _addresses(raw: str, *, validate_ip: Callable[[str], bool]) -> list[str]:
    result = []
    for value in raw.split(","):
        address = value.strip()
        if address and validate_ip(address):
            result.append(address if "/" in address else address + ("/128" if ":" in address else "/32"))
    return result


def _amnezia_parameters(interface: dict[str, str]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key in ("s1", "s2", "s3", "s4", "jc", "jmin", "jmax"):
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
    addresses = _addresses(parsed["interface"].get("address", ""), validate_ip=validate_ip)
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


def render_default_outbound(endpoint: dict | None = None) -> tuple[dict, dict]:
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


def _list_entries(list_key: str, local_lists: dict, external_rules: dict) -> tuple[list, list]:
    if list_key.startswith("local:"):
        values = local_lists.get(list_key.split(":", 1)[1], {})
        return values.get("domains", []), values.get("ips", [])
    if list_key.startswith("ext:"):
        name = list_key.split(":", 1)[1]
        values = external_rules.get(name, {})
        return values.get("domains", []), values.get("ips", [])
    return [], []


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
    routing.validate_route_targets(config.get("list_targets", {}), destinations)
    for list_key, target in config.get("list_targets", {}).items():
        if not target or target == "none":
            continue
        if list_key.startswith("ext:"):
            name = list_key.split(":", 1)[1]
            if not routing.is_granular_source(name):
                raise ValueError(f"WARP source {name} is no longer supported; choose individual services")
            cached = external_rules.get(name)
            if not isinstance(cached, dict) or not cached.get("domains") and not cached.get("ips"):
                raise ValueError(f"WARP source {name} is missing or empty in rule cache")
        source_domains, source_ips = _list_entries(list_key, local_lists, external_rules)
        if list_key == f"ext:{routing.RU_TLD_SOURCE}":
            source_domains = [*source_domains, *russia_suffixes]
        domains.update(
            (item.strip().lower(), target)
            for item in source_domains
            if isinstance(item, str) and validate_domain(item.strip())
        )
        ips.update((item.strip(), target) for item in source_ips if isinstance(item, str) and validate_ip(item.strip()))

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
    for name, parsed in read_custom_profiles(profiles_dir, parse_config=parse_config):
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


class WarpPlugin(masque_scan.MasqueScannerActions, BasePlugin):
    meta = PluginMeta(
        name="warp",
        description="Cloudflare WARP (MASQUE): выборочное туннелирование через сеть Cloudflare",
        category=PluginCategory.ENHANCEMENT,
        version="3.0.0",
        commands=("set_masque_endpoint",),
        actions=(
            "delete_local_profile",
            "update_external_rules",
            "register_masque_scanner",
            "scan_masque_endpoints",
            "install_warpscout_binary",
            "remove_warpscout_binary",
        ),
        queries=(
            "external_rules_update_due",
            "external_sources",
            "manager_observation",
            "masque_scanner_status",
            "routing_catalog",
        ),
        maintenance_tasks=WARP_MAINTENANCE_TASKS,
    )

    @staticmethod
    def external_rules_update_due(
        *,
        state: PluginStateAccess | None = None,
        forced: bool = False,
    ) -> bool:
        enabled_keys: tuple[str, ...] = ()
        if state is not None:
            enabled_keys = tuple(routing.enabled_external_keys(state))
        return external_rules_update_due(
            WARP_EXTERNAL_CACHE,
            enabled_keys=enabled_keys,
            forced=forced,
        )

    @staticmethod
    def external_sources() -> dict[str, dict[str, str]]:
        """Return the cached rule catalogue, or its builtin copy."""
        return copy.deepcopy(routing.load_sources(WARP_CATALOG_CACHE))

    @staticmethod
    def routing_catalog(
        *,
        list_targets: dict | None = None,
        local_lists: dict | None = None,
    ) -> list[dict]:
        """Group the catalogue into menu categories carrying their destination."""
        return routing.category_menu(
            routing.load_sources(WARP_CATALOG_CACHE),
            list_targets,
            local_lists,
        )

    @staticmethod
    def manager_observation() -> dict[str, object]:
        return manager_observation(WARP_PROFILES_DIR)

    @staticmethod
    def delete_local_profile(*, name: str) -> bool:
        return delete_local_profile(WARP_PROFILES_DIR, name=name)

    def install(self) -> bool:
        """Prepare the transport: the core owns the device, HYDRA owns the lists."""
        print("  WARP готов к работе: устройство Cloudflare регистрирует ядро")
        lists_ok, message = self.preload_external_rules()
        if not lists_ok:
            print(f"  Не удалось обновить каталог WARP: {message}")
        return True

    def uninstall(self) -> bool:
        removed = remove_legacy_install(LEGACY_WGCF_PATHS)
        masque_scan.remove_warpscout()
        if removed:
            print("  Остатки прежнего установщика wgcf удалены")
        else:
            print("  Прежней схемы на хосте нет — удалять нечего")
        return True

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        return configure_warp(
            state,
            profiles_dir=WARP_PROFILES_DIR,
            external_cache=WARP_EXTERNAL_CACHE,
            default_domains=DEFAULT_WARP_DOMAINS,
            russia_suffixes=RUSSIA_TLD_SUFFIXES,
            parse_config=parse_wg_conf,
            parse_endpoint=parse_endpoint,
            validate_domain=is_valid_domain,
            validate_ip=is_ip_or_cidr,
            resolve_host=socket.gethostbyname,
        )

    set_masque_endpoint = staticmethod(masque_scan.set_masque_endpoint)

    @staticmethod
    def masque_scanner_status() -> dict[str, bool]:
        return masque_scan.scanner_status(HOST)

    def healthcheck_for_state(self, state: PluginStateAccess) -> HealthResult:
        return masque_scan.healthcheck(state, HOST)

    def status(self, state: PluginStateAccess | None = None) -> PluginStatus:
        from hydra.core.singbox import is_running

        installed = False
        enabled = False
        if state is not None:
            plugin_state = state.protocols.get("warp")
            if plugin_state:
                installed = plugin_state.installed
                enabled = plugin_state.enabled
        return PluginStatus(
            installed=installed,
            enabled=enabled,
            running=installed and enabled and is_running(),
        )

    def preload_external_rules(self) -> tuple[bool, str]:
        """Refresh the catalogue without deleting cached rules selected in state."""
        if not routing.refresh_due(WARP_CATALOG_CACHE):
            return True, "Каталог списков актуален"
        return routing.refresh_sources(WARP_CATALOG_CACHE, host=HOST)

    def update_external_rules(self, state: PluginStateAccess) -> tuple[bool, str]:
        note = ""
        if routing.refresh_due(WARP_CATALOG_CACHE):
            refreshed, message = routing.refresh_sources(WARP_CATALOG_CACHE, host=HOST)
            if not refreshed:
                note = f"{message} "
        ok, message = routing.update_external_rules(
            state,
            catalog=routing.load_sources(WARP_CATALOG_CACHE),
            cache=WARP_EXTERNAL_CACHE,
            host=HOST,
            validate_ip=is_ip_or_cidr,
            validate_domain=is_valid_domain,
        )
        return ok, note + message
