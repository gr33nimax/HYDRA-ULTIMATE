"""Isolated one-shot migrator from legacy HYDRA v3 state.json to SQLite WAL.

This module is intentionally NOT imported by hydrad or hydra.api at runtime;
it is only lazy-imported by ``hydra migrate-legacy``.
"""

from __future__ import annotations

import argparse
import copy
import datetime
import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from hydra.db import Database
from hydra.models import Inbound, RoutingOutbound, RoutingRule, SecurityBan, UserDevice
from hydra.protocols import get_driver
from hydra.protocols.crypto import generate_password, generate_preshared_key, generate_short_id, generate_x25519_keypair
from hydra.routing import DNS_PRESETS
from hydra.runtime import (
    LEGACY_CRON_PATHS,
    LEGACY_INTERFACES,
    LEGACY_SYSTEMD_UNITS,
    preflight_check,
)

DEFAULT_LEGACY_STATE_PATH = Path("/var/lib/hydra/state.json")
DEFAULT_LEGACY_COOKIES_PATH = Path("/var/lib/hydra/cookies-vk.json")
DEFAULT_DB_PATH = Path("/var/lib/hydra/hydra.db")
DEFAULT_BACKUP_DIR = Path("/var/backups/hydra")

RunCmdFn = Callable[[list[str]], tuple[int, str]]
ValidateFn = Callable[[Path], tuple[bool, str]]

_PROTOCOL_ALIASES: dict[str, str] = {
    "reality": "vless_reality",
    "vless_reality": "vless_reality",
    "vless_xhttp": "vless_xhttp",
    "vless_cdn": "vless_cdn",
    "hysteria2": "hysteria2",
    "anytls": "anytls",
    "naive": "naive",
    "amneziawg": "amneziawg",
    "shadowtls": "shadowtls",
    "trusttunnel": "trusttunnel",
    "mieru": "mieru",
    "snell": "snell",
    "mtproto_zig": "mtproxy",
    "mtproxy": "mtproxy",
    "calls": "calls",
    "wdtt": "csqtt",
    "csqtt": "csqtt",
}

_DEFAULT_LABELS: dict[str, str] = {
    "vless_reality": "VLESS Reality",
    "vless_xhttp": "VLESS xHTTP",
    "vless_cdn": "VLESS CDN",
    "hysteria2": "Hysteria2",
    "anytls": "AnyTLS",
    "naive": "NaiveProxy",
    "amneziawg": "AmneziaWG",
    "shadowtls": "ShadowTLS",
    "trusttunnel": "TrustTunnel",
    "mieru": "Mieru",
    "snell": "Snell",
    "mtproxy": "MTProxy",
    "calls": "VK Calls",
    "csqtt": "CSQTT",
}


def _default_run_cmd(cmd: list[str]) -> tuple[int, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return res.returncode, (res.stderr or res.stdout or "").strip()
    except OSError as exc:
        return 1, str(exc)


def _default_validate(cmd: list[str]) -> tuple[bool, str]:
    code, out = _default_run_cmd(cmd)
    return code == 0, out


def unpack_legacy_state(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize both v3 envelope state documents and flat pre-envelope state.json."""
    if not isinstance(raw, dict):
        raise ValueError("legacy state root must be a JSON object")
    if "format_version" in raw:
        core = copy.deepcopy(raw.get("core") or {})
        features = copy.deepcopy(raw.get("features") or {})
        return {
            "install": core.pop("install", {}),
            "users": core.pop("users", []),
            "telegram": core.pop("telegram", {}),
            "network": core.pop("network", {}),
            "configuration_names": core.pop("configuration_names", {}),
            "protocols": features.pop("protocols", {}),
            "headless_creator": features.pop("headless_creator", {}),
            "kernel": features.pop("kernel", {}),
            "security": raw.get("security") or core.get("security") or {},
            "core_extensions": core,
            "feature_extensions": features,
        }
    return {
        "install": copy.deepcopy(raw.get("install") or {}),
        "users": copy.deepcopy(raw.get("users") or []),
        "telegram": copy.deepcopy(raw.get("telegram") or {}),
        "network": copy.deepcopy(raw.get("network") or {}),
        "configuration_names": copy.deepcopy(raw.get("configuration_names") or {}),
        "protocols": copy.deepcopy(raw.get("protocols") or {}),
        "headless_creator": copy.deepcopy(raw.get("headless_creator") or {}),
        "kernel": copy.deepcopy(raw.get("kernel") or {}),
        "security": copy.deepcopy(raw.get("security") or {}),
        "core_extensions": copy.deepcopy(raw.get("core_extensions") or {}),
        "feature_extensions": copy.deepcopy(raw.get("feature_extensions") or {}),
    }


def _parse_ts(raw: Any) -> int | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = int(raw)
        return val if val > 0 else None
    text = str(raw).strip()
    if not text:
        return None
    if text.isdigit():
        return int(text)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    except ValueError:
        try:
            d = datetime.date.fromisoformat(text[:10])
            return int(datetime.datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=datetime.timezone.utc).timestamp())
        except ValueError:
            return None


def _backup_legacy_state(state_path: Path, backup_dir: Path) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    primary = backup_dir / "legacy-state.json"
    if primary.exists():
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        archive = backup_dir / f"legacy-state-{stamp}.json"
        shutil.copy2(state_path, archive)
        return archive
    shutil.copy2(state_path, primary)
    os.chmod(primary, 0o600)
    return primary


def _first_present(cfg: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for k in keys:
        if k in cfg and cfg[k] is not None and cfg[k] != "":
            return cfg[k]
    return default


def _build_amneziawg_entries(entry: dict[str, Any]) -> list[tuple[str, int, dict[str, Any], str]]:
    """Expand legacy single, desktop/mobile, or multi-profile AmneziaWG entries."""
    base_cfg = dict(entry.get("config") or {})
    base_port = int(entry.get("port") or base_cfg.get("port") or 51820)
    profiles: list[tuple[str, dict[str, Any]]] = []

    raw_profiles = base_cfg.get("profiles")
    if isinstance(raw_profiles, list) and raw_profiles:
        for idx, prof in enumerate(raw_profiles):
            if isinstance(prof, dict):
                pname = str(prof.get("name") or f"AmneziaWG {idx + 1}")
                profiles.append((pname, prof))
    elif isinstance(raw_profiles, dict) and raw_profiles:
        for key, prof in raw_profiles.items():
            if isinstance(prof, dict):
                pname = str(prof.get("name") or f"AmneziaWG {key}")
                profiles.append((pname, prof))
    elif any(isinstance(base_cfg.get(slot), dict) for slot in ("desktop", "mobile")):
        for slot in ("desktop", "mobile"):
            sub = base_cfg.get(slot)
            if isinstance(sub, dict):
                profiles.append((f"AmneziaWG {slot}", sub))
    else:
        profiles.append(("AmneziaWG", base_cfg))

    results: list[tuple[str, int, dict[str, Any], str]] = []
    for idx, (label, cfg) in enumerate(profiles):
        port = int(cfg.get("port") or cfg.get("listen_port") or (base_port + idx))
        priv = str(_first_present(cfg, "private_key", "server_private_key", default=""))
        pub = str(_first_present(cfg, "public_key", "server_public_key", default=""))
        if not priv or not pub:
            priv, pub = generate_x25519_keypair(urlsafe=False)
        subnet_default = f"10.8.{idx}.1/24"
        subnet = str(_first_present(cfg, "subnet", "address", "server_address", default=subnet_default))
        gen = str(_first_present(cfg, "generation", "awg_version", default="3.0"))
        if gen not in ("2.0", "3.0", "3.1"):
            gen = "3.0"
        settings: dict[str, Any] = {
            "generation": gen,
            "strategy": str(_first_present(cfg, "strategy", default="wired")),
            "carrier": str(_first_present(cfg, "carrier", default="none")),
            "subnet": subnet,
            "private_key": priv,
            "public_key": pub,
            "mtu": int(_first_present(cfg, "mtu", default=1280)),
            "client_dns": str(_first_present(cfg, "client_dns", "dns", default="1.1.1.1, 8.8.8.8")),
            "allowed_ips": str(_first_present(cfg, "allowed_ips", default="0.0.0.0/0, ::/0")),
            "persistent_keepalive": int(_first_present(cfg, "persistent_keepalive", "keepalive", default=25)),
        }
        for int_key in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "max_handshake_attempts"):
            if int_key in cfg and cfg[int_key] is not None and cfg[int_key] != "":
                settings[int_key] = int(cfg[int_key])
            elif int_key.upper() in cfg and cfg[int_key.upper()] is not None:
                settings[int_key] = int(cfg[int_key.upper()])
        for str_key in (
            "h1",
            "h2",
            "h3",
            "h4",
            "i1",
            "header_protection_key",
            "content_padding_addition",
            "rekey_after_time",
            "rekey_timeout",
            "reject_after_time",
            "keepalive_timeout",
        ):
            val = _first_present(cfg, str_key, str_key.upper())
            if val is not None:
                settings[str_key] = str(val)
        for bool_key in ("random_trailers", "disable_cookies"):
            if bool_key in cfg:
                settings[bool_key] = bool(cfg[bool_key])
        cred_key = str(cfg.get("cred_key") or ("amneziawg" if len(profiles) == 1 else f"amneziawg_{idx}"))
        results.append((label, port, settings, cred_key))
    return results


def _build_protocol_settings(
    proto_id: str,
    entry: dict[str, Any],
    network: dict[str, Any],
    config_names: dict[str, str],
) -> tuple[str, int, str, dict[str, Any]]:
    cfg = dict(entry.get("config") or {})
    driver = get_driver(proto_id)
    settings = dict(driver.default_settings())
    port = int(entry.get("port") or cfg.get("port") or cfg.get("listen_port") or driver.default_port)
    default_domain = str(network.get("domain") or "").strip()
    domain = str(_first_present(cfg, "domain", "host", default=default_domain if driver.needs_domain else "")).strip()
    name = str(config_names.get(proto_id) or cfg.get("name") or _DEFAULT_LABELS.get(proto_id, proto_id))

    if proto_id == "vless_reality":
        priv = str(_first_present(cfg, "private_key", default=""))
        pub = str(_first_present(cfg, "public_key", default=""))
        if not priv or not pub:
            priv, pub = generate_x25519_keypair(urlsafe=True)
        raw_sid = cfg.get("short_id")
        if isinstance(raw_sid, list) and raw_sid:
            sid = str(raw_sid[0])
        else:
            sid = str(raw_sid or generate_short_id())
        settings.update({
            "handshake_server": str(_first_present(cfg, "handshake_server", "sni", "server_name", default="www.microsoft.com")),
            "handshake_port": int(_first_present(cfg, "handshake_port", "dest_port", default=443)),
            "fingerprint": str(_first_present(cfg, "fingerprint", "fp", default="chrome")),
            "private_key": priv,
            "public_key": pub,
            "short_id": sid,
            "flow": str(_first_present(cfg, "flow", default="xtls-rprx-vision")),
        })
    elif proto_id == "vless_xhttp":
        settings.update({
            "path": str(_first_present(cfg, "path", default="/xhttp")),
            "mode": str(_first_present(cfg, "mode", default="auto")),
            "decoy_theme": str(_first_present(cfg, "decoy_theme", default="landing")),
        })
    elif proto_id == "vless_cdn":
        webcam_src = str(_first_present(cfg, "webcam_source", "webcam_url", default="")).strip()
        webcam_on = bool(cfg.get("webcam_enabled")) or str(cfg.get("decoy_kind") or "") == "webcam" or bool(webcam_src)
        settings.update({
            "cdn_host": str(_first_present(cfg, "cdn_host", "host", default=domain)),
            "path": str(_first_present(cfg, "path", default="/api/v1/stream")),
            "decryption": str(_first_present(cfg, "decryption", default="")),
            "encryption": str(_first_present(cfg, "encryption", default="")),
            "decoy_kind": "webcam" if webcam_on else "static",
            "decoy_theme": str(_first_present(cfg, "decoy_theme", default="landing")),
            "webcam_source": webcam_src,
            "hls_time": int(_first_present(cfg, "hls_time", default=4)),
            "list_size": int(_first_present(cfg, "list_size", default=5)),
            "idle_timeout": int(_first_present(cfg, "idle_timeout", default=90)),
            "weather_city": str(_first_present(cfg, "weather_city", default="")),
        })
    elif proto_id == "hysteria2":
        settings.update({
            "up_mbps": int(_first_present(cfg, "up_mbps", default=0)),
            "down_mbps": int(_first_present(cfg, "down_mbps", default=0)),
            "obfs_password": str(_first_present(cfg, "obfs_password", "obfs", default="")),
            "ignore_client_bandwidth": bool(cfg.get("ignore_client_bandwidth", True)),
            "bbr_profile": str(_first_present(cfg, "bbr_profile", default="standard")),
            "cert_path": str(_first_present(cfg, "cert_path", default="")),
            "key_path": str(_first_present(cfg, "key_path", default="")),
        })
    elif proto_id == "anytls":
        settings.update({
            "padding_profile": str(_first_present(cfg, "padding_profile", "padding_scheme", default="default")),
            "cert_path": str(_first_present(cfg, "cert_path", default="")),
            "key_path": str(_first_present(cfg, "key_path", default="")),
        })
    elif proto_id == "naive":
        settings.update({
            "network": str(_first_present(cfg, "network", default="tcp+udp")),
            "udp_over_tcp": bool(cfg.get("udp_over_tcp", True)),
            "quic_congestion_control": str(_first_present(cfg, "quic_congestion_control", default="bbr")),
            "cert_path": str(_first_present(cfg, "cert_path", default="")),
            "key_path": str(_first_present(cfg, "key_path", default="")),
        })
    elif proto_id == "shadowtls":
        settings.update({
            "handshake_server": str(_first_present(cfg, "handshake_server", "sni", default="www.microsoft.com")),
            "handshake_port": int(_first_present(cfg, "handshake_port", default=443)),
            "strict_mode": bool(cfg.get("strict_mode", True)),
        })
    elif proto_id == "trusttunnel":
        settings.update({
            "mode": str(_first_present(cfg, "mode", default="tcp")),
            "congestion_controller": str(_first_present(cfg, "congestion_controller", default="bbr")),
            "cert_path": str(_first_present(cfg, "cert_path", default="")),
            "key_path": str(_first_present(cfg, "key_path", default="")),
        })
    elif proto_id == "mieru":
        port_range = str(_first_present(cfg, "port_range", default=f"{port}-{port + 10}"))
        settings.update({
            "port_range": port_range,
            "transport": str(_first_present(cfg, "transport", default="TCP")).upper(),
            "mtu": int(_first_present(cfg, "mtu", default=1400)),
        })
    elif proto_id == "snell":
        settings.update({
            "version": int(_first_present(cfg, "version", default=5)),
            "psk": str(_first_present(cfg, "psk", default=generate_preshared_key())),
            "obfs_mode": str(_first_present(cfg, "obfs_mode", "obfs", default="http")),
            "mode": str(_first_present(cfg, "mode", default="default")),
        })
    elif proto_id == "mtproxy":
        settings.update({
            "domain_fronting_host": str(_first_present(cfg, "domain_fronting_host", "sni", "fake_tls_domain", default="www.cloudflare.com")),
            "web_mode": str(_first_present(cfg, "web_mode", default="off")),
            "web_domain": str(_first_present(cfg, "web_domain", default="")),
            "ws_path": str(_first_present(cfg, "ws_path", "web_path", default="/ws")),
            "web_internal_port": int(_first_present(cfg, "web_internal_port", default=0)),
        })
    elif proto_id == "calls":
        raw_rot = cfg.get("rotate_hours")
        if raw_rot is None and cfg.get("pool_refresh_interval"):
            raw_rot = max(1, min(24, int(cfg["pool_refresh_interval"]) // 3600))
        settings.update({
            "obfs_password": str(_first_present(cfg, "obfs_password", "password", default=generate_password())),
            "pool_size": max(1, min(8, int(_first_present(cfg, "pool_size", "room_count", default=4)))),
            "rotate_hours": max(1, min(24, int(raw_rot or 6))),
            "probe_minutes": max(1, int(_first_present(cfg, "probe_minutes", default=2))),
            "max_sessions": max(1, int(_first_present(cfg, "max_sessions", default=64))),
        })
    elif proto_id == "csqtt":
        settings.update({
            "subnet": str(_first_present(cfg, "subnet", default="10.66.67.1/24")),
            "ipv6_subnet": str(_first_present(cfg, "ipv6_subnet", default="fd66:0067::1/120")),
            "dns": str(_first_present(cfg, "dns", default="1.1.1.1")),
            "mtu": int(_first_present(cfg, "mtu", default=1500)),
            "max_workers": int(_first_present(cfg, "max_workers", default=64)),
            "idle_timeout": str(_first_present(cfg, "idle_timeout", default="60s")),
        })

    return name, port, domain, settings


def _migrate_warp(db: Database, entry: dict[str, Any], summary: dict[str, Any]) -> None:
    cfg = dict(entry.get("config") or {})
    enabled = bool(entry.get("enabled", False))
    mode = str(_first_present(cfg, "mode", default="masque")).lower()
    if mode not in ("masque", "masque_h2", "wireguard"):
        mode = "masque"
    endpoint = str(_first_present(cfg, "endpoint", "address", default="162.159.198.1"))
    port = int(_first_present(cfg, "port", default=2408 if mode == "wireguard" else 443))
    if ":" in endpoint and endpoint.count(":") == 1:
        host_part, port_part = endpoint.rsplit(":", 1)
        if port_part.isdigit():
            endpoint = host_part.strip()
            port = int(port_part)
    settings: dict[str, Any] = {"mode": mode, "address": endpoint, "port": port}
    if isinstance(cfg.get("profile"), dict):
        settings["profile"] = dict(cfg["profile"])
    db.upsert_routing_outbound(RoutingOutbound(id="warp", name="Cloudflare WARP", type="warp", enabled=enabled, settings=settings))

    if not enabled:
        return
    prio = 10
    for key, match_type, label in (
        ("domains", "domain_suffix", "WARP domains"),
        ("domain_suffix", "domain_suffix", "WARP domain suffix"),
        ("cidrs", "ip_cidr", "WARP CIDRs"),
    ):
        vals = cfg.get(key)
        if isinstance(vals, list) and vals:
            cleaned = ", ".join(str(v).strip() for v in vals if str(v).strip())
            if cleaned:
                db.create_routing_rule(
                    RoutingRule(id="", priority=prio, label=label, match_type=match_type, match_value=cleaned, outbound_id="warp", enabled=True),
                )
                prio += 10
                summary["routing_rules"] += 1
    for idx, rule in enumerate(cfg.get("rules") or []):
        if isinstance(rule, dict) and rule.get("match_type") and rule.get("match_value"):
            db.create_routing_rule(
                RoutingRule(
                    id="",
                    priority=prio,
                    label=str(rule.get("label") or f"WARP rule {idx + 1}"),
                    match_type=str(rule["match_type"]),
                    match_value=str(rule["match_value"]),
                    outbound_id="warp",
                    enabled=bool(rule.get("enabled", True)),
                ),
            )
            prio += 10
            summary["routing_rules"] += 1


def _migrate_dnscrypt(db: Database, entry: dict[str, Any]) -> None:
    if not entry.get("enabled", False):
        return
    cfg = dict(entry.get("config") or {})
    stamp = str(_first_present(cfg, "stamp", "sdns_stamp", default="")).strip()
    if stamp.startswith("sdns://"):
        db.set_setting("dns", {"mode": "sdns", "preset": "quad9_dnscrypt", "stamp": stamp, "strategy": "ipv4_only"})
    else:
        preset = str(_first_present(cfg, "preset", default="quad9_dnscrypt"))
        if preset not in DNS_PRESETS or "stamp" not in DNS_PRESETS[preset]:
            preset = "quad9_dnscrypt"
        db.set_setting("dns", {"mode": "sdns", "preset": preset, "strategy": "ipv4_only"})


def _migrate_ipban(db: Database, entry: dict[str, Any], summary: dict[str, Any]) -> None:
    cfg = dict(entry.get("config") or {})
    raw_bans = cfg.get("bans") or cfg.get("banned") or cfg.get("blocked_ips") or []
    now = int(time.time())
    for item in raw_bans:
        if isinstance(item, str):
            raw_ip, reason, source = item, "migrated", "legacy"
        elif isinstance(item, dict):
            raw_ip = str(item.get("ip_cidr") or item.get("ip") or "")
            reason = str(item.get("reason") or "migrated")
            source = str(item.get("source") or "legacy")
        else:
            continue
        raw_ip = raw_ip.strip()
        if not raw_ip:
            continue
        try:
            net = ipaddress.ip_network(raw_ip, strict=False)
        except ValueError:
            summary["warnings"].append(f"skipped invalid legacy ban: {raw_ip}")
            continue
        db.upsert_ban(SecurityBan(ip_cidr=str(net), source=source, reason=reason, created_at=now, expires_at=None))
        summary["bans"] += 1


def migrate_state_to_db(
    raw_state: dict[str, Any],
    db: Database,
    *,
    cookies_src: Path | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Populate a clean SQLite Database from unpacked legacy v3 state.json."""
    st = unpack_legacy_state(raw_state)
    summary: dict[str, Any] = {
        "users": 0,
        "devices": 0,
        "inbounds": 0,
        "routing_rules": 0,
        "bans": 0,
        "cookies_copied": False,
        "warnings": [],
    }

    network = dict(st.get("network") or {})
    server_ip = str(network.get("server_ip") or "").strip()
    local_node = db.get_node("local")
    if local_node is not None and server_ip:
        local_node.host = server_ip
        db.upsert_node(local_node)

    domain = str(network.get("domain") or "").strip()
    sub_domain = str(network.get("sub_domain") or domain).strip()
    panel_cfg = db.get_setting("panel", {})
    if domain:
        panel_cfg["domain"] = domain
    if not panel_cfg.get("secret_path"):
        panel_cfg["secret_path"] = f"/p/{secrets.token_hex(8)}"
    db.set_setting("panel", panel_cfg)

    sub_cfg = db.get_setting("subscriptions", {})
    if sub_domain:
        sub_cfg["domain"] = sub_domain
    sub_cfg.setdefault("profile_title", "HYDRA")
    sub_cfg.setdefault("update_interval_hours", 12)
    db.set_setting("subscriptions", sub_cfg)

    # Telegram settings.
    tg_raw = dict(st.get("telegram") or {})
    if tg_raw:
        admins: list[str] = []
        if tg_raw.get("admin_chat_id"):
            admins.append(str(tg_raw["admin_chat_id"]).strip())
        for uid in tg_raw.get("allowed_users") or []:
            s = str(uid).strip()
            if s and s not in admins:
                admins.append(s)
        token = str(_first_present(tg_raw, "admin_token", "bot_token", default="")).strip()
        enabled = bool(tg_raw.get("admin_enabled") or tg_raw.get("bot_enabled"))
        db.set_setting("telegram", {
            "enabled": enabled and bool(token) and bool(admins),
            "bot_token": token,
            "admin_chat_ids": admins,
            "notifications": {
                "expiry": bool(tg_raw.get("notifications_enabled", True)),
                "quota": bool(tg_raw.get("notifications_enabled", True)),
                "bans": bool(tg_raw.get("notify_fail2ban", True) or tg_raw.get("notify_honeypot", True)),
                "node_down": bool(tg_raw.get("notify_system", True)),
            },
        })

    # Protocols -> inbounds / routing / dns / bans.
    protocols = dict(st.get("protocols") or {})
    config_names = dict(st.get("configuration_names") or {})
    migrated_inbounds: list[tuple[str, str, Inbound]] = []  # (legacy_name, cred_key, Inbound)
    seen_singletons: set[str] = set()

    for raw_name, raw_entry in protocols.items():
        if not isinstance(raw_entry, dict):
            continue
        if raw_name == "warp":
            _migrate_warp(db, raw_entry, summary)
            continue
        if raw_name == "dnscrypt":
            _migrate_dnscrypt(db, raw_entry)
            continue
        if raw_name == "ipban":
            _migrate_ipban(db, raw_entry, summary)
            continue
        if not raw_entry.get("enabled", False):
            continue
        proto_id = _PROTOCOL_ALIASES.get(raw_name)
        if proto_id is None:
            summary["warnings"].append(f"skipped unsupported legacy protocol: {raw_name}")
            continue
        driver = get_driver(proto_id)
        if driver.cardinality == "singleton" and proto_id in seen_singletons:
            summary["warnings"].append(f"skipped duplicate singleton protocol: {raw_name}")
            continue

        if proto_id == "amneziawg":
            for label, port, settings, cred_key in _build_amneziawg_entries(raw_entry):
                ib = db.create_inbound(
                    node_id="local",
                    name=label,
                    protocol=proto_id,
                    listen_port=port,
                    allocate_loopback=False,
                    domain="",
                    settings=settings,
                    enabled=True,
                )
                migrated_inbounds.append((raw_name, cred_key, ib))
                summary["inbounds"] += 1
            continue

        name, port, ib_domain, settings = _build_protocol_settings(proto_id, raw_entry, network, config_names)
        if raw_name == "wdtt":
            summary["warnings"].append("migrated legacy wdtt to native csqtt inbound")
        if raw_name == "mtproto_zig":
            summary["warnings"].append("migrated legacy mtproto_zig to native mtproxy inbound")

        allocate_loopback = driver.uses_caddy and port == 443
        ib = db.create_inbound(
            node_id="local",
            name=name,
            protocol=proto_id,
            listen_port=port,
            allocate_loopback=allocate_loopback,
            domain=ib_domain,
            settings=settings,
            enabled=True,
        )
        if driver.cardinality == "singleton":
            seen_singletons.add(proto_id)
        migrated_inbounds.append((raw_name, raw_name, ib))
        summary["inbounds"] += 1

        if proto_id == "calls" and cookies_src is not None and cookies_src.is_file() and data_dir is not None:
            dest_cookies = data_dir / "cookies-vk.json"
            data_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cookies_src, dest_cookies)
            os.chmod(dest_cookies, 0o600)
            summary["cookies_copied"] = True

    # Users -> users, user_devices, user_inbounds (preserving UUID, JWE key, creds, disabled protocols).
    for raw_u in st.get("users") or []:
        if not isinstance(raw_u, dict):
            continue
        email = str(raw_u.get("email") or raw_u.get("name") or "").strip()
        user_uuid = str(raw_u.get("uuid") or "").strip()
        if not email or not user_uuid:
            summary["warnings"].append("skipped legacy user missing email or uuid")
            continue
        quota_gb = float(raw_u.get("traffic_limit_gb") or 0)
        quota_bytes = max(0, int(quota_gb * (1024**3)))
        used_bytes = max(0, int(raw_u.get("traffic_used_bytes") or 0))
        expires_at = _parse_ts(raw_u.get("expiry_date"))
        status = "disabled" if raw_u.get("blocked") else "active"
        jwe_key = str(raw_u.get("hydrabox_jwe_key") or raw_u.get("jwe_key") or "").strip()
        hwid_limit = max(0, int(raw_u.get("device_limit") or 0))
        created_at = _parse_ts(raw_u.get("created_at")) or int(time.time())

        user = db.create_user(
            name=email,
            user_uuid=user_uuid,
            status=status,
            quota_bytes=quota_bytes,
            expires_at=expires_at,
            hwid_limit=hwid_limit,
            jwe_key=jwe_key or None,
        )
        if used_bytes > 0:
            user.used_bytes = used_bytes
            db.update_user(user)
        if created_at:
            user.created_at = created_at
            with db.transaction() as conn:
                conn.execute("UPDATE users SET created_at = ? WHERE id = ?", (created_at, user.id))
        summary["users"] += 1

        raw_devices = raw_u.get("devices") or {}
        if isinstance(raw_devices, dict):
            for hwid_hash, rec in raw_devices.items():
                if isinstance(rec, dict):
                    first_ts = _parse_ts(rec.get("first_seen")) or created_at
                    last_ts = _parse_ts(rec.get("last_seen")) or first_ts
                    db.upsert_device(
                        UserDevice(
                            user_id=user.id,
                            hwid_hash=str(hwid_hash),
                            model=str(rec.get("source") or ""),
                            os="",
                            app=str(rec.get("user_agent") or ""),
                            ip=str(rec.get("address") or ""),
                            first_seen_at=first_ts,
                            last_seen_at=last_ts,
                        ),
                        debounce_sec=0,
                    )
                else:
                    seen_ts = _parse_ts(rec) or created_at
                    db.upsert_device(
                        UserDevice(
                            user_id=user.id,
                            hwid_hash=str(hwid_hash),
                            first_seen_at=seen_ts,
                            last_seen_at=seen_ts,
                        ),
                        debounce_sec=0,
                    )
                summary["devices"] += 1

        disabled_raw = {str(p) for p in (raw_u.get("disabled_protocols") or [])}
        disabled_canonical = {_PROTOCOL_ALIASES.get(p, p) for p in disabled_raw}
        user_creds_raw = dict(raw_u.get("credentials") or {})

        for legacy_name, cred_key, ib in migrated_inbounds:
            allowed = (legacy_name not in disabled_raw) and (ib.protocol not in disabled_canonical)
            migrated_creds: dict[str, Any] = {}
            for lookup in (cred_key, legacy_name, ib.protocol):
                cand = user_creds_raw.get(lookup)
                if isinstance(cand, dict):
                    migrated_creds = dict(cand)
                    break
            if ib.protocol == "amneziawg" and migrated_creds and not migrated_creds.get("ip"):
                raw_addr = str(migrated_creds.get("address") or migrated_creds.get("client_ip") or "").strip()
                if raw_addr:
                    migrated_creds["ip"] = raw_addr.split("/", 1)[0].strip()
            driver = get_driver(ib.protocol)
            all_existing = [ui.creds for ui in db.list_user_inbounds_for_inbound(ib.id)]
            final_creds = driver.ensure_user_creds(ib, user, migrated_creds, all_existing)
            if not allowed or final_creds:
                db.set_user_inbound(user.id, ib.id, allowed=allowed, creds=final_creds)

    return summary


def cleanup_legacy_host(run_cmd: RunCmdFn = _default_run_cmd) -> dict[str, list[str]]:
    """Stop and remove legacy v3 systemd units, cron files, wg/awg links, and iptables rules."""
    removed: dict[str, list[str]] = {"units": [], "cron": [], "interfaces": [], "iptables": []}
    systemd_dir = Path("/etc/systemd/system")
    for unit in LEGACY_SYSTEMD_UNITS:
        unit_file = systemd_dir / unit
        code, active = run_cmd(["systemctl", "is-active", unit])
        if unit_file.exists() or (code == 0 and active.strip()):
            run_cmd(["systemctl", "stop", unit])
            run_cmd(["systemctl", "disable", unit])
            run_cmd(["systemctl", "reset-failed", unit])
            try:
                unit_file.unlink(missing_ok=True)
            except OSError:
                pass
            removed["units"].append(unit)
    if removed["units"]:
        run_cmd(["systemctl", "daemon-reload"])

    for cron_path in LEGACY_CRON_PATHS:
        if cron_path.exists() or cron_path.is_symlink():
            try:
                cron_path.unlink(missing_ok=True)
                removed["cron"].append(str(cron_path))
            except OSError:
                pass

    for iface in LEGACY_INTERFACES:
        code, _ = run_cmd(["ip", "link", "show", iface])
        if code == 0:
            run_cmd(["ip", "link", "delete", iface])
            removed["interfaces"].append(iface)

    for table in ("nat", "filter", "mangle"):
        code, dump = run_cmd(["iptables-save", "-t", table])
        if code != 0:
            continue
        for line in dump.splitlines():
            if not line.startswith("-A "):
                continue
            if any(f"-i {iface}" in line or f"-o {iface}" in line for iface in LEGACY_INTERFACES) or "HYDRA" in line:
                del_args = ("-D " + line[len("-A ") :]).split()
                run_cmd(["iptables", "-t", table, *del_args])
                removed["iptables"].append(f"{table} {line}")
    return removed


def run_legacy_migration(
    *,
    state_path: Path = DEFAULT_LEGACY_STATE_PATH,
    db_path: Path = DEFAULT_DB_PATH,
    backup_dir: Path = DEFAULT_BACKUP_DIR,
    cookies_path: Path = DEFAULT_LEGACY_COOKIES_PATH,
    dry_run: bool = False,
    skip_validate: bool = False,
    cleanup_legacy: bool = True,
    validate_hydracore: ValidateFn | None = None,
    validate_caddy: ValidateFn | None = None,
    validate_nft: ValidateFn | None = None,
    run_cmd: RunCmdFn = _default_run_cmd,
) -> dict[str, Any]:
    """Run transactional legacy migration with pre-validation before stopping old units."""
    state_file = Path(state_path)
    target_db = Path(db_path)
    if not state_file.is_file():
        return {"ok": False, "error": f"legacy state file not found: {state_file}"}

    raw_state = json.loads(state_file.read_text(encoding="utf-8"))
    backup_path = _backup_legacy_state(state_file, Path(backup_dir)) if not dry_run else None

    tmp_dir = Path(tempfile.mkdtemp(prefix="hydra-migrate-"))
    staged_db_path = tmp_dir / "hydra.db"
    try:
        db = Database(staged_db_path)
        try:
            summary = migrate_state_to_db(
                raw_state,
                db,
                cookies_src=Path(cookies_path) if not dry_run else None,
                data_dir=target_db.parent if not dry_run else None,
            )
            bundle = preflight_check(db, node_id="local")
        finally:
            db.close()

        if not skip_validate:
            hc_tmp = tmp_dir / "sing-box.json"
            caddy_tmp = tmp_dir / "caddy.json"
            nft_tmp = tmp_dir / "hydra.nft"
            hc_tmp.write_text(json.dumps(bundle.hydracore_config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            caddy_tmp.write_text(json.dumps(bundle.caddy_config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            nft_tmp.write_text(bundle.nft_script, encoding="utf-8")

            v_hc = validate_hydracore or (lambda p: _default_validate(["sing-box", "check", "-c", str(p)]))
            v_cd = validate_caddy or (lambda p: _default_validate(["caddy-l4", "validate", "--config", str(p)]))
            v_nf = validate_nft or (lambda p: _default_validate(["nft", "-c", "-f", str(p)]))

            for label, fn, path in (
                ("hydracore", v_hc, hc_tmp),
                ("caddy-l4", v_cd, caddy_tmp),
                ("nftables", v_nf, nft_tmp),
            ):
                ok, out = fn(path)
                if not ok:
                    return {
                        "ok": False,
                        "dry_run": dry_run,
                        "error": f"{label} validation failed before cutover: {out}",
                        "summary": summary,
                    }

        if dry_run:
            return {"ok": True, "dry_run": True, "summary": summary}

        target_db.parent.mkdir(parents=True, exist_ok=True)
        dest_tmp = target_db.with_name(f".{target_db.name}.migrated-{os.getpid()}")
        shutil.copy2(staged_db_path, dest_tmp)
        os.chmod(dest_tmp, 0o600)
        os.replace(dest_tmp, target_db)

        cleanup = cleanup_legacy_host(run_cmd=run_cmd) if cleanup_legacy else {"units": [], "cron": [], "interfaces": [], "iptables": []}
        return {
            "ok": True,
            "dry_run": False,
            "backup": str(backup_path) if backup_path else "",
            "db": str(target_db),
            "summary": summary,
            "cleanup": cleanup,
        }
    except Exception as exc:
        return {"ok": False, "dry_run": dry_run, "error": str(exc)}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hydra migrate-legacy", description="Migrate legacy v3 state.json into SQLite WAL")
    parser.add_argument("--state", default=str(DEFAULT_LEGACY_STATE_PATH))
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH))
    parser.add_argument("--backup-dir", default=str(DEFAULT_BACKUP_DIR))
    parser.add_argument("--cookies", default=str(DEFAULT_LEGACY_COOKIES_PATH))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-validate", action="store_true")
    parser.add_argument("--keep-legacy-units", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    result = run_legacy_migration(
        state_path=Path(args.state),
        db_path=Path(args.db),
        backup_dir=Path(args.backup_dir),
        cookies_path=Path(args.cookies),
        dry_run=bool(args.dry_run),
        skip_validate=bool(args.skip_validate),
        cleanup_legacy=not bool(args.keep_legacy_units),
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result.get("ok"):
        s = result.get("summary") or {}
        mode = "dry-run OK" if result.get("dry_run") else "migrated"
        print(
            f"{mode}: users={s.get('users', 0)} devices={s.get('devices', 0)} "
            f"inbounds={s.get('inbounds', 0)} rules={s.get('routing_rules', 0)} bans={s.get('bans', 0)}",
        )
    else:
        print(f"error: {result.get('error')}", file=sys.stderr)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
