"""Config renderers, preflight checks, ApplyEngine, JobRunner, and unit manifest."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from hydra.db import Database
from hydra.decoy.static import sync_static_decoys
from hydra.firewall import PortSpec, render_nftables
from hydra.hydractl import DEFAULT_HYDRACTL_SOCKET, HydraCtlClient
from hydra.models import Inbound, Job, RenderContext, User
from hydra.nodes import (
    cascade_extra_users_for_inbound,
    cascade_outbounds_for_entry,
    cascade_route_rules_for_entry,
    render_cascade_exit_additions,
)
from hydra.protocols import get_driver, validate_domain
from hydra.routing import render_dns, render_outbounds_and_endpoints, render_route, validate_routing

MANAGED_UNITS: tuple[str, ...] = (
    "sing-box.service",
    "caddy-l4.service",
    "hydrad.service",
)
OPTIONAL_UNITS: tuple[str, ...] = (
    "fail2ban.service",
    "hydra-node.service",
)

LEGACY_SYSTEMD_UNITS: tuple[str, ...] = (
    "hydra-managed-node.service",
    "hydra-sub.service",
    "hydra-traffic-daemon.service",
    "hydra-sync-agent.service",
    "hydra-sync-agent.timer",
    "hydra-tg-admin.service",
    "hydra-antidpi.service",
    "hydra-honeypot.service",
    "hydra-caddy-source.service",
    "hydra-source-relay.service",
    "hydra-udp-source-relay.service",
    "caddy-naive.service",
    "telemt.service",
    "wdtt.service",
    "wg-quick@wg-warp.service",
    "awg-quick@awg0.service",
    "awg-quick@awg1.service",
)

LEGACY_CRON_PATHS: tuple[Path, ...] = (
    Path("/etc/cron.d/hydra-traffic"),
    Path("/etc/cron.d/telemt-stats"),
)

LEGACY_INTERFACES: tuple[str, ...] = ("wg-warp", "awg0", "awg1")

INSTALL_PROGRAM_PATHS: tuple[Path, ...] = (
    Path("/usr/local/bin/hydra"),
    Path("/usr/local/bin/hydrad"),
    Path("/usr/local/bin/hydra-node"),
    Path("/usr/local/bin/sing-box"),
    Path("/usr/local/bin/caddy-l4"),
    Path("/opt/hydra"),
    Path("/run/hydra"),
)

INSTALL_CONFIG_PATHS: tuple[Path, ...] = (
    Path("/etc/hydra"),
    Path("/etc/hydra-node"),
    Path("/etc/sing-box"),
    Path("/etc/caddy-l4"),
    Path("/etc/nftables.d/hydra.nft"),
    Path("/var/log/hydra"),
    Path("/var/log/caddy-l4"),
)

INSTALL_DATA_PATHS: tuple[Path, ...] = (
    Path("/var/lib/hydra"),
    Path("/var/backups/hydra"),
)

DEFAULT_HYDRACORE_CONFIG_PATH = Path("/etc/sing-box/config.json")
DEFAULT_CADDY_CONFIG_PATH = Path("/etc/caddy-l4/config.json")
DEFAULT_NFT_CONFIG_PATH = Path("/etc/nftables.d/hydra.nft")
DEFAULT_CADDY_STORAGE_DIR = Path("/var/lib/caddy")
DEFAULT_CERT_DIR = Path("/var/lib/hydra/certs")
DEFAULT_DECOY_DIR = Path("/var/lib/hydra/decoys")

DIRECT_TLS_PROTOCOLS: frozenset[str] = frozenset({"hysteria2", "anytls", "naive", "trusttunnel"})


def collect_tls_domains(db: Database, *, node_id: str = "local") -> list[str]:
    """Collect domains managed by Caddy ACME (excludes Reality/ShadowTLS masquerade SNIs)."""
    domains: set[str] = set()
    for ib in db.list_inbounds(node_id=node_id, enabled_only=True):
        dom = ib.domain.strip().lower()
        if ib.protocol in DIRECT_TLS_PROTOCOLS and dom:
            domains.add(dom)
        elif ib.protocol in ("vless_xhttp", "vless_cdn") and dom:
            domains.add(dom)
        elif ib.protocol == "mtproxy" and str(ib.settings.get("web_mode") or "off") != "off":
            wdom = str(ib.settings.get("web_domain") or "").strip().lower()
            if wdom:
                domains.add(wdom)
    if node_id == "local":
        panel_dom = str(db.get_setting("panel", {}).get("domain") or "").strip().lower()
        sub_dom = str(db.get_setting("subscriptions", {}).get("domain") or "").strip().lower()
        if panel_dom:
            domains.add(panel_dom)
        if sub_dom:
            domains.add(sub_dom)
    return sorted(domains)


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        with_exc_cleanup(tmp_name)
        raise


def sync_caddy_certs(domains: list[str], caddy_storage_dir: Path, cert_dir: Path) -> list[str]:
    """Copy newest Caddy-managed cert/key pairs into cert_dir/<domain>/{fullchain,privkey}.pem."""
    certs_root = Path(caddy_storage_dir) / "certificates"
    if not certs_root.is_dir():
        return []
    target_root = Path(cert_dir)
    synced: list[str] = []
    for raw_domain in domains:
        domain = raw_domain.strip().lower()
        if not domain:
            continue
        candidates: list[tuple[float, Path, Path]] = []
        for crt_path in certs_root.rglob(f"{domain}.crt"):
            key_path = crt_path.with_suffix(".key")
            if crt_path.is_file() and key_path.is_file():
                try:
                    mtime = crt_path.stat().st_mtime
                except OSError:
                    continue
                candidates.append((mtime, crt_path, key_path))
        if not candidates:
            continue
        candidates.sort(key=lambda item: item[0], reverse=True)
        _, src_crt, src_key = candidates[0]
        crt_bytes = src_crt.read_bytes()
        key_bytes = src_key.read_bytes()
        dst_dir = target_root / domain
        dst_crt = dst_dir / "fullchain.pem"
        dst_key = dst_dir / "privkey.pem"
        changed = False
        if not dst_crt.is_file() or dst_crt.read_bytes() != crt_bytes:
            _atomic_write_bytes(dst_crt, crt_bytes, 0o600)
            changed = True
        if not dst_key.is_file() or dst_key.read_bytes() != key_bytes:
            _atomic_write_bytes(dst_key, key_bytes, 0o600)
            changed = True
        if changed:
            synced.append(domain)
    return synced


@dataclass
class PreflightResult:
    tcp_ports: list[PortSpec]
    udp_ports: list[PortSpec]
    hydracore_config: dict[str, Any]
    caddy_config: dict[str, Any]
    nft_script: str


def _expand_ports(ports: list[PortSpec]) -> set[int]:
    expanded: set[int] = set()
    for p in ports:
        if isinstance(p, tuple):
            expanded.update(range(p[0], p[1] + 1))
        else:
            expanded.add(int(p))
    return expanded


def _check_port_overlap(label: str, existing: list[PortSpec], new_ports: tuple[PortSpec, ...], owner: str) -> None:
    new_set = _expand_ports(list(new_ports))
    overlap = _expand_ports(existing) & new_set
    if overlap:
        sample = sorted(overlap)[0]
        raise ValueError(f"{label} port conflict on {sample} (inbound {owner!r})")
    existing.extend(new_ports)


def _check_sni(seen_sni: dict[str, str], host: str, owner: str) -> None:
    key = host.strip().lower()
    if not key:
        return
    if key in seen_sni:
        raise ValueError(f"domain/SNI conflict on {host!r} between {seen_sni[key]!r} and {owner!r}")
    seen_sni[key] = owner


def _usable_users_for_inbound(db: Database, ib: Inbound, all_users: list[User], now: int) -> list[User]:
    disallowed = {
        ui.user_id
        for ui in db.list_user_inbounds_for_inbound(ib.id)
        if not ui.allowed
    }
    return [u for u in all_users if u.is_usable(now) and u.id not in disallowed]


def _build_render_bundle(
    db: Database,
    *,
    node_id: str = "local",
    cert_dir: str = str(DEFAULT_CERT_DIR),
    decoy_dir: str = str(DEFAULT_DECOY_DIR),
    caddy_storage_dir: str = str(DEFAULT_CADDY_STORAGE_DIR),
    hydractl_socket: str = DEFAULT_HYDRACTL_SOCKET,
    hydrad_http_upstream: str = "127.0.0.1:8448",
    caddy_access_log: str = "/var/log/caddy-l4/decoy-access.json",
    node_ca_cert_path: str = "",
    now: int | None = None,
) -> PreflightResult:
    ts = int(time.time()) if now is None else now
    node = db.get_node(node_id)
    if node is None:
        raise ValueError(f"unknown node: {node_id}")

    dns_settings = db.get_setting("dns", {"mode": "https", "preset": "cloudflare", "strategy": "ipv4_only"})
    outbounds = db.list_routing_outbounds()
    rules = db.list_routing_rules()
    cascade_outbounds = cascade_outbounds_for_entry(db, node_id)
    extra_ob_ids = {str(o["tag"]) for o in cascade_outbounds}
    validate_routing(outbounds, rules, dns_settings, extra_outbound_ids=extra_ob_ids)

    sec_settings = db.get_setting("security", {"ssh_port": 22})
    panel_settings = db.get_setting("panel", {})
    sub_settings = db.get_setting("subscriptions", {})
    ssh_port = int(sec_settings.get("ssh_port") or 22)

    all_users = db.list_users()
    usable_users = [u for u in all_users if u.is_usable(ts)]
    inbounds = db.list_inbounds(node_id=node_id, enabled_only=True)
    ctx = RenderContext(
        node=node,
        cert_dir=cert_dir,
        decoy_dir=decoy_dir,
        dns_config=dns_settings,
        user_creds=db.list_all_user_creds(),
    )

    hc_inbounds: list[dict[str, Any]] = []
    hc_endpoints: list[dict[str, Any]] = []
    tcp_ports: list[PortSpec] = []
    udp_ports: list[PortSpec] = []
    l4_routes: list[dict[str, Any]] = []
    http_routes: list[dict[str, Any]] = []
    seen_sni: dict[str, str] = {}
    seen_singletons: dict[str, str] = {}

    for ib in inbounds:
        driver = get_driver(ib.protocol)
        if driver.cardinality == "singleton":
            if ib.protocol in seen_singletons:
                raise ValueError(f"singleton protocol {ib.protocol!r} already configured by {seen_singletons[ib.protocol]!r}")
            seen_singletons[ib.protocol] = ib.name
        driver.validate(ib.settings, ib.listen_port, ib.domain)
        active_users = _usable_users_for_inbound(db, ib, all_users, ts)
        extra_users = cascade_extra_users_for_inbound(db, ib, active_users)
        rendered = driver.render_server(ib, [*active_users, *extra_users], ctx)

        _check_port_overlap("TCP", tcp_ports, rendered.tcp_ports, ib.name)
        _check_port_overlap("UDP", udp_ports, rendered.udp_ports, ib.name)
        hc_inbounds.extend(rendered.inbounds)
        hc_endpoints.extend(rendered.endpoints)

        if rendered.caddy_route is not None:
            _register_caddy_route(rendered.caddy_route, ib.name, seen_sni, l4_routes, http_routes, caddy_access_log)

    # Cascade transit inbounds for exit nodes.
    exit_inbounds, exit_ports = render_cascade_exit_additions(db, node_id)
    if exit_inbounds:
        _check_port_overlap("TCP", tcp_ports, tuple(exit_ports), "cascade-exit")
        hc_inbounds.extend(exit_inbounds)

    # Panel / subscription / mTLS WS domain routes (primary local node only).
    if node_id == "local":
        panel_domain = str(panel_settings.get("domain") or "").strip()
        sub_domain = str(sub_settings.get("domain") or "").strip()
        secret_path = str(panel_settings.get("secret_path") or "/p/hydra").rstrip("/")
        control_domains: dict[str, list[dict[str, Any]]] = {}
        if sub_domain:
            validate_domain(sub_domain)
            control_domains.setdefault(sub_domain.lower(), []).append({
                "match": [{"host": [sub_domain], "path": ["/sub/*", "/healthz"]}],
                "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": hydrad_http_upstream}]}],
            })
        if panel_domain:
            validate_domain(panel_domain)
            prev_secret_path = str(panel_settings.get("prev_secret_path") or "").strip().rstrip("/")
            panel_paths = [f"{secret_path}*", "/healthz"]
            if prev_secret_path and prev_secret_path != secret_path:
                panel_paths.insert(1, f"{prev_secret_path}*")
            control_domains.setdefault(panel_domain.lower(), []).append({
                "match": [{"host": [panel_domain], "path": ["/ws/node", "/ws/node/*"]}],
                "handle": [{
                    "handler": "reverse_proxy",
                    "upstreams": [{"dial": hydrad_http_upstream}],
                    "headers": {
                        "request": {
                            "set": {"X-Client-Cert-Fingerprint": ["{http.request.tls.client.fingerprint}"]},
                        },
                    },
                }],
            })
            control_domains.setdefault(panel_domain.lower(), []).append({
                "match": [{"host": [panel_domain], "path": panel_paths}],
                "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": hydrad_http_upstream}]}],
            })
        for dom, handlers in control_domains.items():
            if dom in seen_sni and not any(r.get("host") == dom for r in http_routes):
                raise ValueError(f"control domain {dom!r} conflicts with passthrough SNI owner {seen_sni[dom]!r}")
            seen_sni.setdefault(dom, "hydrad")
            for h in handlers:
                http_routes.append({"host": dom, "route": h})

    # Outbounds & endpoints from routing layer + cascades.
    r_outbounds, r_endpoints = render_outbounds_and_endpoints(outbounds)
    r_outbounds.extend(cascade_outbounds)
    hc_endpoints.extend(r_endpoints)

    route_doc = render_route(outbounds, rules, dns_settings, extra_outbound_ids=extra_ob_ids)
    cascade_rules = cascade_route_rules_for_entry(db, node_id, usable_users)
    if cascade_rules:
        route_doc["rules"] = [*cascade_rules, *route_doc["rules"]]

    hydracore_config: dict[str, Any] = {
        "log": {"level": "info", "timestamp": True},
        "dns": render_dns(dns_settings),
        "inbounds": hc_inbounds,
        "outbounds": r_outbounds,
        "route": route_doc,
        "services": [
            {
                "type": "hydractl",
                "tag": "hydractl",
                "listen_unix": hydractl_socket,
                "socket_mode": "0660",
            },
        ],
    }
    if hc_endpoints:
        hydracore_config["endpoints"] = hc_endpoints

    all_tls_domains = sorted(
        {r["host"] for r in http_routes if r.get("host")}
        | {
            ib.domain.strip().lower()
            for ib in inbounds
            if ib.protocol in DIRECT_TLS_PROTOCOLS and ib.domain.strip()
        },
    )
    caddy_config = _assemble_caddy_document(l4_routes, http_routes, caddy_access_log)
    if caddy_storage_dir:
        caddy_config["storage"] = {"module": "file_system", "root": str(caddy_storage_dir)}
    if all_tls_domains:
        caddy_config["apps"]["tls"] = {
            "automation": {
                "policies": [{"subjects": all_tls_domains}],
            },
        }
    if node_id == "local" and node_ca_cert_path:
        ca_path = Path(node_ca_cert_path)
        if ca_path.is_file():
            ca_cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
            der_b64 = base64.b64encode(ca_cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
            caddy_config["apps"]["http"]["servers"]["tls_internal"]["tls_connection_policies"] = [{
                "client_authentication": {
                    "mode": "verify_if_given",
                    "trusted_ca_certs": [der_b64],
                },
            }]
    bans = db.list_bans(active_only=True, now=ts)
    nft_script = render_nftables(tcp_ports=tcp_ports, udp_ports=udp_ports, bans=bans, ssh_port=ssh_port, now=ts)

    return PreflightResult(
        tcp_ports=tcp_ports,
        udp_ports=udp_ports,
        hydracore_config=hydracore_config,
        caddy_config=caddy_config,
        nft_script=nft_script,
    )


def _register_caddy_route(
    route: dict[str, Any],
    owner: str,
    seen_sni: dict[str, str],
    l4_routes: list[dict[str, Any]],
    http_routes: list[dict[str, Any]],
    caddy_access_log: str,
) -> None:
    mode = route.get("mode")
    if mode == "mtproxy_bundle":
        if route.get("faketls"):
            _register_caddy_route(route["faketls"], f"{owner}:faketls", seen_sni, l4_routes, http_routes, caddy_access_log)
        if route.get("web"):
            _register_caddy_route(route["web"], f"{owner}:web", seen_sni, l4_routes, http_routes, caddy_access_log)
        return

    if mode == "passthrough":
        sni = str(route["sni"])
        _check_sni(seen_sni, sni, owner)
        l4_routes.append({
            "match": [{"tls": {"sni": [sni]}}],
            "handle": [{
                "handler": "proxy",
                "upstreams": [{"dial": [route["upstream"]]}],
                "proxy_protocol": route.get("proxy_protocol", "v2"),
            }],
        })
    elif mode == "tls_http":
        domain = str(route["domain"])
        _check_sni(seen_sni, domain, owner)
        path = str(route["path"])
        upstream_cfg: dict[str, Any] = {
            "handler": "reverse_proxy",
            "upstreams": [{"dial": route["upstream"]}],
        }
        if route.get("transport") == "h2c":
            upstream_cfg["transport"] = {"protocol": "http", "versions": ["h2c"]}
        subroutes: list[dict[str, Any]] = [
            {"match": [{"path": [path, f"{path.rstrip('/')}/*"]}], "handle": [upstream_cfg]},
        ]
        decoy = route.get("decoy")
        if isinstance(decoy, dict):
            if decoy.get("kind") == "webcam":
                subroutes.append({
                    "handle": [{
                        "handler": "reverse_proxy",
                        "upstreams": [{"dial": decoy["upstream"]}],
                    }],
                })
            elif decoy.get("kind") == "static":
                subroutes.append({
                    "handle": [{
                        "handler": "file_server",
                        "root": decoy["root"],
                    }],
                })
        http_routes.append({
            "host": domain.lower(),
            "route": {
                "match": [{"host": [domain]}],
                "handle": [{"handler": "subroute", "routes": subroutes}],
            },
        })


def _assemble_caddy_document(
    l4_routes: list[dict[str, Any]],
    http_routes: list[dict[str, Any]],
    caddy_access_log: str,
) -> dict[str, Any]:
    routes = list(l4_routes)
    internal_http_hosts = sorted({r["host"] for r in http_routes})
    if internal_http_hosts:
        routes.append({
            "match": [{"tls": {"sni": internal_http_hosts}}],
            "handle": [{"handler": "proxy", "upstreams": [{"dial": ["127.0.0.1:8447"]}]}],
        })
    return {
        "admin": {"disabled": True},
        "logging": {
            "logs": {
                "decoy": {
                    "writer": {"output": "file", "filename": caddy_access_log, "roll_size_mb": 16, "roll_keep": 3},
                    "encoder": {"format": "json"},
                    "include": ["http.log.access.decoy"],
                },
            },
        },
        "apps": {
            "layer4": {
                "servers": {
                    "edge443": {
                        "listen": [":443"],
                        "routes": routes,
                    },
                },
            },
            "http": {
                "servers": {
                    "http80": {
                        "listen": [":80"],
                        "routes": [{
                            "handle": [{
                                "handler": "static_response",
                                "status_code": 308,
                                "headers": {"Location": ["https://{http.request.host}{http.request.uri}"]},
                            }],
                        }],
                    },
                    "tls_internal": {
                        "listen": ["127.0.0.1:8447"],
                        "logs": {"default_logger_name": "decoy"},
                        "routes": [r["route"] for r in http_routes],
                    },
                },
            },
        },
    }


def preflight_check(db: Database, *, node_id: str = "local", **kwargs: Any) -> PreflightResult:
    """Validate all enabled inbounds, ports, SNIs, and routing rules in memory."""
    return _build_render_bundle(db, node_id=node_id, **kwargs)


def render_hydracore_config(db: Database, *, node_id: str = "local", **kwargs: Any) -> dict[str, Any]:
    return _build_render_bundle(db, node_id=node_id, **kwargs).hydracore_config


def render_caddy_config(db: Database, *, node_id: str = "local", **kwargs: Any) -> dict[str, Any]:
    return _build_render_bundle(db, node_id=node_id, **kwargs).caddy_config


def render_firewall(db: Database, *, node_id: str = "local", **kwargs: Any) -> str:
    return _build_render_bundle(db, node_id=node_id, **kwargs).nft_script


def sync_inbound_users(
    db: Database,
    hydractl: HydraCtlClient,
    inbound_id: str,
    *,
    kick_removed: bool = True,
) -> dict[str, Any] | None:
    """Hot-sync usable users/peers to a live Hydracore inbound without restart."""
    ib = db.get_inbound(inbound_id)
    if ib is None or not ib.enabled:
        return None
    driver = get_driver(ib.protocol)
    if not driver.supports_hot_sync:
        return None
    node = db.get_node(ib.node_id)
    if node is None:
        return None
    now = int(time.time())
    active_users = _usable_users_for_inbound(db, ib, db.list_users(), now)
    extra_users = cascade_extra_users_for_inbound(db, ib, active_users)
    ctx = RenderContext(node=node, user_creds=db.list_all_user_creds())
    payload = driver.render_sync_payload(ib, [*active_users, *extra_users], ctx)
    if payload is None:
        return None
    tag, body = payload
    if "peers" in body:
        return hydractl.sync_users(tag, peers=body["peers"], kick_removed=kick_removed)
    return hydractl.sync_users(tag, users=body["users"], kick_removed=kick_removed)


def _run_cmd(cmd: list[str]) -> tuple[bool, str]:
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    output = (res.stderr or res.stdout or "").strip()
    return res.returncode == 0, output


def _atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        with_exc_cleanup(tmp_name)
        raise


def with_exc_cleanup(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


class ApplyEngine:
    """Transactional renderer, validator, atomic switcher, and rollback engine."""

    def __init__(
        self,
        db: Database,
        *,
        hydracore_config_path: Path = DEFAULT_HYDRACORE_CONFIG_PATH,
        caddy_config_path: Path = DEFAULT_CADDY_CONFIG_PATH,
        nft_config_path: Path = DEFAULT_NFT_CONFIG_PATH,
        decoy_dir: Path = DEFAULT_DECOY_DIR,
        cert_dir: Path = DEFAULT_CERT_DIR,
        caddy_storage_dir: Path = DEFAULT_CADDY_STORAGE_DIR,
        node_ca_cert_path: str = "",
        validate_hydracore: Callable[[Path], tuple[bool, str]] | None = None,
        validate_caddy: Callable[[Path], tuple[bool, str]] | None = None,
        validate_nft: Callable[[Path], tuple[bool, str]] | None = None,
        apply_nft: Callable[[Path], tuple[bool, str]] | None = None,
        reload_services: Callable[[], tuple[bool, str]] | None = None,
        healthcheck: Callable[[], tuple[bool, str]] | None = None,
        on_event: Callable[[str, str], None] | None = None,
        remote_apply_fn: Callable[[str, str], tuple[bool, str]] | None = None,
        connected_nodes_fn: Callable[[], list[str]] | None = None,
    ) -> None:
        self.db = db
        self.hydracore_config_path = Path(hydracore_config_path)
        self.caddy_config_path = Path(caddy_config_path)
        self.nft_config_path = Path(nft_config_path)
        self.decoy_dir = Path(decoy_dir)
        self.cert_dir = Path(cert_dir)
        self.caddy_storage_dir = Path(caddy_storage_dir)
        self.node_ca_cert_path = str(node_ca_cert_path or "")
        self._validate_hydracore = validate_hydracore or (lambda p: _run_cmd(["sing-box", "check", "-c", str(p)]))
        self._validate_caddy = validate_caddy or (lambda p: _run_cmd(["caddy-l4", "validate", "--config", str(p)]))
        self._validate_nft = validate_nft or (lambda p: _run_cmd(["nft", "-c", "-f", str(p)]))
        self._apply_nft = apply_nft or (lambda p: _run_cmd(["nft", "-f", str(p)]))
        self._reload_services = reload_services or (
            lambda: _run_cmd(["systemctl", "restart", "sing-box.service", "caddy-l4.service"])
        )
        self._healthcheck = healthcheck or self._default_healthcheck
        self._on_event = on_event
        self._remote_apply_fn = remote_apply_fn
        self._connected_nodes_fn = connected_nodes_fn
        self._apply_lock = threading.Lock()

    def _default_healthcheck(self) -> tuple[bool, str]:
        try:
            HydraCtlClient().health()
            return True, "ok"
        except Exception as exc:
            return False, str(exc)

    def _apply_local(self, job_id: str, logs: list[str], log_step: Callable[[str], None], **render_kwargs: Any) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="hydra-apply-"))
        backup_dir = Path(tempfile.mkdtemp(prefix="hydra-backup-"))
        backed_up: dict[Path, Path | None] = {}
        swapped = False
        eff_kwargs = dict(render_kwargs)
        eff_kwargs.setdefault("decoy_dir", str(self.decoy_dir))
        eff_kwargs.setdefault("cert_dir", str(self.cert_dir))
        eff_kwargs.setdefault("caddy_storage_dir", str(self.caddy_storage_dir))
        if self.node_ca_cert_path:
            eff_kwargs.setdefault("node_ca_cert_path", self.node_ca_cert_path)
        try:
            log_step("assets: syncing static decoy sites and Caddy TLS certificates")
            sync_static_decoys(self.db.list_inbounds(node_id="local"), Path(eff_kwargs["decoy_dir"]))
            tls_domains = collect_tls_domains(self.db, node_id="local")
            if tls_domains:
                sync_caddy_certs(tls_domains, Path(eff_kwargs["caddy_storage_dir"]), Path(eff_kwargs["cert_dir"]))

            log_step("preflight: checking ports, domains, drivers, and routing")
            bundle = preflight_check(self.db, node_id="local", **eff_kwargs)

            hc_tmp = tmp_dir / "sing-box.json"
            caddy_tmp = tmp_dir / "caddy.json"
            nft_tmp = tmp_dir / "hydra.nft"
            hc_text = json.dumps(bundle.hydracore_config, ensure_ascii=False, indent=2) + "\n"
            caddy_text = json.dumps(bundle.caddy_config, ensure_ascii=False, indent=2) + "\n"
            nft_text = bundle.nft_script

            hc_tmp.write_text(hc_text, encoding="utf-8")
            caddy_tmp.write_text(caddy_text, encoding="utf-8")
            nft_tmp.write_text(nft_text, encoding="utf-8")

            log_step("validate: checking rendered Hydracore, Caddy, and nftables configs")
            for label, fn, path in (
                ("hydracore", self._validate_hydracore, hc_tmp),
                ("caddy-l4", self._validate_caddy, caddy_tmp),
                ("nftables", self._validate_nft, nft_tmp),
            ):
                ok, out = fn(path)
                if not ok:
                    raise RuntimeError(f"{label} validation failed: {out}")

            log_step("snapshot: backing up live artifacts")
            for target in (self.hydracore_config_path, self.caddy_config_path, self.nft_config_path):
                if target.exists():
                    snap = backup_dir / target.name
                    shutil.copy2(target, snap)
                    backed_up[target] = snap
                else:
                    backed_up[target] = None

            log_step("commit: atomically replacing configs")
            _atomic_write(self.hydracore_config_path, hc_text, 0o600)
            _atomic_write(self.caddy_config_path, caddy_text, 0o600)
            _atomic_write(self.nft_config_path, nft_text, 0o600)
            swapped = True

            ok, out = self._apply_nft(self.nft_config_path)
            if not ok:
                raise RuntimeError(f"nftables apply failed: {out}")

            log_step("reload: restarting sing-box and caddy-l4")
            ok, out = self._reload_services()
            if not ok:
                raise RuntimeError(f"service reload failed: {out}")

            log_step("healthcheck: verifying hydractl socket")
            ok, out = self._healthcheck()
            if not ok:
                raise RuntimeError(f"post-apply healthcheck failed: {out}")
        except Exception:
            if swapped:
                log_step("rollback: restoring previous artifacts")
                for target, snap in backed_up.items():
                    if snap is not None and snap.exists():
                        _atomic_write(target, snap.read_text(encoding="utf-8"), 0o600)
                    elif target.exists():
                        target.unlink(missing_ok=True)
                if self.nft_config_path.exists():
                    self._apply_nft(self.nft_config_path)
                self._reload_services()
                log_step("rollback: completed")
            raise
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            shutil.rmtree(backup_dir, ignore_errors=True)

    def apply(self, *, node_id: str = "local", job_id: str | None = None, **render_kwargs: Any) -> Job:
        with self._apply_lock:
            job = self.db.get_job(job_id) if job_id else None
            if job is None:
                job = self.db.create_job("apply", status="running", summary="Applying configuration")
            else:
                self.db.update_job(job.id, status="running", summary="Applying configuration")
            logs: list[str] = []

            def log_step(msg: str) -> None:
                logs.append(msg)
                self.db.update_job(job.id, log_text="\n".join(logs))
                if self._on_event is not None:
                    self._on_event(job.id, msg)

            try:
                if node_id == "local":
                    self._apply_local(job.id, logs, log_step, **render_kwargs)
                elif node_id == "all":
                    self._apply_local(job.id, logs, log_step, **render_kwargs)
                    remote_ids = self._connected_nodes_fn() if self._connected_nodes_fn is not None else []
                    for rid in remote_ids:
                        if rid == "local":
                            continue
                        log_step(f"remote: pushing config to {rid}")
                        if self._remote_apply_fn is None:
                            raise RuntimeError(f"remote apply unavailable for node {rid!r}")
                        ok, detail = self._remote_apply_fn(rid, job.id)
                        if not ok:
                            raise RuntimeError(f"remote node {rid} apply failed: {detail}")
                        log_step(f"remote: {rid} applied ({detail})")
                else:
                    log_step(f"preflight: validating remote node {node_id}")
                    preflight_check(self.db, node_id=node_id, **render_kwargs)
                    if self._remote_apply_fn is None:
                        raise RuntimeError(f"remote apply unavailable for node {node_id!r}")
                    log_step(f"remote: pushing config to {node_id}")
                    ok, detail = self._remote_apply_fn(node_id, job.id)
                    if not ok:
                        raise RuntimeError(f"remote node {node_id} apply failed: {detail}")
                    log_step(f"remote: {node_id} applied ({detail})")

                if node_id in ("local", "all"):
                    panel_cfg = dict(self.db.get_setting("panel", {}))
                    if panel_cfg.pop("prev_secret_path", None) is not None:
                        self.db.set_setting("panel", panel_cfg)
                self.db.clear_pending()
                log_step("done: apply succeeded")
                updated = self.db.update_job(
                    job.id,
                    status="ok",
                    summary="Configuration applied",
                    log_text="\n".join(logs),
                    finished_at=int(time.time()),
                )
                return updated or job
            except Exception as exc:
                log_step(f"error: {exc}")
                updated = self.db.update_job(
                    job.id,
                    status="failed",
                    summary=str(exc),
                    log_text="\n".join(logs),
                    finished_at=int(time.time()),
                )
                return updated or job


class JobRunner:
    """Simple serialized background runner backed by the jobs table."""

    def __init__(self, db: Database, engine: ApplyEngine) -> None:
        self.db = db
        self.engine = engine
        self._lock = threading.Lock()
        self._active: threading.Thread | None = None

    def enqueue_apply(self, *, node_id: str = "local") -> Job:
        job = self.db.create_job("apply", status="queued", summary="Queued apply")

        def _worker() -> None:
            with self._lock:
                self.engine.apply(node_id=node_id, job_id=job.id)

        t = threading.Thread(target=_worker, name=f"hydra-apply-{job.id}", daemon=True)
        self._active = t
        t.start()
        return job

    def wait_idle(self, timeout: float = 10.0) -> None:
        t = self._active
        if t is not None:
            t.join(timeout=timeout)
