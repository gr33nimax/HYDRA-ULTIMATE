"""Composition root and runtime reconciliation for Hydra's Caddy L4 SNI router."""

from __future__ import annotations

import json
import re
import socket
import ssl
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hydra.core import (
    sni_router_document as _rendering,
    sni_router_install as _installer,
    sni_router_planning as _planning,
)
from hydra.core.host import HOST
from hydra.core.install_layout import project_root, python_executable
from hydra.core.sni_router_planning import (
    TLS_TERMINATED_ROUTE_KINDS,
    CaddyRouteAudit,
)
from hydra.core.state_models import AppState


CADDY_BIN = Path("/usr/local/bin/caddy-l4")
CADDY_CFG = Path("/etc/caddy-l4/config.json")
CADDY_CFG_DIR = Path("/etc/caddy-l4")
CADDY_LOG_DIR = Path("/var/log/caddy-l4")
DECOY_LOG = CADDY_LOG_DIR / "decoy-access.log"
TRUSTTUNNEL_LOG = CADDY_LOG_DIR / "trusttunnel-access.log"
VLESS_CDN_DECOY_LOG = CADDY_LOG_DIR / "vless-cdn-decoy-access.log"
SERVICE_NAME = "caddy-l4"
SERVICE_FILE = Path("/etc/systemd/system/caddy-l4.service")
CADDY_ADMIN_ADDRESS = "127.0.0.1:2021"
SOURCE_SERVICE_NAME = "hydra-caddy-source"
SOURCE_SERVICE_FILE = Path(f"/etc/systemd/system/{SOURCE_SERVICE_NAME}.service")
RELAY_SERVICE_NAME = "hydra-source-relay"
RELAY_SERVICE_FILE = Path(f"/etc/systemd/system/{RELAY_SERVICE_NAME}.service")
FRONTEND_PORT = 443
CADDY_L4_VERSION = "42db5690dea199f930a6f08005fe2e4aab10dcc9"
GO_VERSION = "1.25.1"
GO_RELEASES_URL = "https://go.dev/dl/?mode=json&include=all"
CADDY_BUILD_TIMEOUT = 900

_INTERNAL_PORTS = {
    "naive": 10443,
    "anytls": 20444,
    "trusttunnel": 20445,
    "shadowtls": 20446,
    "hysteria2": 20447,
    "sub_server": 9443,
}
_DECOY_HTTP_PORTS = {
    "anytls": 10801,
    "trusttunnel": 10802,
    "hysteria2": 10803,
}
_SOURCE_RELAY_PORTS = {
    "anytls": 21444,
    "trusttunnel": 21445,
    "shadowtls": 21446,
    "vless": 21448,
}
_UDP_SOURCE_RELAY_PORTS = {
    "naive": 21443,
    "trusttunnel": 21445,
}
_SOURCE_PRESERVED_BACKENDS = frozenset({"naive", "anytls", "trusttunnel", "shadowtls"})
# Non-local loopback source binding is disabled on supported production kernels.
# Runtime rollback remains in place to clean up hosts that used the experiment.
SOURCE_PRESERVATION_ENABLED = False


@dataclass(frozen=True)
class RuntimeBackup:
    """Host artifacts captured before a transactional runtime change."""

    config: bytes | None
    caddy_unit: bytes | None
    source_unit: bytes | None
    relay_unit: bytes | None
    source_transparency: bool


@dataclass(frozen=True)
class ValidationOutcome:
    """Result of validating a pending Caddy configuration."""

    valid: bool
    upgraded_binary: bool
    detail: str


def _project_root() -> Path:
    return project_root(Path(__file__).resolve().parent.parent.parent)


def _install_settings() -> _installer.InstallSettings:
    return _installer.InstallSettings(
        binary=CADDY_BIN,
        caddy_l4_version=CADDY_L4_VERSION,
        go_version=GO_VERSION,
        go_releases_url=GO_RELEASES_URL,
        build_timeout=CADDY_BUILD_TIMEOUT,
    )


def _render_settings() -> _rendering.RenderSettings:
    return _rendering.RenderSettings(
        internal_ports=_INTERNAL_PORTS,
        decoy_ports=_DECOY_HTTP_PORTS,
        relay_ports=_SOURCE_RELAY_PORTS,
        udp_relay_ports=_UDP_SOURCE_RELAY_PORTS,
        preserved_backends=_SOURCE_PRESERVED_BACKENDS,
        source_preservation_enabled=SOURCE_PRESERVATION_ENABLED,
        decoy_log=str(DECOY_LOG),
        trusttunnel_log=str(TRUSTTUNNEL_LOG),
        vless_cdn_decoy_log=str(VLESS_CDN_DECOY_LOG),
        admin_address=CADDY_ADMIN_ADDRESS,
    )


def _proxy_handler(
    address: str,
    *,
    preserve_source: bool = False,
    proxy_protocol: bool = False,
) -> dict:
    return _rendering.proxy_handler(
        address,
        source_preservation_enabled=SOURCE_PRESERVATION_ENABLED,
        preserve_source=preserve_source,
        proxy_protocol=proxy_protocol,
    )


def _decoy_listener_wrappers() -> list[dict]:
    return _rendering.decoy_listener_wrappers()


def _antidpi_enabled(state: AppState) -> bool:
    return _planning.antidpi_enabled(state)


def get_internal_port(plugin_name: str) -> int:
    return _planning.get_internal_port(plugin_name, _INTERNAL_PORTS)


def get_decoy_http_port(plugin_name: str) -> int:
    return _planning.get_decoy_http_port(plugin_name, _DECOY_HTTP_PORTS)


def needs_mux(state: _planning.MuxState) -> bool:
    return _planning.needs_mux(state, _INTERNAL_PORTS)


def get_effective_port(plugin_name: str, state: _planning.MuxState) -> int:
    return get_internal_port(plugin_name) if needs_mux(state) else FRONTEND_PORT


def get_quic_owners(
    state: AppState,
    prospective: str | None = None,
) -> list[str]:
    return _planning.get_quic_owners(state, prospective=prospective)


def get_quic_owner(
    state: AppState,
    prospective: str | None = None,
) -> str | None:
    return _planning.get_quic_owner(state, prospective=prospective)


def _collect_backends(state: AppState) -> list[dict]:
    reserved_ports = {
        *_DECOY_HTTP_PORTS.values(),
        *_SOURCE_RELAY_PORTS.values(),
        *_UDP_SOURCE_RELAY_PORTS.values(),
        2021,
    }
    return _planning.collect_backends(
        state,
        _INTERNAL_PORTS,
        reserved_ports=reserved_ports,
    )


def _generate_config(backends: list[dict], state: AppState) -> dict:
    return _rendering.generate_config(
        backends,
        state,
        _render_settings(),
        antidpi_enabled=_antidpi_enabled,
        quic_owner=get_quic_owner,
        proxy_factory=_proxy_handler,
        listener_wrappers=_decoy_listener_wrappers,
    )


def _has_source_preservation(config: object) -> bool:
    return _planning.has_source_preservation(config)


def _source_preservation_ports(
    backends: list[dict],
    quic_owner: str | None,
) -> tuple[set[int], set[int]]:
    return _planning.source_preservation_ports(
        backends,
        quic_owner,
        enabled=SOURCE_PRESERVATION_ENABLED,
        internal_ports=_INTERNAL_PORTS,
        decoy_ports=_DECOY_HTTP_PORTS,
        preserved_backends=_SOURCE_PRESERVED_BACKENDS,
    )


def _relay_routes(
    backends: list[dict],
    state: AppState,
) -> list[tuple[str, int, int]]:
    return _planning.relay_routes(backends, state, _SOURCE_RELAY_PORTS)


def _udp_relay_routes(
    backends: list[dict],
    state: AppState,
) -> list[tuple[str, int, int]]:
    return _planning.udp_relay_routes(
        backends,
        state,
        _UDP_SOURCE_RELAY_PORTS,
    )


# ═════════════════════════════════════════════════════════════════════════════
#  Binary installer delegation
# ═════════════════════════════════════════════════════════════════════════════


def is_installed() -> bool:
    return _installer.is_installed(CADDY_BIN)


def _official_go_digest(go_filename: str) -> str | None:
    return _installer.official_go_digest(
        go_filename,
        releases_url=GO_RELEASES_URL,
        urlopen=urllib.request.urlopen,
    )


def _ensure_modern_go() -> bool:
    return _installer.ensure_modern_go(
        _install_settings(),
        HOST,
        official_digest=_official_go_digest,
    )


def _run_caddy_build(args: list[str], env: dict[str, str]):
    return _installer.run_caddy_build(
        args,
        env,
        host=HOST,
        timeout=CADDY_BUILD_TIMEOUT,
    )


def install(
    state: AppState | None = None,
    *,
    force: bool = False,
) -> bool:
    return _installer.install(
        state,
        _install_settings(),
        HOST,
        force=force,
        installed=is_installed,
        ensure_go=_ensure_modern_go,
        build=_run_caddy_build,
    )


def _restore_previous_caddy_binary() -> bool:
    return _installer.restore_previous_binary(CADDY_BIN)


# ═════════════════════════════════════════════════════════════════════════════
#  Read-only route & TLS auditing
# ═════════════════════════════════════════════════════════════════════════════


def _collect_sni(node: object, actual: set[str]) -> None:
    if isinstance(node, dict):
        match = node.get("match")
        if isinstance(match, list):
            for matcher in match:
                if not isinstance(matcher, dict):
                    continue
                tls = matcher.get("tls")
                if isinstance(tls, dict) and isinstance(tls.get("sni"), list):
                    actual.update(str(value) for value in tls["sni"] if value)
        for value in node.values():
            _collect_sni(value, actual)
    elif isinstance(node, list):
        for value in node:
            _collect_sni(value, actual)


def _loaded_certificate_pairs(config: object) -> set[tuple[str, str]]:
    if not isinstance(config, dict):
        return set()
    files = config.get("apps", {}).get("tls", {}).get("certificates", {}).get("load_files", [])
    if not isinstance(files, list):
        return set()
    return {
        (str(item.get("certificate") or ""), str(item.get("key") or ""))
        for item in files
        if isinstance(item, dict) and item.get("certificate") and item.get("key")
    }


def audit_routes(state: AppState) -> CaddyRouteAudit:
    """Compare persisted routes with the rendered artifact without mutating host state."""
    backends = _collect_backends(state)
    expected = tuple(sorted({str(item["domain"]) for item in backends if item.get("domain")}))
    required = needs_mux(state)
    if not required:
        return CaddyRouteAudit(
            ok=True,
            required=False,
            config_present=CADDY_CFG.exists(),
            service_active=None,
            expected=expected,
            actual=(),
        )

    errors: list[str] = []
    actual: set[str] = set()
    loaded_certificates: set[tuple[str, str]] = set()
    config_present = CADDY_CFG.is_file()
    if config_present:
        try:
            config = json.loads(CADDY_CFG.read_text(encoding="utf-8"))
            tls_mux = config.get("apps", {}).get("layer4", {}).get("servers", {}).get("tls_mux", {})
            _collect_sni(tls_mux, actual)
            loaded_certificates = _loaded_certificate_pairs(config)
        except (OSError, ValueError, TypeError) as exc:
            errors.append(f"invalid Caddy config: {exc}")
    else:
        errors.append(f"Caddy config missing: {CADDY_CFG}")

    expected_set = set(expected)
    missing = tuple(sorted(expected_set - actual))
    stale = tuple(sorted(actual - expected_set))
    certificate_errors: list[str] = []
    for backend in backends:
        if (
            backend["name"] not in {"anytls", "trusttunnel", "hysteria2"}
            and backend.get("route_kind") not in TLS_TERMINATED_ROUTE_KINDS
        ):
            continue
        pair_complete = True
        for key in ("cert_file", "key_file"):
            certificate = str(backend.get(key) or "")
            if not certificate:
                pair_complete = False
                certificate_errors.append(f"{backend['domain']}: {key} is not configured")
            elif not Path(certificate).is_file():
                pair_complete = False
                certificate_errors.append(f"{backend['domain']}: {key} missing ({certificate})")
        pair = (
            str(backend.get("cert_file") or ""),
            str(backend.get("key_file") or ""),
        )
        if pair_complete and pair not in loaded_certificates:
            certificate_errors.append(f"{backend['domain']}: certificate pair is not loaded by Caddy")

    try:
        service_active: bool | None = is_active()
    except Exception as exc:
        service_active = None
        errors.append(f"cannot check {SERVICE_NAME}: {exc}")
    if service_active is False:
        errors.append(f"{SERVICE_NAME} is not active")

    return CaddyRouteAudit(
        ok=not (missing or stale or certificate_errors or errors),
        required=True,
        config_present=config_present,
        service_active=service_active,
        expected=expected,
        actual=tuple(sorted(actual)),
        missing=missing,
        stale=stale,
        certificate_errors=tuple(certificate_errors),
        errors=tuple(errors),
    )


# ═════════════════════════════════════════════════════════════════════════════
#  Systemd units & runtime probes
# ═════════════════════════════════════════════════════════════════════════════


def is_active() -> bool:
    """Return whether the Caddy L4 systemd service is active."""
    if not is_installed():
        return False
    result = HOST.run(
        ["systemctl", "is-active", SERVICE_NAME],
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() == "active"


def config_had_quic_proxy(config_path: Path) -> bool:
    """Inspect whether the current artifact owns public UDP/443."""
    try:
        current = json.loads(config_path.read_text(encoding="utf-8"))
        servers = current.get("apps", {}).get("layer4", {}).get("servers", {})
        return "quic_mux" in servers
    except (OSError, ValueError, TypeError):
        return False


def _caddy_config_had_quic_proxy() -> bool:
    return config_had_quic_proxy(CADDY_CFG)


def configured_loopback_ports(config_path: Path) -> set[int]:
    """Discover plugin-owned loopback ports from Hydra's current artifact."""
    try:
        document = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return set()
    ports: set[int] = set()
    pattern = re.compile(r"^(?:tcp/|udp/)?127\.0\.0\.1:(\d{1,5})$")

    def visit(value: object) -> None:
        if isinstance(value, dict):
            for nested in value.values():
                visit(nested)
        elif isinstance(value, list):
            for nested in value:
                visit(nested)
        elif isinstance(value, str):
            match = pattern.fullmatch(value)
            if match and 1 <= int(match.group(1)) <= 65535:
                ports.add(int(match.group(1)))

    visit(document)
    return ports


def probe_tls_route(
    domain: str,
    *,
    address: str = "127.0.0.1",
    port: int = 443,
    timeout: float = 3.0,
) -> tuple[bool, str]:
    """Verify the active local TLS route, hostname and HTTP/2 negotiation."""
    normalized = str(domain or "").strip().lower().rstrip(".")
    if not normalized:
        return False, "TLS route domain is missing"
    context = ssl.create_default_context()
    context.set_alpn_protocols(["h2"])
    try:
        with socket.create_connection(
            (address, port),
            timeout=timeout,
        ) as connection, context.wrap_socket(
            connection,
            server_hostname=normalized,
        ) as tls:
            negotiated = tls.selected_alpn_protocol()
    except (OSError, ValueError) as exc:
        return False, f"TLS route probe failed for {normalized}: {exc}"
    if negotiated != "h2":
        return (
            False,
            f"TLS route negotiated ALPN {negotiated or 'none'} instead of h2",
        )
    return True, ""


def _install_source_service(tcp_ports: set[int], udp_ports: set[int]) -> None:
    """Install the oneshot policy-routing unit used by transparent sockets."""
    root = _project_root()
    tcp = ",".join(str(port) for port in sorted(tcp_ports))
    udp = ",".join(str(port) for port in sorted(udp_ports))
    interpreter = python_executable(root)
    unit = f"""[Unit]
Description=Hydra Caddy source-address reply routing
After=network-online.target
Before={SERVICE_NAME}.service

[Service]
Type=oneshot
WorkingDirectory={root}
Environment=PYTHONPATH={root}
ExecStart={interpreter} -m hydra.core.source_transparency apply --tcp {tcp} --udp {udp}
ExecStop={interpreter} -m hydra.core.source_transparency clear
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"""
    SOURCE_SERVICE_FILE.parent.mkdir(parents=True, exist_ok=True)
    SOURCE_SERVICE_FILE.write_text(unit, encoding="utf-8")
    HOST.run(["systemctl", "daemon-reload"], capture_output=True)
    result = HOST.run(
        ["systemctl", "enable", SOURCE_SERVICE_NAME],
        capture_output=True,
    )
    if result.returncode != 0:
        raise RuntimeError("cannot enable persistent Caddy source routing")


def _remove_source_service() -> None:
    """Disable and remove the transparent-source routing unit."""
    HOST.run(
        ["systemctl", "disable", "--now", SOURCE_SERVICE_NAME],
        capture_output=True,
    )
    SOURCE_SERVICE_FILE.unlink(missing_ok=True)
    HOST.run(["systemctl", "daemon-reload"], capture_output=True)


def _install_relay_service(
    routes: list[tuple[str, int, int]],
    udp_routes: list[tuple[str, int, int]] | None = None,
) -> None:
    """Install the exact-source attribution relay with current route arguments."""
    root = _project_root()
    tcp_arguments = " ".join(
        f"--route {protocol}:{listen}:{backend}"
        for protocol, listen, backend in routes
    )
    udp_arguments = " ".join(
        f"--udp-route {protocol}:{listen}:{backend}"
        for protocol, listen, backend in (udp_routes or [])
    )
    arguments = " ".join(
        value for value in (tcp_arguments, udp_arguments) if value
    )
    interpreter = python_executable(root)
    unit = f"""[Unit]
Description=Hydra exact source attribution relay
After=network-online.target sing-box.service
Wants=network-online.target
Before={SERVICE_NAME}.service

[Service]
Type=simple
WorkingDirectory={root}
Environment=PYTHONPATH={root}
ExecStart={interpreter} -m hydra.core.source_relay {arguments}
Restart=on-failure
RestartSec=1
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
RuntimeDirectory=hydra-source-relay
RuntimeDirectoryMode=0750
ReadWritePaths=/run/hydra-source-relay

[Install]
WantedBy=multi-user.target
"""
    RELAY_SERVICE_FILE.parent.mkdir(parents=True, exist_ok=True)
    RELAY_SERVICE_FILE.write_text(unit, encoding="utf-8")
    HOST.run(["systemctl", "daemon-reload"], capture_output=True)
    result = HOST.run(
        ["systemctl", "enable", RELAY_SERVICE_NAME],
        capture_output=True,
    )
    if result.returncode == 0:
        result = HOST.run(
            ["systemctl", "restart", RELAY_SERVICE_NAME],
            capture_output=True,
        )
    if result.returncode != 0:
        raise RuntimeError("cannot start exact source attribution relay")


def _remove_relay_service() -> None:
    """Disable and remove the exact-source attribution relay."""
    HOST.run(
        ["systemctl", "disable", "--now", RELAY_SERVICE_NAME],
        capture_output=True,
    )
    RELAY_SERVICE_FILE.unlink(missing_ok=True)
    HOST.run(["systemctl", "daemon-reload"], capture_output=True)


def _restore_unit_file(path: Path, content: bytes | None) -> None:
    """Atomically restore a captured systemd unit, or remove a new one."""
    if content is None:
        path.unlink(missing_ok=True)
        return
    rollback = path.with_suffix(path.suffix + ".rollback")
    rollback.write_bytes(content)
    rollback.replace(path)


def _install_service(
    *,
    source_required: bool = False,
    relay_required: bool = False,
) -> bool:
    """Render and install the Caddy L4 systemd unit."""
    source_after = f" {SOURCE_SERVICE_NAME}.service" if source_required else ""
    source_requires = f"Requires={SOURCE_SERVICE_NAME}.service\n" if source_required else ""
    relay_after = f" {RELAY_SERVICE_NAME}.service" if relay_required else ""
    relay_requires = f"Requires={RELAY_SERVICE_NAME}.service\n" if relay_required else ""
    unit = f"""[Unit]
Description=Caddy L4 (TLS multiplexer + decoy)
After=network-online.target sing-box.service{source_after}{relay_after}
Wants=network-online.target
{source_requires}{relay_requires}

[Service]
Type=notify
ExecStart={CADDY_BIN} run --config {CADDY_CFG}
ExecReload={CADDY_BIN} reload --config {CADDY_CFG} --address {CADDY_ADMIN_ADDRESS} --force
Restart=on-failure
RestartSec=1
TimeoutStopSec=5
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""
    try:
        SERVICE_FILE.parent.mkdir(parents=True, exist_ok=True)
        SERVICE_FILE.write_text(unit, encoding="utf-8")
        result = HOST.run(
            ["systemctl", "daemon-reload"],
            capture_output=True,
        )
        return result.returncode == 0
    except OSError:
        return False


# ═════════════════════════════════════════════════════════════════════════════
#  Transactional reconciliation, rollback & teardown
# ═════════════════════════════════════════════════════════════════════════════


def _restore_config(path: Path, previous: bytes | None) -> None:
    if previous is None:
        path.unlink(missing_ok=True)
        return
    rollback = path.with_suffix(".json.rollback")
    rollback.write_bytes(previous)
    rollback.replace(path)


def _apply_loopback_firewall(backends: list[dict], quic_owner: str | None) -> None:
    try:
        ports = [
            (
                str(backend["port"]),
                backend["name"] == quic_owner,
            )
            for backend in backends
        ]
        decoy_ports = {int(port) for port in _DECOY_HTTP_PORTS.values()}
        decoy_ports.update(
            int(backend["decoy_port"]) for backend in backends if backend.get("decoy_port")
        )
        ports.extend((str(port), False) for port in sorted(decoy_ports))
        dynamic_ports = {
            int(value)
            for backend in backends
            if backend.get("route_kind") in TLS_TERMINATED_ROUTE_KINDS
            for value in (backend["port"], backend.get("decoy_port"))
            if value
        }
        for port, include_udp in ports:
            protocols = ("tcp", "udp") if include_udp else ("tcp",)
            for protocol in protocols:
                rule = [
                    "INPUT",
                    "-p",
                    protocol,
                    "--dport",
                    port,
                    "!",
                    "-i",
                    "lo",
                    "-j",
                    "DROP",
                ]
                if int(port) in dynamic_ports:
                    rule[-2:-2] = [
                        "-m",
                        "comment",
                        "--comment",
                        "hydra-caddy-dynamic-loopback",
                    ]
                HOST.run(["iptables", "-D", *rule], capture_output=True)
                HOST.run(["iptables", "-I", "INPUT", "1", *rule[1:]], capture_output=True)
    except Exception:
        pass


def _restore_routing_units(backup: RuntimeBackup) -> None:
    from hydra.core import source_transparency

    _restore_unit_file(SERVICE_FILE, backup.caddy_unit)
    _restore_unit_file(SOURCE_SERVICE_FILE, backup.source_unit)
    _restore_unit_file(RELAY_SERVICE_FILE, backup.relay_unit)
    HOST.run(["systemctl", "daemon-reload"], capture_output=True)
    if backup.source_transparency:
        HOST.run(
            ["systemctl", "restart", SOURCE_SERVICE_NAME],
            capture_output=True,
        )
    else:
        _remove_source_service()
        source_transparency.clear()
    if backup.relay_unit is None:
        _remove_relay_service()
    else:
        HOST.run(
            ["systemctl", "restart", RELAY_SERVICE_NAME],
            capture_output=True,
        )


def _ensure_decoy_sites(backends: list[dict]) -> None:
    from hydra.core.decoy import ensure_decoy_site, ensure_site

    for backend in backends:
        if backend["name"] in ("sub_server", "shadowtls"):
            continue
        if backend.get("route_kind") in ("tls_passthrough", "http_reverse_proxy"):
            # The multiplexer either keeps TLS in the plugin or forwards the
            # decrypted stream to the plugin's own relay; neither gets a decoy.
            continue
        domain = str(backend.get("domain", ""))
        if backend.get("route_kind") == "http_path_proxy":
            ensure_site(
                Path(str(backend["decoy_root"])),
                str(backend["decoy_theme"]),
                domain=domain,
            )
            continue
        try:
            ensure_decoy_site(
                backend["name"],
                str(backend.get("decoy_theme", "")),
                domain=domain,
            )
        except Exception as exc:
            print(f"  Error generating decoy for {backend['name']}: {exc}")


def _write_pending_config(state: AppState, backends: list[dict]) -> Path:
    config = _generate_config(backends, state)
    CADDY_CFG_DIR.mkdir(parents=True, exist_ok=True)
    CADDY_LOG_DIR.mkdir(parents=True, exist_ok=True)
    pending = CADDY_CFG.with_suffix(".json.pending")
    pending.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return pending


def _validate_pending(state: AppState, pending: Path) -> ValidationOutcome:
    command = [
        str(CADDY_BIN),
        "validate",
        "--config",
        str(pending),
    ]
    result = HOST.run(command, capture_output=True, text=True)
    upgraded = False
    output = f"{result.stderr}\n{result.stdout}"
    if result.returncode != 0 and "local_address" in output:
        print("  Updating Caddy L4 for source-address preservation...")
        upgraded = install(state=state, force=True)
        if upgraded:
            result = HOST.run(command, capture_output=True, text=True)
    detail = str(result.stderr or result.stdout or "")
    return ValidationOutcome(result.returncode == 0, upgraded, detail)


def _read_optional(path: Path) -> bytes | None:
    return path.read_bytes() if path.exists() else None


def _capture_backup() -> RuntimeBackup:
    config = _read_optional(CADDY_CFG)
    source_transparency = False
    if config is not None:
        try:
            source_transparency = _has_source_preservation(json.loads(config))
        except (TypeError, ValueError):
            pass
    return RuntimeBackup(
        config=config,
        caddy_unit=_read_optional(SERVICE_FILE),
        source_unit=_read_optional(SOURCE_SERVICE_FILE),
        relay_unit=_read_optional(RELAY_SERVICE_FILE),
        source_transparency=source_transparency,
    )


def _apply_routing(
    state: AppState,
    backends: list[dict],
    quic_owner: str | None,
) -> None:
    from hydra.core import source_transparency

    tcp_ports, udp_ports = _source_preservation_ports(backends, quic_owner)
    relay_routes = _relay_routes(backends, state)
    udp_relay_routes = _udp_relay_routes(backends, state)
    if tcp_ports or udp_ports:
        source_transparency.apply(tcp_ports, udp_ports)
        _install_source_service(tcp_ports, udp_ports)
    else:
        _remove_source_service()
        source_transparency.clear()
    if relay_routes or udp_relay_routes:
        _install_relay_service(relay_routes, udp_relay_routes)
    else:
        _remove_relay_service()
    if not _install_service(
        source_required=bool(tcp_ports or udp_ports),
        relay_required=bool(relay_routes or udp_relay_routes),
    ):
        raise RuntimeError("cannot install Caddy L4 systemd unit")


def _switch_public_udp(quic_owner: str | None, had_quic_proxy: bool) -> None:
    if quic_owner:
        from hydra.utils.firewall import open_udp

        open_udp(443, "udp-quic-mux")
    elif had_quic_proxy:
        from hydra.utils.firewall import close_udp

        close_udp(443, "udp-quic-mux")


def _activate_service() -> bool:
    HOST.run(
        ["systemctl", "enable", SERVICE_NAME],
        capture_output=True,
    )
    result = HOST.run(
        ["systemctl", "reload-or-restart", SERVICE_NAME],
        capture_output=True,
    )
    if result.returncode != 0:
        result = HOST.run(
            ["systemctl", "restart", SERVICE_NAME],
            capture_output=True,
        )
    return result.returncode == 0 and is_active()


def _rollback_runtime(backup: RuntimeBackup, *, upgraded_binary: bool) -> None:
    try:
        _restore_config(CADDY_CFG, backup.config)
        _restore_routing_units(backup)
        if upgraded_binary:
            _restore_previous_caddy_binary()
    finally:
        if backup.config is not None:
            HOST.run(
                ["systemctl", "restart", SERVICE_NAME],
                capture_output=True,
            )


def snapshot_runtime() -> RuntimeBackup:
    """Capture the Caddy runtime before an outer apply transaction mutates it."""
    return _capture_backup()


def restore_runtime(backup: RuntimeBackup) -> None:
    """Restore a runtime captured by :func:`snapshot_runtime`.

    Called before plugin rollback so a restarted plugin can reclaim TCP/443 or
    land on the restored multiplexer instead of racing the failed generation.
    """
    if backup.config is None:
        HOST.run(
            ["systemctl", "stop", SERVICE_NAME],
            capture_output=True,
        )
        _restore_routing_units(backup)
        return
    _rollback_runtime(backup, upgraded_binary=False)


def rebuild(state: AppState) -> bool:
    """Render, validate, and transactionally apply the desired SNI runtime."""
    quic_owner = get_quic_owner(state)
    had_quic_proxy = _caddy_config_had_quic_proxy()
    backends = _collect_backends(state)
    if not needs_mux(state):
        if had_quic_proxy and not quic_owner:
            _switch_public_udp(quic_owner, had_quic_proxy)
        stop()
        return True
    if not is_installed() and not install(state=state):
        return False

    _ensure_decoy_sites(backends)
    pending = _write_pending_config(state, backends)
    validation = _validate_pending(state, pending)
    if not validation.valid:
        if validation.upgraded_binary:
            _restore_previous_caddy_binary()
        pending.unlink(missing_ok=True)
        print(f"  Caddy L4 config validation error: {validation.detail}")
        return False

    backup = _capture_backup()
    try:
        _apply_routing(state, backends, quic_owner)
    except Exception as exc:
        if validation.upgraded_binary:
            _restore_previous_caddy_binary()
        _restore_routing_units(backup)
        pending.unlink(missing_ok=True)
        print(f"  Caddy source-preservation routing error: {exc}")
        return False

    pending.replace(CADDY_CFG)
    _apply_loopback_firewall(backends, quic_owner)
    _switch_public_udp(quic_owner, had_quic_proxy)
    if _activate_service():
        return True
    _rollback_runtime(backup, upgraded_binary=validation.upgraded_binary)
    return False


def stop() -> None:
    """Stop the router and clean up loopback isolation and routing units."""
    try:
        configured_ports = configured_loopback_ports(CADDY_CFG)
        if is_installed():
            HOST.run(
                ["systemctl", "stop", SERVICE_NAME],
                capture_output=True,
            )
            HOST.run(
                ["systemctl", "disable", SERVICE_NAME],
                capture_output=True,
            )
        for port in _INTERNAL_PORTS.values():
            for protocol in ("tcp", "udp"):
                HOST.run(
                    [
                        "iptables",
                        "-D",
                        "INPUT",
                        "-p",
                        protocol,
                        "--dport",
                        str(port),
                        "!",
                        "-i",
                        "lo",
                        "-j",
                        "DROP",
                    ],
                    capture_output=True,
                )
        for port in _DECOY_HTTP_PORTS.values():
            HOST.run(
                [
                    "iptables",
                    "-D",
                    "INPUT",
                    "-p",
                    "tcp",
                    "--dport",
                    str(port),
                    "!",
                    "-i",
                    "lo",
                    "-j",
                    "DROP",
                ],
                capture_output=True,
            )
        static_ports = {
            *_INTERNAL_PORTS.values(),
            *_DECOY_HTTP_PORTS.values(),
        }
        for port in sorted(configured_ports - static_ports):
            for protocol in ("tcp", "udp"):
                HOST.run(
                    [
                        "iptables",
                        "-D",
                        "INPUT",
                        "-p",
                        protocol,
                        "--dport",
                        str(port),
                        "!",
                        "-i",
                        "lo",
                        "-m",
                        "comment",
                        "--comment",
                        "hydra-caddy-dynamic-loopback",
                        "-j",
                        "DROP",
                    ],
                    capture_output=True,
                )
    except Exception:
        pass
    try:
        _remove_source_service()
        _remove_relay_service()
        from hydra.core import source_transparency

        source_transparency.clear()
    except Exception:
        pass


def uninstall_haproxy() -> None:
    """Stop HAProxy and remove legacy Hydra loopback-isolation rules."""
    try:
        HOST.run(["systemctl", "stop", "haproxy"], capture_output=True)
        HOST.run(["systemctl", "disable", "haproxy"], capture_output=True)
        for port in (10443, 10444, 10445, 9443):
            HOST.run(
                [
                    "iptables",
                    "-D",
                    "INPUT",
                    "-p",
                    "tcp",
                    "--dport",
                    str(port),
                    "!",
                    "-i",
                    "lo",
                    "-j",
                    "DROP",
                ],
                capture_output=True,
            )
    except Exception:
        pass


__all__ = [
    "CADDY_ADMIN_ADDRESS",
    "CADDY_BIN",
    "CADDY_BUILD_TIMEOUT",
    "CADDY_CFG",
    "CaddyRouteAudit",
    "DECOY_LOG",
    "GO_RELEASES_URL",
    "RuntimeBackup",
    "TRUSTTUNNEL_LOG",
    "audit_routes",
    "config_had_quic_proxy",
    "configured_loopback_ports",
    "get_decoy_http_port",
    "get_effective_port",
    "get_internal_port",
    "get_quic_owner",
    "get_quic_owners",
    "install",
    "is_active",
    "is_installed",
    "needs_mux",
    "probe_tls_route",
    "rebuild",
    "restore_runtime",
    "snapshot_runtime",
    "stop",
    "uninstall_haproxy",
]
