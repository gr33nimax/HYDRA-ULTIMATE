"""mtproto.zig constants, credentials, TOML configuration, client links, and cover site planning."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import cast

from hydra.contracts import ConfigFragment, JsonValue
from hydra.contracts.hostnames import normalize_hostname
from hydra.core.sni_router import needs_mux
from hydra.core.state_models import AppState, PluginState, User
from hydra.plugins.context import PluginStateAccess
from hydra.utils.crypto import derive_key


NAME = "mtproto_zig"
SERVICE_NAME = "mtproto-zig"
SERVICE_USER = "mtproto-zig"
BIN_PATH = Path("/usr/local/bin/mtproto-zig")
CONFIG_DIR = Path("/etc/hydra-mtproto-zig")
CONFIG_FILE = CONFIG_DIR / "config.toml"
WORK_DIR = Path("/var/lib/hydra/mtproto-zig")
TOTALS_FILE = WORK_DIR / "traffic-totals.json"
SERVICE_FILE = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")
GITHUB_REPO = "sleep3r/mtproto.zig"
INTERNAL_PORT = 20449
PUBLIC_PORT = 443
METRICS_PORT = 9400
ROUTE_KEY = "_tls_passthrough_route"
WEB_ROUTE_KEY = "_tls_terminated_route"
WEB_RELAY_PORT = 8081
WEB_SERVICE_NAME = "mtproto-zig-web"
WEB_SERVICE_FILE = Path(f"/etc/systemd/system/{WEB_SERVICE_NAME}.service")
WEB_MODES = ("off", "hybrid", "web-only")
WEB_WS_PATH = "/api/v1/socket"

# Telegram Desktop's WEB-proxy bridge context, exactly as upstream derives it.
BRIDGE_CONTEXT_PREFIX = b"tdesktop-web-proxy-bridge-v1\n"


def derive_username(uuid: str) -> str:
    return "u" + derive_key("mtproto-zig-user", uuid)[:8]


def derive_secret(uuid: str) -> str:
    return hashlib.sha256(f"mtproto-zig-secret|{uuid}".encode()).hexdigest()[:32]


def make_tls_secret(secret: str, domain: str) -> str:
    return f"ee{secret}{domain.encode().hex()}"


def bridge_capability(secret_hex: str, host: str) -> str:
    """Derive one user's bridge capability for a canonical WEB host."""
    key = bytes.fromhex("dd" + str(secret_hex).strip())
    digest = hmac.new(key, BRIDGE_CONTEXT_PREFIX + host.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def route_metadata() -> dict[str, JsonValue]:
    return {
        "kind": "tls_passthrough",
        "internal_port": INTERNAL_PORT,
        "sni_config": "domain",
    }


def web_route_metadata() -> dict[str, JsonValue]:
    """Declarative TLS-terminating route for the dedicated WEB bridge domain."""
    return {
        "kind": "http_reverse_proxy",
        "internal_port": WEB_RELAY_PORT,
        "sni_config": "web_domain",
        "cert_config": "web_cert_file",
        "key_config": "web_key_file",
    }


def normalize_web_mode(value: object) -> str:
    """Return a supported WEB mode or reject unknown desired state."""
    mode = str(value or "off").strip().lower()
    if mode not in WEB_MODES:
        raise ValueError("Режим WEB MTProto Zig: допустимы off, hybrid или web-only")
    return mode


def web_mode(config: Mapping[str, JsonValue]) -> str:
    return normalize_web_mode(config.get("web_mode", "off"))


def web_domain(config: Mapping[str, JsonValue]) -> str:
    return str(config.get("web_domain", "")).strip().lower().rstrip(".")


def bridge_capability_for(state: PluginStateAccess) -> str:
    """Build the WEB bridge probe capability from the first active user."""
    protocol = state.protocols.get("mtproto_zig")
    config = protocol.config if protocol else {}
    host = web_domain(config)
    for user in state.users:
        if not user.blocked:
            return bridge_capability(derive_secret(user.uuid), host)
    return ""


def _last_label_is_numeric(host: str) -> bool:
    label = host.rsplit(".", 1)[-1]
    if not label:
        return False
    if label[:2].lower() == "0x":
        rest = label[2:]
        return bool(rest) and all(character in "0123456789abcdefABCDEF" for character in rest)
    return label.isascii() and label.isdigit()


def normalize_web_domain(value: object) -> str:
    """Require a real DNS name for the relay."""
    host = normalize_hostname(value, field="Домен WEB-релея")
    if _last_label_is_numeric(host):
        raise ValueError("Домен WEB-релея должен быть доменным именем, а не IP-адресом")
    return host


def normalize_cover_domain(value: object) -> str:
    """Require a real DNS name for the borrowed FakeTLS cover host."""
    host = normalize_hostname(value, field="Домен FakeTLS")
    if _last_label_is_numeric(host):
        raise ValueError("Домен FakeTLS должен быть доменным именем, а не IP-адресом")
    return host


def web_active(config: Mapping[str, JsonValue]) -> bool:
    return web_mode(config) != "off"


def _confirmed(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _ensure_passthrough_route(config: dict, changed: bool) -> bool:
    if isinstance(config.get(ROUTE_KEY), dict):
        return changed
    config[ROUTE_KEY] = route_metadata()
    return True


def set_cover_domain(
    state: PluginStateAccess,
    domain: str,
    confirm_change: object = False,
) -> bool:
    """Persist the FakeTLS cover domain without touching the WEB relay domain."""
    protocol = state.protocols.setdefault("mtproto_zig", PluginState())
    host = normalize_cover_domain(domain)
    current = str(protocol.config.get("domain", "")).strip().lower().rstrip(".")
    relay = web_domain(protocol.config)
    if relay and host == relay:
        raise ValueError(
            f"Домен FakeTLS совпадает с доменом WEB-релея {host}: один домен не может принадлежать двум маршрутам",
        )
    if host == current:
        return False
    if current and not _confirmed(confirm_change):
        raise ValueError(
            "Смена домена FakeTLS делает нерабочими все выданные FakeTLS-ссылки "
            "(домен вшит в секрет): передайте confirm_change=true",
        )
    protocol.config["domain"] = host
    return True


def set_web_settings(
    state: PluginStateAccess,
    mode: str,
    domain: str = "",
    confirm_host_change: object = False,
) -> bool:
    """Persist the WEB access mode and the route set it requires."""
    normalized = normalize_web_mode(mode)
    protocol = state.protocols.setdefault("mtproto_zig", PluginState())
    current_mode = web_mode(protocol.config)
    current_domain = web_domain(protocol.config)
    if normalized == "off":
        changed = protocol.config.pop(WEB_ROUTE_KEY, None) is not None
        changed = protocol.config.pop("web_domain", None) is not None or changed
        changed = current_mode != "off" or changed
        protocol.config["web_mode"] = "off"
        return _ensure_passthrough_route(protocol.config, changed)
    host = normalize_web_domain(domain)
    if current_domain and current_domain != host and not _confirmed(confirm_host_change):
        raise ValueError(
            "Смена домена WEB-релея делает нерабочими все выданные WEB-ссылки: передайте confirm_host_change=true",
        )
    changed = (
        current_mode != normalized or current_domain != host or not isinstance(protocol.config.get(WEB_ROUTE_KEY), dict)
    )
    protocol.config["web_mode"] = normalized
    protocol.config["web_domain"] = host
    protocol.config[WEB_ROUTE_KEY] = web_route_metadata()
    if normalized == "web-only":
        removed = isinstance(protocol.config.get(ROUTE_KEY), Mapping)
        protocol.config[ROUTE_KEY] = None
        return removed or changed
    return _ensure_passthrough_route(protocol.config, changed)


def effective_listener(state: PluginStateAccess) -> tuple[str, int]:
    return ("127.0.0.1", INTERNAL_PORT) if needs_mux(cast(AppState, state)) else ("::", PUBLIC_PORT)


def _toml_key(name: str) -> str:
    escaped = name.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _web_section(domain: str, backend: str, *, only: bool, public_dir: str = "") -> list[str]:
    section = [
        "[web]",
        "enabled = true",
        f"only = {'true' if only else 'false'}",
        'listen = "127.0.0.1"',
        f"port = {WEB_RELAY_PORT}",
        f'backend = "{backend}"',
        f'domain = "{domain}"',
    ]
    if public_dir:
        section.append(f'public_dir = "{public_dir}"')
    section += [
        f'ws_path = "{WEB_WS_PATH}"',
        "trust_forwarded_for = false",
    ]
    return section


def build_toml(
    *,
    address: str,
    port: int,
    domain: str,
    users: dict[str, str],
    web_domain: str = "",
    web_only: bool = False,
    public_dir: str = "",
) -> str:
    lines = [
        "[server]",
        f"port = {port}",
        f'bind_address = "{address}"',
        f"public_port = {PUBLIC_PORT}",
        "",
        "[censorship]",
        f'tls_domain = "{domain}"',
        "mask = true",
        "fake_tls_only = true",
        "",
        "[access.users]",
        *(f'{_toml_key(name)} = "{secret}"' for name, secret in sorted(users.items())),
        "",
        "[metrics]",
        "enabled = true",
        'host = "127.0.0.1"',
        f"port = {METRICS_PORT}",
    ]
    if web_domain:
        backend_host = "127.0.0.1" if address in {"::", "0.0.0.0"} else address
        lines += [
            "",
            *_web_section(
                web_domain,
                f"{backend_host}:{port}",
                only=web_only,
                public_dir=public_dir,
            ),
        ]
    lines += ["", "[upstream]", 'type = "auto"']
    return "\n".join(lines) + "\n"


def plan_configuration(
    state: PluginStateAccess,
    *,
    web_only: bool = False,
    public_dir: str = "",
) -> tuple[str, ConfigFragment]:
    protocol = state.protocols.get("mtproto_zig")
    config = protocol.config if protocol else {}
    domain = str(config.get("domain", "")).strip().lower().rstrip(".")
    if not domain:
        raise ValueError("MTProto Zig requires a protocol-owned domain")
    mode = web_mode(config)
    relay_domain = web_domain(config)
    if mode != "off":
        if not relay_domain:
            raise ValueError("Для WEB-режима MTProto Zig нужен отдельный домен релея")
        if not isinstance(config.get(WEB_ROUTE_KEY), Mapping):
            raise ValueError("Маршрут WEB MTProto Zig отсутствует в состоянии")
    if mode == "web-only" and isinstance(config.get(ROUTE_KEY), Mapping):
        raise ValueError("Режим «только WEB» требует снятого маршрута FakeTLS")
    address, port = effective_listener(state)
    users = {derive_username(user.uuid): derive_secret(user.uuid) for user in state.users if not user.blocked}
    return (
        build_toml(
            address=address,
            port=port,
            domain=domain,
            users=users,
            web_domain=relay_domain if mode != "off" else "",
            web_only=web_only and mode == "web-only",
            public_dir=public_dir,
        ),
        ConfigFragment(),
    )


def apply_node_config(state: PluginStateAccess, config: dict) -> bool:
    """Make the FakeTLS cover and WEB relay material match a node's public settings."""
    if state.protocols.get("mtproto_zig") is None:
        raise ValueError("MTProto Zig is not installed")
    cover = str(config.get("domain", "") or "").strip()
    if cover:
        try:
            set_cover_domain(state, cover, confirm_change=True)
        except ValueError as exc:
            raise ValueError(f"MTProto Zig cover domain: {exc}") from None
    mode = str(config.get("web_mode", "") or "off")
    relay = str(config.get("web_domain", "") or "").strip()
    try:
        set_web_settings(state, mode, relay, confirm_host_change=True)
    except ValueError as exc:
        raise ValueError(f"MTProto Zig WEB relay: {exc}") from None
    return True


def _protocol_config(state: PluginStateAccess) -> dict:
    protocol = state.protocols.get(NAME)
    return dict(protocol.config) if protocol else {}


def fake_tls_link(user: User, state: PluginStateAccess, *, resolve_public_ip: Callable[[], str]) -> str:
    config = _protocol_config(state)
    domain = str(config.get("domain", "")).strip()
    if not domain:
        return ""
    server = state.network.server_ip or resolve_public_ip()
    return f"tg://proxy?server={server}&port=443&secret={make_tls_secret(derive_secret(user.uuid), domain)}"


def web_link(user: User, state: PluginStateAccess) -> str:
    """Telegram Desktop 7.1+ WEB link: the relay host is the SNI, port is implicit."""
    config = _protocol_config(state)
    domain = web_domain(config)
    if not domain:
        return ""
    return f"tg://webproxy?server={domain}&secret=dd{derive_secret(user.uuid)}"


def client_links(user: User, state: PluginStateAccess, *, resolve_public_ip: Callable[[], str]) -> list[str]:
    """Return the links that actually connect in the configured access mode."""
    mode = web_mode(_protocol_config(state))
    links: list[str] = []
    if mode != "web-only":
        direct = fake_tls_link(user, state, resolve_public_ip=resolve_public_ip)
        if direct:
            links.append(direct)
    if mode != "off":
        web = web_link(user, state)
        if web:
            links.append(web)
    return links


def client_link(user: User, state: PluginStateAccess, *, resolve_public_ip: Callable[[], str]) -> str:
    links = client_links(user, state, resolve_public_ip=resolve_public_ip)
    return links[0] if links else ""


def generate_client_config(link: str) -> str:
    return json.dumps({"link": link, "protocol": "mtproto_zig"}) if link else ""


def plan_cover_site(state: PluginStateAccess, theme: str) -> tuple[str, str, str]:
    """Return ``(config, public_dir, failure)`` for an active WEB mode."""
    from hydra.core.decoy import ensure_decoy_site

    domain = web_domain(_protocol_config(state))
    without_site, _fragment = plan_configuration(state)
    try:
        directory = str(ensure_decoy_site(NAME, theme, domain=domain))
    except (OSError, ValueError) as exc:
        reason = f"сайт-заглушка WEB не сгенерирован: {exc}"
        return without_site, "", reason
    rendered, _fragment = plan_configuration(state, public_dir=directory)
    return rendered, directory, ""
