"""VLESS over XHTTP for the shtorm-7 sing-box-extended core."""

from __future__ import annotations

import ipaddress
import json
import urllib.parse
from collections.abc import Mapping

from hydra.core.state_models import User
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    HealthResult,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.plugins.decoy_support import DecoyThemeSupport
from hydra.plugins.vless_xhttp.presets import (
    apply_preset,
    current_preset,
    get_preset,
)
from hydra.plugins.vless_xhttp.security import (
    DECOY_ROUTE_KEY,
    DEFAULT_HANDSHAKE,
    DEFAULT_REALITY_FINGERPRINT,
    HANDSHAKE_CONFIG_KEY,
    MODE_REALITY,
    MODE_TLS,
    PASSTHROUGH_ROUTE_KEY,
    apply_reality_mode,
    apply_tls_mode,
    client_tls as reality_client_tls,
    handshake_target,
    is_reality,
    link_parameters as reality_link_parameters,
    normalize_domain,
    security_mode,
    server_tls,
    validate_handshake,
    validate_security,
    validate_short_id,
)
from hydra.plugins.vless_xhttp.tuning import (
    DEFAULT_MODE,
    DEFAULT_PATH,
    FIELDS,
    TUNING_DEFAULTS,
    XHTTP_MODES,
    apply_settings,
    client_tls as xhttp_client_tls,
    effective as effective_tuning,
    link_extra,
    link_params,
    summary as tuning_summary,
    transport as build_transport,
    validate_mode as _validate_mode,
    validate_path as _validate_path,
)
from hydra.utils.tls import resolve_tls_material


PUBLIC_PORT = 443
INTERNAL_PORT = 20448
INBOUND_TAG = "vless-xhttp-in"
DECOY_HTTP_PORT = 10804
DECOY_DIR = "/var/www/decoy-vless"
ROUTE_CONFIG_KEY = DECOY_ROUTE_KEY

_normalize_domain = normalize_domain

_CLIENT_PARAM_ORDER = (
    "encryption",
    "security",
    "sni",
    "alpn",
    "pbk",
    "sid",
    "fp",
    "type",
    "host",
    "path",
    "mode",
    "extra",
)


def _applied_port(config: dict, state: PluginStateAccess | None) -> int:
    """Порт, который реально слушает inbound в выбранном режиме."""
    if not is_reality(config):
        return INTERNAL_PORT
    from hydra.core.sni_router import needs_mux

    return INTERNAL_PORT if state is not None and needs_mux(state) else PUBLIC_PORT


def _certificate_inbound(config: dict, users: list[dict]) -> dict[str, object] | None:
    """Вход на нашем сертификате: TLS завершает frontend, слушаем loopback."""
    raw_domain = str(config.get("domain", "")).strip()
    if not raw_domain:
        return None
    domain = normalize_domain(raw_domain)
    cert, key = resolve_tls_material(domain, config)
    if not cert or not key:
        return None
    return {
        "type": "vless",
        "tag": INBOUND_TAG,
        "listen": "127.0.0.1",
        "listen_port": INTERNAL_PORT,
        "users": users,
        "tls": {
            "enabled": True,
            "server_name": domain,
            "alpn": ["h2"],
            "certificate_path": cert,
            "key_path": key,
        },
        "transport": build_transport(config, client=False),
    }


def _reality_inbound(
    state: PluginStateAccess,
    config: dict,
    users: list[dict],
) -> dict[str, object] | None:
    """Reality: чужое рукопожатие и наш ключ. Без мультиплексора слушаем сами 443."""
    from hydra.core.sni_router import needs_mux

    try:
        tls = server_tls(config)
    except ValueError:
        return None
    behind_mux = needs_mux(state)
    return {
        "type": "vless",
        "tag": INBOUND_TAG,
        "listen": "127.0.0.1" if behind_mux else "::",
        "listen_port": _applied_port(config, state),
        "users": users,
        "tls": tls,
        "transport": build_transport(config, client=False),
    }


def _health_reality(
    state: PluginStateAccess,
    config: dict,
    checks: dict[str, bool],
) -> HealthResult:
    try:
        handshake = handshake_target(config)
    except ValueError as exc:
        return HealthResult(False, str(exc), "error", checks)

    from hydra.core import sni_router

    behind_mux = sni_router.needs_mux(state)
    checks["reality_keys"] = bool(
        str(config.get("reality_private_key", "")).strip()
        and str(config.get("reality_public_key", "")).strip(),
    )
    detail = ""
    if behind_mux:
        checks["caddy_l4"] = sni_router.is_active()
        route_active = False
        if all(checks.values()):
            audit = sni_router.audit_routes(state)
            route_active = audit.ok and handshake in audit.actual
        checks["caddy_route"] = route_active
    healthy = all(checks.values())
    if not checks["sing_box"]:
        detail = "sing-box service is not active"
    elif not checks["vless_xhttp_inbound"]:
        detail = "VLESS inbound is missing from Sing-Box config"
    elif not checks["reality_keys"]:
        detail = "Reality keypair is missing from the desired state"
    elif behind_mux and not checks.get("caddy_l4"):
        detail = "Caddy L4 service is not active"
    elif behind_mux and not checks.get("caddy_route"):
        detail = f"Caddy does not route SNI {handshake} to VLESS Reality"
    return HealthResult(
        healthy,
        detail,
        "ok" if healthy else "error",
        checks,
    )


def _health_certificate(
    state: PluginStateAccess,
    config: dict,
    checks: dict[str, bool],
) -> HealthResult:
    from hydra.core import sni_router

    domain = str(config.get("domain", "")).strip().lower().rstrip(".")
    route = config.get(DECOY_ROUTE_KEY)
    checks["caddy_l4"] = sni_router.is_active()
    route_declared = isinstance(route, dict) and route.get("kind") == "http_path_proxy"
    route_active = False
    tls_healthy = False
    tls_detail = ""
    if all(checks.values()) and route_declared:
        audit = sni_router.audit_routes(state)
        route_active = audit.ok and bool(domain) and domain in audit.actual
        if route_active:
            tls_healthy, tls_detail = sni_router.probe_tls_route(domain)
    checks["caddy_route"] = route_active
    checks["tls_handshake"] = tls_healthy
    healthy = all(checks.values()) and route_declared
    detail = ""
    if not checks["sing_box"]:
        detail = "sing-box service is not active"
    elif not checks["vless_xhttp_inbound"]:
        detail = "VLESS XHTTP inbound is missing from Sing-Box config"
    elif not checks["caddy_l4"]:
        detail = "Caddy L4 service is not active"
    elif not route_declared:
        detail = "VLESS XHTTP Caddy route metadata is missing"
    elif not route_active:
        detail = (
            "VLESS XHTTP Caddy route is not active for "
            f"{domain or 'configured domain'}"
        )
    elif not tls_healthy:
        detail = f"VLESS XHTTP TLS route failed: {tls_detail}"
    return HealthResult(
        healthy,
        detail,
        "ok" if healthy else "error",
        checks,
    )


def _health_check(state: PluginStateAccess) -> HealthResult:
    from hydra.core import singbox

    protocol = state.protocols.get("vless")
    config = protocol.config if protocol is not None else {}
    checks = {
        "sing_box": singbox.is_running(),
        "vless_xhttp_inbound": singbox.has_configured_inbound(INBOUND_TAG),
    }
    if is_reality(config):
        return _health_reality(state, config, checks)
    return _health_certificate(state, config, checks)


def _fingerprint(config: Mapping[str, object]) -> str:
    fingerprint = str(config.get("utls_fingerprint", "none")).strip().lower()
    return "" if fingerprint == "none" else fingerprint


def _client_tls_block(config: Mapping[str, object], host: str) -> dict[str, object]:
    if is_reality(config):
        return reality_client_tls(
            config,
            fingerprint=_fingerprint(config) or DEFAULT_REALITY_FINGERPRINT,
        )
    return {
        "enabled": True,
        "server_name": host,
        "alpn": ["h2"],
        **xhttp_client_tls(config),
    }


def _ordered_params(parameters: dict[str, str]) -> list[tuple[str, str]]:
    known = [(key, parameters[key]) for key in _CLIENT_PARAM_ORDER if key in parameters]
    rest = sorted(
        (key, value)
        for key, value in parameters.items()
        if key not in set(_CLIENT_PARAM_ORDER)
    )
    return [*known, *rest]


def _client_profile(
    user: User,
    config: Mapping[str, object],
    *,
    server: str,
    host: str,
) -> str:
    outbound = {
        "type": "vless",
        "tag": f"vless-xhttp-{user.email}",
        "server": server,
        "server_port": PUBLIC_PORT,
        "uuid": user.uuid,
        "tls": _client_tls_block(config, host),
        "transport": build_transport(config, client=True, domain=host),
    }
    return json.dumps(
        {
            "log": {"level": "info"},
            "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
            "route": {"final": outbound["tag"]},
        },
        indent=2,
    )


def _client_share_link(
    user: User,
    config: Mapping[str, object],
    *,
    server: str,
    host: str,
) -> str:
    parameters: dict[str, str] = {
        "encryption": "none",
        "type": "xhttp",
        "host": host,
        "path": _validate_path(config.get("xhttp_path", DEFAULT_PATH)),
        "mode": _validate_mode(config.get("xhttp_mode", DEFAULT_MODE)),
    }
    if is_reality(config):
        parameters.update(
            reality_link_parameters(
                config,
                fingerprint=_fingerprint(config),
            ),
        )
        parameters["host"] = handshake_target(config)
    else:
        parameters.update(
            {
                "security": "tls",
                "sni": host,
                "alpn": "h2",
            },
        )
        parameters.update(link_params(config))
    extra = link_extra(config)
    if extra:
        parameters["extra"] = json.dumps(
            extra,
            separators=(",", ":"),
            sort_keys=True,
        )
    query = urllib.parse.urlencode(_ordered_params(parameters))
    uuid = urllib.parse.quote(user.uuid, safe="")
    label = "VLESS Reality" if is_reality(config) else "VLESS XHTTP"
    tag = urllib.parse.quote(f"{user.email} {label}", safe="")
    return f"vless://{uuid}@{server}:{PUBLIC_PORT}?{query}#{tag}"


class VlessXhttpPlugin(DecoyThemeSupport, BasePlugin):
    """Multi-user VLESS/XHTTP endpoint in certificate or Reality mode."""

    decoy_default_theme = "media"

    meta = PluginMeta(
        name="vless",
        display_name="VLESS",
        description=(
            "VLESS over XHTTP from sing-box-extended, served either behind a "
            "certificate on your own domain or with a borrowed Reality "
            "handshake"
        ),
        category=PluginCategory.TRANSPORT,
        version="1.1.0",
        needs_domain=True,
        required_commands=("sing-box",),
        commands=(
            "set_domain",
            "set_path",
            "set_mode",
            "set_tuning",
            "set_preset",
            "set_decoy_theme",
            "set_security",
        ),
        queries=("get_tuning",),
        tls_domain_source="protocol",
        config_defaults=(
            ("security", MODE_TLS),
            ("xhttp_mode", DEFAULT_MODE),
            ("xhttp_path", DEFAULT_PATH),
            ("decoy_theme", "media"),
            *TUNING_DEFAULTS,
            (
                ROUTE_CONFIG_KEY,
                {
                    "kind": "http_path_proxy",
                    "internal_port": INTERNAL_PORT,
                    "decoy_http_port": DECOY_HTTP_PORT,
                    "decoy_root": DECOY_DIR,
                    "decoy_theme": "media",
                    "path_config": "xhttp_path",
                },
            ),
        ),
        connection_source="tracked",
    )

    @staticmethod
    def route_config() -> dict[str, object]:
        """Return a fresh copy of the declarative Caddy route defaults."""
        return dict(dict(VlessXhttpPlugin.meta.config_defaults)[ROUTE_CONFIG_KEY])

    def install(self) -> bool:
        from hydra.core import singbox

        return singbox.install()

    def uninstall(self) -> bool:
        return True

    def needs_tls_domain(self, state: PluginStateAccess) -> bool:
        """Reality borrows a handshake, so it owns neither domain nor cert."""
        protocol = state.protocols.get("vless")
        return not is_reality(protocol.config if protocol else {})

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        protocol = state.protocols.get("vless")
        if protocol is None:
            return ConfigFragment()
        users = [{"name": user.email, "uuid": user.uuid} for user in state.users if not user.blocked]
        if not users:
            return ConfigFragment()
        if is_reality(protocol.config):
            inbound = _reality_inbound(state, protocol.config, users)
        else:
            inbound = _certificate_inbound(protocol.config, users)
        return ConfigFragment(inbounds=[inbound]) if inbound else ConfigFragment()

    def _endpoint(
        self,
        state: PluginStateAccess,
        config: dict,
    ) -> tuple[str, str]:
        """Return the (server, host) pair a client should dial."""
        if is_reality(config):
            server = self._reality_server(state)
            if not server:
                return "", ""
            return server, handshake_target(config)
        raw_domain = str(config.get("domain", "")).strip()
        if not raw_domain:
            return "", ""
        domain = _normalize_domain(raw_domain)
        return domain, domain

    @staticmethod
    def _reality_server(state: PluginStateAccess) -> str:
        """Resolve the public IP used by Reality clients without persisting it."""
        from hydra.utils.net import public_ip

        configured = str(getattr(state.network, "server_ip", "") or "").strip()
        value = (configured or public_ip()).strip().strip("[]")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return ""
        if address.is_loopback or address.is_unspecified or address.is_multicast:
            return ""
        return address.compressed

    def generate_client_config(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> str:
        protocol = state.protocols.get("vless")
        if protocol is None:
            return ""
        server, host = self._endpoint(state, protocol.config)
        if not server:
            return ""
        return _client_profile(
            user,
            protocol.config,
            server=server,
            host=host,
        )

    def client_link(self, user: User, state: PluginStateAccess) -> str:
        protocol = state.protocols.get("vless")
        if protocol is None:
            return ""
        server, host = self._endpoint(state, protocol.config)
        if not server:
            return ""
        return _client_share_link(
            user,
            protocol.config,
            server=server,
            host=host,
        )

    def on_enable(self, state: PluginStateAccess) -> None:
        protocol = state.protocols.get("vless")
        if protocol is None:
            raise ValueError("VLESS XHTTP configuration is missing")
        config = protocol.config
        _validate_path(config.get("xhttp_path", DEFAULT_PATH))
        _validate_mode(config.get("xhttp_mode", DEFAULT_MODE))
        effective_tuning(config)

        from hydra.utils.firewall import open_tcp

        if is_reality(config):
            server_tls(config)
            if not self._reality_server(state):
                raise ValueError(
                    "Публичный IP сервера неизвестен: клиентам Reality некуда подключаться",
                )
            open_tcp(443, "vless-xhttp")
            return

        domain = _normalize_domain(config.get("domain"))
        cert, key = resolve_tls_material(domain, config)
        if not cert or not key:
            raise ValueError(
                f"TLS material for {domain} must be prepared by the application service",
            )
        open_tcp(80, "vless-xhttp-http")
        open_tcp(443, "vless-xhttp")

    def on_disable(self, state: PluginStateAccess) -> None:
        from hydra.utils.firewall import close_tcp

        close_tcp(80, "vless-xhttp-http")
        close_tcp(443, "vless-xhttp")

    def status(
        self,
        state: PluginStateAccess | None = None,
    ) -> PluginStatus:
        from hydra.core import singbox, sni_router

        installed = singbox.is_installed()
        protocol = state.protocols.get("vless") if state is not None else None
        enabled = bool(protocol and protocol.enabled)
        reality = bool(protocol and is_reality(protocol.config))
        running = installed and enabled and singbox.is_running() and (reality or sni_router.is_active())
        info = {}
        port = 0
        if protocol:
            try:
                preset = current_preset(protocol.config)
                summary = tuning_summary(protocol.config)
                sec_mode = security_mode(protocol.config)
                domain_value = (
                    handshake_target(protocol.config)
                    if reality
                    else protocol.config.get("domain", "")
                )
                port = _applied_port(protocol.config, state)
            except ValueError as exc:
                preset, summary = "invalid", str(exc)
                sec_mode = str(protocol.config.get("security", ""))
                domain_value = str(protocol.config.get("domain", ""))
            info = {
                "Security": sec_mode,
                "Domain": domain_value,
                "XHTTP path": protocol.config.get("xhttp_path", DEFAULT_PATH),
                "XHTTP mode": protocol.config.get("xhttp_mode", DEFAULT_MODE),
                "XHTTP preset": preset,
                "XHTTP tuning": summary,
            }
        return PluginStatus(installed, enabled, running, port, info)

    def healthcheck_for_state(
        self,
        state: PluginStateAccess,
    ) -> HealthResult:
        return _health_check(state)

    def set_domain(
        self,
        state: PluginStateAccess,
        domain: str,
    ) -> bool:
        protocol = state.protocols.get("vless")
        if protocol is None:
            return False
        if is_reality(protocol.config):
            raise ValueError(
                "В режиме Reality домен не используется; сначала переключите security на tls",
            )
        normalized = _normalize_domain(domain)
        if normalized != protocol.config.get("domain"):
            protocol.config["domain"] = normalized
            protocol.config.pop("cert_file", None)
            protocol.config.pop("key_file", None)
        return True

    def set_path(
        self,
        state: PluginStateAccess,
        path: str,
    ) -> bool:
        normalized = _validate_path(path)
        protocol = state.protocols.get("vless")
        if protocol is None:
            return False
        protocol.config["xhttp_path"] = normalized
        return True

    def set_mode(
        self,
        state: PluginStateAccess,
        mode: str,
    ) -> bool:
        normalized = _validate_mode(mode)
        protocol = state.protocols.get("vless")
        if protocol is None:
            return False
        protocol.config["xhttp_mode"] = normalized
        return True

    def set_tuning(
        self,
        state: PluginStateAccess,
        **parameters: object,
    ) -> bool:
        """Update one or more XHTTP transport knobs atomically."""
        protocol = state.protocols.get("vless")
        if protocol is None:
            return False
        apply_settings(protocol.config, parameters)
        return True

    def set_preset(
        self,
        state: PluginStateAccess,
        preset: str,
    ) -> bool:
        """Replace mode and tuning with one declared XHTTP profile."""
        name = get_preset(preset).name
        protocol = state.protocols.get("vless")
        if protocol is None:
            return False
        apply_preset(protocol.config, name)
        return True

    def set_security(
        self,
        state: PluginStateAccess,
        mode: str,
        handshake: str = "",
        domain: str = "",
        short_id: str = "",
    ) -> bool:
        """Switch between a certificate on your domain and a Reality handshake."""
        normalized = validate_security(mode)
        protocol = state.protocols.get("vless")
        if protocol is None:
            return False
        if normalized == MODE_TLS:
            apply_tls_mode(
                protocol.config,
                domain=domain or protocol.config.get("domain", ""),
                decoy_route=self.route_config(),
            )
            return True

        import secrets

        from hydra.core.singbox import generate_reality_keypair

        config = protocol.config
        target = validate_handshake(
            handshake or config.get(HANDSHAKE_CONFIG_KEY) or DEFAULT_HANDSHAKE,
        )
        private_key = str(config.get("reality_private_key", "")).strip()
        public_key = str(config.get("reality_public_key", "")).strip()
        if not private_key or not public_key:
            private_key, public_key = generate_reality_keypair()
        identifier = validate_short_id(
            short_id or config.get("reality_short_id") or secrets.token_hex(4),
        )
        apply_reality_mode(
            config,
            handshake=target,
            private_key=private_key,
            public_key=public_key,
            short_id=identifier,
            internal_port=INTERNAL_PORT,
        )
        return True

    @staticmethod
    def _security_is_ready(config: Mapping[str, object], mode: str, domain: str) -> tuple[bool, str]:
        """Whether local material can really serve the requested security mode."""
        if str(config.get("security", MODE_TLS)) != mode:
            return False, "the stored security mode differs"
        if mode == MODE_REALITY:
            if not str(config.get("reality_private_key", "")).strip():
                return False, "the Reality private key is missing"
            if not str(config.get("reality_public_key", "")).strip():
                return False, "the Reality public key is missing"
            if not isinstance(config.get(PASSTHROUGH_ROUTE_KEY), dict):
                return False, "the Reality passthrough route is missing"
            try:
                current = handshake_target(config)
            except ValueError:
                return False, "the Reality handshake is missing or invalid"
            if domain and current != domain:
                return False, "the Reality handshake differs from the requested host"
            return True, ""
        if domain and str(config.get("domain", "")).strip().lower().rstrip(".") != domain:
            return False, "the certificate domain differs from the requested one"
        if not isinstance(config.get(DECOY_ROUTE_KEY), dict):
            return False, "the certificate decoy route is missing"
        return True, ""

    def prepare_node_config(self, state, config: Mapping[str, object]) -> bool:
        """Make the certificate or Reality material match a node's public settings."""
        protocol = state.protocols.get("vless")
        if protocol is None:
            raise ValueError("VLESS is not installed")
        local = protocol.config
        mode = validate_security(config.get("security", local.get("security", MODE_TLS)))
        requested = str(config.get("domain", "") or "").strip()
        if mode == MODE_REALITY:
            domain = validate_handshake(requested or local.get(HANDSHAKE_CONFIG_KEY) or DEFAULT_HANDSHAKE)
        else:
            if not requested and not str(local.get("domain", "") or "").strip():
                raise ValueError("VLESS in TLS mode needs its own domain")
            try:
                domain = normalize_domain(requested or local.get("domain", ""))
            except ValueError as exc:
                raise ValueError(f"VLESS in TLS mode needs a valid domain: {exc}") from None
        ready, _ = self._security_is_ready(local, mode, domain)
        if not ready:
            self.set_security(state, mode, handshake=domain, domain=domain)
        ready, reason = self._security_is_ready(protocol.config, mode, domain)
        if not ready:
            raise ValueError(f"VLESS cannot serve {mode}: {reason}")
        return True

    def get_tuning(self, state: PluginStateAccess) -> dict[str, object]:
        """Return the effective XHTTP transport settings for operators."""
        protocol = state.protocols.get("vless")
        config = protocol.config if protocol is not None else {}
        values = effective_tuning(config)
        return {
            "security": security_mode(config),
            "preset": current_preset(config),
            "mode": _validate_mode(config.get("xhttp_mode", DEFAULT_MODE)),
            "path": _validate_path(config.get("xhttp_path", DEFAULT_PATH)),
            **{field.param: values[field.key] for field in FIELDS},
        }


__all__ = [
    "DEFAULT_MODE",
    "DEFAULT_PATH",
    "DECOY_DIR",
    "DECOY_HTTP_PORT",
    "INTERNAL_PORT",
    "PUBLIC_PORT",
    "ROUTE_CONFIG_KEY",
    "XHTTP_MODES",
    "VlessXhttpPlugin",
]
