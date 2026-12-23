"""HTTPS adapter for serving generated subscriptions."""

from __future__ import annotations

import json
import re
import ssl
import urllib.parse
from http.server import BaseHTTPRequestHandler
from typing import Protocol

from hydra.core.state import load_state
from hydra.core.state_models import AppState
from hydra.services.subscriptions.access import SubscriptionPluginAccess
from hydra.services.subscriptions.certificates import find_any_cert
from hydra.services.subscriptions.clash import generate_clash_config
from hydra.services.subscriptions.client_configs import (
    generate_nekobox_sub,
    generate_singbox_config,
    generate_throne_sub,
)
from hydra.services.subscriptions.listener import _ProxyTLSHTTPServer
from hydra.services.subscriptions.devices import (
    HWID_HEADERS,
    HWID_META_HEADERS,
    hydrabox_client_fingerprint,
    register_subscription_device,
    subscription_fingerprint,
)
from hydra.services.subscriptions.hydrabox import (
    HYDRABOX_MEDIA_TYPE,
    generate_hydrabox_subscription,
)
from hydra.services.subscriptions.jwe import (
    JWE_MEDIA_TYPE,
    encrypt_hydrabox_subscription,
)
from hydra.services.subscriptions.links import (
    generate_base64_sub,
    generate_happ_sub,
    generate_shadowrocket_sub,
)
from hydra.services.subscriptions.node_exports import ManagedNodeProfileReader
from hydra.services.subscriptions.metadata import (
    SUPPORTED_SUBSCRIPTION_FORMATS,
    generate_userinfo_header,
    is_user_valid,
    resolve_subscription_format,
)


class HeaderReader(Protocol):
    def get(self, name: str, /) -> str | None: ...


def _fingerprint_headers(headers: HeaderReader) -> dict[str, str]:
    """Project User-Agent, HWID, and OS/model headers case-insensitively."""
    wanted = ("User-Agent", *HWID_HEADERS, *HWID_META_HEADERS)
    if hasattr(headers, "items"):
        lower_map = {str(key).lower(): str(val or "") for key, val in headers.items()}
        return {name: lower_map.get(name.lower(), "") for name in wanted}
    return {name: str(headers.get(name) or "") for name in wanted}


class SubscriptionHandler(BaseHTTPRequestHandler):
    """HTTP handler with explicitly configured plugin access."""

    plugins: SubscriptionPluginAccess | None = None

    def log_message(self, format, *args):
        del format, args

    def finish(self) -> None:
        try:
            if hasattr(self.request, "unwrap"):
                self.request.settimeout(1.0)
                self.request.unwrap()
        except Exception:
            pass
        try:
            super().finish()
        except Exception:
            pass

    def _send_error(self, code: int, message: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        extra = getattr(self, "_pending_error_headers", None)
        if extra:
            self._pending_error_headers = None
            for name, value in extra.items():
                self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(message.encode())

    def _subscription(
        self,
        response_format: str,
        user,
        state: AppState,
        plugins: SubscriptionPluginAccess,
        node_exports: ManagedNodeProfileReader | None = None,
    ) -> tuple[str, str, str]:
        if response_format == "clash":
            # JSON is a YAML 1.2 subset, accepted by Mihomo without a YAML dependency.
            return (
                json.dumps(
                    generate_clash_config(user, state, plugins=plugins, node_exports=node_exports), ensure_ascii=False
                ),
                "application/yaml; charset=utf-8",
                "clash.yaml",
            )
        if response_format == "happ":
            return (
                generate_happ_sub(user, state, plugins=plugins, node_exports=node_exports),
                "text/plain; charset=utf-8",
                "happ.txt",
            )
        if response_format == "nekobox":
            return (
                generate_nekobox_sub(
                    user,
                    state,
                    plugins=plugins,
                    node_exports=node_exports,
                ),
                "text/plain; charset=utf-8",
                "nekobox.txt",
            )
        if response_format == "throne":
            return (
                generate_throne_sub(
                    user,
                    state,
                    plugins=plugins,
                    node_exports=node_exports,
                ),
                "text/plain; charset=utf-8",
                "throne.txt",
            )
        if response_format == "shadowrocket":
            return (
                generate_shadowrocket_sub(
                    user,
                    state,
                    plugins=plugins,
                    node_exports=node_exports,
                ),
                "text/plain; charset=utf-8",
                "shadowrocket.txt",
            )
        if response_format in ("singbox", "sing-box", "json"):
            content = json.dumps(
                generate_singbox_config(
                    user,
                    state,
                    plugins=plugins,
                    node_exports=node_exports,
                ),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            return content, "application/json; charset=utf-8", "singbox.json"
        if response_format == "hydrabox":
            content = encrypt_hydrabox_subscription(
                generate_hydrabox_subscription(
                    user,
                    state,
                    plugins=plugins,
                    node_exports=node_exports,
                ),
                user.hydrabox_jwe_key,
            )
            return (
                content,
                JWE_MEDIA_TYPE,
                "subscription.hydra.jwe.json",
            )
        return (
            generate_base64_sub(
                user,
                state,
                plugins=plugins,
                node_exports=node_exports,
            ),
            "text/plain; charset=utf-8",
            "sub.txt",
        )

    def do_GET(self):
        server = getattr(self, "server", None)
        plugins = getattr(server, "subscription_plugins", self.plugins)
        node_exports = getattr(server, "node_exports", None)
        if plugins is None:
            self._send_error(503, "Subscription service is not configured")
            return
        if self.path == "/healthz":
            try:
                load_state()
            except Exception:
                self._send_error(503, "Subscription state is unavailable")
                return
            self._send_error(200, '{"status":"ok"}')
            return
        request = urllib.parse.urlparse(self.path)
        parameters = urllib.parse.parse_qs(request.query)
        requested_format = parameters.get("format", [None])[0]
        accepted = self.headers.get("Accept", "").lower()
        if not requested_format and (HYDRABOX_MEDIA_TYPE in accepted or JWE_MEDIA_TYPE in accepted):
            requested_format = "hydrabox"
        response_format = resolve_subscription_format(
            requested_format,
            self.headers.get("User-Agent", ""),
        )
        if response_format not in SUPPORTED_SUBSCRIPTION_FORMATS:
            self._send_error(400, "Unsupported subscription format")
            return

        parts = request.path.strip("/").split("/")
        token = parts[1] if len(parts) >= 2 and parts[0] == "sub" else parameters.get("token", [None])[0]
        if not token:
            self._send_error(404, "Not found")
            return

        client_ip = str(self.client_address[0] if self.client_address else "")
        fingerprint_headers = _fingerprint_headers(self.headers)
        try:
            fingerprint = (
                hydrabox_client_fingerprint(fingerprint_headers, client_ip)
                if response_format == "hydrabox"
                else subscription_fingerprint(
                    fingerprint_headers,
                    client_ip,
                    parameters,
                )
            )
        except ValueError as exc:
            self._send_error(400, str(exc))
            return
        self._pending_error_headers = None
        state, registered_user, device_status = register_subscription_device(
            token,
            fingerprint,
        )
        if device_status == "hwid_required":
            self._pending_error_headers = {
                "X-Hwid-Active": "true",
                "X-Hwid-Not-Supported": "true",
            }
            self._send_error(403, "HWID header is required")
            return
        if device_status == "limit":
            self._pending_error_headers = {
                "X-Hwid-Active": "true",
                "X-Hwid-Max-Devices-Reached": "true",
                "X-Hwid-Limit": "true",
            }
            self._send_error(403, "Device limit reached")
            return
        if device_status in ("missing", "invalid"):
            self._send_error(403, "Invalid, expired or blocked token")
            return

        user = next(
            (candidate for candidate in state.users if candidate.uuid == token and is_user_valid(candidate, state)),
            None,
        )
        if user is None and registered_user is not None and is_user_valid(registered_user, state):
            user = registered_user
        if user is None:
            self._send_error(403, "Invalid, expired or blocked token")
            return

        try:
            content, content_type, suffix = self._subscription(
                response_format,
                user,
                state,
                plugins,
                node_exports,
            )
        except Exception:
            self._send_error(500, "Subscription generation failed")
            return
        safe_email = re.sub(r"[^A-Za-z0-9._@+-]+", "_", user.email).strip("._") or "user"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if response_format == "hydrabox":
            self.send_header("Cache-Control", "private, no-store")
        if int(getattr(user, "device_limit", 0) or 0) > 0:
            self.send_header("X-Hwid-Active", "true")
        self.send_header(
            "Content-Disposition",
            f'attachment; filename="hydra-{safe_email}-{suffix}"',
        )
        self.send_header(
            "Subscription-Userinfo",
            generate_userinfo_header(user, state),
        )
        self.send_header("Profile-Update-Interval", "6")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(content.encode("utf-8"))


def run_standalone(
    plugins: SubscriptionPluginAccess,
    host: str = "0.0.0.0",
    port: int = 9443,
    *,
    node_exports: ManagedNodeProfileReader | None = None,
) -> None:
    """Run the HTTPS subscription adapter with explicit plugin access."""
    state = load_state()

    certificate, key = find_any_cert(state)
    if not certificate or not key:
        raise RuntimeError("SSL certificates not found: subscription server requires HTTPS/TLS")

    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=certificate, keyfile=key)
    except Exception as exc:
        raise RuntimeError(f"Failed to load subscription TLS certificate: {exc}") from exc

    try:
        server = _ProxyTLSHTTPServer(
            (host, port),
            SubscriptionHandler,
            context,
        )
    except OSError as exc:
        raise RuntimeError(f"Failed to bind subscription server to {host}:{port}: {exc}") from exc

    server.subscription_plugins = plugins
    server.node_exports = node_exports
    print(f"SSL/HTTPS enabled using cert: {certificate}")
    print(f"Starting subscription server on https://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    print("Server stopped.")
