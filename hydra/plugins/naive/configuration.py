"""NaiveProxy desired configuration, UoT selection, credentials, and Caddyfile rendering."""
from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from hydra.core.sni_router_install import (
    NAIVE_FORWARD_PROXY_MODULE,
    NAIVE_FORWARD_PROXY_STOCK_MODULE,
)
from hydra.core.state_models import User
from hydra.plugins.context import PluginStateAccess
from hydra.utils.crypto import derive_hex_key


BIN_PATH = Path("/usr/local/bin/caddy-naive")
CFG_DIR = Path("/etc/caddy-naive")
CADDYFILE = CFG_DIR / "Caddyfile"
LOG_DIR = Path("/var/log/caddy-naive")
FAKE_SITE_DIR = Path("/var/www/naive-fake")
SERVICE_FILE = Path("/etc/systemd/system/caddy-naive.service")
SERVICE_NAME = "caddy-naive"

DEFAULT_PORT = 443
GITHUB_REPO = "Michaol/caddy-naive"
DATA_DIR = Path("/var/lib/caddy-naive")
DOWNLOAD_DIR = Path("/tmp/caddy-naive-install")


@dataclass(frozen=True)
class NaiveRuntimeLayout:
    """Patchable filesystem and process settings resolved by the plugin."""

    binary: Path
    config_dir: Path
    caddyfile: Path
    log_dir: Path
    data_dir: Path
    fake_site_dir: Path
    service_file: Path
    service_name: str
    default_port: int
    github_repo: str


# Only a UoT-capable build accepts this directive. Probing with it is how the
# installed binary is classified, so the setting cannot drift from the file.
UOT_PROBE = ":8080 {\n forward_proxy {\n  upstream socks5://127.0.0.1:1080\n  passthrough_uot\n }\n}\n"
PLAIN_PROBE = ":8080 {\n forward_proxy {\n  upstream socks5://127.0.0.1:1080\n }\n}\n"


def uot_enabled(state: PluginStateAccess) -> bool:
    """Read the desired UoT mode; an absent value means enabled."""
    protocol = state.protocols.get("naive")
    if protocol is None or not protocol.config:
        return True
    return bool(protocol.config.get("uot", True))


def normalize_uot(value: object) -> bool | None:
    """Accept the spellings an operator or a command line may carry."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"1", "true", "on", "yes", "вкл"}:
            return True
        if text in {"0", "false", "off", "no", "выкл"}:
            return False
    return None


def build_module(uot: bool) -> str:
    """The forwardproxy module a build for this mode must come from."""
    return NAIVE_FORWARD_PROXY_MODULE if uot else NAIVE_FORWARD_PROXY_STOCK_MODULE


def write_probe(path: Path, uot: bool) -> None:
    """Write the Caddyfile a build for this mode has to validate."""
    path.write_text(UOT_PROBE if uot else PLAIN_PROBE, encoding="utf-8")


def derive_username(user: User) -> str:
    """Derive the stable Caddy username used by server and client profiles."""
    local_part = user.email.split("@")[0]
    sanitized = "".join(
        character
        for character in local_part
        if character.isalnum() or character in ("_", "-")
    )
    return sanitized or user.email


def derive_password(uuid: str) -> str:
    """Derive a stable, protocol-scoped password without persisting a secret."""
    return derive_hex_key("naive-pass", uuid)[:24]


def transport_mode(state: PluginStateAccess) -> str:
    protocol = state.protocols.get("naive")
    if protocol is None or not protocol.config:
        return "tcp"
    return str(protocol.config.get("network", "tcp"))


def _outbound(
    *,
    domain: str,
    port: int,
    username: str,
    password: str,
    quic: bool,
    uot: bool = True,
) -> dict:
    transport = "quic" if quic else "tcp"
    outbound: dict = {
        "type": "naive",
        "tag": f"naive-{transport}-{username}",
        "server": domain,
        "server_port": port,
        "username": username,
        "password": password,
        "quic": quic,
        "tls": {
            "enabled": True,
            "server_name": domain,
        },
    }
    if uot:
        outbound["udp_over_tcp"] = {"enabled": True, "version": 2}
    return outbound


def serialize_client_config(
    *,
    domain: str,
    port: int,
    username: str,
    password: str,
    network: str,
    uot: bool = True,
) -> str:
    """Serialize the standalone sing-box client profile."""
    outbounds: list[dict] = []
    if network in ("tcp", "both"):
        outbounds.append(
            _outbound(
                domain=domain,
                port=port,
                username=username,
                password=password,
                quic=False,
                uot=uot,
            ),
        )
    if network in ("quic", "both"):
        outbounds.append(
            _outbound(
                domain=domain,
                port=port,
                username=username,
                password=password,
                quic=True,
                uot=uot,
            ),
        )

    document = {
        "log": {"level": "info"},
        "dns": {
            "servers": [
                {"tag": "google", "address": "8.8.8.8"},
                {
                    "tag": "local",
                    "address": "1.1.1.1",
                    "detour": "direct",
                },
            ],
        },
        "outbounds": outbounds + [{"type": "direct", "tag": "direct"}],
        "route": {"final": outbounds[0]["tag"] if outbounds else "direct"},
    }
    return json.dumps(document, indent=2)


def serialize_client_link(
    *,
    domain: str,
    port: int,
    username: str,
    password: str,
    quic: bool,
    uot: bool = True,
) -> str:
    """Serialize one URI while escaping every user-controlled component."""
    user_q = urllib.parse.quote(username, safe="")
    password_q = urllib.parse.quote(password, safe="")
    sni_q = urllib.parse.quote(domain, safe="")
    suffix = " QUIC" if quic else ""
    tag_q = urllib.parse.quote(
        f"{username} NaiveProxy{suffix}",
        safe="",
    )
    scheme = "naive+quic" if quic else "naive+https"
    uot_query = "&uot=1" if uot else ""
    return (
        f"{scheme}://{user_q}:{password_q}@{domain}:{port}"
        f"?security=tls&sni={sni_q}{uot_query}#{tag_q}"
    )


def render_caddyfile(
    *,
    domain: str,
    port: int,
    users: list[dict],
    decoy_dir: Path,
    log_dir: Path,
    cert_file: str = "",
    key_file: str = "",
    accept_proxy_protocol: bool = False,
    uot: bool = True,
) -> str:
    """Render a complete Caddyfile without reading or mutating the host."""
    auth_lines = "".join(f"            basic_auth {user['username']} {user['password']}\n" for user in users)
    tls_line = f"    tls {cert_file} {key_file}\n" if cert_file and key_file else ""
    probe_line = "            probe_resistance\n" if auth_lines else ""
    uot_line = "            passthrough_uot\n" if uot else ""
    proxy_block = (
        (
            f"    forward_proxy {{\n{auth_lines}            hide_ip\n"
            f"            hide_via\n{probe_line}            upstream socks5://127.0.0.1:1080\n"
            f"{uot_line}    }}\n"
        )
        if users
        else ""
    )
    listener_wrappers = ""
    if accept_proxy_protocol:
        listener_wrappers = """\
        listener_wrappers {
            proxy_protocol {
                timeout 1s
                allow 127.0.0.0/8 ::1/128
                fallback_policy require
            }
            tls
        }
"""

    return f"""\
{{
    http_port 0
    auto_https disable_redirects
    servers {{
        protocols h1 h2 h3
{listener_wrappers}    }}
    order forward_proxy before file_server
}}

:{port}, {domain}:{port} {{
{tls_line}{proxy_block}    file_server {{
        root {decoy_dir.as_posix()}
    }}
    log {{
        output file {log_dir}/access.log {{
            roll_size 10mb
            roll_keep 3
        }}
    }}
}}
"""


__all__ = [
    "BIN_PATH",
    "CADDYFILE",
    "CFG_DIR",
    "DATA_DIR",
    "DEFAULT_PORT",
    "DOWNLOAD_DIR",
    "FAKE_SITE_DIR",
    "GITHUB_REPO",
    "LOG_DIR",
    "NaiveRuntimeLayout",
    "PLAIN_PROBE",
    "SERVICE_FILE",
    "SERVICE_NAME",
    "UOT_PROBE",
    "build_module",
    "derive_password",
    "derive_username",
    "normalize_uot",
    "render_caddyfile",
    "serialize_client_config",
    "serialize_client_link",
    "transport_mode",
    "uot_enabled",
    "write_probe",
]
