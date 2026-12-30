"""Multi-node mTLS PKI, enrollment, WebSocket hub, and 2-hop cascade planner."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import os
import re
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from hydra.db import Database, new_id
from hydra.models import EndpointSpec, Inbound, Node, RenderContext, User
from hydra.protocols import get_driver
from hydra.protocols.crypto import generate_short_id, generate_x25519_keypair
from hydra.security import redact_config

DEFAULT_NODE_CA_DIR = Path("/var/lib/hydra/node-ca")
CASCADE_TRANSIT_PORT_START = 54443

CASCADE_AUTH_USER_PROTOCOLS: frozenset[str] = frozenset({
    "vless_reality",
    "vless_xhttp",
    "vless_cdn",
    "hysteria2",
    "anytls",
    "shadowtls",
    "naive",
    "mieru",
    "trusttunnel",
    "csqtt",
    "calls",
})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


# --- mTLS PKI ---


def normalize_fingerprint(raw: str) -> str:
    """Normalize SHA-256 certificate fingerprint to lowercase 64-char hex."""
    text = str(raw or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    cleaned = text.replace(":", "").replace(" ", "").replace("-", "")
    if not _HEX64_RE.fullmatch(cleaned):
        raise ValueError("invalid sha256 certificate fingerprint")
    return cleaned


def _cert_sha256_hex(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex().lower()


def _write_file_atomic(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


class NodeCA:
    """Self-signed EC P-256 certificate authority for hydra-node mTLS."""

    def __init__(self, ca_dir: Path = DEFAULT_NODE_CA_DIR) -> None:
        self.ca_dir = Path(ca_dir)
        self.ca_cert_path = self.ca_dir / "ca.crt"
        self.ca_key_path = self.ca_dir / "ca.key"
        self._lock = threading.Lock()

    def ensure_ca(self) -> tuple[bytes, bytes]:
        """Return (ca_cert_pem, ca_key_pem), generating and persisting if absent."""
        with self._lock:
            if self.ca_cert_path.is_file() and self.ca_key_path.is_file():
                return self.ca_cert_path.read_bytes(), self.ca_key_path.read_bytes()

            priv = ec.generate_private_key(ec.SECP256R1())
            now = datetime.datetime.now(datetime.timezone.utc)
            subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "HYDRA Node CA")])
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(priv.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=365 * 15))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=True,
                        crl_sign=True,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(priv.public_key()), critical=False)
                .sign(priv, hashes.SHA256())
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            key_pem = priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            _write_file_atomic(self.ca_cert_path, cert_pem, 0o644)
            _write_file_atomic(self.ca_key_path, key_pem, 0o600)
            return cert_pem, key_pem

    def issue_client_cert(self, node_id: str) -> tuple[bytes, bytes, str]:
        """Issue a client mTLS certificate signed by this CA."""
        ca_cert_pem, ca_key_pem = self.ensure_ca()
        ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
        ca_key = serialization.load_pem_private_key(ca_key_pem, password=None)
        if not isinstance(ca_key, ec.EllipticCurvePrivateKey):
            raise ValueError("node CA key must be EC P-256")

        priv = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"node-{node_id}")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365 * 10))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(priv.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return cert_pem, key_pem, _cert_sha256_hex(cert)

    def verify_client_cert_pem(self, cert_pem: bytes) -> str:
        """Verify cert signature against CA and validity window; return SHA-256 hex fp."""
        ca_cert_pem, _ = self.ensure_ca()
        ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
        try:
            cert = x509.load_pem_x509_certificate(cert_pem)
        except Exception as exc:
            raise ValueError(f"invalid client certificate PEM: {exc}") from exc

        now = datetime.datetime.now(datetime.timezone.utc)
        if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
            raise ValueError("client certificate expired or not yet valid")

        ca_pub = ca_cert.public_key()
        if not isinstance(ca_pub, ec.EllipticCurvePublicKey):
            raise ValueError("unsupported CA public key type")
        try:
            sig_algo = cert.signature_hash_algorithm
            if sig_algo is None:
                raise ValueError("missing signature hash algorithm")
            ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(sig_algo))
        except Exception as exc:
            raise ValueError("client certificate not signed by node CA") from exc

        return _cert_sha256_hex(cert)


# --- Enrollment & One-Command Installer ---


def enroll_node(
    db: Database,
    ca: NodeCA,
    *,
    token: str,
    host: str = "",
    panel_domain: str = "",
    role: str = "edge",
    now: int | None = None,
) -> dict[str, Any]:
    """Consume a single-use enroll token, create a Node, and issue mTLS credentials."""
    raw_token = str(token or "").strip()
    if not raw_token:
        raise ValueError("enroll token is required")
    ts = int(time.time()) if now is None else int(now)
    tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    store = db.get_setting("enroll_tokens", {"items": []})
    items = list(store.get("items") or [])
    matched: dict[str, Any] | None = None
    remaining: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if int(item.get("expires_at") or 0) <= ts:
            continue
        if matched is None and hmac.compare_digest(str(item.get("token_hash") or ""), tok_hash):
            matched = item
            continue
        remaining.append(item)

    if matched is None:
        raise ValueError("invalid or expired enroll token")

    db.set_setting("enroll_tokens", {"items": remaining})

    node_id = new_id(8)
    node_name = str(matched.get("name") or f"Node {node_id}").strip()
    node_role = role if role in ("edge", "exit") else "edge"
    ca_cert_pem, _ = ca.ensure_ca()
    client_cert_pem, client_key_pem, fp = ca.issue_client_cert(node_id)

    db.upsert_node(
        Node(
            id=node_id,
            name=node_name,
            role=node_role,
            host=str(host or "").strip(),
            status="pending",
            in_subscription=True,
            agent_cert_fp=fp,
        ),
    )
    domain = str(panel_domain or db.get_setting("panel", {}).get("domain") or "PANEL_HOST").strip()
    return {
        "node_id": node_id,
        "name": node_name,
        "cert_fp": fp,
        "ca_cert_pem": ca_cert_pem.decode("ascii"),
        "client_cert_pem": client_cert_pem.decode("ascii"),
        "client_key_pem": client_key_pem.decode("ascii"),
        "ws_url": f"wss://{domain}/ws/node",
    }


def render_node_install_script(panel_domain: str) -> str:
    """Return a clean POSIX installer script for enrolling and starting hydra-node."""
    default_url = f"https://{panel_domain.strip() or 'PANEL_HOST'}"
    return f"""#!/bin/sh
set -eu

TOKEN=""
PANEL_URL="{default_url}"
NODE_HOST=""
HYDRACORE_RELEASE_URL="${{HYDRACORE_RELEASE_URL:-}}"
CONFIG_DIR="/etc/hydra-node"
BIN_PATH="/usr/local/bin/hydra-node"
CORE_BIN="/usr/local/bin/sing-box"

while [ $# -gt 0 ]; do
  case "$1" in
    --token) TOKEN="$2"; shift 2 ;;
    --panel-url) PANEL_URL="$2"; shift 2 ;;
    --host) NODE_HOST="$2"; shift 2 ;;
    --core-url) HYDRACORE_RELEASE_URL="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [ -z "$TOKEN" ]; then
  echo "Usage: install.sh --token <TOKEN> [--panel-url https://host] [--host ip] [--core-url url]" >&2
  exit 1
fi

umask 077
mkdir -p "$CONFIG_DIR" /usr/local/bin /run/hydra

TMP_AGENT="$(mktemp)"
curl -fsSL "${{PANEL_URL%/}}/ws/node/agent.py" -o "$TMP_AGENT"
chmod 755 "$TMP_AGENT"
mv "$TMP_AGENT" "$BIN_PATH"

if [ ! -x "$CORE_BIN" ] && ! command -v sing-box >/dev/null 2>&1; then
  RAW_ARCH="$(uname -m)"
  case "$RAW_ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) ARCH="$RAW_ARCH" ;;
  esac
  DL_URL="${{HYDRACORE_RELEASE_URL:-https://github.com/gr33nimax/hydracore/releases/latest/download/sing-box-linux-${{ARCH}}}}"
  echo "Downloading hydracore (sing-box) from $DL_URL ..."
  TMP_CORE="$(mktemp)"
  if curl -fsSL "$DL_URL" -o "$TMP_CORE"; then
    chmod 755 "$TMP_CORE"
    mv "$TMP_CORE" "$CORE_BIN"
  else
    rm -f "$TMP_CORE"
    echo "Warning: could not download sing-box automatically; place binary at $CORE_BIN or pass --core-url." >&2
  fi
fi

RESP="$(curl -fsSL -X POST "${{PANEL_URL%/}}/ws/node/enroll" \\
  -H 'Content-Type: application/json' \\
  -d "{{\\"token\\":\\"$TOKEN\\",\\"host\\":\\"$NODE_HOST\\"}}")"

python3 - "$RESP" "$CONFIG_DIR" <<'PY'
import json, os, sys
data = json.loads(sys.argv[1])
cfg_dir = sys.argv[2]
for name, content, mode in (
    ("ca.crt", data["ca_cert_pem"], 0o644),
    ("client.crt", data["client_cert_pem"], 0o644),
    ("client.key", data["client_key_pem"], 0o600),
):
    path = os.path.join(cfg_dir, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(path, mode)
cfg = {{
    "node_id": data["node_id"],
    "ws_url": data["ws_url"],
    "ca_cert_path": os.path.join(cfg_dir, "ca.crt"),
    "client_cert_path": os.path.join(cfg_dir, "client.crt"),
    "client_key_path": os.path.join(cfg_dir, "client.key"),
}}
cfg_path = os.path.join(cfg_dir, "config.json")
with open(cfg_path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
os.chmod(cfg_path, 0o600)
PY

cat >/etc/systemd/system/hydra-node.service <<EOF
[Unit]
Description=HYDRA Remote Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN_PATH --config $CONFIG_DIR/config.json
Restart=always
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now hydra-node.service
echo "hydra-node enrolled and started."
"""


# --- 2-Hop Cascades ---


@dataclass(frozen=True)
class CascadeConfig:
    id: str
    entry_node_id: str
    exit_node_id: str
    label: str
    enabled: bool
    transit_port: int
    transit_uuid: str
    transit_private_key: str
    transit_public_key: str
    transit_short_id: str
    transit_sni: str = "www.microsoft.com"


def _used_tcp_ports_on_node(db: Database, node_id: str) -> set[int]:
    used: set[int] = set()
    for ib in db.list_inbounds(node_id=node_id):
        if ib.listen_port:
            used.add(int(ib.listen_port))
        if ib.internal_port:
            used.add(int(ib.internal_port))
    return used


def _pick_transit_port(used: set[int]) -> int:
    port = CASCADE_TRANSIT_PORT_START
    while port in used and port < 65000:
        port += 1
    if port >= 65000:
        raise ValueError("no free transit port available on exit node")
    used.add(port)
    return port


def normalize_and_enrich_cascades(db: Database, raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate cascade topology and attach persistent Reality transit credentials."""
    existing_raw = db.get_setting("cascades", {"items": []}).get("items") or []
    by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    used_ports_by_exit: dict[str, set[int]] = {}
    for item in existing_raw:
        if not isinstance(item, dict):
            continue
        pair = (str(item.get("entry_node_id") or ""), str(item.get("exit_node_id") or ""))
        if pair[0] and pair[1]:
            by_pair[pair] = item
            if item.get("transit_port"):
                used_ports_by_exit.setdefault(pair[1], set()).add(int(item["transit_port"]))

    seen_pairs: set[tuple[str, str]] = set()
    enabled_edges: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []

    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        entry_id = str(raw.get("entry_node_id") or "").strip()
        exit_id = str(raw.get("exit_node_id") or "").strip()
        if not entry_id or not exit_id:
            continue
        if entry_id == exit_id:
            raise ValueError("cascade entry and exit nodes must be different")
        if db.get_node(entry_id) is None:
            raise ValueError(f"unknown cascade entry node: {entry_id}")
        if db.get_node(exit_id) is None:
            raise ValueError(f"unknown cascade exit node: {exit_id}")
        pair = (entry_id, exit_id)
        if pair in seen_pairs:
            raise ValueError(f"duplicate cascade pair: {entry_id} -> {exit_id}")
        seen_pairs.add(pair)

        enabled = bool(raw.get("enabled", True))
        if enabled:
            if (exit_id, entry_id) in enabled_edges:
                raise ValueError(f"2-node cascade cycle detected between {entry_id} and {exit_id}")
            enabled_edges.add(pair)

        prev = by_pair.get(pair)
        if prev and prev.get("transit_private_key") and prev.get("transit_public_key") and prev.get("transit_uuid"):
            transit_id = str(prev.get("id") or new_id(8))
            transit_port = int(prev.get("transit_port") or 0)
            if not transit_port:
                used = used_ports_by_exit.setdefault(exit_id, _used_tcp_ports_on_node(db, exit_id))
                transit_port = _pick_transit_port(used)
            transit_uuid = str(prev["transit_uuid"])
            priv_key = str(prev["transit_private_key"])
            pub_key = str(prev["transit_public_key"])
            short_id = str(prev.get("transit_short_id") or generate_short_id())
            sni = str(raw.get("transit_sni") or prev.get("transit_sni") or "www.microsoft.com").strip()
        else:
            used = used_ports_by_exit.setdefault(exit_id, _used_tcp_ports_on_node(db, exit_id))
            transit_id = str(raw.get("id") or new_id(8))
            transit_port = int(raw["transit_port"]) if raw.get("transit_port") else _pick_transit_port(used)
            if raw.get("transit_port"):
                used.add(transit_port)
            transit_uuid = str(uuid.uuid4())
            priv_key, pub_key = generate_x25519_keypair(urlsafe=True)
            short_id = generate_short_id()
            sni = str(raw.get("transit_sni") or "www.microsoft.com").strip()

        label = str(raw.get("label") or f"{entry_id} → {exit_id}").strip()
        out.append({
            "id": transit_id,
            "entry_node_id": entry_id,
            "exit_node_id": exit_id,
            "label": label,
            "enabled": enabled,
            "transit_port": transit_port,
            "transit_uuid": transit_uuid,
            "transit_private_key": priv_key,
            "transit_public_key": pub_key,
            "transit_short_id": short_id,
            "transit_sni": sni,
        })
    return out


def public_cascade_dict(item: Mapping[str, Any]) -> dict[str, Any]:
    """Return non-secret cascade view for REST responses."""
    return {
        "id": str(item.get("id") or ""),
        "entry_node_id": str(item.get("entry_node_id") or ""),
        "exit_node_id": str(item.get("exit_node_id") or ""),
        "label": str(item.get("label") or ""),
        "enabled": bool(item.get("enabled", True)),
        "transit_port": int(item.get("transit_port") or 0),
    }


def list_cascades(db: Database, *, enabled_only: bool = False) -> list[CascadeConfig]:
    raw_items = db.get_setting("cascades", {"items": []}).get("items") or []
    result: list[CascadeConfig] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        if not item.get("entry_node_id") or not item.get("exit_node_id"):
            continue
        enabled = bool(item.get("enabled", True))
        if enabled_only and not enabled:
            continue
        if not item.get("transit_private_key") or not item.get("transit_public_key"):
            continue
        result.append(
            CascadeConfig(
                id=str(item.get("id") or f"{item['entry_node_id']}-{item['exit_node_id']}"),
                entry_node_id=str(item["entry_node_id"]),
                exit_node_id=str(item["exit_node_id"]),
                label=str(item.get("label") or f"{item['entry_node_id']} → {item['exit_node_id']}"),
                enabled=enabled,
                transit_port=int(item.get("transit_port") or CASCADE_TRANSIT_PORT_START),
                transit_uuid=str(item["transit_uuid"]),
                transit_private_key=str(item["transit_private_key"]),
                transit_public_key=str(item["transit_public_key"]),
                transit_short_id=str(item["transit_short_id"]),
                transit_sni=str(item.get("transit_sni") or "www.microsoft.com"),
            ),
        )
    return result


def cascade_transit_user(user: User, cascade: CascadeConfig) -> User:
    """Return a deterministic virtual transit user used on entry inbounds."""
    return User(
        id=f"c:{cascade.id}:{user.id}",
        name=f"{user.name}__via_{cascade.exit_node_id}",
        uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, f"hydra:cascade:{cascade.id}:{user.uuid}")),
        status=user.status,
        quota_bytes=user.quota_bytes,
        used_bytes=user.used_bytes,
        expires_at=user.expires_at,
        hwid_limit=user.hwid_limit,
        jwe_key=user.jwe_key,
        created_at=user.created_at,
    )


def render_cascade_exit_additions(db: Database, exit_node_id: str) -> tuple[list[dict[str, Any]], list[int]]:
    """Build internal VLESS+Reality transit inbounds and firewall ports for an exit node."""
    inbounds: list[dict[str, Any]] = []
    ports: list[int] = []
    for c in list_cascades(db, enabled_only=True):
        if c.exit_node_id != exit_node_id:
            continue
        inbounds.append({
            "type": "vless",
            "tag": f"cascade-in-{c.id}",
            "listen": "0.0.0.0",
            "listen_port": c.transit_port,
            "users": [{
                "name": f"cascade-{c.entry_node_id}",
                "uuid": c.transit_uuid,
                "flow": "xtls-rprx-vision",
            }],
            "tls": {
                "enabled": True,
                "server_name": c.transit_sni,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": c.transit_sni, "server_port": 443},
                    "private_key": c.transit_private_key,
                    "short_id": [c.transit_short_id],
                },
            },
        })
        ports.append(c.transit_port)
    return inbounds, ports


def cascade_outbounds_for_entry(db: Database, entry_node_id: str) -> list[dict[str, Any]]:
    """Build VLESS+Reality transit outbounds tagged node:<exit_id> for an entry node."""
    outbounds: list[dict[str, Any]] = []
    for c in list_cascades(db, enabled_only=True):
        if c.entry_node_id != entry_node_id:
            continue
        exit_node = db.get_node(c.exit_node_id)
        if exit_node is None:
            raise ValueError(f"cascade exit node missing: {c.exit_node_id}")
        if not exit_node.host.strip():
            raise ValueError(f"cascade exit node {c.exit_node_id!r} has no host configured")
        outbounds.append({
            "type": "vless",
            "tag": f"node:{c.exit_node_id}",
            "server": exit_node.host.strip(),
            "server_port": c.transit_port,
            "uuid": c.transit_uuid,
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": c.transit_sni,
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": c.transit_public_key,
                    "short_id": c.transit_short_id,
                },
            },
        })
    return outbounds


def cascade_route_rules_for_entry(db: Database, entry_node_id: str, active_users: list[User]) -> list[dict[str, Any]]:
    """Build auth_user routing rules forwarding transit users to node:<exit_id>."""
    if not active_users:
        return []
    rules: list[dict[str, Any]] = []
    for c in list_cascades(db, enabled_only=True):
        if c.entry_node_id != entry_node_id:
            continue
        auth_users = [cascade_transit_user(u, c).name for u in active_users]
        rules.append({"auth_user": auth_users, "outbound": f"node:{c.exit_node_id}"})
    return rules


def cascade_extra_users_for_inbound(db: Database, ib: Inbound, active_users: list[User]) -> list[User]:
    """Return virtual transit users to inject into an eligible entry inbound."""
    if ib.protocol not in CASCADE_AUTH_USER_PROTOCOLS or not active_users:
        return []
    extra: list[User] = []
    for c in list_cascades(db, enabled_only=True):
        if c.entry_node_id != ib.node_id:
            continue
        for u in active_users:
            extra.append(cascade_transit_user(u, c))
    return extra


def render_cascade_endpoints_for_user(
    db: Database,
    user: User,
    *,
    disallowed: set[str],
    user_creds: dict[tuple[str, str], dict[str, Any]],
    calls_join_links: dict[str, tuple[str, ...]],
) -> list[EndpointSpec]:
    """Build one clean EndpointSpec per eligible entry inbound per active cascade (O(1) in users)."""
    cascades = list_cascades(db, enabled_only=True)
    if not cascades:
        return []
    nodes = {n.id: n for n in db.list_nodes() if n.in_subscription}
    inbounds_by_node: dict[str, list[Inbound]] = {}
    for ib in db.list_inbounds(enabled_only=True):
        if ib.id in disallowed or ib.protocol not in CASCADE_AUTH_USER_PROTOCOLS:
            continue
        inbounds_by_node.setdefault(ib.node_id, []).append(ib)

    out: list[EndpointSpec] = []
    for c in cascades:
        entry_node = nodes.get(c.entry_node_id)
        if entry_node is None or c.exit_node_id not in nodes:
            continue
        t_user = cascade_transit_user(user, c)
        for ib in inbounds_by_node.get(c.entry_node_id, []):
            driver = get_driver(ib.protocol)
            ctx = RenderContext(node=entry_node, user_creds=user_creds, calls_join_links=calls_join_links)
            for ep in driver.render_endpoints(ib, t_user, entry_node, ctx):
                if ep.kind == "calls" and not (ep.params.get("join_link") or ep.params.get("join_links")):
                    continue
                new_tag = f"{ep.tag}-via-{c.exit_node_id}"
                new_ob = dict(ep.singbox_outbound)
                if new_ob:
                    new_ob["tag"] = new_tag
                out.append(
                    EndpointSpec(
                        kind=ep.kind,
                        tag=new_tag,
                        name=f"{c.label} · {ib.name}",
                        server=ep.server,
                        port=ep.port,
                        node_id=entry_node.id,
                        params=dict(ep.params),
                        singbox_outbound=new_ob,
                    ),
                )
    return out


# --- WebSocket Hub ---


@dataclass
class NodeConnection:
    node_id: str
    ws: Any
    connected_at: int
    calls_pool: dict[str, dict[str, Any]] = field(default_factory=dict)


class NodeHub:
    """In-memory registry for connected hydra-node WebSocket agents."""

    def __init__(
        self,
        db: Database,
        ca: NodeCA,
        *,
        on_node_down: Callable[[Node], None] | None = None,
    ) -> None:
        self.db = db
        self.ca = ca
        self._on_node_down = on_node_down
        self._connections: dict[str, NodeConnection] = {}
        self._pending_acks: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lock = threading.Lock()

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def authenticate_ws(
        self,
        headers: Mapping[str, str],
        *,
        peer_cert_der: bytes | None = None,
    ) -> Node | None:
        """Authenticate an incoming /ws/node connection by mTLS cert or verified header."""
        norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}
        fp: str | None = None
        if peer_cert_der:
            try:
                cert = x509.load_der_x509_certificate(peer_cert_der)
                fp = self.ca.verify_client_cert_pem(cert.public_bytes(serialization.Encoding.PEM))
            except Exception:
                return None
        elif norm_headers.get("x-client-cert-pem") or norm_headers.get("x-ssl-client-cert"):
            raw_pem = urllib.parse.unquote(
                norm_headers.get("x-client-cert-pem") or norm_headers.get("x-ssl-client-cert") or "",
            )
            try:
                fp = self.ca.verify_client_cert_pem(raw_pem.encode("utf-8"))
            except ValueError:
                return None
        elif norm_headers.get("x-client-cert-fingerprint"):
            try:
                fp = normalize_fingerprint(norm_headers["x-client-cert-fingerprint"])
            except ValueError:
                return None
        if not fp:
            return None

        for node in self.db.list_nodes():
            if node.id == "local" or not node.agent_cert_fp:
                continue
            try:
                expected = normalize_fingerprint(node.agent_cert_fp)
            except ValueError:
                continue
            if hmac.compare_digest(expected, fp):
                return node
        return None

    def register(self, node_id: str, ws: Any, *, now: int | None = None) -> NodeConnection:
        ts = int(time.time()) if now is None else int(now)
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass
        conn = NodeConnection(node_id=node_id, ws=ws, connected_at=ts)
        with self._lock:
            self._connections[node_id] = conn
        return conn

    def unregister(self, node_id: str, ws: Any) -> None:
        with self._lock:
            cur = self._connections.get(node_id)
            if cur is not None and cur.ws is ws:
                self._connections.pop(node_id, None)

    def is_connected(self, node_id: str) -> bool:
        with self._lock:
            return node_id in self._connections

    def connected_node_ids(self) -> list[str]:
        with self._lock:
            return list(self._connections.keys())

    async def disconnect(self, node_id: str, code: int = 4403) -> None:
        with self._lock:
            conn = self._connections.pop(node_id, None)
        if conn is not None:
            try:
                await conn.ws.close(code=code)
            except Exception:
                pass

    def handle_message(self, node_id: str, msg: dict[str, Any], *, now: int | None = None) -> dict[str, Any] | None:
        """Process one JSON message received from a connected node."""
        ts = int(time.time()) if now is None else int(now)
        mtype = str(msg.get("type") or "")
        node = self.db.get_node(node_id)
        if node is None:
            return None

        if mtype == "ping":
            node.last_seen_at = ts
            self.db.upsert_node(node)
            return {"type": "pong", "ts": ts}

        if mtype == "hello":
            node.status = "online"
            node.last_seen_at = ts
            if not node.host and msg.get("host"):
                node.host = str(msg["host"]).strip()
            meta = dict(node.meta)
            for key in ("core_version", "boot_id", "os", "arch", "capabilities"):
                if key in msg:
                    meta[key] = msg[key]
            node.meta = meta
            self.db.upsert_node(node)
            return {"type": "hello_ack", "node_id": node_id, "ts": ts}

        if mtype == "stats":
            node.status = "online"
            node.last_seen_at = ts
            if "cpu_pct" in msg:
                node.cpu_pct = float(msg["cpu_pct"] or 0.0)
            if "ram_pct" in msg:
                node.ram_pct = float(msg["ram_pct"] or 0.0)
            if "disk_pct" in msg:
                node.disk_pct = float(msg["disk_pct"] or 0.0)
            if "uptime_sec" in msg:
                node.uptime_sec = int(msg["uptime_sec"] or 0)
            if "ping_ms" in msg and msg["ping_ms"] is not None:
                node.ping_ms = int(msg["ping_ms"])
            self.db.upsert_node(node)
            self._ingest_stats_deltas(node_id, msg.get("deltas"), ts)
            return None

        if mtype == "apply_ack":
            job_id = str(msg.get("job_id") or "")
            with self._lock:
                fut = self._pending_acks.pop(job_id, None)
            if fut is not None and not fut.done():
                fut.get_loop().call_soon_threadsafe(fut.set_result, dict(msg))
            return None

        if mtype == "call_pool":
            tag = str(msg.get("inbound_tag") or "")
            raw_pool = msg.get("pool") if isinstance(msg.get("pool"), dict) else msg
            links = [str(x).strip() for x in (raw_pool.get("join_links") or []) if str(x).strip()]
            redacted = dict(redact_config(raw_pool))
            with self._lock:
                conn = self._connections.get(node_id)
                if conn is not None and tag:
                    conn.calls_pool[tag] = {
                        "active_count": int(raw_pool.get("active_count") or len(links)),
                        "join_links": links,
                        "snapshot": redacted,
                        "updated_at": ts,
                    }
            return None

        return None

    def _ingest_stats_deltas(self, node_id: str, deltas: Any, ts: int) -> None:
        if not isinstance(deltas, list) or not deltas:
            return
        hour_bucket = (ts // 3600) * 3600
        day_bucket = (ts // 86400) * 86400
        ib_by_tag = {ib.tag: ib.id for ib in self.db.list_inbounds(node_id=node_id)}
        touched_users: dict[str, int] = {}

        for item in deltas:
            if not isinstance(item, dict):
                continue
            rx = max(0, int(item.get("rx") or item.get("rx_bytes") or 0))
            tx = max(0, int(item.get("tx") or item.get("tx_bytes") or 0))
            if rx == 0 and tx == 0:
                continue
            tag = str(item.get("inbound_tag") or "")
            uname = str(item.get("user") or "")
            ib_id = ib_by_tag.get(tag, "")
            user_id = ""
            if uname:
                base_name = uname.split("__via_", 1)[0]
                u = self.db.get_user_by_name(base_name)
                if u is not None:
                    user_id = u.id
                    touched_users[u.id] = touched_users.get(u.id, 0) + rx + tx
            self.db.add_traffic_delta(
                ts_bucket=hour_bucket,
                granularity="hour",
                node_id=node_id,
                user_id=user_id,
                inbound_id=ib_id,
                rx_bytes=rx,
                tx_bytes=tx,
            )
            self.db.add_traffic_delta(
                ts_bucket=day_bucket,
                granularity="day",
                node_id=node_id,
                user_id=user_id,
                inbound_id=ib_id,
                rx_bytes=rx,
                tx_bytes=tx,
            )

        for uid, inc in touched_users.items():
            user = self.db.get_user(uid)
            if user is None:
                continue
            user.used_bytes += inc
            if user.status == "active":
                if user.expires_at is not None and user.expires_at <= ts:
                    user.status = "expired"
                elif user.quota_bytes > 0 and user.used_bytes >= user.quota_bytes:
                    user.status = "quota_exceeded"
            self.db.update_user(user)

    async def push_apply(
        self,
        node_id: str,
        job_id: str,
        payload: dict[str, Any],
        *,
        timeout: float = 45.0,
    ) -> dict[str, Any]:
        with self._lock:
            conn = self._connections.get(node_id)
        if conn is None:
            raise RuntimeError(f"node {node_id!r} is not connected")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        with self._lock:
            self._pending_acks[job_id] = fut
        msg = {"type": "apply", "job_id": job_id, **payload}
        try:
            await conn.ws.send_json(msg)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            with self._lock:
                self._pending_acks.pop(job_id, None)

    def push_apply_sync(
        self,
        node_id: str,
        job_id: str,
        payload: dict[str, Any],
        *,
        timeout: float = 45.0,
    ) -> tuple[bool, str]:
        """Thread-safe bridge allowing ApplyEngine worker threads to push to remote nodes."""
        if not self.is_connected(node_id):
            return False, f"node {node_id!r} is offline"
        loop = self._loop
        if loop is None or loop.is_closed():
            return False, "node hub event loop is not running"
        try:
            future = asyncio.run_coroutine_threadsafe(
                self.push_apply(node_id, job_id, payload, timeout=timeout),
                loop,
            )
            ack = future.result(timeout=timeout + 2.0)
        except Exception as exc:
            return False, str(exc)
        ok = bool(ack.get("ok"))
        detail = str(ack.get("applied_hash") or "ok") if ok else str(ack.get("error") or "apply failed")
        return ok, detail

    async def send_call_rotate(self, node_id: str, inbound_tag: str, slot: int = -1) -> bool:
        with self._lock:
            conn = self._connections.get(node_id)
        if conn is None:
            return False
        await conn.ws.send_json({"type": "call_rotate", "inbound_tag": inbound_tag, "slot": int(slot)})
        return True

    async def send_sync_users(
        self,
        node_id: str,
        tag: str,
        payload: dict[str, Any],
        *,
        kick_removed: bool = True,
    ) -> bool:
        with self._lock:
            conn = self._connections.get(node_id)
        if conn is None:
            return False
        msg: dict[str, Any] = {"type": "sync_users", "tag": tag, "kick_removed": kick_removed}
        if "peers" in payload:
            msg["peers"] = list(payload["peers"])
        else:
            msg["users"] = list(payload.get("users") or [])
        await conn.ws.send_json(msg)
        return True

    def send_sync_users_sync(
        self,
        node_id: str,
        tag: str,
        payload: dict[str, Any],
        *,
        kick_removed: bool = True,
        timeout: float = 5.0,
    ) -> bool:
        if not self.is_connected(node_id):
            return False
        loop = self._loop
        if loop is None or loop.is_closed():
            return False
        try:
            fut = asyncio.run_coroutine_threadsafe(
                self.send_sync_users(node_id, tag, payload, kick_removed=kick_removed),
                loop,
            )
            return bool(fut.result(timeout=timeout))
        except Exception:
            return False

    async def send_kick(self, node_id: str, user: str = "", inbound: str = "") -> bool:
        with self._lock:
            conn = self._connections.get(node_id)
        if conn is None:
            return False
        await conn.ws.send_json({"type": "kick", "user": user, "inbound": inbound})
        return True

    def send_kick_sync(
        self,
        node_id: str,
        user: str = "",
        inbound: str = "",
        *,
        timeout: float = 5.0,
    ) -> bool:
        if not self.is_connected(node_id):
            return False
        loop = self._loop
        if loop is None or loop.is_closed():
            return False
        try:
            fut = asyncio.run_coroutine_threadsafe(
                self.send_kick(node_id, user=user, inbound=inbound),
                loop,
            )
            return bool(fut.result(timeout=timeout))
        except Exception:
            return False

    def healthy_calls_links(self) -> dict[str, tuple[str, ...]]:
        out: dict[str, tuple[str, ...]] = {}
        with self._lock:
            for conn in self._connections.values():
                for tag, info in conn.calls_pool.items():
                    if int(info.get("active_count") or 0) > 0:
                        links = tuple(str(x) for x in (info.get("join_links") or []) if x)
                        if links:
                            out[tag] = links
        return out

    def get_calls_pool_snapshot(self, node_id: str, inbound_tag: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connections.get(node_id)
            if conn is None:
                return None
            info = conn.calls_pool.get(inbound_tag)
            return dict(info["snapshot"]) if info else None

    def check_stale_nodes(self, stale_sec: int = 60, *, now: int | None = None) -> list[Node]:
        """Mark disconnected online remote nodes as offline once stale_sec has elapsed."""
        ts = int(time.time()) if now is None else int(now)
        newly_down: list[Node] = []
        for node in self.db.list_nodes():
            if node.id == "local" or node.status != "online":
                continue
            if self.is_connected(node.id):
                continue
            if node.last_seen_at is not None and ts - node.last_seen_at < stale_sec:
                continue
            node.status = "offline"
            self.db.upsert_node(node)
            newly_down.append(node)
            if self._on_node_down is not None:
                try:
                    self._on_node_down(node)
                except Exception:
                    pass
        return newly_down
