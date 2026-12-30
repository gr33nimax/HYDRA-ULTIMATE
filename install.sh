#!/usr/bin/env bash
# HYDRA — clean installer for Debian/Ubuntu VPS (zero Go or Node.js required on host).
#
# Usage:
#   sudo bash install.sh
#
# Optional environment overrides:
#   HYDRACORE_BIN=/path/to/sing-box      Use local prebuilt Hydracore binary
#   CADDY_L4_BIN=/path/to/caddy-l4       Use local prebuilt caddy-l4 binary
#   HYDRACORE_RELEASE_URL=https://...    Override Hydracore download URL
#   CADDY_L4_RELEASE_URL=https://...     Override caddy-l4 download URL
#   HYDRA_PANEL_PASSWORD=...             Set initial admin password non-interactively
#   HYDRA_REPO_DIR=/path/to/repo         Install Python package from local checkout
#   HYDRA_DOMAIN=panel.example.com       Or pass --domain panel.example.com

set -Eeuo pipefail
umask 022

PANEL_DOMAIN="${HYDRA_DOMAIN:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)
      PANEL_DOMAIN="$2"
      shift 2
      ;;
    --domain=*)
      PANEL_DOMAIN="${1#--domain=}"
      shift
      ;;
    -h|--help)
      echo "Usage: sudo bash install.sh [--domain panel.example.com]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: install.sh must be run as root" >&2
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture: ${ARCH_RAW}" >&2
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${HYDRA_REPO_DIR:-${SCRIPT_DIR}}"
OPT_DIR="/opt/hydra"
VENV_DIR="${OPT_DIR}/.venv"
DB_PATH="/var/lib/hydra/hydra.db"
LEGACY_STATE="/var/lib/hydra/state.json"

echo "[1/6] Installing minimal system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends python3 python3-venv python3-pip nftables curl ca-certificates
if ! command -v ffmpeg >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends ffmpeg || echo "warn: ffmpeg skipped (webcam decoy unavailable)"
fi

echo "[2/6] Preparing directories and hydra-media user..."
if ! id -u hydra-media >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin hydra-media
fi
install -d -m 0700 /var/lib/hydra /var/backups/hydra /etc/hydra /etc/sing-box /etc/caddy-l4
install -d -m 0750 /var/log/hydra /var/log/caddy-l4 /run/hydra /etc/nftables.d

install_binary() {
  local name="$1"
  local dest="$2"
  local local_override="$3"
  local download_url="$4"

  if [[ -n "${local_override}" ]]; then
    install -m 0755 "${local_override}" "${dest}"
    echo "  installed ${name} from ${local_override}"
    return 0
  fi
  if [[ -n "${download_url}" ]]; then
    local tmp
    tmp="$(mktemp)"
    curl -fsSL "${download_url}" -o "${tmp}"
    install -m 0755 "${tmp}" "${dest}"
    rm -f "${tmp}"
    echo "  downloaded ${name}"
    return 0
  fi
  if [[ -x "${dest}" ]]; then
    echo "  keeping existing ${dest}"
    return 0
  fi
  echo "error: ${name} binary missing; set local path or release URL env var" >&2
  exit 1
}

echo "[3/6] Installing prebuilt Hydracore and caddy-l4 binaries (${ARCH})..."
DEFAULT_HC_URL="https://github.com/gr33nimax/hydracore/releases/latest/download/sing-box-linux-${ARCH}"
DEFAULT_CADDY_URL="https://github.com/gr33nimax/HYDRA-ULTIMATE/releases/latest/download/caddy-l4-linux-${ARCH}"
install_binary "hydracore" "/usr/local/bin/sing-box" "${HYDRACORE_BIN:-}" "${HYDRACORE_RELEASE_URL:-${DEFAULT_HC_URL}}"
install_binary "caddy-l4" "/usr/local/bin/caddy-l4" "${CADDY_L4_BIN:-}" "${CADDY_L4_RELEASE_URL:-${DEFAULT_CADDY_URL}}"

echo "[4/6] Installing HYDRA Python package into ${VENV_DIR}..."
install -d -m 0755 "${OPT_DIR}"
python3 -m venv "${VENV_DIR}"
"${VENV_DIR}/bin/pip" install --quiet --upgrade pip
"${VENV_DIR}/bin/pip" install --quiet "${REPO_DIR}"
ln -sf "${VENV_DIR}/bin/hydra" /usr/local/bin/hydra
ln -sf "${VENV_DIR}/bin/hydrad" /usr/local/bin/hydrad
ln -sf "${VENV_DIR}/bin/hydra-node" /usr/local/bin/hydra-node

echo "[5/6] Installing systemd units (sing-box, caddy-l4, hydrad)..."
for unit in sing-box.service caddy-l4.service hydrad.service; do
  install -m 0644 "${REPO_DIR}/deploy/systemd/${unit}" "/etc/systemd/system/${unit}"
done
systemctl daemon-reload

echo "[6/6] Initializing database / migrating legacy state..."
PANEL_PATH=""
if [[ -f "${LEGACY_STATE}" && ! -f "${DB_PATH}" ]]; then
  echo "  detected legacy ${LEGACY_STATE}; running hydra migrate-legacy..."
  /usr/local/bin/hydra migrate-legacy --state "${LEGACY_STATE}" --db "${DB_PATH}"
fi
PANEL_PATH="$("${VENV_DIR}/bin/python" - "${DB_PATH}" "${HYDRA_PANEL_PASSWORD:-}" "${PANEL_DOMAIN}" <<'PY'
import secrets, sys
from hydra.cli import hash_password
from hydra.db import Database

db_path, init_pw, dom = sys.argv[1], sys.argv[2], sys.argv[3].strip()
db = Database(db_path)
try:
    panel = db.get_setting("panel", {})
    if not panel.get("secret_path"):
        panel["secret_path"] = f"/p/{secrets.token_hex(8)}"
    if dom:
        panel["domain"] = dom
        subs = db.get_setting("subscriptions", {})
        if not subs.get("domain"):
            subs["domain"] = dom
            db.set_setting("subscriptions", subs)
    if init_pw and not panel.get("password_hash"):
        if len(init_pw) < 8:
            raise SystemExit("HYDRA_PANEL_PASSWORD must be at least 8 characters")
        panel["password_hash"] = hash_password(init_pw)
    db.set_setting("panel", panel)
    print(f"{panel['secret_path'].rstrip('/')}/")
finally:
    db.close()
PY
)"

systemctl enable hydrad.service
systemctl restart hydrad.service

SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
SERVER_IP="${SERVER_IP:-<SERVER_IP>}"

echo ""
echo "HYDRA installed."
if [[ -n "${PANEL_DOMAIN}" ]]; then
  echo "  First login URL:  https://${PANEL_DOMAIN}${PANEL_PATH}"
  echo "  Next step:        run 'hydra apply' (or click Применить in the panel) so Caddy issues TLS."
else
  echo "  Panel listens on loopback 127.0.0.1:8448 until a domain is configured."
  echo "  SSH tunnel:       ssh -L 8448:127.0.0.1:8448 root@${SERVER_IP}"
  echo "  Open in browser:  http://127.0.0.1:8448${PANEL_PATH}"
fi
echo "  Check anytime:    hydra panel url"
