"""qWDTT: WireGuard-over-VK-TURN туннель через DTLS."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from hydra.contracts import BackupResource
from hydra.core.host import HOST
from hydra.core.state_models import User
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.plugins.wdtt.call_pool import build_qwdtt_link
from hydra.utils import firewall
from hydra.utils.net import local_ip, public_ip


BIN_PATH = Path("/usr/local/bin/wdtt-server")
CONFIG_DIR = Path("/etc/wdtt")
CONFIG_FILE = CONFIG_DIR / "config.json"
PASSWORDS_FILE = CONFIG_DIR / "passwords.json"
HEADLESS_DIR = CONFIG_DIR / "headless"
HEADLESS_COOKIES_DIR = Path("/etc/hydra/cookiesvk")
HEADLESS_COOKIES_FILE = HEADLESS_COOKIES_DIR / "cookies-vk.json"
HEADLESS_LINK_FILE = CONFIG_DIR / "qwdtt_link.txt"
HEADLESS_STATE_FILE = HEADLESS_DIR / "state.json"
HEADLESS_BIN_PATH = Path("/usr/local/bin/headless-vk-creator")
SERVICE_FILE = Path("/etc/systemd/system/wdtt.service")
HEADLESS_SERVICE_FILE = Path(
    "/etc/systemd/system/wdtt-headless-creator@.service",
)
SERVICE_NAME = "wdtt"
HEADLESS_CALL_COUNT = 4
HEADLESS_GITHUB_REPO = "kulikov0/whitelist-bypass"

DEFAULT_DTLS_PORT = 56000
DEFAULT_WG_PORT = 56001
DEFAULT_WG_SUBNET = "10.66.66.0/16"
WG_INTERFACE = "wdtt0"
WG_STATS_DIR = Path(f"/sys/class/net/{WG_INTERFACE}/statistics")
LOCAL_TUN_PORT = 9000
SYSTEM_PASSWORD = ""

GITHUB_REPO = "SpaceNeuroX/proxy-turn-vk-android"
SOURCE_URL = (
    f"https://github.com/{GITHUB_REPO}/archive/refs/heads/master.tar.gz"
)
GO_DL_URL = "https://go.dev/dl/"

SOURCE_EXTRACT_TIMEOUT = 120
GO_MODULE_TIMEOUT = 600
GO_BUILD_TIMEOUT = 900


@dataclass(frozen=True)
class WdttRuntimeObservation:
    """Immutable facts read from the WDTT host runtime."""

    installed: bool
    running: bool
    dtls_port: int = DEFAULT_DTLS_PORT
    wg_port: int = DEFAULT_WG_PORT
    main_password: str = ""
    admin_id: str = ""
    bot_token: str = ""


def _go_archive_sha256(filename: str) -> str | None:
    meta_url = f"{GO_DL_URL.rstrip('/')}/?mode=json&include=all"
    req = urllib.request.Request(meta_url, headers={"User-Agent": "HYDRA-WDTT"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        releases = json.loads(resp.read().decode("utf-8", errors="replace"))
    if not isinstance(releases, list):
        return None
    for release in releases:
        if not isinstance(release, dict):
            continue
        for item in release.get("files") or ():
            if isinstance(item, dict) and item.get("filename") == filename:
                digest = str(item.get("sha256") or "").strip().lower()
                if len(digest) == 64:
                    return digest
    return None


class WdttPlugin(BasePlugin):
    meta = PluginMeta(
        name="wdtt",
        description="qWDTT: WireGuard-over-VK-TURN туннель через DTLS",
        category=PluginCategory.TRANSPORT,
        version="2.0.0",
        needs_domain=False,
        central_apply=True,
        config_defaults=(
            ("dtls_port", DEFAULT_DTLS_PORT),
            ("wg_port", DEFAULT_WG_PORT),
        ),
        required_commands=("systemctl", "iptables"),
        actions=(
            "hot_reload",
            "save_client_link",
            "save_password_registry",
            "update_call_pool_artifact",
            "clear_call_pool_artifact",
        ),
        queries=(
            "observe_runtime",
            "password_registry",
            "public_server_ip",
            "qwdtt_call_pool_link",
            "manual_client_artifacts",
        ),
        manual_artifacts_query="manual_client_artifacts",
        subscription_enabled=False,
        backup_resources=(
            BackupResource(str(CONFIG_DIR), "tree"),
            BackupResource(str(SERVICE_FILE), "file"),
            BackupResource("/etc/sysctl.d/99-wdtt.conf", "file"),
        ),
    )

    def __init__(self):
        self._pending_cfg: dict | None = None

    @staticmethod
    def password_registry() -> dict:
        """Return a detached snapshot of the WDTT password registry."""
        empty = {
            "main_password": "",
            "admin_id": "",
            "bot_token": "",
            "passwords": {},
            "devices": {},
        }
        if not PASSWORDS_FILE.exists():
            return empty
        try:
            data = json.loads(PASSWORDS_FILE.read_text(encoding="utf-8"))
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return empty
        return data if isinstance(data, dict) else empty

    @staticmethod
    def save_password_registry(*, data: dict) -> bool:
        """Persist the complete registry atomically with private permissions."""
        if not isinstance(data, dict):
            raise TypeError("WDTT password registry must be a dictionary")
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        HOST.atomic_write(
            PASSWORDS_FILE,
            json.dumps(data, indent=2, ensure_ascii=False),
            mode=0o600,
        )
        return True

    @staticmethod
    def hot_reload() -> bool:
        """Ask the running WDTT process to reload its password registry."""
        result = HOST.run(["pidof", "wdtt-server"], capture_output=True, text=True)
        pids = result.stdout.split()
        if not pids:
            return False
        return HOST.run(["kill", "-HUP", *pids], capture_output=True).returncode == 0

    @staticmethod
    def public_server_ip() -> str:
        """Resolve the same preferred server address used by legacy links."""
        address = local_ip()
        if address and not address.startswith("127.") and address != "::1":
            return address
        address = public_ip()
        if address and not address.startswith("127.") and address != "::1":
            return address
        return "ВАШ_IP"

    @staticmethod
    def save_client_link(*, link: str, filename: str) -> str:
        """Save one generated qwdtt link inside the managed config directory."""
        if (
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", filename)
            or ".." in filename
            or not filename.endswith(".txt")
        ):
            raise ValueError("invalid WDTT client-link filename")
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        path = CONFIG_DIR / filename
        HOST.atomic_write(path, f"{link}\n", mode=0o600)
        return str(path)

    @staticmethod
    def _derive_password(uuid: str) -> str:
        from hydra.utils.crypto import derive_key

        return derive_key("wdtt-pass", uuid)

    @staticmethod
    def _installed() -> bool:
        return BIN_PATH.exists()

    @staticmethod
    def _install_service(
        dtls_port: int = DEFAULT_DTLS_PORT,
        wg_port: int = DEFAULT_WG_PORT,
        main_password: str = SYSTEM_PASSWORD,
        admin_id: str = "",
        bot_token: str = "",
    ) -> bool:
        SERVICE_FILE.write_text(
            "[Unit]\n"
            "Description=qWDTT — WireGuard over VK TURN\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            f"ExecStart={BIN_PATH} -config-dir {CONFIG_DIR} "
            f"-password {main_password} -listen 0.0.0.0:{dtls_port} -wg-port {wg_port} "
            + (f"-admin {admin_id} " if admin_id else "")
            + (f"-bot-token {bot_token} " if bot_token else "")
            + "\nRestart=always\nRestartSec=5\nNoNewPrivileges=true\n\n"
            "[Install]\nWantedBy=multi-user.target\n",
        )
        try:
            SERVICE_FILE.chmod(0o600)
        except OSError:
            pass
        if HOST.run(["systemctl", "daemon-reload"], capture_output=True).returncode != 0:
            return False
        return (
            HOST.run(["systemctl", "enable", SERVICE_NAME], capture_output=True).returncode
            == 0
        )

    @staticmethod
    def _fw_tool() -> str:
        if shutil.which("ufw"):
            r = HOST.run(["ufw", "status"], capture_output=True, text=True)
            if "Status: active" in r.stdout:
                return "ufw"
        return "iptables"

    @staticmethod
    def _masquerade_exists() -> bool:
        r = HOST.run(
            [
                "iptables", "-t", "nat", "-C", "POSTROUTING",
                "-s", DEFAULT_WG_SUBNET, "!", "-d", DEFAULT_WG_SUBNET,
                "-j", "MASQUERADE",
            ],
            capture_output=True,
        )
        return r.returncode == 0

    @staticmethod
    def _ipt_persist(self=None) -> None:
        firewall.persist()

    @staticmethod
    def _go_env() -> dict:
        e = dict(os.environ)
        e.setdefault("GOPATH", "/root/go")
        return e

    @staticmethod
    def _go_arch() -> str:
        m = platform.machine().lower()
        return {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
            m,
            "amd64",
        )

    @staticmethod
    def _go_required_version(gomod: Path) -> str:
        if gomod.exists():
            try:
                m = re.search(
                    r"^go\s+(\d+\.\d+(?:\.\d+)?)",
                    gomod.read_text(),
                    re.M,
                )
                if m:
                    return m.group(1)
            except Exception:
                pass
        return "1.21.0"

    @staticmethod
    def _ver_tuple(s: str) -> tuple:
        parts = re.findall(r"\d+", s)[:3]
        parts += ["0"] * (3 - len(parts))
        return tuple(int(p) for p in parts)

    def _headless_link_path(self) -> Path:
        return CONFIG_DIR / HEADLESS_LINK_FILE.name

    def update_call_pool_artifact(
        self,
        *,
        state: PluginStateAccess | None = None,
        hashes: list[str] | None = None,
        restore_link: str | None = None,
    ) -> dict[str, object]:
        link_path = self._headless_link_path()
        previous = self.qwdtt_call_pool_link()
        if restore_link is not None:
            normalized = str(restore_link).strip()
            if normalized and not normalized.startswith("qwdtt://config?"):
                raise ValueError("invalid qWDTT rollback link")
            if normalized:
                HOST.atomic_write(link_path, normalized + "\n", mode=0o600)
            else:
                HOST.remove_file(link_path, missing_ok=True)
            return {"ok": True, "previous_link": previous}
        if state is None or hashes is None:
            raise ValueError("state and VK call hashes are required")
        desired = state.protocols.get("wdtt")
        if desired is None or not desired.enabled:
            raise ValueError("qWDTT is disabled")
        try:
            data = json.loads(PASSWORDS_FILE.read_text(encoding="utf-8"))
            password = str(data.get("main_password", ""))
        except Exception:
            password = ""
        password = password or str(desired.config.get("main_password", SYSTEM_PASSWORD))
        server_ip = str(state.network.server_ip or public_ip())
        dtls_port = int(desired.config.get("dtls_port", DEFAULT_DTLS_PORT))
        link = build_qwdtt_link(
            server_ip,
            dtls_port,
            password,
            hashes,
            local_port=LOCAL_TUN_PORT,
        )
        HOST.atomic_write(link_path, link + "\n", mode=0o600)
        return {"ok": True, "previous_link": previous}

    def clear_call_pool_artifact(self) -> dict[str, object]:
        previous = self.qwdtt_call_pool_link()
        HOST.remove_file(self._headless_link_path(), missing_ok=True)
        return {"ok": True, "previous_link": previous}

    def qwdtt_call_pool_link(self) -> str:
        path = self._headless_link_path()
        try:
            return path.read_text(encoding="utf-8").strip() if path.exists() else ""
        except OSError:
            return ""

    def manual_client_artifacts(
        self,
        *,
        state: PluginStateAccess | None = None,
    ) -> list[dict]:
        del state
        link = self.qwdtt_call_pool_link()
        if not link:
            return []
        return [{
            "profile_name": "master",
            "profile_label": "Master · общая для всех пользователей",
            "links": [link],
        }]

    def observe_runtime(self) -> WdttRuntimeObservation:
        """Read host facts without changing desired state."""
        installed = self._installed()
        running = False
        if installed:
            r = HOST.run(
                ["systemctl", "is-active", SERVICE_NAME],
                capture_output=True,
                text=True,
            )
            running = r.stdout.strip() == "active"
        dtls_port = DEFAULT_DTLS_PORT
        wg_port = DEFAULT_WG_PORT
        if CONFIG_FILE.exists():
            try:
                cfg_data = json.loads(CONFIG_FILE.read_text())
                dtls_port = int(cfg_data.get("dtls_port", DEFAULT_DTLS_PORT))
                wg_port = int(cfg_data.get("wg_port", DEFAULT_WG_PORT))
            except Exception:
                pass
        main_password = ""
        admin_id = ""
        bot_token = ""
        if PASSWORDS_FILE.exists():
            try:
                pw_data = json.loads(PASSWORDS_FILE.read_text())
                main_password = str(pw_data.get("main_password", ""))
                admin_id = str(pw_data.get("admin_id", ""))
                bot_token = str(pw_data.get("bot_token", ""))
            except Exception:
                pass
        return WdttRuntimeObservation(
            installed=installed,
            running=running,
            dtls_port=dtls_port,
            wg_port=wg_port,
            main_password=main_password,
            admin_id=admin_id,
            bot_token=bot_token,
        )

    def status(self, state: PluginStateAccess | None = None) -> PluginStatus:
        runtime = self.observe_runtime()
        plugin_state = state.protocols.get(self.meta.name) if state else None
        if plugin_state is not None:
            enabled = plugin_state.enabled
        elif runtime.installed:
            enabled = (
                HOST.run(
                    ["systemctl", "is-enabled", SERVICE_NAME],
                    capture_output=True,
                ).returncode
                == 0
            )
        else:
            enabled = False
        return PluginStatus(
            installed=runtime.installed,
            enabled=enabled,
            running=runtime.running,
            port=runtime.dtls_port,
        )

    def traffic(self, state: PluginStateAccess) -> dict[str, int]:
        return {}

    def total_traffic(self, state: PluginStateAccess | None = None) -> int | None:
        """Возвращает общий RX+TX интерфейса без ложной per-user атрибуции."""
        try:
            rx = int((WG_STATS_DIR / "rx_bytes").read_text().strip())
            tx = int((WG_STATS_DIR / "tx_bytes").read_text().strip())
            return max(0, rx) + max(0, tx)
        except (OSError, TypeError, ValueError):
            return None

    def aggregate_traffic_snapshot(self, state: PluginStateAccess) -> int | None:
        """Expose the resettable interface total without fake attribution."""
        return self.total_traffic(state)

    def connected_clients(self, state: PluginStateAccess | None = None) -> list[dict]:
        return []

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        ps = state.protocols.get(self.meta.name)
        cfg = ps.config if ps else {}
        dtls_port = cfg.get("dtls_port", DEFAULT_DTLS_PORT)
        wg_port = cfg.get("wg_port", DEFAULT_WG_PORT)
        existing_data = {}
        if PASSWORDS_FILE.exists():
            try:
                existing_data = json.loads(PASSWORDS_FILE.read_text())
            except Exception:
                pass
        main_password = (
            str(cfg.get("main_password") or "").strip()
            or str(existing_data.get("main_password") or "").strip()
            or str(SYSTEM_PASSWORD or "").strip()
            or secrets.token_urlsafe(16)
        )
        admin_id = cfg.get("admin_id", existing_data.get("admin_id", ""))
        bot_token = cfg.get("bot_token", existing_data.get("bot_token", ""))
        passwords = existing_data.get("passwords", {})
        devices = existing_data.get("devices", {})
        self._pending_cfg = {
            "dtls_port": dtls_port,
            "wg_port": wg_port,
            "main_password": main_password,
            "admin_id": admin_id,
            "bot_token": bot_token,
            "passwords": passwords,
            "devices": devices,
        }
        return ConfigFragment(nft_tproxy_ifaces=[WG_INTERFACE])

    def snapshot(self, state: PluginStateAccess):
        sysctl = Path("/etc/sysctl.d/99-wdtt.conf")
        prev_port = None
        if CONFIG_FILE.exists():
            try:
                prev_port = int(
                    json.loads(CONFIG_FILE.read_text(encoding="utf-8")).get(
                        "dtls_port",
                        DEFAULT_DTLS_PORT,
                    ),
                )
            except Exception:
                pass
        return {
            "passwords": (
                PASSWORDS_FILE.read_bytes() if PASSWORDS_FILE.exists() else None
            ),
            "config": CONFIG_FILE.read_bytes() if CONFIG_FILE.exists() else None,
            "service": SERVICE_FILE.read_bytes() if SERVICE_FILE.exists() else None,
            "sysctl": sysctl.read_bytes() if sysctl.exists() else None,
            "dtls_port": prev_port,
            "running": (
                HOST.run(
                    ["systemctl", "is-active", SERVICE_NAME],
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                == "active"
            ),
        }

    def rollback(self, state: PluginStateAccess, snapshot) -> bool:
        previous = snapshot or {}
        sysctl = Path("/etc/sysctl.d/99-wdtt.conf")
        new_port = None
        if CONFIG_FILE.exists():
            try:
                new_port = int(
                    json.loads(CONFIG_FILE.read_text(encoding="utf-8")).get(
                        "dtls_port",
                        DEFAULT_DTLS_PORT,
                    ),
                )
            except Exception:
                pass
        prev_port = previous.get("dtls_port")
        for key, path, mode in (
            ("passwords", PASSWORDS_FILE, 0o600),
            ("config", CONFIG_FILE, 0o600),
            ("service", SERVICE_FILE, 0o600),
            ("sysctl", sysctl, 0o644),
        ):
            content = previous.get(key)
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                HOST.atomic_write(path, content, mode=mode)
        if prev_port is None and new_port is not None:
            self._fw_close_udp(new_port)
            self._remove_masquerade()
        elif (
            prev_port is not None
            and new_port is not None
            and int(prev_port) != int(new_port)
        ):
            self._fw_close_udp(int(new_port))
            self._fw_open_udp(int(prev_port))
        HOST.run(["systemctl", "daemon-reload"], capture_output=True)
        if previous.get("running"):
            return (
                HOST.run(
                    ["systemctl", "restart", SERVICE_NAME],
                    capture_output=True,
                ).returncode
                == 0
            )
        if previous.get("service") is not None:
            return (
                HOST.run(
                    ["systemctl", "stop", SERVICE_NAME],
                    capture_output=True,
                ).returncode
                == 0
            )
        return True

    def apply(self, state: PluginStateAccess) -> bool:
        if not self._pending_cfg:
            return False
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        dtls_port = self._pending_cfg["dtls_port"]
        wg_port = self._pending_cfg["wg_port"]
        main_password = self._pending_cfg["main_password"]
        admin_id = self._pending_cfg["admin_id"]
        bot_token = self._pending_cfg["bot_token"]
        passwords = self._pending_cfg["passwords"]
        devices = self._pending_cfg["devices"]
        pw_data = {
            "main_password": main_password,
            "admin_id": admin_id,
            "bot_token": bot_token,
            "passwords": passwords,
            "devices": devices,
        }
        PASSWORDS_FILE.write_text(
            json.dumps(pw_data, indent=2, ensure_ascii=False),
        )
        PASSWORDS_FILE.chmod(0o600)
        cfg = {
            "dtls_port": dtls_port,
            "wg_port": wg_port,
            "wg_subnet": DEFAULT_WG_SUBNET,
        }
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2))
        CONFIG_FILE.chmod(0o600)
        if (
            self._install_service(
                dtls_port,
                wg_port,
                main_password,
                admin_id,
                bot_token,
            )
            is False
        ):
            return False
        if (
            HOST.run(
                ["sysctl", "-w", "net.ipv4.ip_forward=1"],
                capture_output=True,
            ).returncode
            != 0
        ):
            return False
        sysctl = Path("/etc/sysctl.d/99-wdtt.conf")
        sysctl.write_text("net.ipv4.ip_forward = 1\n")
        if self._fw_open_udp(dtls_port) is False:
            return False
        if self._add_masquerade() is False:
            return False
        if HOST.run(["systemctl", "daemon-reload"], capture_output=True).returncode != 0:
            return False
        if (
            HOST.run(
                ["systemctl", "reload-or-restart", SERVICE_NAME],
                capture_output=True,
            ).returncode
            != 0
        ):
            return False
        time.sleep(2)
        return True

    def on_user_add(self, user: User, state: PluginStateAccess) -> None:
        pass

    def on_user_remove(self, user: User, state: PluginStateAccess) -> None:
        pass

    def on_user_block(self, user: User, state: PluginStateAccess) -> None:
        pass

    def generate_client_config(self, user: User, state: PluginStateAccess) -> str:
        return ""

    def client_link(self, user: User, state: PluginStateAccess) -> str:
        return ""

    def install(self) -> bool:
        if self._installed():
            return True
        print("  Сборка wdtt-server из исходников...")
        if not self._build_wdtt_server():
            print("  Не удалось собрать wdtt-server.")
            return False
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        return self._installed()

    def _configured_dtls_port(self) -> int:
        if CONFIG_FILE.exists():
            try:
                return int(
                    json.loads(CONFIG_FILE.read_text(encoding="utf-8")).get(
                        "dtls_port",
                        DEFAULT_DTLS_PORT,
                    ),
                )
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                pass
        return DEFAULT_DTLS_PORT

    def uninstall(self) -> bool:
        dtls_port = self._configured_dtls_port()
        HOST.run(["systemctl", "stop", SERVICE_NAME], capture_output=True)
        HOST.run(["systemctl", "disable", SERVICE_NAME], capture_output=True)
        if SERVICE_FILE.exists():
            SERVICE_FILE.unlink()
        HOST.run(["systemctl", "daemon-reload"], capture_output=True)
        HOST.run(["systemctl", "reset-failed"], capture_output=True)
        if BIN_PATH.exists():
            BIN_PATH.unlink()
        self._fw_close_udp(dtls_port)
        self._remove_masquerade()
        sysctl = Path("/etc/sysctl.d/99-wdtt.conf")
        if sysctl.exists():
            sysctl.unlink()
        if CONFIG_DIR.exists():
            shutil.rmtree(CONFIG_DIR, ignore_errors=True)
        return True

    def on_enable(self, state: PluginStateAccess) -> None:
        """Central apply prepares configuration and starts the service."""

    def on_disable(self, state: PluginStateAccess) -> None:
        dtls_port = self._configured_dtls_port()
        ps = state.protocols.get(self.meta.name)
        if ps and isinstance(ps.config, dict) and ps.config.get("dtls_port"):
            dtls_port = int(ps.config["dtls_port"])
        stopped = HOST.run(["systemctl", "stop", SERVICE_NAME], capture_output=True)
        if stopped.returncode != 0:
            raise RuntimeError("WDTT service could not be stopped")
        HOST.run(["systemctl", "disable", SERVICE_NAME], capture_output=True)
        self._fw_close_udp(dtls_port)
        self._remove_masquerade()

    def _fw_open_udp(self, port: int) -> bool:
        if self._fw_tool() == "ufw":
            r = HOST.run(["ufw", "status"], capture_output=True, text=True)
            if not re.search(f"^{port}/udp\\b.*ALLOW", r.stdout, re.MULTILINE):
                return (
                    HOST.run(
                        ["ufw", "allow", f"{port}/udp", "comment", "qWDTT DTLS"],
                        capture_output=True,
                    ).returncode
                    == 0
                )
            return True
        args = ["-p", "udp", "--dport", str(port), "-j", "ACCEPT"]
        r = HOST.run(["iptables", "-t", "filter", "-C", "INPUT", *args], capture_output=True)
        if r.returncode != 0:
            if (
                HOST.run(
                    ["iptables", "-t", "filter", "-I", "INPUT", "1", *args],
                    capture_output=True,
                ).returncode
                != 0
            ):
                return False
            self._ipt_persist()
        return True

    def _fw_close_udp(self, port: int) -> None:
        if shutil.which("ufw"):
            HOST.run(["ufw", "delete", "allow", f"{port}/udp"], capture_output=True)
        args = ["-p", "udp", "--dport", str(port), "-j", "ACCEPT"]
        for _ in range(5):
            r = HOST.run(
                ["iptables", "-t", "filter", "-C", "INPUT", *args],
                capture_output=True,
            )
            if r.returncode != 0:
                break
            HOST.run(
                ["iptables", "-t", "filter", "-D", "INPUT", *args],
                capture_output=True,
            )
        self._ipt_persist()

    def _add_masquerade(self) -> bool:
        if not self._masquerade_exists():
            if (
                HOST.run(
                    [
                        "iptables", "-t", "nat", "-A", "POSTROUTING",
                        "-s", DEFAULT_WG_SUBNET, "!", "-d", DEFAULT_WG_SUBNET,
                        "-j", "MASQUERADE",
                    ],
                    capture_output=True,
                ).returncode
                != 0
            ):
                return False
            self._ipt_persist()
        return True

    def _remove_masquerade(self) -> None:
        for _ in range(3):
            if not self._masquerade_exists():
                break
            HOST.run(
                [
                    "iptables", "-t", "nat", "-D", "POSTROUTING",
                    "-s", DEFAULT_WG_SUBNET, "!", "-d", DEFAULT_WG_SUBNET,
                    "-j", "MASQUERADE",
                ],
                capture_output=True,
            )
        self._ipt_persist()

    def _build_wdtt_server(self) -> bool:
        tmp = Path(tempfile.mkdtemp())
        try:
            archive = tmp / "master.tar.gz"
            print("  Скачиваю исходники qWDTT...")
            req = urllib.request.Request(
                SOURCE_URL,
                headers={"User-Agent": "HYDRA-WDTT"},
            )
            with (
                urllib.request.urlopen(req, timeout=60) as resp,
                archive.open("wb") as out,
            ):
                shutil.copyfileobj(resp, out)
            print("  Распаковываю...")
            HOST.run(
                ["tar", "-xzf", str(archive), "-C", str(tmp)],
                capture_output=True,
                check=True,
                timeout=SOURCE_EXTRACT_TIMEOUT,
            )
            src_dirs = list(tmp.glob("proxy-turn-vk-android-*"))
            if not src_dirs:
                print("  Не найдена директория с исходниками.")
                return False
            src_dir = src_dirs[0]
            gomod = src_dir / "go.mod"
            required = self._go_required_version(gomod)
            go = self._ensure_go(required)
            if not go:
                print(f"  Не удалось установить Go {required}+.")
                return False
            print("  Разрешаю зависимости Go-модуля...")
            r = HOST.run(
                [go, "mod", "tidy"],
                capture_output=True,
                text=True,
                cwd=str(src_dir),
                env=self._go_env(),
                timeout=GO_MODULE_TIMEOUT,
            )
            if r.returncode != 0:
                print(f"  go mod tidy: {(r.stderr or '')[:300]}")
                return False
            print("  Компилирую wdtt-server...")
            package = "./server" if (src_dir / "server" / "main.go").exists() else "."
            env = {
                **self._go_env(),
                "CGO_ENABLED": "0",
                "GOOS": "linux",
                "GOARCH": self._go_arch(),
            }
            r = HOST.run(
                [go, "build", "-o", str(tmp / "wdtt-server"), "-ldflags", "-s -w", package],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(src_dir),
                timeout=GO_BUILD_TIMEOUT,
            )
            if r.returncode != 0:
                print(f"  Ошибка компиляции: {(r.stderr or '')[:300]}")
                return False
            built = tmp / "wdtt-server"
            if not built.exists():
                print("  Бинарник не создан.")
                return False
            BIN_PATH.parent.mkdir(parents=True, exist_ok=True)
            if BIN_PATH.exists():
                try:
                    BIN_PATH.unlink()
                except Exception:
                    pass
            shutil.copy2(str(built), str(BIN_PATH))
            BIN_PATH.chmod(0o755)
            print(f"  wdtt-server установлен: {BIN_PATH}")
            return True
        except Exception as e:
            print(f"  Ошибка: {e}")
            return False
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _check_go(self) -> str | None:
        go = (
            "/usr/local/bin/go"
            if Path("/usr/local/bin/go").exists()
            else shutil.which("go")
        )
        if go:
            r = HOST.run([go, "version"], capture_output=True, text=True)
            if r.returncode == 0:
                return go
        return None

    def _go_installed_version(self, go: str) -> tuple:
        r = HOST.run([go, "version"], capture_output=True, text=True)
        m = re.search(r"go(\d+\.\d+(?:\.\d+)?)", r.stdout or "")
        if not m:
            return (0, 0, 0)
        parts = re.findall(r"\d+", m.group(1))[:3]
        parts += ["0"] * (3 - len(parts))
        return tuple(int(p) for p in parts)

    def _ensure_go(self, required: str) -> str | None:
        go = self._check_go()
        if go and self._go_installed_version(go) >= self._ver_tuple(required):
            return go
        print(f"  Нужен Go {required}+, устанавливаю...")
        return self._install_go_toolchain(required)

    def _install_go_toolchain(self, required: str) -> str | None:
        arch = self._go_arch()
        try:
            req = urllib.request.Request(
                "https://go.dev/VERSION?m=text",
                headers={"User-Agent": "HYDRA-WDTT"},
            )
            with urllib.request.urlopen(req, timeout=15) as r:
                version = r.read().decode("utf-8", errors="replace").splitlines()[0].strip()
            if not version.startswith("go"):
                version = f"go{required}"
        except Exception:
            version = f"go{required}"
        filename = f"{version}.linux-{arch}.tar.gz"
        url = f"{GO_DL_URL}{filename}"
        try:
            expected_sha256 = _go_archive_sha256(filename)
        except Exception as e:
            print(f"  Не удалось получить SHA-256 для {filename}: {e}")
            return None
        if not expected_sha256:
            print(f"  Контрольная сумма SHA-256 для {filename} не найдена.")
            return None
        print(f"  Скачиваю {version} ({arch})...")
        tmp_dir = Path(tempfile.mkdtemp(prefix="hydra-go-"))
        tarball = tmp_dir / filename
        try:
            try:
                dl_req = urllib.request.Request(url, headers={"User-Agent": "HYDRA-WDTT"})
                with (
                    urllib.request.urlopen(dl_req, timeout=120) as resp,
                    tarball.open("wb") as out,
                ):
                    shutil.copyfileobj(resp, out)
            except Exception as e:
                print(f"  Не удалось скачать Go: {e}")
                return None
            actual_sha256 = hashlib.sha256(tarball.read_bytes()).hexdigest().lower()
            if actual_sha256 != expected_sha256:
                print(
                    f"  Ошибка контрольной суммы {filename}: "
                    f"ожидалось {expected_sha256}, получено {actual_sha256}.",
                )
                return None
            go_dir = Path("/usr/local/go")
            if go_dir.exists():
                HOST.run(["rm", "-rf", str(go_dir)], capture_output=True)
            r = HOST.run(
                ["tar", "-C", "/usr/local", "-xzf", str(tarball)],
                capture_output=True,
            )
            if r.returncode != 0:
                print("  Не удалось распаковать Go.")
                return None
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        for exe in ("go", "gofmt"):
            src = go_dir / "bin" / exe
            dst = Path("/usr/local/bin") / exe
            if src.exists():
                try:
                    if dst.exists() or dst.is_symlink():
                        dst.unlink()
                    dst.symlink_to(src)
                except Exception:
                    pass
        return self._check_go()
