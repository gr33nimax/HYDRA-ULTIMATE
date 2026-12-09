"""mtproto.zig transport plugin."""

from __future__ import annotations

import json
import re
import shutil
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

from hydra.contracts import BackupResource, ConfigFragment
from hydra.core.host import HOST
from hydra.core.state_models import User
from hydra.plugins.base import BasePlugin, HealthResult, PluginCategory, PluginMeta, PluginStatus
from hydra.plugins.context import PluginStateAccess
from hydra.plugins.decoy_support import DecoyThemeSupport
from hydra.utils.downloader import verify_elf
from hydra.utils.net import public_ip

from . import bridge_probe, configuration, runtime, web_runtime
from .configuration import (
    BIN_PATH,
    CONFIG_DIR,
    CONFIG_FILE,
    GITHUB_REPO,
    INTERNAL_PORT,
    ROUTE_KEY,
    SERVICE_FILE,
    SERVICE_NAME,
    TOTALS_FILE,
    WEB_SERVICE_FILE,
    WEB_SERVICE_NAME,
    WORK_DIR,
    derive_secret,
    derive_username,
)


_NUM = r"([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"
_LABEL = r'((?:\\.|[^"\\])*)'

_METRIC = re.compile(
    rf'^mtproto_user_(?:client_to_upstream|upstream_to_client)_bytes_total\{{[^}}]*user="{_LABEL}"[^}}]*\}}\s+{_NUM}$'
)
_METRIC_TX = re.compile(
    rf'^mtproto_user_client_to_upstream_bytes_total\{{[^}}]*user="{_LABEL}"[^}}]*\}}\s+{_NUM}$'
)
_METRIC_RX = re.compile(
    rf'^mtproto_user_upstream_to_client_bytes_total\{{[^}}]*user="{_LABEL}"[^}}]*\}}\s+{_NUM}$'
)
_METRIC_ACTIVE = re.compile(
    rf'^mtproto_user_connections_active\{{[^}}]*user="{_LABEL}"[^}}]*\}}\s+{_NUM}$'
)


def _normalize_metric_user(raw: str) -> str:
    """Unescape Prometheus string labels and strip TOML-quoted outer quotes."""
    unescaped = re.sub(r'\\(["\\n])', lambda match: "\n" if match[1] == "n" else match[1], raw)
    if len(unescaped) >= 2 and unescaped[0] == '"' and unescaped[-1] == '"':
        return unescaped[1:-1]
    return unescaped


def fetch_metrics(*, url: str = "http://127.0.0.1:9400/metrics") -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=2) as response:
        return response.read().decode("utf-8")


def parse_metrics(text: str) -> dict[str, int]:
    totals: dict[str, int] = {}
    for line in text.splitlines():
        match = _METRIC.match(line.strip())
        if match:
            try:
                user_key = _normalize_metric_user(match[1])
                totals[user_key] = totals.get(user_key, 0) + int(float(match[2]))
            except ValueError:
                continue
    return totals


def parse_connections(text: str) -> dict[str, dict[str, int]]:
    """Parse per-user active connection gauges and directional byte counters."""
    stats: dict[str, dict[str, int]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        for regex, key in (
            (_METRIC_ACTIVE, "connections"),
            (_METRIC_RX, "rx"),
            (_METRIC_TX, "tx"),
        ):
            match = regex.match(line)
            if not match:
                continue
            try:
                value = max(0, int(float(match[2])))
            except ValueError:
                break
            user_key = _normalize_metric_user(match[1])
            entry = stats.setdefault(user_key, {"connections": 0, "rx": 0, "tx": 0})
            entry[key] += value
            break
    return {name: entry for name, entry in stats.items() if entry["connections"] > 0}


def observe_connections(
    state: PluginStateAccess,
    *,
    metrics: Callable[[], str] | None = None,
) -> list[dict]:
    """Return active mtproto_zig client sessions mapped to HYDRA users."""
    reader = fetch_metrics if metrics is None else metrics
    try:
        parsed = parse_connections(reader())
    except (OSError, ValueError, urllib.error.URLError):
        return []
    if not parsed:
        return []
    rows: list[dict] = []
    for user in state.users:
        entry = parsed.get(derive_username(user.uuid))
        if not entry:
            continue
        rows.append(
            {
                "email": user.email,
                "online": True,
                "rx": entry["rx"],
                "tx": entry["tx"],
                "connections": entry["connections"],
                "last_handshake": 0,
            }
        )
    return rows


def _load_totals(path: Path) -> dict[str, dict[str, int]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return {key: {name: int(amount) for name, amount in entry.items()} for key, entry in value.items()}
    except (OSError, ValueError, TypeError):
        return {"last": {}, "total": {}}


def _by_email(state: PluginStateAccess, totals: dict[str, int]) -> dict[str, int]:
    result: dict[str, int] = {}
    for user in state.users:
        username = derive_username(user.uuid)
        if username in totals:
            result[user.email] = totals[username]
    return result


def observe_traffic(
    state: PluginStateAccess, *, totals_file: Path, metrics: Callable[[], str] = fetch_metrics
) -> tuple[dict[str, int] | None, str]:
    """Return per-user cumulative totals, or ``None`` when the source is unusable."""
    saved = _load_totals(totals_file)
    try:
        current = parse_metrics(metrics())
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return None, f"metrics недоступны ({exc.__class__.__name__})"
    if not current:
        return None, "нет поддерживаемых серий mtproto_user_*"
    if not _by_email(state, current):
        return None, "метки пользователей не совпадают с состоянием"
    last, total = saved.get("last", {}), saved.get("total", {})
    for name, value in current.items():
        previous = last.get(name)
        delta = value if previous is None or value < previous else value - previous
        total[name] = total.get(name, 0) + delta
    totals_file.parent.mkdir(parents=True, exist_ok=True)
    pending = totals_file.with_suffix(".pending")
    pending.write_text(json.dumps({"last": current, "total": total}, sort_keys=True), encoding="utf-8")
    pending.replace(totals_file)
    return _by_email(state, total), ""


class MtprotoZigPlugin(DecoyThemeSupport, BasePlugin):
    decoy_default_theme = "landing"
    meta = PluginMeta(
        name="mtproto_zig",
        display_name="MTProto Zig",
        description="mtproto.zig FakeTLS MTProxy",
        category=PluginCategory.TRANSPORT,
        needs_domain=True,
        required_commands=("systemctl",),
        actions=("update_binary",),
        commands=("set_domain", "set_web_settings", "set_decoy_theme"),
        tls_domain_source="protocol",
        connection_source="plugin",
        config_defaults=(
            (ROUTE_KEY, configuration.route_metadata()),
            ("decoy_theme", "landing"),
        ),
        backup_resources=(
            BackupResource(str(CONFIG_DIR), "tree"),
            BackupResource(str(WORK_DIR), "tree"),
            BackupResource(str(SERVICE_FILE), "file"),
            BackupResource(str(WEB_SERVICE_FILE), "file"),
        ),
    )

    def __init__(self) -> None:
        self._pending_config: str | None = None
        self._install_failure = ""
        self._apply_failure = ""
        self._public_dir = ""
        self._decoy_failure = ""
        self._traffic_reason = ""

    def install(self) -> bool:
        self._install_failure = ""
        if not self._installed() and not runtime.download_binary(
            host=HOST,
            repo=GITHUB_REPO,
            binary=BIN_PATH,
            on_failure=self._note_install_failure,
        ):
            return False
        if not runtime.ensure_service_user(HOST):
            self._note_install_failure("не удалось создать сервисного пользователя mtproto-zig")
            return False
        if not runtime.write_service(
            host=HOST,
            service_file=SERVICE_FILE,
            binary=BIN_PATH,
            config=CONFIG_FILE,
            work_dir=WORK_DIR,
            service=SERVICE_NAME,
            on_failure=self._note_install_failure,
        ):
            if not self._install_failure:
                self._note_install_failure("не удалось записать systemd-юнит mtproto-zig")
            return False
        return True

    def install_failure(self) -> str:
        """Redacted stage of the last failed install, for operator diagnostics."""
        return self._install_failure

    def apply_failure(self) -> str:
        """Redacted stage of the last failed apply, for operator diagnostics."""
        return self._apply_failure

    def _note_install_failure(self, stage: str) -> None:
        self._install_failure = stage

    def uninstall(self) -> bool:
        runtime.uninstall_web(
            host=HOST,
            service=WEB_SERVICE_NAME,
            service_file=WEB_SERVICE_FILE,
        )
        return runtime.uninstall(
            host=HOST,
            service=SERVICE_NAME,
            service_file=SERVICE_FILE,
            binary=BIN_PATH,
            directories=(CONFIG_DIR, WORK_DIR),
        )

    def needs_tls_domain(self, state: PluginStateAccess) -> bool:
        """FakeTLS owns the handshake; Caddy only routes its SNI."""
        del state
        return False

    def certificate_requirements(self, state: PluginStateAccess) -> tuple[tuple[str, str, str], ...]:
        """Additional public certificates as ``(domain, cert_key, key_key)`` pairs."""
        config = self._config(state)
        if not configuration.web_active(config):
            return ()
        domain = configuration.web_domain(config)
        if not domain:
            raise ValueError("Для WEB-режима MTProto Zig нужен отдельный домен релея")
        return ((domain, "web_cert_file", "web_key_file"),)

    def set_domain(
        self,
        state: PluginStateAccess,
        domain: str,
        confirm_change: object = False,
    ) -> bool:
        """Persist the FakeTLS cover domain; the WEB relay domain is untouched."""
        return configuration.set_cover_domain(state, domain, confirm_change)

    def set_web_settings(
        self,
        state: PluginStateAccess,
        mode: str,
        domain: str = "",
        confirm_host_change: object = False,
    ) -> bool:
        """Persist the WEB access mode and the route set it requires."""
        return configuration.set_web_settings(state, mode, domain, confirm_host_change)

    def prepare_node_config(self, state: PluginStateAccess, config: dict) -> bool:
        """Make the FakeTLS cover and WEB relay material match a node's public settings."""
        return configuration.apply_node_config(state, config)

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        self._pending_config, fragment = configuration.plan_configuration(state)
        return fragment

    def apply(self, state: PluginStateAccess) -> bool:
        """Apply the data plane, then stage the WEB relay it advertises."""
        self._apply_failure = ""
        self._public_dir, self._decoy_failure = "", ""
        config = self._config(state)
        pending = self._pending_config
        if configuration.web_active(config):
            pending, self._public_dir, self._decoy_failure = configuration.plan_cover_site(
                state,
                self.decoy_theme(state),
            )
        elif pending is None:
            pending, _ = configuration.plan_configuration(state)
        applied = runtime.apply(
            pending,
            host=HOST,
            config_file=CONFIG_FILE,
            work_dir=WORK_DIR,
            service=SERVICE_NAME,
            binary=BIN_PATH,
            on_failure=self._note_apply_failure,
        )
        if not applied:
            return False
        if not configuration.web_active(config):
            return web_runtime.stop(
                host=HOST,
                service=WEB_SERVICE_NAME,
                service_file=WEB_SERVICE_FILE,
                on_failure=self._note_apply_failure,
            )
        return web_runtime.apply(
            host=HOST,
            binary=BIN_PATH,
            config_file=CONFIG_FILE,
            work_dir=WORK_DIR,
            service=WEB_SERVICE_NAME,
            service_file=WEB_SERVICE_FILE,
            proxy_service=SERVICE_NAME,
            on_failure=self._note_apply_failure,
        )

    def finalize_apply(self, state: PluginStateAccess) -> bool:
        """Prove the WEB path through the rebuilt frontend before narrowing access."""
        config = self._config(state)
        mode = configuration.web_mode(config)
        if mode == "off":
            return True
        capability = configuration.bridge_capability_for(state)
        if not capability:
            if mode != "web-only":
                return True
            self._note_apply_failure(
                "WEB-мост нельзя проверить: нет ни одного активного пользователя",
            )
            return False
        domain = configuration.web_domain(config)
        healthy, reason = runtime.ready_probe(
            lambda: bridge_probe.probe_bridge(domain, capability=capability),
        )
        if not healthy:
            self._note_apply_failure(f"WEB-мост не подтверждён: {reason}")
            return False
        if mode != "web-only":
            return True
        committed, _fragment = configuration.plan_configuration(state, web_only=True, public_dir=self._public_dir)
        return runtime.apply(
            committed,
            host=HOST,
            config_file=CONFIG_FILE,
            work_dir=WORK_DIR,
            service=SERVICE_NAME,
            binary=BIN_PATH,
            on_failure=self._note_apply_failure,
        )

    @staticmethod
    def _config(state: PluginStateAccess) -> dict:
        protocol = state.protocols.get("mtproto_zig")
        return dict(protocol.config) if protocol else {}

    def _note_apply_failure(self, stage: str) -> None:
        self._apply_failure = stage

    def snapshot(self, state: PluginStateAccess) -> dict:
        """Capture both units fresh: a stale capture must never drive a rollback."""
        del state
        snap = runtime.snapshot(config_file=CONFIG_FILE, service_file=SERVICE_FILE, running=self.status().running)
        snap["web"] = web_runtime.snapshot(
            service_file=WEB_SERVICE_FILE,
            running=web_runtime.running(HOST, WEB_SERVICE_NAME),
        )
        return snap

    def rollback(self, state: PluginStateAccess, snapshot) -> bool:
        del state
        restored = runtime.rollback(
            snapshot, host=HOST, config_file=CONFIG_FILE, service_file=SERVICE_FILE, service=SERVICE_NAME
        )
        return (
            web_runtime.rollback(
                (snapshot or {}).get("web"),
                host=HOST,
                service=WEB_SERVICE_NAME,
                service_file=WEB_SERVICE_FILE,
            )
            and restored
        )

    def on_user_add(self, user: User, state: PluginStateAccess) -> None:
        del state
        user.credentials.setdefault("mtproto_zig", {}).update(
            username=derive_username(user.uuid), secret=derive_secret(user.uuid)
        )

    def on_enable(self, state: PluginStateAccess) -> None:
        del state
        HOST.run(["systemctl", "enable", SERVICE_NAME], capture_output=True)

    def on_disable(self, state: PluginStateAccess) -> None:
        del state
        HOST.run(["systemctl", "disable", "--now", SERVICE_NAME], capture_output=True)
        web_runtime.stop(
            host=HOST,
            service=WEB_SERVICE_NAME,
            service_file=WEB_SERVICE_FILE,
            on_failure=self._note_apply_failure,
        )

    def client_link(self, user: User, state: PluginStateAccess) -> str:
        return configuration.client_link(user, state, resolve_public_ip=public_ip)

    def client_links(self, user: User, state: PluginStateAccess) -> list[str]:
        return configuration.client_links(user, state, resolve_public_ip=public_ip)

    def generate_client_config(self, user: User, state: PluginStateAccess) -> str:
        return configuration.generate_client_config(self.client_link(user, state))

    def status(self, state: PluginStateAccess | None = None) -> PluginStatus:
        installed = self._installed()
        result = (
            HOST.run(["systemctl", "is-active", SERVICE_NAME], capture_output=True, text=True) if installed else None
        )
        unit_state = (result.stdout or "").strip() if result else ""
        running = bool(result and result.returncode == 0 and unit_state == "active")
        config = self._config(state) if state is not None else {}
        ps = state.protocols.get(self.meta.name) if state is not None else None
        enabled = bool(ps and ps.enabled) if state is not None else CONFIG_FILE.exists()
        mode = configuration.web_mode(config)
        info: dict = {
            "traffic_file": str(TOTALS_FILE),
            "traffic_source": self._traffic_reason or "ok",
            "state": unit_state,
            "web_mode": mode,
        }
        if mode == "off":
            info["link_mode"] = "direct FakeTLS"
            return PluginStatus(installed=installed, enabled=enabled, running=running, port=INTERNAL_PORT, info=info)
        web_state, _web_result = web_runtime.service_state(HOST, WEB_SERVICE_NAME)
        info.update({
            "web_domain": configuration.web_domain(config),
            "web_state": web_state,
            "decoy_site": self._decoy_failure or "ok",
            "link_mode": "WEB bridge only" if mode == "web-only" else "FakeTLS + WEB bridge",
        })
        return PluginStatus(
            installed=installed, enabled=enabled, running=running and web_state == "active", port=INTERNAL_PORT, info=info
        )

    def healthcheck_for_state(self, state: PluginStateAccess) -> HealthResult:
        """Name the unit state and where to look when mtproto-zig is not running."""
        current = self.status(state)
        if current.running:
            decoy = str(current.info.get("decoy_site", "") or "")
            if decoy and decoy != "ok":
                return HealthResult(True, decoy, "warning")
            reason = str(current.info.get("traffic_source", "") or "")
            if reason and reason != "ok":
                return HealthResult(
                    True,
                    f"источник трафика недоступен: {reason}",
                    "warning",
                )
            return HealthResult(True)
        web_state = str(current.info.get("web_state", "") or "")
        if web_state and web_state != "active":
            return HealthResult(
                False,
                f"служба {WEB_SERVICE_NAME} не активна (state={web_state}): смотрите journalctl -u {WEB_SERVICE_NAME}",
                "error",
            )
        unit_state = str(current.info.get("state", "") or "unknown")
        return HealthResult(
            False,
            f"служба {SERVICE_NAME} не активна (state={unit_state}): смотрите journalctl -u {SERVICE_NAME}",
            "error",
        )

    def connected_clients(self, state: PluginStateAccess | None = None) -> list[dict]:
        """Return active mtproto_zig client sessions from Prometheus metrics."""
        if state is None:
            return []
        return observe_connections(state)

    def traffic(self, state: PluginStateAccess) -> dict[str, int]:
        if any(
            isinstance(user.credentials.get(self.meta.name), dict)
            and "traffic_used_bytes" in user.credentials.get(self.meta.name, {})
            for user in state.users
        ):
            return super().traffic(state)
        return self.traffic_snapshot(state) or {}

    def traffic_snapshot(self, state: PluginStateAccess) -> dict[str, int] | None:
        """Read the cumulative metrics counters; ``None`` means unavailable."""
        totals, reason = observe_traffic(state, totals_file=TOTALS_FILE)
        self._traffic_reason = reason
        return totals

    def traffic_source_reason(self, state: PluginStateAccess) -> str:
        """Reason the last counter scrape failed; empty when it succeeded."""
        del state
        return self._traffic_reason

    def update_binary(self) -> bool:
        return runtime.download_binary(host=HOST, repo=GITHUB_REPO, binary=BIN_PATH)

    @staticmethod
    def _installed() -> bool:
        candidate = BIN_PATH if BIN_PATH.exists() else (Path(found) if (found := shutil.which("mtproto-zig")) else None)
        return bool(candidate and verify_elf(candidate))
