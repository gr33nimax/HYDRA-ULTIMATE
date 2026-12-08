"""AntiDPI plugin implementation without mixins or subclass hacks."""

# audit: allow-generated-runtime-subprocess
from __future__ import annotations

import ipaddress
import os
import queue
import subprocess
import threading
import time
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hydra.contracts import BackupResource
from hydra.contracts.coercion import as_float as _as_float, as_int as _as_int
from hydra.core.host import HOST
from hydra.core.install_layout import project_root
from hydra.core.state_models import AppState
from hydra.plugins.antidpi import management
from hydra.plugins.antidpi.firewall import SET_V4, SET_V6
from hydra.plugins.antidpi.model import (
    BAN_NOTIFICATION_COOLDOWN,
    MAX_SCORE_ENTRIES,
    Observation,
    active_bans,
    get_ban_duration,
    is_enforcement_evidence,
    is_whitelisted,
    observe_state,
    prune_runtime_state as _prune_runtime_state,
    record_automatic_ban,
    record_ban_failure,
    track_notification,
)
from hydra.plugins.antidpi.runtime import (
    AntiDPIRuntime,
    AntiDPIStateCorruptError,
    AntiDPIStateStore,
    RuntimePaths,
    lock_state_file,
)
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    HealthResult,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.plugins.context import PluginStateAccess
from hydra.utils.net import host_ip_addresses

STATE_FILE = Path("/var/lib/hydra/antidpi.json")
SCRIPT_FILE = Path("/usr/local/bin/hydra-antidpi.py")
SERVICE_FILE = Path("/etc/systemd/system/hydra-antidpi.service")
AWG_DEBUG_SERVICE = Path(
    "/etc/systemd/system/hydra-awg-antidpi-debug.service",
)
AWG_DEBUG_PATHS = (
    Path("/sys/kernel/debug/dynamic_debug/control"),
    Path("/proc/dynamic_debug/control"),
)
PROJECT_ROOT = project_root(Path(__file__).resolve().parents[3])
LOCK_FILE = STATE_FILE.with_suffix(".lock")
CURSOR_FILE = STATE_FILE.with_suffix(".cursor")

COLLECTOR_HEARTBEAT_STALE = 600.0

SecurityNotifier = Callable[..., bool]
BanAddressProvider = Callable[[], Iterable[str]]
SecurityContextProvider = Callable[[str], Iterable[tuple[str, object]]]


def _is_true(value: object) -> bool:
    """Return True only for the JSON boolean ``true``."""
    return isinstance(value, bool) and value


def _is_false(value: object) -> bool:
    """Return True only for the JSON boolean ``false``."""
    return isinstance(value, bool) and not value


def _notifications_disabled(
    component: str,
    action: str,
    fields: Iterable[tuple[str, object]],
    **options: object,
) -> bool:
    """Null outbound port used by isolated plugin instances and unit tests."""
    del component, action, fields, options
    return False


def _security_context_disabled(
    address: str,
) -> tuple[tuple[str, object], ...]:
    del address
    return ()


def _run(command: list[str], *, text: bool = False, timeout: int = 20):
    """Compatibility command seam backed by the injected host adapter."""
    try:
        return HOST.run(command, text=text, timeout=timeout)
    except Exception as exc:
        return subprocess.CompletedProcess(
            command,
            1,
            stdout="" if text else b"",
            stderr=str(exc),
        )


def prune_runtime_state(data: dict, *, now: float | None = None) -> None:
    """Compatibility wrapper that honors a patched entry limit."""
    _prune_runtime_state(
        data,
        now=now,
        max_entries=MAX_SCORE_ENTRIES,
    )


def _duration_label(duration: int) -> str:
    if duration < 3600:
        return f"{duration // 60}m"
    if duration < 86400:
        return f"{duration // 3600}h"
    return f"{duration // 86400}d"


@dataclass(frozen=True)
class _PendingNotice:
    """One notification decided under the state lock, delivered outside it."""

    kind: str  # "ban" — discarded input never notifies
    observation: Observation
    metadata: dict | None = None


def _evidence_fields(observation: Observation) -> list[tuple[str, object]]:
    """Render the bounded, secret-free evidence behind one ban."""
    event = observation.event
    fields: list[tuple[str, object]] = [
        ("Event", str(event.get("kind", "anomaly"))),
        ("Protocol", str(event.get("protocol", "L4"))),
        ("Reason", str(event.get("reason", ""))),
        ("Source", observation.source),
        ("Attribution", str(event.get("attribution", ""))),
    ]
    path = str(event.get("path", ""))
    if path:
        fields.append(("Path", path[:120]))
    return fields


class AntiDPIPlugin(BasePlugin):
    """AntiDPI security plugin."""

    last_error = ""
    meta = PluginMeta(
        name="antidpi",
        description="AntiScan: доказанные отказы протоколов и сканы сайтов-заглушек",
        category=PluginCategory.SECURITY,
        version="1.0.0",
        central_apply=False,
        required_commands=("ipset", "iptables", "ip6tables", "systemctl"),
        commands=(
            "add_whitelist",
            "remove_whitelist",
            "unban_address",
        ),
        queries=("management_snapshot", "recent_logs", "address_details"),
        actions=(
            "capture_external_tests",
            "manual_ban",
            "run_selftest",
            "sync_runtime",
            "unban",
        ),
        backup_resources=(
            BackupResource(str(SERVICE_FILE), "file"),
            BackupResource(str(AWG_DEBUG_SERVICE), "file"),
        ),
    )

    def __init__(
        self,
        *,
        notifier: SecurityNotifier | None = None,
        honeypot_bans: BanAddressProvider | None = None,
        security_context: SecurityContextProvider | None = None,
    ) -> None:
        self._notify_security_event = notifier or _notifications_disabled
        self._honeypot_bans = honeypot_bans or tuple
        self._security_context = security_context or _security_context_disabled
        self._init_notification_delivery()
        self._thread_state_lock = threading.RLock()

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        del state
        return ConfigFragment()

    def snapshot(self, state: PluginStateAccess):
        """Capture plugin-owned evidence for transactional UI commands."""
        del state
        with self._state_lock():
            return {
                "state": STATE_FILE.read_bytes() if STATE_FILE.exists() else None,
            }

    def rollback(
        self,
        state: PluginStateAccess,
        snapshot,
    ) -> bool:
        del state
        previous = snapshot or {}
        content = previous.get("state")
        with self._state_lock():
            if content is None:
                STATE_FILE.unlink(missing_ok=True)
                return True
            STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            temporary = STATE_FILE.with_suffix(".json.rollback")
            try:
                temporary.write_bytes(content)
                temporary.chmod(0o600)
                with temporary.open("rb") as handle:
                    os.fsync(handle.fileno())
                temporary.replace(STATE_FILE)
            finally:
                temporary.unlink(missing_ok=True)
        return self._restore_bans()

    def _fail(self, detail: str) -> bool:
        self.last_error = str(detail).strip()[:800]
        return False

    def _runtime_paths(self) -> RuntimePaths:
        return RuntimePaths(
            state=STATE_FILE,
            script=SCRIPT_FILE,
            service=SERVICE_FILE,
            awg_debug_service=AWG_DEBUG_SERVICE,
            awg_debug_controls=tuple(AWG_DEBUG_PATHS),
            project_root=PROJECT_ROOT,
        )

    def _runtime(self) -> AntiDPIRuntime:
        return AntiDPIRuntime(
            run=self._command,
            host=self._host_command(),
            fail=self._fail,
            paths=self._runtime_paths(),
        )

    @staticmethod
    def _host_command():
        return HOST

    @staticmethod
    def _command(command: list[str], *, text: bool = False, timeout: int = 20):
        return _run(command, text=text, timeout=timeout)

    @staticmethod
    def _clock() -> float:
        return time.time()

    @staticmethod
    def _host_addresses(seeds: Iterable[str]) -> tuple[str, ...]:
        return host_ip_addresses(seeds)

    @staticmethod
    def _max_score_entries() -> int:
        return MAX_SCORE_ENTRIES

    @staticmethod
    def _state_store() -> AntiDPIStateStore:
        return AntiDPIStateStore(STATE_FILE)

    @contextmanager
    def _state_lock(self):
        with self._thread_state_lock, lock_state_file(STATE_FILE):
            yield

    @staticmethod
    def _is_whitelisted(
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        data: dict,
    ) -> bool:
        return is_whitelisted(
            address,
            data.get("whitelist", []),
            host_ip_addresses(),
        )

    # --- diagnostic actions ------------------------------------------------

    def run_selftest(
        self,
        *,
        state: AppState,
        output: str | None = None,
        wait_seconds: float = 2.0,
        full: bool = False,
        protocols: Any = None,
    ) -> dict:
        from hydra.plugins.antidpi.selftest import run_selftest

        return run_selftest(
            state,
            output,
            wait_seconds,
            full=full,
            protocols=protocols,
        )

    def capture_external_tests(
        self,
        *,
        state: AppState,
        output: str | None = None,
        seconds: float = 120.0,
    ) -> dict:
        from hydra.plugins.antidpi.selftest import capture_external_tests

        return capture_external_tests(
            state,
            output,
            seconds,
            runtime_snapshot=self.management_snapshot,
        )

    # --- management actions and queries ------------------------------------

    def _load_state(self) -> dict:
        """Compatibility wrapper; new consumers use ``management_snapshot``."""
        return self._state_store().load()

    def _save_state(self, data: dict) -> None:
        self._state_store().save(data)

    def management_snapshot(self) -> dict:
        return management.management_snapshot(self)

    def address_details(self, address: str) -> dict:
        return management.address_details(self, address)

    def recent_logs(self, *, limit: int = 50) -> list[str]:
        return management.recent_logs(self, limit=limit)

    def add_whitelist(self, *, state: PluginStateAccess, network: str) -> bool:
        return management.add_whitelist(self, state=state, network=network)

    @staticmethod
    def _banned_inside(
        data: dict,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
        *,
        now: float,
    ) -> list[str]:
        return management.banned_inside(data, network, now=now)

    def remove_whitelist(self, *, state: PluginStateAccess, network: str) -> bool:
        return management.remove_whitelist(self, state=state, network=network)

    def unban_address(self, *, state: PluginStateAccess, address: str) -> bool:
        return management.unban_address(self, state=state, address=address)

    def cleanup_honeypot_duplicates(self) -> int:
        return management.cleanup_honeypot_duplicates(self)

    def release_whitelisted_bans(self) -> int:
        return management.release_whitelisted_bans(self)

    def whitelisted_bans(self) -> list[str]:
        return management.whitelisted_bans(self)

    def record_reconciliation(self, failed: list[str]) -> bool:
        return management.record_reconciliation(self, failed)

    def record_collector_heartbeat(self) -> bool:
        return management.record_collector_heartbeat(self)

    def journal_cursor(self) -> str:
        return management.journal_cursor(self)

    def clear_journal_cursor(self) -> None:
        management.clear_journal_cursor(self)

    def unban(self, raw: str) -> bool:
        return management.unban(self, raw)

    def manual_ban(self, raw: str, *, source: str = "manual") -> dict:
        return management.manual_ban(self, raw, source=source)

    def sync_host_whitelist(self, state: PluginStateAccess | None = None) -> list[str]:
        return management.sync_host_whitelist(self, state)

    # --- lifecycle orchestration -------------------------------------------

    def install(self) -> bool:
        """Provision executable assets without activating the detector."""
        self.last_error = ""
        missing = [name for name in self.meta.required_commands if self._host_command().which(name) is None]
        if missing:
            self._install_host_dependencies(missing)
            missing = [name for name in self.meta.required_commands if self._host_command().which(name) is None]
        if missing:
            return self._fail("Не найдены команды: " + ", ".join(missing))
        try:
            self._write_service()
        except OSError as exc:
            return self._fail(f"Не удалось записать systemd unit: {exc}")
        result = self._command(["systemctl", "daemon-reload"], text=True)
        if getattr(result, "returncode", 1) != 0:
            return self._fail(
                self._result_error(result, "systemctl daemon-reload"),
            )
        paths = self._runtime_paths()
        return paths.script.exists() and paths.service.exists()

    def _install_host_dependencies(self, missing: list[str]) -> None:
        self._runtime().install_dependencies(missing)

    def uninstall(self) -> bool:
        ok = True
        disabled = self._command(["systemctl", "disable", "--now", "hydra-antidpi"], text=True)
        if getattr(disabled, "returncode", 1) != 0:
            detail = str(getattr(disabled, "stderr", "") or getattr(disabled, "stdout", "") or "").lower()
            if not any(msg in detail for msg in ("not loaded", "does not exist", "no such file", "not found")):
                self._fail(self._result_error(disabled, "systemctl disable hydra-antidpi"))
                ok = False
        ok = self._remove_obsolete_telemetry() and ok
        ok = self._remove_rules() and ok
        for name in (SET_V4, SET_V6):
            for op in ("flush", "destroy"):
                res = self._command(["ipset", op, name], text=True)
                if getattr(res, "returncode", 1) != 0:
                    detail = str(getattr(res, "stderr", "") or getattr(res, "stdout", "") or "").lower()
                    if "does not exist" not in detail:
                        self._fail(self._result_error(res, f"ipset {op} {name}"))
                        ok = False
        paths = self._runtime_paths()
        had_service = paths.service.exists()
        for path in (paths.script, paths.service, paths.state):
            path.unlink(missing_ok=True)
        if had_service:
            self._command(["systemctl", "daemon-reload"], text=True)
        return ok

    def _restore_bans(self) -> bool:
        return self._runtime().restore_bans(self._state_store())

    def reconcile_enforcement(self, state: PluginStateAccess) -> bool:
        """Restore every AntiDPI firewall object and expose failed steps."""
        if _is_true(self.management_snapshot().get("degraded")):
            return self._fail(
                "AntiDPI state is degraded; automatic enforcement is paused",
            )
        failed: list[str] = []
        reasons: list[str] = []
        del state
        steps = (
            ("ipset sets", self._ensure_sets),
            ("INPUT rules", self._ensure_rules),
            ("obsolete telemetry cleanup", self._remove_obsolete_telemetry),
        )
        for label, action in steps:
            self.last_error = ""
            try:
                done = action()
            except Exception as exc:
                reasons.append(f"{label}: {type(exc).__name__}: {exc}")
                failed.append(label)
                continue
            if not done:
                reasons.append(
                    f"{label}: {self.last_error or 'шаг вернул False'}",
                )
                failed.append(label)
        try:
            self.release_whitelisted_bans()
            covered = self.whitelisted_bans()
        except Exception as exc:
            covered = ["state read failed"]
            reasons.append(f"whitelist-covered bans: {type(exc).__name__}: {exc}")
        if covered:
            failed.append("whitelist-covered bans")
        else:
            self.last_error = ""
            try:
                restored = self._restore_bans()
            except Exception as exc:
                reasons.append(f"stored bans: {type(exc).__name__}: {exc}")
                failed.append("stored bans")
            else:
                if not restored:
                    reasons.append(
                        f"stored bans: {self.last_error or 'шаг вернул False'}",
                    )
                    failed.append("stored bans")
        if not self.record_reconciliation(failed):
            return self._fail("Could not persist reconciliation outcome")
        if failed:
            return self._fail(
                "Reconciliation failed: " + ", ".join(failed) + " — " + "; ".join(reasons),
            )
        self.last_error = ""
        return True

    def sync_runtime(self, state: PluginStateAccess) -> bool:
        """Restart an enabled detector and reconcile its firewall runtime."""
        protocol = state.protocols.get("antidpi")
        if protocol and protocol.enabled:
            result = self._command(
                ["systemctl", "restart", "hydra-antidpi"],
                text=True,
            )
            if getattr(result, "returncode", 1) != 0:
                return self._fail(
                    self._result_error(result, "restart hydra-antidpi"),
                )
        return self.reconcile_enforcement(state)

    def status(
        self,
        state: PluginStateAccess | None = None,
    ) -> PluginStatus:
        del state
        active = self._command(
            ["systemctl", "is-active", "hydra-antidpi"],
            text=True,
        )
        running = getattr(active, "returncode", 1) == 0 and str(getattr(active, "stdout", "")).strip() == "active"
        degraded = False
        try:
            data = self._state_store().load()
        except AntiDPIStateCorruptError as exc:
            data = {}
            degraded = True
            self._fail(str(exc))
        paths = self._runtime_paths()
        return PluginStatus(
            installed=paths.script.exists() or paths.service.exists(),
            enabled=running,
            running=running,
            info={
                "banned_ips": len(active_bans(data)),
                "events": data.get("events", 0),
                "last_error": self.last_error,
                "state_degraded": degraded,
                "reconciliation": data.get("reconciliation", {}),
            },
        )

    def healthcheck(self) -> HealthResult:
        return self._healthcheck()

    def healthcheck_for_state(
        self,
        state: PluginStateAccess,
    ) -> HealthResult:
        del state
        return self._healthcheck()

    def _healthcheck(self) -> HealthResult:
        checks = self._runtime().health_checks(
            running=self.status().running,
        )
        checks["collector_heartbeat"] = self._collector_heartbeat_ok()
        checks.update(self._persisted_health_checks())
        healthy = all(checks.values())
        return HealthResult(
            healthy,
            "" if healthy else "anti-DPI runtime is incomplete",
            "ok" if healthy else "error",
            checks,
        )

    def _collector_heartbeat_ok(self) -> bool:
        """Fail health when the collector is running but has gone silent."""
        try:
            data = self._state_store().load()
        except AntiDPIStateCorruptError:
            return False
        except Exception:
            return True
        try:
            heartbeat = float(data.get("collector_heartbeat_at", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            return True
        if heartbeat <= 0:
            return True
        return self._clock() - heartbeat <= COLLECTOR_HEARTBEAT_STALE

    def _persisted_health_checks(self) -> dict[str, bool]:
        try:
            data = self._state_store().load()
        except AntiDPIStateCorruptError:
            return {"state": False, "reconciliation": False}
        reconciliation = data.get("reconciliation", {})
        return {
            "state": True,
            "reconciliation": not isinstance(reconciliation, dict) or not _is_false(reconciliation.get("ok")),
        }

    def on_enable(self, state: PluginStateAccess) -> None:
        del state
        prepared = (
            self._ensure_sets()
            and self._ensure_rules()
            and self._remove_obsolete_telemetry()
            and self.release_whitelisted_bans() >= 0
            and not self.whitelisted_bans()
            and self._restore_bans()
        )
        if not prepared:
            raise RuntimeError(
                self.last_error or "Anti-DPI firewall runtime could not be prepared",
            )
        try:
            self._write_service()
        except OSError as exc:
            raise RuntimeError(
                f"Anti-DPI unit could not be written: {exc}",
            ) from exc
        reload_result = self._command(
            ["systemctl", "daemon-reload"],
            text=True,
        )
        if getattr(reload_result, "returncode", 1) != 0:
            raise RuntimeError(
                self._result_error(
                    reload_result,
                    "systemctl daemon-reload",
                ),
            )
        start_result = self._command(
            ["systemctl", "enable", "--now", "hydra-antidpi"],
            text=True,
        )
        if getattr(start_result, "returncode", 1) != 0 or not self.status().running:
            raise RuntimeError(
                self._result_error(start_result, "запуск hydra-antidpi"),
            )

    def on_disable(self, state: PluginStateAccess) -> None:
        del state
        result = self._command(
            ["systemctl", "disable", "--now", "hydra-antidpi"],
        )
        if getattr(result, "returncode", 1) != 0:
            raise RuntimeError("Anti-DPI service could not be stopped")
        cleanup_results = (
            self._remove_rules(),
            self._remove_obsolete_telemetry(),
        )
        if not all(cleanup_results):
            raise RuntimeError("Anti-DPI firewall rules could not be removed")

    def _ensure_sets(self) -> bool:
        return self._runtime().ensure_sets()

    def _ensure_rules(self) -> bool:
        return self._runtime().ensure_rules()

    def _remove_rules(self) -> bool:
        return self._runtime().remove_rules()

    def _remove_obsolete_telemetry(self) -> bool:
        """Delete scan/UDP/Mieru logging rules left by earlier versions."""
        return self._runtime().remove_obsolete_telemetry()

    def _add_firewall_ban(
        self,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        *,
        duration: int,
    ) -> bool:
        set_name = SET_V6 if address.version == 6 else SET_V4
        result = self._command(
            [
                "ipset",
                "add",
                set_name,
                address.compressed,
                "timeout",
                str(duration),
                "-exist",
            ],
            text=True,
        )
        return getattr(result, "returncode", 1) == 0

    def _write_service(self) -> None:
        self._runtime().write_service()

    @staticmethod
    def _result_error(result: object, action: str) -> str:
        return AntiDPIRuntime.result_error(result, action)

    # --- detector orchestration and notifications --------------------------

    def _init_notification_delivery(self) -> None:
        self._notification_queue: queue.Queue = queue.Queue(maxsize=256)
        self._notification_worker: threading.Thread | None = None
        self._notification_worker_lock = threading.Lock()

    def _notify_ban(
        self,
        observation: Observation,
        metadata: dict,
    ) -> bool:
        try:
            return bool(
                self._notify_security_event(
                    "AntiDPI",
                    "BAN",
                    [
                        ("IP", observation.address),
                        *self._security_context(observation.address),
                        *_evidence_fields(observation),
                        ("TTL", _duration_label(metadata["duration"])),
                        ("Offense", metadata["offense_count"]),
                    ],
                    category="antidpi",
                ),
            )
        except Exception:
            return False

    def _deliver_notice(self, notice: _PendingNotice) -> bool:
        return self._notify_ban(
            notice.observation,
            notice.metadata or {},
        )

    def _ban_notice_due(self, store: AntiDPIStateStore, timestamp: float) -> bool:
        """Apply the ban-notice cooldown in its own short transaction."""
        try:
            with self._state_lock():
                data = store.load()
                last_notice = _as_float(data.get("last_ban_notification_at", 0))
                if timestamp - last_notice < BAN_NOTIFICATION_COOLDOWN:
                    data["suppressed_ban_notifications"] = (
                        _as_int(
                            data.get("suppressed_ban_notifications", 0),
                        )
                        + 1
                    )
                    store.save(data)
                    return False
                data["last_ban_notification_at"] = timestamp
                store.save(data)
                return True
        except AntiDPIStateCorruptError as exc:
            self._fail(str(exc))
            return False

    def _deliver_notices(
        self,
        store: AntiDPIStateStore,
        notices: list[_PendingNotice],
    ) -> None:
        """Queue notifications without waiting on the Telegram network."""
        for notice in notices:
            if notice.kind == "ban" and not self._ban_notice_due(
                store,
                notice.observation.enforced_at,
            ):
                continue
            self._ensure_notification_worker()
            try:
                self._notification_queue.put_nowait((store, notice))
            except queue.Full:
                self._record_notification_result(
                    store,
                    delivered=False,
                    timestamp=notice.observation.enforced_at,
                    dropped=True,
                )

    def _ensure_notification_worker(self) -> None:
        with self._notification_worker_lock:
            worker = self._notification_worker
            if worker is not None and worker.is_alive():
                return
            self._notification_worker = threading.Thread(
                target=self._notification_loop,
                name="hydra-antidpi-notifications",
                daemon=True,
            )
            self._notification_worker.start()

    def _notification_loop(self) -> None:
        while True:
            store, notice = self._notification_queue.get()
            try:
                self._record_notification_result(
                    store,
                    delivered=self._deliver_notice(notice),
                    timestamp=notice.observation.enforced_at,
                )
            finally:
                self._notification_queue.task_done()

    def _record_notification_result(
        self,
        store: AntiDPIStateStore,
        *,
        delivered: bool,
        timestamp: float,
        dropped: bool = False,
    ) -> None:
        try:
            with self._state_lock():
                data = store.load()
                track_notification(data, delivered, now=timestamp)
                if dropped:
                    stats = data.setdefault("notification_stats", {})
                    stats["dropped"] = int(stats.get("dropped", 0) or 0) + 1
                store.save(data)
        except (OSError, RuntimeError):
            pass

    def _drain_notifications(self) -> None:
        """Wait for queued delivery in deterministic unit tests."""
        self._notification_queue.join()

    def _advance_cursor(self, store: AntiDPIStateStore, cursor: str) -> None:
        """Remember a discarded record without touching detection state."""
        try:
            with self._state_lock():
                data = store.load()
                if data.get("journal_cursor") == cursor:
                    return
                data["journal_cursor"] = cursor
                store.save(data)
        except (OSError, RuntimeError):
            return

    def _revert_ban_intent(
        self,
        data: dict,
        address: str,
        *,
        now: float,
    ) -> None:
        """Undo a recorded ban whose firewall enforcement failed."""
        banned = data.get("banned", {})
        if isinstance(banned, dict):
            banned.pop(address, None)
        counts = data.get("ban_counts", {})
        if isinstance(counts, dict):
            try:
                counts[address] = max(0, int(counts.get(address, 0)) - 1)
            except (TypeError, ValueError):
                pass
        history = data.get("history", [])
        if isinstance(history, list):
            for item in reversed(history):
                if isinstance(item, dict) and item.get("ip") == address and item.get("status") == "active":
                    item["status"] = "failed"
                    item["failed_at"] = now
                    break

    def _enforce_ban(
        self,
        store: AntiDPIStateStore,
        data: dict,
        observation: Observation,
    ) -> tuple[bool, _PendingNotice | None]:
        """Persist the ban intent before touching the firewall."""
        ban_counts = data.get("ban_counts", {})
        previous_count = _as_int(ban_counts.get(observation.address, 0)) if isinstance(ban_counts, dict) else 0
        duration = get_ban_duration(previous_count + 1)
        remaining = _as_int(duration - max(0.0, observation.enforced_at - observation.timestamp))
        if remaining <= 0:
            store.save(data)
            return False, None
        metadata = record_automatic_ban(
            data,
            observation,
            duration=remaining,
        )
        store.save(data)
        if not self._add_firewall_ban(
            observation.ip,
            duration=remaining,
        ):
            self._revert_ban_intent(
                data,
                observation.address,
                now=observation.enforced_at,
            )
            record_ban_failure(
                data,
                observation.address,
                now=observation.enforced_at,
            )
            store.save(data)
            return False, None
        return True, _PendingNotice("ban", observation, metadata)

    def observe_event(
        self,
        ip: str,
        event: dict,
        *,
        now: float | None = None,
        event_time: float | None = None,
    ) -> bool:
        """Enforce only proven AntiScan evidence; discard everything else."""
        normalized_event = dict(event) if isinstance(event, dict) else {}
        journal_cursor = str(normalized_event.pop("_journal_cursor", ""))[:4096]
        store = self._state_store()
        if not is_enforcement_evidence(normalized_event):
            if journal_cursor:
                self._advance_cursor(store, journal_cursor)
            return False
        try:
            parsed_address = ipaddress.ip_address(str(ip).strip("[]"))
        except ValueError:
            return False
        enforced_at = self._clock() if now is None else _as_float(now)
        timestamp = enforced_at if event_time is None else _as_float(event_time)
        if timestamp <= 0 or timestamp > enforced_at + 5:
            timestamp = enforced_at
        try:
            with self._state_lock():
                data = store.load()
                if journal_cursor and data.get("journal_cursor") == journal_cursor:
                    return False
                if self._is_whitelisted(parsed_address, data):
                    if journal_cursor:
                        data["journal_cursor"] = journal_cursor
                        store.save(data)
                    return False
                observation = observe_state(
                    data,
                    parsed_address,
                    normalized_event,
                    timestamp=timestamp,
                    enforcement_time=enforced_at,
                    max_score_entries=self._max_score_entries(),
                )
                if journal_cursor:
                    data["journal_cursor"] = journal_cursor
                notices: list[_PendingNotice] = []
                if observation.active_ban:
                    store.save(data)
                    banned = True
                elif observation.should_ban:
                    banned, notice = self._enforce_ban(store, data, observation)
                    if notice is not None:
                        notices.append(notice)
                else:
                    store.save(data)
                    banned = False
        except AntiDPIStateCorruptError as exc:
            self._fail(str(exc))
            return False
        self._deliver_notices(store, notices)
        return banned


# Compatibility spelling for callers that derive plugin names mechanically.
AntidpiPlugin = AntiDPIPlugin
