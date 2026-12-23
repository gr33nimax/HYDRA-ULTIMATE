"""
hydra/core/state.py — Типизированное состояние приложения.

Все данные хранятся в /var/lib/hydra/state.json.
На диске используется стабильный State Format v1; старые схемы импортируются.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import threading
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Callable, TypeVar, cast, get_type_hints

from hydra.contracts.vless_cdn import DECOY_ROUTE, DECOY_ROUTE_KEY, PROTOCOL_NAME
from hydra.core.errors import StateConflictError
from hydra.core.hydrabox_keys import generate_hydrabox_jwe_key
from hydra.core.state_migrations import normalize_state_document
from hydra.core.state_models import (
    SCHEMA_VERSION,
    STATE_FORMAT_VERSION,
    AppState,
    NetworkConfig,
    PluginState,
    TelegramConfig,
    UnsupportedStateVersion,
    User,
    add_user,
    find_user,
    get_protocol,
    is_state_document,
    pack_state_document,
    unpack_state_document,
    validate_raw_state,
    validate_state,
    validate_state_document,
    validate_supported_version,
)


STATE_DIR = Path("/var/lib/hydra")
STATE_FILE = STATE_DIR / "state.json"

_validate_raw_state = validate_raw_state
_validate_supported_version = validate_supported_version


# ═════════════════════════════════════════════════════════════════════════════
#  Serialization, runtime observation merge & rollback snapshots
# ═════════════════════════════════════════════════════════════════════════════


def to_state_dict(value: Any) -> Any:
    """Recursively turn dataclasses and containers into plain values."""
    if isinstance(value, list):
        return [to_state_dict(item) for item in value]
    if isinstance(value, dict):
        return {key: to_state_dict(item) for key, item in value.items()}
    if hasattr(value, "__dataclass_fields__"):
        return {key: to_state_dict(item) for key, item in asdict(value).items()}
    return value


def from_state_dict(model: Any, value: Any) -> Any:
    """Recursively restore typed dataclasses from a plain document."""
    if model is dict:
        return value
    origin = getattr(model, "__origin__", None)
    if origin is list:
        item_model = model.__args__[0]
        return [from_state_dict(item_model, item) for item in value]
    if origin is dict:
        value_model = model.__args__[1]
        return {key: from_state_dict(value_model, item) for key, item in value.items()}
    if hasattr(model, "__dataclass_fields__"):
        try:
            resolved_types = get_type_hints(model)
        except Exception as exc:
            raise ValueError(f"could not resolve state type {model.__name__}: {exc}") from exc
        kwargs = {}
        for key, item in value.items():
            field_type = resolved_types.get(key)
            if field_type is None or item is None and field_type is bool:
                continue
            kwargs[key] = from_state_dict(field_type, item)
        return model(**kwargs)
    return value


def decode_serialized_state(raw: dict) -> dict:
    """Normalize, validate and refresh one encoded persisted state document."""
    document = normalize_state_document(raw)
    decoded = unpack_state_document(document)
    validate_raw_state(cast(dict, decoded))
    _refresh_protocol_routes(decoded)
    return decoded


def _refresh_protocol_routes(raw: dict) -> None:
    protocols = raw.get("protocols")
    if not isinstance(protocols, dict):
        return
    protocol = protocols.get(PROTOCOL_NAME)
    if not isinstance(protocol, dict):
        return
    config = protocol.get("config")
    if isinstance(config, dict) and DECOY_ROUTE_KEY in config:
        config[DECOY_ROUTE_KEY] = copy.deepcopy(DECOY_ROUTE)


def serialize_state_snapshot(state: AppState) -> bytes:
    """Encode a checksummed rollback-only copy using the stable state envelope."""
    validate_state(state)
    document = pack_state_document(to_state_dict(state))
    state_payload = _encode_document(document)
    snapshot = {
        "snapshot_format_version": 1,
        "sha256": hashlib.sha256(state_payload).hexdigest(),
        "state": document,
    }
    return _encode_document(snapshot)


def deserialize_state_snapshot(payload: bytes) -> AppState:
    """Decode without backup fallback or future-version downgrade."""
    try:
        raw = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("state snapshot is not valid JSON") from exc
    if not isinstance(raw, dict) or "snapshot_format_version" not in raw:
        raise ValueError("state snapshot checksum envelope is missing")
    raw = _unwrap_checksummed_snapshot(raw)
    if not is_state_document(raw):
        raise ValueError("state snapshot does not use the stable state envelope")
    validate_state_document(raw)
    state = from_state_dict(AppState, decode_serialized_state(raw))
    validate_state(state)
    return state


def _unwrap_checksummed_snapshot(raw: dict) -> dict:
    version = raw["snapshot_format_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError("state snapshot format version must be a positive integer")
    if version != 1:
        raise UnsupportedStateVersion(
            f"state snapshot format {version} is newer than supported format 1"
        )
    if set(raw) != {"snapshot_format_version", "sha256", "state"}:
        raise ValueError("state snapshot fields are invalid")
    document = raw["state"]
    digest = raw["sha256"]
    if not isinstance(document, dict) or not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("state snapshot checksum metadata is invalid")
    if hashlib.sha256(_encode_document(document)).hexdigest() != digest:
        raise ValueError("state snapshot checksum does not match its content")
    return document


def _encode_document(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")


_RUNTIME_INSTALL_KEYS = frozenset(
    {
        "certificates_last_check",
        "certificates_report",
        "device_sessions",
        "protocol_traffic_totals",
        "local_user_traffic_totals",
        "node_traffic_contributions",
        "retired_node_traffic_totals",
        "singbox_last_update_check",
        "singbox_latest_version",
        "singbox_update_available",
        "sync_config_pending",
        "sync_config_pending_source",
        "traffic_connection_counters",
        "traffic_daemon_last_poll",
        "traffic_daily_history",
        "traffic_history_started_at",
        "traffic_hourly_history",
        "traffic_log_cursors",
        "traffic_report_totals",
        "traffic_user_reset_epochs",
        "managed_node_user_reset_epochs",
        "managed_node_traffic_baselines",
        "managed_node_local_traffic_totals",
        "managed_node_usage_contributions",
        "managed_node_retired_usage",
    },
)


def desired_payload(state: AppState) -> dict:
    """Return persisted configuration without volatile accounting fields."""
    data = asdict(state) if is_dataclass(state) else copy.deepcopy(state)
    data.pop("revision", None)
    install = data.get("install", {})
    for key in _RUNTIME_INSTALL_KEYS:
        install.pop(key, None)
    extensions = data.get("feature_extensions", {})
    if isinstance(extensions, dict):
        managed_nodes = extensions.get("managed_nodes")
        if isinstance(managed_nodes, dict):
            managed_nodes.pop("operations", None)
            managed_nodes.pop("apply_intents", None)
    for user in data.get("users", []):
        user.pop("traffic_used_bytes", None)
        # Device bindings are observed request metadata. They are updated
        # atomically by the subscription service and merged into stale
        # long-lived state before a settings save.
        user.pop("devices", None)
        credentials = user.get("credentials", {})
        for protocol, values in list(credentials.items()):
            if not isinstance(values, dict):
                continue
            for key in list(values):
                if key.startswith("traffic_"):
                    values.pop(key, None)
            if not values:
                credentials.pop(protocol, None)
    return data


def merge_runtime_state(
    state: AppState,
    latest: AppState,
    device_resets: set[str],
    device_removals: Mapping[str, Sequence[str]] | None = None,
) -> None:
    """Keep runtime accounting owned by background writers.

    Long-running menus hold an older AppState while the traffic daemon updates
    counters in another process. Preserve the monotonic runtime fields instead
    of letting an unrelated settings save roll them back.
    """
    latest_users = {user.uuid: user for user in latest.users}
    traffic_resets = latest.install.get("traffic_user_reset_epochs", {})
    target_resets = state.install.get("traffic_user_reset_epochs", {})
    new_resets: set[str] = set()
    for user in state.users:
        current = latest_users.get(user.uuid)
        if current is None:
            continue
        latest_epoch = int(traffic_resets.get(user.uuid, traffic_resets.get(current.email, 0)))
        target_epoch = int(target_resets.get(user.uuid, target_resets.get(user.email, 0)))
        if target_epoch > latest_epoch:
            new_resets.add(user.uuid)
            continue
        reset = latest_epoch > target_epoch
        user.traffic_used_bytes = (
            int(current.traffic_used_bytes)
            if reset
            else max(
                int(user.traffic_used_bytes),
                int(current.traffic_used_bytes),
            )
        )
        # Subscription requests can register a device while a long-lived
        # TUI process still holds an older copy of AppState. Never erase
        # those bindings during an unrelated settings save.
        if user.uuid not in device_resets:
            removed_ids = set((device_removals or {}).get(user.uuid, ()))
            merged_devices = {**current.devices, **user.devices}
            for dev_id in removed_ids:
                merged_devices.pop(dev_id, None)
            user.devices = merged_devices
        protocols = set(user.credentials) | set(current.credentials)
        for protocol in protocols:
            current_stats = current.credentials.get(protocol, {})
            if not isinstance(current_stats, dict):
                continue
            target_stats = user.credentials.setdefault(protocol, {})
            if reset:
                for key in tuple(target_stats):
                    if key.startswith("traffic_"):
                        target_stats.pop(key, None)
                target_stats.update(
                    {
                        key: copy.deepcopy(value)
                        for key, value in current_stats.items()
                        if key.startswith("traffic_")
                    }
                )
                continue
            current_total = int(current_stats.get("traffic_used_bytes", 0))
            target_total = int(target_stats.get("traffic_used_bytes", 0))
            if current_total >= target_total:
                target_stats["traffic_used_bytes"] = current_total
                if "traffic_last_raw_bytes" in current_stats:
                    target_stats["traffic_last_raw_bytes"] = current_stats["traffic_last_raw_bytes"]
                for stat_key, stat_value in current_stats.items():
                    if stat_key.startswith("traffic_") and stat_key not in {
                        "traffic_used_bytes",
                        "traffic_last_raw_bytes",
                    }:
                        target_stats[stat_key] = copy.deepcopy(stat_value)
    reset_keys = {
        "traffic_user_reset_epochs",
        "local_user_traffic_totals",
        "retired_node_traffic_totals",
        "node_traffic_contributions",
    }
    node_runtime_keys = {
        "managed_node_user_reset_epochs",
        "managed_node_traffic_baselines",
        "managed_node_local_traffic_totals",
        "managed_node_usage_contributions",
        "managed_node_retired_usage",
    }
    for key in _RUNTIME_INSTALL_KEYS:
        target = state.install.get(key, {})
        merged = copy.deepcopy(latest.install.get(key, {}))
        if key in node_runtime_keys and isinstance(target, dict) and isinstance(merged, dict):
            merged.update(copy.deepcopy(target))
        if key in reset_keys and new_resets:
            if key == "node_traffic_contributions":
                for node_id, by_user in target.items():
                    for user_id in new_resets:
                        if user_id in by_user:
                            merged.setdefault(node_id, {})[user_id] = copy.deepcopy(
                                by_user[user_id]
                            )
            else:
                for user_id in new_resets:
                    if user_id in target:
                        merged[user_id] = copy.deepcopy(target[user_id])
        if (
            key in latest.install
            or (key in node_runtime_keys and target)
            or (key in reset_keys and new_resets)
        ):
            state.install[key] = merged
        else:
            state.install.pop(key, None)
    _merge_managed_node_operations(state, latest)


def _merge_managed_node_operations(state: AppState, latest: AppState) -> None:
    target = state.feature_extensions.get("managed_nodes")
    source = latest.feature_extensions.get("managed_nodes")
    if not isinstance(source, dict) or not isinstance(target, dict):
        return
    if source.get("version") != 1 or target.get("version") != 1:
        return
    target["operations"] = copy.deepcopy(source.get("operations", []))
    target["apply_intents"] = copy.deepcopy(source.get("apply_intents", {}))


_to_dict = to_state_dict
_from_dict = from_state_dict
_decode_serialized_state = decode_serialized_state
_desired_payload = desired_payload
_merge_runtime_state = merge_runtime_state


# ═════════════════════════════════════════════════════════════════════════════
#  File locking & atomic persistence
# ═════════════════════════════════════════════════════════════════════════════


def _restrict_file(path: Path) -> None:
    """Restrict state/backup files to the current owner on POSIX systems.

    Windows does not expose POSIX mode bits in the same way; leaving the
    operation as a no-op there keeps the existing cross-platform test setup.
    """
    if os.name != "nt":
        try:
            path.chmod(0o600)
        except OSError:
            pass


def _fsync_directory(path: Path) -> None:
    """Persist the directory entry after an atomic replace on POSIX."""
    if os.name == "nt":
        return
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY)
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        if descriptor is not None:
            os.close(descriptor)


_lock = threading.Lock()
T = TypeVar("T")


@contextmanager
def _state_lock():
    """Serialize state access across both threads and HYDRA processes."""
    with _lock:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        lock_path = STATE_DIR / "state.lock"
        with lock_path.open("a+b") as lock_file:
            _restrict_file(lock_path)
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl

                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                lock_file.seek(0)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _read_raw_state_unlocked() -> dict:
    """Read and structurally validate the primary state or its backup."""
    try:
        raw = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        _validate_serialized_state(raw)
    except (json.JSONDecodeError, OSError, TypeError, ValueError):
        backup = STATE_FILE.with_suffix(".json.bak")
        try:
            raw = json.loads(backup.read_text(encoding="utf-8"))
            _validate_serialized_state(raw)
        except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
            quarantine = STATE_FILE.with_suffix(".json.corrupt")
            try:
                shutil.copy2(STATE_FILE, quarantine)
            except OSError:
                pass
            raise RuntimeError(
                f"State file is corrupt; recovery copy was saved to {quarantine}"
            ) from exc
    return raw


def _validate_serialized_state(raw: object) -> None:
    if is_state_document(raw):
        document = cast(dict, raw)
        validate_state_document(document)
        _validate_raw_state(unpack_state_document(document))
    else:
        legacy = cast(dict, raw)
        _validate_raw_state(legacy)
        _validate_supported_version(legacy)


def _load_state_unlocked() -> AppState:
    if not STATE_FILE.exists():
        return AppState()
    return _from_dict(AppState, _decode_serialized_state(_read_raw_state_unlocked()))


def load_state() -> AppState:
    """Загружает состояние из state.json. Создаёт пустое, если файла нет."""
    with _state_lock():
        return _load_state_unlocked()


def migrate_persisted_state() -> dict[str, int | bool]:
    """Atomically import an old state into the stable on-disk format."""
    with _state_lock():
        if not STATE_FILE.exists():
            return {
                "from": STATE_FORMAT_VERSION,
                "to": STATE_FORMAT_VERSION,
                "changed": False,
            }

        raw = _read_raw_state_unlocked()
        from_version = int(
            raw.get(
                "format_version" if is_state_document(raw) else "version",
                0,
            )
        )
        document = normalize_state_document(raw)
        state = _from_dict(AppState, unpack_state_document(document))
        changed = document != raw
        for user in state.users:
            if not user.hydrabox_jwe_key:
                user.hydrabox_jwe_key = generate_hydrabox_jwe_key()
                changed = True
        if not changed:
            return {
                "from": from_version,
                "to": STATE_FORMAT_VERSION,
                "changed": False,
            }
        _save_state_unlocked(state, current=copy.deepcopy(state))
        return {
            "from": from_version,
            "to": STATE_FORMAT_VERSION,
            "changed": True,
        }


persist_state_migration = migrate_persisted_state


def _save_state_unlocked(
    state: AppState,
    *,
    current: AppState | None = None,
) -> None:
    for user in state.users:
        if not user.hydrabox_jwe_key:
            user.hydrabox_jwe_key = generate_hydrabox_jwe_key()
    if current is None:
        state.revision = max(1, int(state.revision))
    elif _desired_payload(state) != _desired_payload(current):
        if state.revision != current.revision:
            raise StateConflictError(
                "state changed since it was loaded; reload and retry",
            )
        state.revision = current.revision + 1
    else:
        state.revision = current.revision
    validate_state(state)
    data = pack_state_document(_to_dict(state))
    if STATE_FILE.exists():
        backup = STATE_FILE.with_suffix(".json.bak")
        backup_pending = backup.with_suffix(".bak.pending")
        try:
            shutil.copy2(STATE_FILE, backup_pending)
            _restrict_file(backup_pending)
            backup_pending.replace(backup)
            _restrict_file(backup)
        finally:
            backup_pending.unlink(missing_ok=True)
    tmp = STATE_DIR / f"state.json.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with tmp.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=True)
            handle.flush()
            os.fsync(handle.fileno())
        _restrict_file(tmp)
        tmp.replace(STATE_FILE)
        _restrict_file(STATE_FILE)
        _fsync_directory(STATE_DIR)
    finally:
        tmp.unlink(missing_ok=True)


def save_state(state: AppState) -> None:
    """Сохраняет состояние в state.json (атомарно через temp-файл)."""
    with _state_lock():
        device_resets = set(state.install.pop("_device_binding_resets", []))
        raw_removals = state.install.pop("_device_binding_removals", {})
        device_removals = raw_removals if isinstance(raw_removals, Mapping) else {}
        latest = None
        if STATE_FILE.exists():
            latest = _load_state_unlocked()
            _merge_runtime_state(state, latest, device_resets, device_removals)
        _save_state_unlocked(state, current=latest)


def restore_desired_state(snapshot: AppState) -> AppState:
    """Write a snapshot's desired configuration over the current state.

    A rollback must succeed even when a background writer advanced the
    revision meanwhile: the snapshot is the configuration that was already
    persisted, so it is restored against whatever is on disk now.
    """
    with _state_lock():
        restored = copy.deepcopy(snapshot)
        device_resets = set(restored.install.pop("_device_binding_resets", []))
        raw_removals = restored.install.pop("_device_binding_removals", {})
        device_removals = raw_removals if isinstance(raw_removals, Mapping) else {}
        latest = _load_state_unlocked() if STATE_FILE.exists() else None
        if latest is not None:
            _merge_runtime_state(restored, latest, device_resets, device_removals)
            restored.revision = latest.revision
        _save_state_unlocked(restored, current=latest)
        return restored


def update_state(mutator: Callable[[AppState], T]) -> tuple[AppState, T]:
    """Atomically load, mutate and save state under one process-wide lock."""
    with _state_lock():
        state = _load_state_unlocked()
        before = copy.deepcopy(state)
        result = mutator(state)
        _save_state_unlocked(state, current=before)
        return state, result


__all__ = [
    "AppState",
    "NetworkConfig",
    "PluginState",
    "SCHEMA_VERSION",
    "STATE_DIR",
    "STATE_FILE",
    "TelegramConfig",
    "UnsupportedStateVersion",
    "User",
    "add_user",
    "decode_serialized_state",
    "deserialize_state_snapshot",
    "desired_payload",
    "find_user",
    "from_state_dict",
    "get_protocol",
    "load_state",
    "merge_runtime_state",
    "migrate_persisted_state",
    "persist_state_migration",
    "restore_desired_state",
    "save_state",
    "serialize_state_snapshot",
    "to_state_dict",
    "update_state",
    "validate_state",
]
