"""Pure persisted-state schema, format envelope, and semantic validation.

This module deliberately has no filesystem, locking, or process concerns.
Domain and plugin code can depend on these types without the storage adapter.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Optional

from hydra.contracts import JsonValue, PluginConfig, validate_json_object
from hydra.contracts.calls_configuration import pool_refresh_interval
from hydra.contracts.managed_node_models import (
    CascadeDefinition,
    NodeDefinition,
    NodeDesired,
    Operation,
)
from hydra.core.configuration_names import validate_configuration_names
from hydra.core.hydrabox_keys import validate_optional_hydrabox_jwe_key


# ═════════════════════════════════════════════════════════════════════════════
#  On-disk State Format v1 envelope
# ═════════════════════════════════════════════════════════════════════════════

STATE_FORMAT_VERSION = 1
SCHEMA_VERSION = STATE_FORMAT_VERSION
LEGACY_SCHEMA_VERSION = 18

_CORE_KEYS = ("install", "users", "telegram", "network", "configuration_names")
_FEATURE_KEYS = ("protocols", "headless_creator", "kernel")
# Derived, not hand-written: a key added to the envelopes above can no longer be
# forgotten here, which used to surface as a KeyError while unpacking.
_LIST_KEYS = ("users",)
_DEFAULTS = {key: [] if key in _LIST_KEYS else {} for key in (*_CORE_KEYS, *_FEATURE_KEYS)}


class UnsupportedStateVersion(RuntimeError):
    """Persisted state was produced by a newer HYDRA format."""


def is_state_document(raw: object) -> bool:
    return isinstance(raw, dict) and "format_version" in raw


def validate_state_document(raw: object) -> None:
    if not isinstance(raw, dict):
        raise ValueError("state root must be an object")
    version = raw.get("format_version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError("state format_version must be a positive integer")
    if version != STATE_FORMAT_VERSION:
        raise UnsupportedStateVersion(
            f"state format {version} is newer than supported format {STATE_FORMAT_VERSION}"
        )
    revision = raw.get("revision", 0)
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
        raise ValueError("state revision must be a non-negative integer")
    for key in ("core", "features"):
        if not isinstance(raw.get(key, {}), dict):
            raise ValueError(f"state field '{key}' must be an object")


def unpack_state_document(raw: dict) -> dict:
    """Flatten the stable envelope into the existing runtime aggregate."""
    validate_state_document(raw)
    core = copy.deepcopy(raw.get("core", {}))
    features = copy.deepcopy(raw.get("features", {}))
    return {
        "format_version": raw["format_version"],
        "revision": raw.get("revision", 0),
        **{key: core.pop(key, copy.deepcopy(_DEFAULTS[key])) for key in _CORE_KEYS},
        **{key: features.pop(key, copy.deepcopy(_DEFAULTS[key])) for key in _FEATURE_KEYS},
        "core_extensions": core,
        "feature_extensions": features,
    }


def pack_state_document(payload: dict) -> dict:
    """Pack the runtime aggregate while preserving unknown namespaces."""
    data = copy.deepcopy(payload)
    version = data.pop("format_version", STATE_FORMAT_VERSION)
    revision = data.pop("revision", 0)
    core = data.pop("core_extensions", {})
    features = data.pop("feature_extensions", {})
    core.update({key: data.pop(key, copy.deepcopy(_DEFAULTS[key])) for key in _CORE_KEYS})
    features.update({key: data.pop(key, copy.deepcopy(_DEFAULTS[key])) for key in _FEATURE_KEYS})
    features.update(data)
    document = {
        "format_version": version,
        "revision": revision,
        "core": core,
        "features": features,
    }
    validate_state_document(document)
    return document


# ═════════════════════════════════════════════════════════════════════════════
#  Network, Kernel, Calls, Headless Creator & Managed Nodes models
# ═════════════════════════════════════════════════════════════════════════════

KERNEL_HYDRACORE = "hydracore"
KERNEL_SINGBOX_EXTENDED = "sing-box-extended"  # legacy persisted value only
SUPPORTED_KERNEL_PROVIDERS = frozenset({KERNEL_HYDRACORE})
SUPPORTED_KERNEL_CHANNELS = frozenset({"stable", "preview", "debug"})
# Every surface offers exactly these two channels. A persisted `preview` is not
# offered any more but keeps resolving, so an installation that selected it is
# not left with an unknown channel.
OFFERED_KERNEL_CHANNELS = ("stable", "debug")
DEFAULT_KERNEL_CHANNEL = "stable"
RETIRED_KERNEL_CHANNEL_ALIASES = {"preview": "debug"}

DEFAULT_QWDTT_ROOM_COUNT = 4
MIN_QWDTT_ROOM_COUNT = 1
MAX_QWDTT_ROOM_COUNT = 16
DEFAULT_QWDTT_REFRESH_INTERVAL = 86_400
MIN_QWDTT_REFRESH_INTERVAL = 3_600
MAX_QWDTT_REFRESH_INTERVAL = 86_400

MANAGED_NODES_FEATURE = "managed_nodes"
MANAGED_NODES_VERSION = 1


@dataclass
class NetworkConfig:
    """Persisted network settings that are not owned by a plugin."""

    domain: str = ""
    sub_domain: str = ""
    server_ip: str = ""
    dns_servers: list[str] = field(default_factory=list)
    dnscrypt_port: int = 5300
    tproxy_enabled: bool = False
    tproxy_port: int = 1081
    clash_api_enabled: bool = False
    clash_api_port: int = 9090
    clash_api_secret: str = ""


def resolve_kernel_channel(channel: str) -> str:
    """Resolve a persisted channel, retired values included, to an offered one."""
    return RETIRED_KERNEL_CHANNEL_ALIASES.get(channel, channel)


@dataclass
class KernelConfig:
    """Persisted kernel selection; observed binary facts are never stored here."""

    provider: str = KERNEL_HYDRACORE
    channel: str = DEFAULT_KERNEL_CHANNEL


def normalize_legacy_kernel(raw: dict) -> None:
    """Normalize the retired provider in a validated legacy state projection."""
    kernel = raw.setdefault("kernel", {})
    if kernel.get("provider") == KERNEL_SINGBOX_EXTENDED:
        kernel["provider"] = KERNEL_HYDRACORE
        kernel["channel"] = DEFAULT_KERNEL_CHANNEL
    else:
        kernel.setdefault("provider", KERNEL_HYDRACORE)
        kernel.setdefault("channel", DEFAULT_KERNEL_CHANNEL)


def validate_raw_kernel_config(raw: object) -> None:
    if not isinstance(raw, dict):
        raise ValueError("state field 'kernel' must be an object")
    provider = raw.get("provider", KERNEL_HYDRACORE)
    if provider == KERNEL_SINGBOX_EXTENDED:
        return
    _validate_values(provider, raw.get("channel", DEFAULT_KERNEL_CHANNEL))


def validate_kernel_config(config: KernelConfig) -> None:
    _validate_values(config.provider, config.channel)


def _validate_values(provider: object, channel: object) -> None:
    if not isinstance(provider, str) or provider not in SUPPORTED_KERNEL_PROVIDERS:
        choices = ", ".join(sorted(SUPPORTED_KERNEL_PROVIDERS))
        raise ValueError(f"kernel provider must be one of: {choices}")
    if not isinstance(channel, str) or channel not in SUPPORTED_KERNEL_CHANNELS:
        choices = ", ".join(sorted(SUPPORTED_KERNEL_CHANNELS))
        raise ValueError(f"kernel channel must be one of: {choices}")


def validate_calls_protocol(
    name: str,
    *,
    enabled: bool,
    config: dict,
    kernel_provider: str,
) -> None:
    """Semantic desired-state invariants for native VK-parasite Calls."""
    if name != "calls":
        return
    if config.get("mode", "vk_parasite") != "vk_parasite":
        raise ValueError("Calls mode must be vk_parasite")
    if enabled and kernel_provider != KERNEL_HYDRACORE:
        raise ValueError("enabled Calls requires the Hydracore kernel")
    pool_refresh_interval(config)


@dataclass
class HeadlessCreatorConfig:
    """Provider configuration and desired state of creator consumers."""

    providers: dict[str, PluginConfig] = field(default_factory=dict)
    consumers: dict[str, PluginConfig] = field(default_factory=dict)


def validate_raw_headless_creator(raw: object) -> None:
    """Validate the serialized creator subtree before dataclass conversion."""
    if not isinstance(raw, dict):
        raise ValueError("state field 'headless_creator' must be an object")
    providers = raw.get("providers", {})
    if not isinstance(providers, dict):
        raise ValueError("headless_creator.providers must be an object")
    _validate_providers(providers)
    consumers = raw.get("consumers", {})
    if not isinstance(consumers, dict):
        raise ValueError("headless_creator.consumers must be an object")
    _validate_consumers(consumers)


def validate_headless_creator(config: HeadlessCreatorConfig) -> None:
    """Validate provider names and JSON-compatible provider configuration."""
    if not isinstance(config.providers, dict):
        raise ValueError("headless_creator.providers must be an object")
    _validate_providers(config.providers)
    if not isinstance(config.consumers, dict):
        raise ValueError("headless_creator.consumers must be an object")
    _validate_consumers(config.consumers)


def _validate_providers(providers: dict) -> None:
    for name, provider in providers.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("headless creator providers must have a name")
        if not isinstance(provider, dict):
            raise ValueError(f"headless creator provider {name} must be an object")
        try:
            validate_json_object(provider, path=f"headless_creator.providers.{name}")
        except Exception as exc:
            raise ValueError(str(exc)) from exc


def _validate_consumers(consumers: dict) -> None:
    for name, consumer in consumers.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("headless creator consumers must have a name")
        if not isinstance(consumer, dict):
            raise ValueError(f"headless creator consumer {name} must be an object")
        try:
            validate_json_object(consumer, path=f"headless_creator.consumers.{name}")
        except Exception as exc:
            raise ValueError(str(exc)) from exc
        if name == "qwdtt":
            _validate_qwdtt_consumer(consumer)


def _validate_qwdtt_consumer(config: dict) -> None:
    provider = config.get("provider", "vk")
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("headless_creator.consumers.qwdtt.provider must be a name")
    for key in ("pool_enabled", "legacy_creator_reinstall_required"):
        if key in config and type(config[key]) is not bool:
            raise ValueError(f"headless_creator.consumers.qwdtt.{key} must be boolean")
    normalize_qwdtt_room_count(config.get("room_count", DEFAULT_QWDTT_ROOM_COUNT))
    interval = config.get(
        "refresh_interval_seconds",
        DEFAULT_QWDTT_REFRESH_INTERVAL,
    )
    if (
        type(interval) is not int
        or not MIN_QWDTT_REFRESH_INTERVAL <= interval <= MAX_QWDTT_REFRESH_INTERVAL
    ):
        raise ValueError(
            "headless_creator.consumers.qwdtt.refresh_interval_seconds must be "
            "between 1 and 24 hours",
        )


def normalize_qwdtt_room_count(value: object) -> int:
    if (
        type(value) is not int
        or not MIN_QWDTT_ROOM_COUNT <= value <= MAX_QWDTT_ROOM_COUNT
    ):
        raise ValueError(
            "qWDTT room count must be between "
            f"{MIN_QWDTT_ROOM_COUNT} and {MAX_QWDTT_ROOM_COUNT}",
        )
    return value


def get_creator_provider(
    config: HeadlessCreatorConfig,
    name: str,
) -> PluginConfig:
    """Return a provider config, creating its canonical entry if necessary."""
    return config.providers.setdefault(name, {})


def get_creator_consumer(
    config: HeadlessCreatorConfig,
    name: str,
) -> PluginConfig:
    """Return a consumer config, creating its canonical entry if necessary."""
    return config.consumers.setdefault(name, {})


def validate_device_map(devices: Any, *, legacy: bool) -> None:
    """Reject device bindings that are not id -> record mappings.

    Schema 5 turned the binding timestamp into a record describing the
    device, so the legacy importer still validates the shape it wrote.
    """
    if not isinstance(devices, dict) or any(
        not isinstance(device_id, str) for device_id in devices
    ):
        raise ValueError("user device bindings must be keyed by id")
    expected: Any = (str, dict) if legacy else dict
    if any(not isinstance(record, expected) for record in devices.values()):
        raise ValueError("user device bindings must map ids to records")
    if any(
        not isinstance(value, str)
        for record in devices.values()
        if isinstance(record, dict)
        for value in record.values()
    ):
        raise ValueError("device record fields must be strings")


@dataclass(frozen=True)
class ManagedNodesState:
    definitions: list[NodeDefinition] = field(default_factory=list)
    cascades: list[CascadeDefinition] = field(default_factory=list)
    operations: list[Operation] = field(default_factory=list)
    apply_intents: dict[str, NodeDesired] = field(default_factory=dict)

    def validate(self) -> None:
        for collection_name, values, expected, key in (
            ("definitions", self.definitions, NodeDefinition, lambda item: item.id),
            ("cascades", self.cascades, CascadeDefinition, lambda item: item.id),
            ("operations", self.operations, Operation, lambda item: item.id),
        ):
            if not isinstance(values, list) or any(not isinstance(item, expected) for item in values):
                raise ValueError(f"managed_nodes.{collection_name} has an invalid shape")
            seen: set[str] = set()
            for item in values:
                item.validate()
                identity = key(item)
                if identity in seen:
                    raise ValueError(f"managed_nodes.{collection_name} repeats id {identity}")
                seen.add(identity)
        if not isinstance(self.apply_intents, dict):
            raise ValueError("managed_nodes.apply_intents must be an object")
        operations = {item.id: item for item in self.operations}
        for operation_id, desired in self.apply_intents.items():
            operation = operations.get(operation_id)
            if (
                not isinstance(operation_id, str)
                or not isinstance(desired, NodeDesired)
                or operation is None
                or operation.kind not in {"install", "apply"}
                or operation.target_id != desired.node_id
            ):
                raise ValueError("managed_nodes apply intent has no matching install operation")
            desired.validate()

    def to_document(self) -> dict[str, Any]:
        self.validate()
        return {
            "version": MANAGED_NODES_VERSION,
            "definitions": [item.to_document() for item in self.definitions],
            "cascades": [item.to_document() for item in self.cascades],
            "operations": [item.to_document() for item in self.operations],
            "apply_intents": {key: value.to_document() for key, value in self.apply_intents.items()},
        }

    @classmethod
    def from_document(cls, raw: object) -> "ManagedNodesState":
        if not isinstance(raw, dict) or set(raw) not in (
            {"version", "definitions", "cascades", "operations"},
            {"version", "definitions", "cascades", "operations", "apply_intents"},
        ):
            raise ValueError("managed_nodes namespace has an invalid shape")
        if type(raw["version"]) is not int or raw["version"] != MANAGED_NODES_VERSION:
            raise ValueError(f"unsupported managed_nodes namespace version: {raw['version']!r}")
        if any(not isinstance(raw[name], list) for name in ("definitions", "cascades", "operations")):
            raise ValueError("managed_nodes collections must be lists")
        intents = raw.get("apply_intents", {})
        if not isinstance(intents, dict):
            raise ValueError("managed_nodes.apply_intents must be an object")
        value = cls(
            [NodeDefinition.from_document(item) for item in raw["definitions"]],
            [CascadeDefinition.from_document(item) for item in raw["cascades"]],
            [Operation.from_document(item) for item in raw["operations"]],
            {key: NodeDesired.from_document(item) for key, item in intents.items()},
        )
        value.validate()
        return value


def managed_nodes_from_extensions(extensions: object) -> ManagedNodesState:
    if not isinstance(extensions, dict):
        raise ValueError("feature_extensions must be an object")
    raw = extensions.get(MANAGED_NODES_FEATURE)
    return ManagedNodesState() if raw is None else ManagedNodesState.from_document(raw)


def validate_managed_nodes_extensions(extensions: object) -> None:
    managed_nodes_from_extensions(extensions)


def store_managed_nodes(extensions: dict[str, Any], state: ManagedNodesState) -> None:
    if not isinstance(extensions, dict):
        raise ValueError("feature_extensions must be an object")
    state.validate()
    extensions[MANAGED_NODES_FEATURE] = state.to_document()


# ═════════════════════════════════════════════════════════════════════════════
#  Structural validation for raw and legacy serialized state
# ═════════════════════════════════════════════════════════════════════════════


def supports_personal_protocol_access(name: str) -> bool:
    """WDTT uses a shared service password, not per-user credentials."""
    return name != "wdtt"


def validate_raw_state(raw: object) -> None:
    if not isinstance(raw, dict):
        raise ValueError("state root must be an object")
    version_key = "format_version" if "format_version" in raw else "version"
    version = raw.get(version_key, 0)
    if isinstance(version, bool) or not isinstance(version, int) or version < 0:
        raise ValueError(f"state {version_key} must be a non-negative integer")
    revision = raw.get("revision", 0)
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
        raise ValueError("state revision must be a non-negative integer")
    for key in (
        "protocols",
        "install",
        "telegram",
        "network",
        "security",
        "configuration_names",
        "core_extensions",
        "feature_extensions",
    ):
        if key in raw and not isinstance(raw[key], dict):
            raise ValueError(f"state field '{key}' must be an object")
    if "headless_creator" in raw:
        validate_raw_headless_creator(raw["headless_creator"])
    if "configuration_names" in raw:
        validate_configuration_names(raw["configuration_names"], path="configuration_names")
    if "kernel" in raw:
        validate_raw_kernel_config(raw["kernel"])
    validate_managed_nodes_extensions(raw.get("feature_extensions", {}))
    if "users" in raw:
        users = raw["users"]
        if not isinstance(users, list) or any(not isinstance(user, dict) for user in users):
            raise ValueError("state field 'users' must be a list of objects")
        for user in users:
            if not isinstance(user.get("email", ""), str) or not isinstance(user.get("uuid", ""), str):
                raise ValueError("user email and uuid must be strings")
            device_limit = user.get("device_limit", 0)
            if type(device_limit) is not int or device_limit < 0:
                raise ValueError("user device limit must be a non-negative integer")
            validate_optional_hydrabox_jwe_key(user.get("hydrabox_jwe_key", ""))
            if "configuration_name_overrides" in user:
                validate_configuration_names(
                    user["configuration_name_overrides"],
                    path="user.configuration_name_overrides",
                )
            disabled = user.get("disabled_protocols", [])
            if (
                not isinstance(disabled, list)
                or any(
                    not isinstance(name, str) or not name or not supports_personal_protocol_access(name)
                    for name in disabled
                )
                or len(set(disabled)) != len(disabled)
            ):
                raise ValueError("invalid user disabled_protocols")
            validate_device_map(
                user.get("devices", {}),
                legacy="format_version" not in raw and version < 5,
            )
    for name, protocol in raw.get("protocols", {}).items():
        if not isinstance(name, str) or not isinstance(protocol, dict):
            raise ValueError("protocol entries must be named objects")


def validate_supported_version(raw: dict) -> None:
    if "format_version" in raw:
        version = raw["format_version"]
        supported = STATE_FORMAT_VERSION
        label = "state format"
    else:
        version = raw.get("version", 0)
        supported = LEGACY_SCHEMA_VERSION
        label = "legacy state schema"
    if version > supported:
        raise UnsupportedStateVersion(f"{label} {version} is newer than supported {label} {supported}")


# ═════════════════════════════════════════════════════════════════════════════
#  Runtime aggregate & semantic validation
# ═════════════════════════════════════════════════════════════════════════════


@dataclass
class PluginState:
    """Persisted desired and observed state for one plugin."""

    enabled: bool = False
    port: int = 0
    installed: bool = False
    config: PluginConfig = field(default_factory=dict)


@dataclass
class User:
    """Persisted user account and per-plugin credentials."""

    email: str
    uuid: str
    traffic_limit_gb: float = 0
    traffic_used_bytes: int = 0
    expiry_date: str = ""
    blocked: bool = False
    created_at: str = ""
    telegram_id: Optional[int] = None
    credentials: dict[str, dict] = field(default_factory=dict)
    device_limit: int = 0
    # device id -> {first_seen, last_seen, source, user_agent, address}
    devices: dict[str, dict] = field(default_factory=dict)
    hydrabox_jwe_key: str = ""
    configuration_name_overrides: dict[str, str] = field(default_factory=dict)
    disabled_protocols: list[str] = field(default_factory=list)


@dataclass
class TelegramConfig:
    """Persisted Telegram adapter settings."""

    admin_token: str = ""
    admin_chat_id: str = ""
    bot_token: str = ""
    bot_enabled: bool = False
    admin_enabled: bool = False
    allowed_users: list[int] = field(default_factory=list)
    notifications_enabled: bool = True
    notify_antidpi: bool = True
    notify_honeypot: bool = True
    notify_fail2ban: bool = True
    notify_unbans: bool = False
    notify_system: bool = True
    notify_only_blocks: bool = False
    quiet_hours_enabled: bool = False
    quiet_hours_start: int = 23
    quiet_hours_end: int = 8


@dataclass
class AppState:
    """Runtime aggregate projected from the stable persisted document."""

    format_version: int = STATE_FORMAT_VERSION
    revision: int = 0
    install: dict = field(default_factory=dict)
    configuration_names: dict[str, str] = field(default_factory=dict)
    protocols: dict[str, PluginState] = field(default_factory=dict)
    users: list[User] = field(default_factory=list)
    telegram: TelegramConfig = field(default_factory=TelegramConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    headless_creator: HeadlessCreatorConfig = field(default_factory=HeadlessCreatorConfig)
    kernel: KernelConfig = field(default_factory=KernelConfig)
    core_extensions: dict[str, JsonValue] = field(default_factory=dict)
    feature_extensions: dict[str, JsonValue] = field(default_factory=dict)

    @property
    def version(self) -> int:
        """Compatibility name used by existing status and service DTOs."""
        return self.format_version


def get_protocol(state: AppState, name: str) -> PluginState:
    """Return a plugin state, creating its canonical entry if necessary."""
    if name not in state.protocols:
        state.protocols[name] = PluginState()
    return state.protocols[name]


def user_can_use(user: User, protocol: str) -> bool:
    """Check server-side authorization for a user's transport."""
    return not user.blocked and protocol not in user.disabled_protocols


def find_user(state: AppState, email: str) -> Optional[User]:
    """Return the user with the exact persisted identifier."""
    return next((user for user in state.users if user.email == email), None)


def add_user(state: AppState, user: User) -> None:
    """Add or replace a user while preserving global UUID uniqueness."""
    duplicate_uuid = next(
        (item for item in state.users if item.uuid == user.uuid and item.email != user.email),
        None,
    )
    if duplicate_uuid is not None:
        raise ValueError(f"UUID уже используется пользователем {duplicate_uuid.email}")
    existing = find_user(state, user.email)
    if existing is None:
        state.users.append(user)
        return
    state.users[state.users.index(existing)] = user


def validate_state(state: AppState) -> None:
    """Validate semantic invariants before persisting or applying state."""
    if type(state.format_version) is not int or state.format_version < 1:
        raise ValueError("state format_version must be positive")
    if type(state.revision) is not int or state.revision < 0:
        raise ValueError("state revision must be non-negative")
    if state.format_version != STATE_FORMAT_VERSION:
        raise UnsupportedStateVersion(
            f"state format {state.format_version} is not supported; expected {STATE_FORMAT_VERSION}"
        )
    validate_headless_creator(state.headless_creator)
    validate_kernel_config(state.kernel)
    validate_managed_nodes_extensions(state.feature_extensions)
    validate_configuration_names(
        state.configuration_names,
        path="configuration_names",
    )
    for user in state.users:
        if not isinstance(user.email, str) or not user.email.strip() or any(char.isspace() for char in user.email):
            raise ValueError(f"invalid user identifier: {user.email!r}")
        if not user.uuid or not isinstance(user.uuid, str):
            raise ValueError(f"invalid UUID for user {user.email}")
        if user.traffic_limit_gb < 0 or user.traffic_used_bytes < 0:
            raise ValueError(f"traffic counters cannot be negative for {user.email}")
        if type(user.device_limit) is not int or user.device_limit < 0:
            raise ValueError(f"device limit must be a non-negative integer for {user.email}")
        try:
            validate_device_map(user.devices, legacy=False)
        except ValueError as exc:
            raise ValueError(
                f"device bindings are invalid for {user.email}: {exc}",
            ) from None
        validate_optional_hydrabox_jwe_key(
            user.hydrabox_jwe_key,
            owner=user.email,
        )
        validate_configuration_names(
            user.configuration_name_overrides,
            path=f"users.{user.email}.configuration_name_overrides",
        )
        if (
            not isinstance(user.disabled_protocols, list)
            or any(
                not isinstance(name, str) or not name or not supports_personal_protocol_access(name)
                for name in user.disabled_protocols
            )
            or len(set(user.disabled_protocols)) != len(user.disabled_protocols)
        ):
            raise ValueError(f"invalid disabled_protocols for {user.email}")
    ports = {
        "network.tproxy_port": state.network.tproxy_port,
        "network.clash_api_port": state.network.clash_api_port,
        "network.dnscrypt_port": state.network.dnscrypt_port,
    }
    for name, port in ports.items():
        if not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError(f"{name} must be between 0 and 65535")
    for name, protocol in state.protocols.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(protocol.config, dict):
            raise ValueError("protocol entries must have a name and object config")
        try:
            validate_json_object(protocol.config, path=f"protocols.{name}.config")
        except Exception as exc:
            raise ValueError(str(exc)) from exc
        if not isinstance(protocol.port, int) or not 0 <= protocol.port <= 65535:
            raise ValueError(f"protocol {name} has an invalid port")
        validate_calls_protocol(
            name,
            enabled=protocol.enabled,
            config=protocol.config,
            kernel_provider=state.kernel.provider,
        )


__all__ = [
    "AppState",
    "DEFAULT_KERNEL_CHANNEL",
    "DEFAULT_QWDTT_REFRESH_INTERVAL",
    "DEFAULT_QWDTT_ROOM_COUNT",
    "HeadlessCreatorConfig",
    "KERNEL_HYDRACORE",
    "KERNEL_SINGBOX_EXTENDED",
    "KernelConfig",
    "LEGACY_SCHEMA_VERSION",
    "MANAGED_NODES_FEATURE",
    "MANAGED_NODES_VERSION",
    "MAX_QWDTT_REFRESH_INTERVAL",
    "MAX_QWDTT_ROOM_COUNT",
    "MIN_QWDTT_REFRESH_INTERVAL",
    "MIN_QWDTT_ROOM_COUNT",
    "ManagedNodesState",
    "NetworkConfig",
    "OFFERED_KERNEL_CHANNELS",
    "PluginState",
    "RETIRED_KERNEL_CHANNEL_ALIASES",
    "SCHEMA_VERSION",
    "STATE_FORMAT_VERSION",
    "SUPPORTED_KERNEL_CHANNELS",
    "SUPPORTED_KERNEL_PROVIDERS",
    "TelegramConfig",
    "UnsupportedStateVersion",
    "User",
    "add_user",
    "find_user",
    "get_creator_consumer",
    "get_creator_provider",
    "get_protocol",
    "is_state_document",
    "managed_nodes_from_extensions",
    "normalize_legacy_kernel",
    "normalize_qwdtt_room_count",
    "pack_state_document",
    "resolve_kernel_channel",
    "store_managed_nodes",
    "supports_personal_protocol_access",
    "unpack_state_document",
    "user_can_use",
    "validate_calls_protocol",
    "validate_device_map",
    "validate_headless_creator",
    "validate_kernel_config",
    "validate_managed_nodes_extensions",
    "validate_raw_headless_creator",
    "validate_raw_kernel_config",
    "validate_raw_state",
    "validate_state",
    "validate_state_document",
    "validate_supported_version",
]
