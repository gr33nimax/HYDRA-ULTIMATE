"""AmneziaWG plugin implementation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hydra.contracts import BackupResource
from hydra.core.host import HOST as HOST  # compatibility monkeypatch seam
from hydra.core.state_models import User
from hydra.plugins.base import BasePlugin, ConfigFragment, PluginCategory, PluginMeta, PluginStatus
from hydra.plugins.context import PluginStateAccess

from . import client_links, endpoints, profiles
from .endpoints import (
    AWG_CONF as AWG_CONF,
    AWG_CONF_1 as AWG_CONF_1,
    AWG_CONF_DIR as AWG_CONF_DIR,
    AWG_INSTALL_DIR as AWG_INSTALL_DIR,
    AWG_PARAMS as AWG_PARAMS,
    DEFAULT_OBFUSCATION as DEFAULT_OBFUSCATION,
    DEFAULT_PORT as DEFAULT_PORT,
    DEFAULT_PORT_1 as DEFAULT_PORT_1,
    ENDPOINT_TAG_DESKTOP as ENDPOINT_TAG_DESKTOP,
    ENDPOINT_TAG_MOBILE as ENDPOINT_TAG_MOBILE,
    KNOWN_SUBNETS,
    OBFUSCATION_KEYS as _OBFUSCATION_KEYS,
    OBFUSCATION_KEYS_EXTENDED as _OBFUSCATION_KEYS_EXTENDED,
    PREFERRED_SUBNETS,
)

# These names existed in the original module. Keep their values and mutability
# compatible for integrations that imported them directly.
_KNOWN_SUBNETS = list(KNOWN_SUBNETS)
_PREFERRED_SUBNETS = list(PREFERRED_SUBNETS)
OBFUSCATION_KEYS = list(_OBFUSCATION_KEYS)
OBFUSCATION_KEYS_EXTENDED = list(_OBFUSCATION_KEYS_EXTENDED)


def _core_present() -> bool:
    """Whether the installed core is there to serve AmneziaWG itself."""
    try:
        from hydra.core.singbox import is_installed
    except Exception:  # noqa: BLE001 - an unimportable core is a missing core
        return False
    return bool(is_installed())


def _core_running() -> bool:
    """Whether the core that terminates the tunnel is up."""
    try:
        from hydra.core.singbox import is_running
    except Exception:  # noqa: BLE001 - an unimportable core is a running core
        return False
    return bool(is_running())


def _remove(path: Path) -> None:
    if path.is_dir():
        for child in sorted(path.rglob("*"), reverse=True):
            if child.is_file() or child.is_symlink():
                child.unlink(missing_ok=True)
            elif child.is_dir():
                child.rmdir()
        path.rmdir()
        return
    path.unlink(missing_ok=True)


class AmneziaWGPlugin(BasePlugin):
    """Coordinate the AmneziaWG capabilities behind the plugin contract."""

    meta = PluginMeta(
        name="amneziawg",
        description="AmneziaWG 2.0: WireGuard с обфускацией (обслуживает ядро)",
        category=PluginCategory.TRANSPORT,
        version="3.0.0",
        needs_domain=False,
        commands=(
            "add_profile",
            "remove_profile",
            "rotate_obfuscation",
            "set_protocol_mode",
        ),
        queries=("amnezia_link", "get_profiles", "get_issued_profiles", "protocol_mode_status"),
        subscription_profile_query="get_profiles",
        connection_source="tracked",
        backup_resources=(BackupResource(str(AWG_CONF_DIR), "tree"),),
    )

    def install(self) -> bool:
        if not _core_present():
            print("  HydraCore не установлен — обслуживать AmneziaWG нечем")
            return False
        print("  AmneziaWG готов к работе: туннель обслуживает HydraCore")
        return True

    def uninstall(self) -> bool:
        removed = False
        for path in (AWG_CONF, AWG_CONF_1, AWG_PARAMS, AWG_INSTALL_DIR):
            if not path.exists():
                continue
            _remove(path)
            removed = True
        if removed:
            print("  Остатки прежней схемы удалены")
        else:
            print("  Прежней схемы на хосте нет — удалять нечего")
        return True

    @staticmethod
    def _installed() -> bool:
        """Whether AmneziaWG is available here: the core terminates the tunnel."""
        return _core_present()

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        """One endpoint per enabled profile; the core owns the whole traffic path."""
        return ConfigFragment(endpoints=self.server_endpoints(state))

    def server_endpoints(self, state: PluginStateAccess) -> list[dict]:
        return endpoints.server_endpoints(state)

    def status(self, state: PluginStateAccess | None = None) -> PluginStatus:
        installed = self._installed()
        enabled = False
        serving = False
        port = 0
        if state is not None:
            protocol = state.protocols.get("amneziawg")
            if protocol:
                installed = bool(protocol.installed and installed)
                enabled = bool(protocol.enabled and installed)
            if enabled:
                try:
                    serving = bool(self.server_endpoints(state))
                except Exception:  # noqa: BLE001 - an unbuildable configuration is not serving
                    serving = False
                if serving:
                    port = self._profile_port(state, "desktop")
        return PluginStatus(
            installed=installed,
            enabled=enabled,
            running=bool(enabled and serving and _core_running()),
            port=port,
        )

    @staticmethod
    def _profile_config(state: PluginStateAccess, profile_name: str) -> dict | None:
        return endpoints.profile_config(state, profile_name)

    @staticmethod
    def _network_for_profile(
        state: PluginStateAccess,
        profile_name: str,
        default_network: str,
    ) -> tuple[str, str, str]:
        return endpoints.network_for_profile(state, profile_name, default_network)

    @staticmethod
    def _profile_port(state: PluginStateAccess, profile_name: str) -> int:
        return endpoints.profile_port(state, profile_name)

    @staticmethod
    def _obfuscation(state: PluginStateAccess, profile_name: str = "desktop") -> dict[str, str]:
        return endpoints.obfuscation_for_profile(state, profile_name)

    @staticmethod
    def _profile_mtu(profile: dict) -> str:
        return endpoints.profile_mtu(profile)

    @staticmethod
    def _first_free(used: set[str]) -> str:
        return endpoints.first_free(used)

    @staticmethod
    def _existing_keys(user: User, profile: str = "desktop") -> dict | None:
        return endpoints.existing_keys(user, profile)

    @staticmethod
    def _used_networks(state: PluginStateAccess) -> list[str]:
        return endpoints.used_networks(state)

    @staticmethod
    def _is_network_free(network: object, used: list[str]) -> bool:
        return endpoints.is_network_free(network, used)

    @staticmethod
    def _resolve_network(state: PluginStateAccess) -> str:
        return endpoints.resolve_network(state)

    @staticmethod
    def _generate_keys() -> dict[str, str]:
        return profiles.generate_keys()

    @staticmethod
    def _generate_private_key() -> str:
        return endpoints.generate_private_key()

    @staticmethod
    def _generate_obfuscation(
        preset: str,
        *,
        default_strategy: str,
        protocol_mode: str = "2.0",
    ) -> dict[str, str]:
        return profiles.generate_obfuscation(
            preset,
            default_strategy=default_strategy,
            protocol_mode=protocol_mode,
        )

    @staticmethod
    def _provision_missing_octets(state: PluginStateAccess) -> int:
        return profiles.provision_missing_octets(state)

    @staticmethod
    def desired_protocol_mode(state: PluginStateAccess) -> str:
        return endpoints.desired_protocol_mode(state)

    @staticmethod
    def export_capabilities(state: PluginStateAccess) -> dict[str, str]:
        return client_links.export_capabilities(state)

    def protocol_mode_status(self, state: PluginStateAccess) -> dict[str, Any]:
        """Return a redacted mode and export-capability projection."""
        desired = self.desired_protocol_mode(state)
        observed = endpoints.served_generation()
        protocol = state.protocols.get("amneziawg")
        raw_profiles = protocol.config.get("profiles") if protocol else None
        desktop = raw_profiles.get("desktop") if isinstance(raw_profiles, dict) else None
        legacy_strategy = desktop.get("preset", "custom") if isinstance(desktop, dict) else "custom"
        return {
            "desired": desired,
            "observed": observed,
            "legacy_strategy": legacy_strategy,
            "exports": self.export_capabilities(state),
        }

    def set_protocol_mode(self, state: PluginStateAccess, mode: object) -> bool:
        return profiles.set_protocol_mode(state, mode)

    def mode_readiness(self, state: PluginStateAccess, target: str) -> tuple[bool, str]:
        return profiles.mode_readiness(state, target)

    def prepare_node_config(self, state: PluginStateAccess, config: dict[str, Any]) -> bool:
        return profiles.prepare_node_config(state, config)

    def prepare_configuration(self, state: PluginStateAccess) -> None:
        profiles.prepare_configuration(state)

    def get_profiles(self, state: PluginStateAccess) -> list[dict]:
        return profiles.get_profiles(state)

    def get_issued_profiles(self, state: PluginStateAccess) -> list[dict]:
        return profiles.get_issued_profiles(state)

    def add_profile(self, name: str, preset: str, state: PluginStateAccess) -> bool:
        return profiles.add_profile(
            name,
            preset,
            state,
            generate_keys_fn=self._generate_keys,
            generate_private_key_fn=self._generate_private_key,
            generate_obfuscation_fn=self._generate_obfuscation,
        )

    def remove_profile(self, name: str, state: PluginStateAccess) -> bool:
        return profiles.remove_profile(name, state)

    def rotate_obfuscation(
        self,
        state: PluginStateAccess,
        profile: str | None = None,
        preset: str | None = None,
    ) -> bool:
        return profiles.rotate_obfuscation(
            state,
            profile=profile,
            preset=preset,
            generate_keys_fn=self._generate_keys,
            generate_private_key_fn=self._generate_private_key,
            generate_obfuscation_fn=self._generate_obfuscation,
        )

    @staticmethod
    def _client_profile(
        user: User,
        state: PluginStateAccess,
        profile_name: str,
    ) -> client_links._ClientProfile | None:
        return client_links.client_profile(user, state, profile_name)

    def generate_client_config(
        self,
        user: User,
        state: PluginStateAccess,
        profile: str | None = None,
    ) -> str:
        return client_links.generate_client_config(user, state, profile=profile)

    def generate_singbox_client_config(
        self,
        user: User,
        state: PluginStateAccess,
        profile: str | None = None,
    ) -> str:
        return client_links.generate_singbox_client_config(user, state, profile=profile)

    def generate_singbox_client_profile(self, user: User, state: PluginStateAccess, profile: str) -> str:
        return self.generate_singbox_client_config(user, state, profile=profile)

    def client_link(
        self,
        user: User,
        state: PluginStateAccess,
        profile: str | None = None,
    ) -> str:
        return client_links.client_link(user, state, profile=profile)

    def amnezia_link(
        self,
        user: User,
        state: PluginStateAccess,
        profile: str | None = None,
    ) -> str:
        return client_links.amnezia_link(user, state, profile=profile)

    def client_links(
        self,
        user: User,
        state: PluginStateAccess,
        profile: str | None = None,
    ) -> list[str]:
        return client_links.client_links(user, state, profile=profile)

    def on_enable(self, state: PluginStateAccess) -> None:
        """Make 'enabled' mean 'serving': a host without a profile gets one, and its users addresses."""
        protocol = state.protocols.get("amneziawg")
        if protocol is None:
            return
        profiles.ensure_desktop_profile(
            state,
            generate_keys_fn=self._generate_keys,
            generate_private_key_fn=self._generate_private_key,
        )
        from hydra.utils.firewall import open_udp

        for profile_name, raw_profile in endpoints.copied_profiles(protocol.config.get("profiles")).items():
            port = endpoints.normalize_port(
                raw_profile.get("port") if isinstance(raw_profile, dict) else None,
                DEFAULT_PORT_1 if profile_name == "mobile" else DEFAULT_PORT,
            )
            comment = "amneziawg" if profile_name == "desktop" else f"amneziawg-{profile_name}"
            open_udp(port, comment)

    def on_disable(self, state: PluginStateAccess) -> None:
        from hydra.utils.firewall import close_udp

        protocol = state.protocols.get("amneziawg")
        current_profiles = endpoints.copied_profiles(protocol.config.get("profiles")) if protocol else {}
        if not current_profiles:
            close_udp(DEFAULT_PORT, "amneziawg")
            return
        for profile_name, raw_profile in current_profiles.items():
            port = endpoints.normalize_port(
                raw_profile.get("port") if isinstance(raw_profile, dict) else None,
                DEFAULT_PORT_1 if profile_name == "mobile" else DEFAULT_PORT,
            )
            comment = "amneziawg" if profile_name == "desktop" else f"amneziawg-{profile_name}"
            close_udp(port, comment)

    def on_user_add(self, user: User, state: PluginStateAccess) -> None:
        profiles.provision_user_profiles(user, state, generate_keys_fn=self._generate_keys)
        profiles.provision_missing_octets(state)

    def on_user_remove(self, user: User, state: PluginStateAccess) -> None:
        pass

    def on_user_block(self, user: User, state: PluginStateAccess) -> None:
        if not user.blocked:
            profiles.provision_user_profiles(user, state, generate_keys_fn=self._generate_keys)
