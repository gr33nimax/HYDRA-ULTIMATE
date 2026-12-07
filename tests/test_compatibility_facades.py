from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest

from hydra.plugins import defaults
from hydra.plugins.amneziawg.plugin import AmneziaWGPlugin
from hydra.plugins.anytls.plugin import AnyTLSPlugin
from hydra.plugins.base import PluginStatus
from hydra.plugins.hysteria2.plugin import Hysteria2Plugin
from hydra.plugins.mieru.plugin import MieruPlugin
from hydra.plugins.naive.plugin import NaivePlugin
from hydra.plugins.shadowtls.plugin import ShadowTLSPlugin
from hydra.plugins.snell.plugin import SnellPlugin
from hydra.plugins.trusttunnel.plugin import TrustTunnelPlugin
from hydra.ui import menus


ROOT = Path(__file__).parents[1]

LEGACY_MENU_EXPORTS = (
    "_awg_generate_wizard",
    "_awg_generate_wizard_menu",
    "_manage_awg_profiles",
    "_menu_anytls_obfuscation",
    "_menu_mieru_obfuscation",
    "_rotate_awg_obfuscation",
    "_tune_awg_hardware",
)

PLUGIN_CLASS_EXPORTS = (
    "AmneziaWGPlugin",
    "AntiDPIPlugin",
    "AnyTLSPlugin",
    "DNSCryptPlugin",
    "Fail2banPlugin",
    "HoneypotPlugin",
    "Hysteria2Plugin",
    "IPBanPlugin",
    "MieruPlugin",
    "NaivePlugin",
    "ShadowTLSPlugin",
    "SnellPlugin",
    "TrustTunnelPlugin",
    "WarpPlugin",
    "WdttPlugin",
)

PURE_COMMAND_HELPERS = (
    (AmneziaWGPlugin, "add_profile"),
    (AmneziaWGPlugin, "remove_profile"),
    (AnyTLSPlugin, "set_preset"),
    (Hysteria2Plugin, "set_domain"),
    (Hysteria2Plugin, "set_port"),
    (Hysteria2Plugin, "set_congestion"),
    (Hysteria2Plugin, "set_obfs_password"),
    (MieruPlugin, "set_preset"),
    (NaivePlugin, "set_domain"),
    (NaivePlugin, "set_transport"),
    (ShadowTLSPlugin, "set_handshake_sni"),
    (SnellPlugin, "set_settings"),
    (TrustTunnelPlugin, "set_transport"),
)


def test_legacy_menu_helpers_remain_importable_from_the_facade():
    assert all(callable(getattr(menus, name, None)) for name in LEGACY_MENU_EXPORTS)


def test_menu_facade_reexports_domain_controllers_directly():
    from hydra.ui._menus import (
        extended_protocol_awg,
        extended_protocols,
        monitoring,
        telegram,
        users,
    )

    assert not (ROOT / "hydra" / "ui" / "_menus" / "facade_contract.py").exists()
    assert not any(
        hasattr(menus, name)
        for name in ("_bind_controller", "_make_binder", "_make_forwarder")
    )
    assert menus._select_user is users._select_user
    assert menus._show_user_detail is users._show_user_detail
    assert menus._show_connections is monitoring._show_connections
    assert menus._install_admin_bot is telegram._install_admin_bot
    assert menus._show_plugin_clients is extended_protocols._show_plugin_clients
    assert menus._apply_error_text is extended_protocols._apply_error_text
    assert menus._manage_awg_profiles is extended_protocol_awg._manage_awg_profiles


def test_legacy_orchestrator_and_registry_facades_are_removed():
    root = Path(__file__).parents[1]
    for relative in (
        "hydra/core/orchestrator.py",
        "hydra/services/orchestration.py",
        "hydra/plugins/registry.py",
    ):
        assert not (root / relative).exists(), relative
    for name in PLUGIN_CLASS_EXPORTS:
        assert hasattr(defaults, name)
    assert issubclass(defaults.AmneziaWGPlugin, object)
    assert PluginStatus is not None


@pytest.mark.parametrize(("plugin_type", "method_name"), PURE_COMMAND_HELPERS)
def test_plugin_commands_do_not_own_persistence_or_runtime_apply(
    plugin_type,
    method_name,
):
    parameters = inspect.signature(
        getattr(plugin_type, method_name),
    ).parameters
    assert "state" in parameters
    assert "apply_configuration" not in parameters


def test_plugin_helpers_do_not_resolve_the_application_boundary_themselves():
    forbidden = {
        "hydra.core.orchestrator",
        "hydra.plugins.management",
        "hydra.services.application",
    }
    paths = {
        ROOT / (inspect.getsourcefile(plugin_type) or "")
        for plugin_type, _method_name in PURE_COMMAND_HELPERS
    }
    paths.add(ROOT / "hydra" / "plugins" / "context.py")
    violations: list[str] = []
    for path in sorted(paths):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                modules = {node.module or ""}
                if node.module == "hydra.core":
                    modules.update(
                        "hydra.core.orchestrator"
                        for alias in node.names
                        if alias.name == "orchestrator"
                    )
            else:
                continue
            for module in modules & forbidden:
                violations.append(f"{path.relative_to(ROOT)}:{node.lineno} {module}")
    assert violations == []
