from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import MagicMock

from hydra.core.state import AppState, PluginState
from hydra.plugins.base import PluginStatus
from hydra.ui._menus import client_status, extended_protocols


ROOT = Path(__file__).parents[1]
MENU_ROOT = ROOT / "hydra" / "ui" / "_menus"


def _functions(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def test_extended_protocol_controllers_are_consolidated_and_bounded():
    expected = {
        "client_status.py": {
            "_application",
            "_apply_error_text",
            "_desired_state",
            "show_plugin_traffic",
        },
        "extended_protocol_awg.py": {
            "_awg_generate_wizard",
            "_awg_generate_wizard_menu",
            "_awg_switch_version",
            "_manage_awg_profiles",
            "_menu_amneziawg",
            "_rotate_awg_obfuscation",
            "_tune_awg_hardware",
        },
        "extended_protocols.py": {
            "_endpoint_details",
            "_menu_anytls",
            "_menu_anytls_obfuscation",
            "_menu_mieru",
            "_menu_mieru_obfuscation",
            "_menu_trusttunnel",
            "_menu_vless",
        },
    }

    for filename, functions in expected.items():
        path = MENU_ROOT / filename
        assert path.is_file()
        assert len(path.read_text(encoding="utf-8").splitlines()) < 800
        assert functions <= _functions(path)
    assert hasattr(client_status, "_show_plugin_traffic")
    assert hasattr(client_status, "_show_plugin_clients")
    assert not any(
        (MENU_ROOT / obsolete).exists()
        for obsolete in (
            "extended_protocol_common.py",
            "extended_protocol_anytls.py",
            "extended_protocol_mieru.py",
            "extended_protocol_trusttunnel.py",
            "extended_protocol_vless.py",
            "extended_protocol_awg_version.py",
            "extended_protocol_awg_profiles.py",
            "extended_protocol_awg_wizard.py",
        )
    )


def test_client_status_does_not_depend_on_protocol_menus():
    tree = ast.parse((MENU_ROOT / "client_status.py").read_text(encoding="utf-8"))
    imports = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert not any(mod.startswith("hydra.ui._menus.extended_protocol") for mod in imports)


def test_anytls_menu_dispatches_to_obfuscation_submenu(monkeypatch):
    state = AppState(
        protocols={
            "anytls": PluginState(installed=True, enabled=True),
        },
    )
    plugin = MagicMock()
    plugin.meta.name = "anytls"
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.protocols.status.return_value = PluginStatus(
        installed=True,
        enabled=True,
        running=True,
        port=443,
    )
    app.plugin_query.return_value = "web_browsing"
    choices = iter(("3", "0"))
    nested = MagicMock()

    monkeypatch.setattr(extended_protocols, "clear", MagicMock())
    monkeypatch.setattr(extended_protocols, "protocol_status_panel", MagicMock())
    monkeypatch.setattr(extended_protocols, "menu", lambda *_args: next(choices))
    monkeypatch.setattr(
        extended_protocols,
        "_menu_anytls_obfuscation",
        nested,
    )

    extended_protocols._menu_anytls(state, plugin, app)

    nested.assert_called_once_with(state, plugin, app)
