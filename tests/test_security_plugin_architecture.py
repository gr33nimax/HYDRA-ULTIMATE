"""Architecture contracts for Fail2ban and Honeypot plugins."""
from __future__ import annotations

import ast
from pathlib import Path

from hydra.plugins.fail2ban.plugin import Fail2banPlugin
from hydra.plugins.honeypot.plugin import HoneypotPlugin


ROOT = Path(__file__).parents[1] / "hydra" / "plugins"
PACKAGES = {
    "fail2ban": {"plugin.py"},
    "honeypot": {"plugin.py"},
}


def _tree(package: str, filename: str) -> ast.Module:
    return ast.parse(
        (ROOT / package / filename).read_text(encoding="utf-8"),
    )


def test_security_plugin_functions_stay_bounded() -> None:
    for package, filenames in PACKAGES.items():
        for filename in filenames:
            source = (ROOT / package / filename).read_text(encoding="utf-8")
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    size = node.end_lineno - node.lineno + 1
                    assert size <= 120, (
                        package,
                        filename,
                        node.name,
                        size,
                    )


def test_security_plugins_do_not_access_application_state_storage() -> None:
    forbidden = {
        "hydra.core.state",
        "hydra.core.state_store",
        "hydra.core.state_storage",
    }
    violations = []
    for package, filenames in PACKAGES.items():
        for filename in filenames:
            for node in ast.walk(_tree(package, filename)):
                if isinstance(node, ast.ImportFrom) and node.module in forbidden:
                    violations.append((package, filename, node.module))
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in forbidden:
                            violations.append(
                                (package, filename, alias.name),
                            )
    assert violations == []


def test_security_plugins_expose_public_capabilities() -> None:
    assert set(Fail2banPlugin.meta.capabilities.commands) == {
        "add_whitelist",
        "remove_whitelist",
        "reset_jails",
        "set_jail_enabled",
        "set_jail_options",
    }
    assert set(Fail2banPlugin.meta.capabilities.queries) == {
        "jail_options",
        "recent_logs",
    }
    assert set(HoneypotPlugin.meta.capabilities.commands) == {
        "set_port",
        "add_whitelist",
        "remove_whitelist",
        "unban_address",
    }
    assert set(HoneypotPlugin.meta.capabilities.queries) == {
        "management_snapshot",
        "recent_logs",
    }
