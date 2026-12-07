"""Architecture constraints for the consolidated monitoring menu modules."""
from __future__ import annotations

import ast
import inspect
from pathlib import Path
from unittest.mock import MagicMock, patch

from hydra.core.state import AppState
from hydra.ui._menus import (
    monitoring,
    monitoring_logs,
    monitoring_support,
    monitoring_traffic,
)


ROOT = Path(__file__).parents[1]
MODULES = (
    monitoring,
    monitoring_logs,
    monitoring_support,
    monitoring_traffic,
)
IMPLEMENTATIONS = {
    "_application": monitoring_support,
    "_apply_error_text": monitoring_support,
    "_unit_active": monitoring_support,
    "_unit_known": monitoring_support,
    "_is_enter_pressed": monitoring_support,
    "menu_monitoring": monitoring,
    "_menu_service_settings": monitoring,
    "_show_traffic_combined": monitoring_traffic,
    "_show_connections": monitoring_traffic,
    "_show_status": monitoring,
    "_read_proc_cpu": monitoring,
    "_read_proc_mem": monitoring,
    "_read_proc_net": monitoring,
    "_show_realtime_sys_monitor": monitoring,
    "_menu_logs": monitoring_logs,
    "_log_source_status": monitoring_logs,
    "_read_log_source": monitoring_logs,
    "_show_log_source": monitoring_logs,
    "_show_log_file": monitoring_logs,
    "_watch_log_file": monitoring_logs,
    "_watch_journal": monitoring_logs,
    "_sync_agent_log_snapshot": monitoring_logs,
    "_menu_sync_agent": monitoring,
    "_menu_clash_api": monitoring,
}


def test_monitoring_facade_preserves_controller_signatures() -> None:
    for name, implementation in IMPLEMENTATIONS.items():
        assert hasattr(monitoring, name)
        assert inspect.signature(getattr(monitoring, name)) == (
            inspect.signature(getattr(implementation, name))
        )


def test_monitoring_modules_and_functions_are_bounded() -> None:
    violations: list[str] = []
    for module in MODULES:
        path = Path(inspect.getsourcefile(module))
        source = path.read_text(encoding="utf-8")
        if len(source.splitlines()) > 650:
            violations.append(f"{path.relative_to(ROOT)} exceeds 650 lines")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(
                node,
                (ast.FunctionDef, ast.AsyncFunctionDef),
            ):
                continue
            size = (node.end_lineno or node.lineno) - node.lineno + 1
            if size > 120:
                violations.append(
                    f"{path.relative_to(ROOT)}:{node.lineno} "
                    f"{node.name} has {size} lines",
                )
    assert violations == []


def test_monitoring_has_no_dynamic_facade_plumbing() -> None:
    source = Path(inspect.getsourcefile(monitoring)).read_text(
        encoding="utf-8",
    )
    tree = ast.parse(source)
    names = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert "__getattr__" not in names
    assert "_sync_controller_dependencies" not in names
    assert "_make_forwarder" not in names


def test_monitoring_service_settings_opens_logs() -> None:
    state = AppState()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.admin.unit_active.return_value = False

    with patch.object(monitoring, "clear"), \
         patch.object(monitoring, "panel"), \
         patch.object(monitoring, "menu", side_effect=["1", "0"]), \
         patch.object(monitoring, "_menu_logs") as menu_logs:
        monitoring._menu_service_settings(state, app)

    menu_logs.assert_called_once_with(state, app)
