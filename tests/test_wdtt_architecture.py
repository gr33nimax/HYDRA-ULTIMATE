"""Architecture contract for the WDTT plugin."""
from __future__ import annotations

import ast
from pathlib import Path

from hydra.plugins.base import BasePlugin
from hydra.plugins.wdtt.plugin import WdttPlugin


ROOT = Path(__file__).parents[1] / "hydra" / "plugins" / "wdtt"
MODULES = {
    "call_pool.py",
    "plugin.py",
}
COMPANIONS = MODULES - {"plugin.py"}


def _tree(filename: str) -> ast.Module:
    return ast.parse((ROOT / filename).read_text(encoding="utf-8"))


def _local_imports(filename: str) -> set[str]:
    result = set()
    for node in ast.walk(_tree(filename)):
        if not isinstance(node, ast.ImportFrom) or not node.module:
            continue
        if node.module == "hydra.plugins.wdtt":
            result.update(alias.name for alias in node.names)
        elif node.module.startswith("hydra.plugins.wdtt."):
            result.add(node.module.rsplit(".", 1)[-1])
    return result


def test_wdtt_functions_stay_bounded() -> None:
    for filename in MODULES:
        source = (ROOT / filename).read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                size = node.end_lineno - node.lineno + 1
                assert size <= 160, f"{filename}:{node.name} ({size})"


def test_wdtt_companions_do_not_import_the_facade_backwards() -> None:
    for filename in COMPANIONS:
        assert "plugin" not in _local_imports(filename), filename


def test_wdtt_does_not_import_storage_services_or_ui() -> None:
    forbidden = {"hydra.core.state", "hydra.services", "hydra.ui"}
    violations: list[tuple[str, str]] = []
    for filename in MODULES:
        for node in ast.walk(_tree(filename)):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.append(node.module)
            for mod in modules:
                if any(mod == p or mod.startswith(p + ".") for p in forbidden):
                    violations.append((filename, mod))
    assert violations == []


def test_wdtt_internal_module_graph_is_acyclic() -> None:
    graph = {
        filename.removesuffix(".py"): {
            target
            for target in _local_imports(filename)
            if f"{target}.py" in MODULES
        }
        for filename in MODULES
    }
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(node: str) -> None:
        if node in visiting:
            raise AssertionError(f"WDTT dependency cycle through {node}")
        if node in visited:
            return
        visiting.add(node)
        for target in graph.get(node, set()):
            visit(target)
        visiting.remove(node)
        visited.add(node)

    for node in graph:
        visit(node)


def test_wdtt_preserves_generic_and_aggregate_traffic_hooks() -> None:
    assert WdttPlugin.traffic_snapshot is BasePlugin.traffic_snapshot
    assert WdttPlugin.ingest_traffic is BasePlugin.ingest_traffic
    assert (
        WdttPlugin.aggregate_traffic_snapshot
        is not BasePlugin.aggregate_traffic_snapshot
    )
