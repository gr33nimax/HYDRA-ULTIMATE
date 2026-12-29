"""Manifest-driven clean uninstaller for HYDRA control plane and legacy v3 leftovers."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from hydra.runtime import (
    INSTALL_CONFIG_PATHS,
    INSTALL_DATA_PATHS,
    INSTALL_PROGRAM_PATHS,
    LEGACY_CRON_PATHS,
    LEGACY_SYSTEMD_UNITS,
    MANAGED_UNITS,
    OPTIONAL_UNITS,
)

RunCmdFn = Callable[[list[str]], tuple[int, str]]


def _default_run_cmd(cmd: list[str]) -> tuple[int, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return res.returncode, (res.stderr or res.stdout or "").strip()
    except OSError as exc:
        return 1, str(exc)


def _scoped_path(path: Path, root_dir: Path | None) -> Path:
    if root_dir is None:
        return path
    return root_dir / str(path).lstrip("/")


def build_uninstall_plan(*, purge_data: bool = False) -> dict[str, Any]:
    """Build uninstall plan strictly from the hydra.runtime manifest."""
    units = list(dict.fromkeys([*MANAGED_UNITS, *OPTIONAL_UNITS, *LEGACY_SYSTEMD_UNITS]))
    paths: list[Path] = [*INSTALL_PROGRAM_PATHS, *INSTALL_CONFIG_PATHS, *LEGACY_CRON_PATHS]
    if purge_data:
        paths.extend(INSTALL_DATA_PATHS)
    return {
        "services": units,
        "paths": [str(p) for p in paths],
        "nft_table": "inet hydra",
        "purge_data": purge_data,
    }


def _remove_path(path: Path) -> bool:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
        return True
    if path.is_dir():
        shutil.rmtree(path)
        return True
    return False


def run_uninstall(
    *,
    confirmed: bool,
    dry_run: bool = False,
    purge_data: bool = False,
    run_cmd: RunCmdFn = _default_run_cmd,
    root_dir: Path | None = None,
) -> dict[str, Any]:
    """Stop services, delete table inet hydra, and remove all manifest paths."""
    plan = build_uninstall_plan(purge_data=purge_data)
    if dry_run:
        return {"ok": True, "dry_run": True, **plan}
    if not confirmed:
        raise ValueError("uninstall requires --yes; use --dry-run to inspect the plan")

    failures: list[str] = []
    removed_units: list[str] = []
    removed_paths: list[str] = []
    systemd_dir = _scoped_path(Path("/etc/systemd/system"), root_dir)

    for unit in plan["services"]:
        for action in ("stop", "disable", "reset-failed"):
            run_cmd(["systemctl", action, unit])
        unit_file = systemd_dir / unit
        try:
            if unit_file.exists() or unit_file.is_symlink():
                unit_file.unlink(missing_ok=True)
                removed_units.append(unit)
        except OSError as exc:
            failures.append(f"{unit_file}: {exc}")
    run_cmd(["systemctl", "daemon-reload"])

    # Ignore absent table error.
    run_cmd(["nft", "delete", "table", "inet", "hydra"])

    for raw_path in plan["paths"]:
        target = _scoped_path(Path(raw_path), root_dir)
        try:
            if _remove_path(target):
                removed_paths.append(raw_path)
        except OSError as exc:
            failures.append(f"{target}: {exc}")

    return {
        "ok": not failures,
        "dry_run": False,
        "purge_data": purge_data,
        "removed_units": removed_units,
        "removed_paths": removed_paths,
        "failures": failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hydra uninstall", description="Remove HYDRA cleanly using runtime manifest")
    parser.add_argument("--yes", action="store_true", help="Confirm destructive uninstall")
    parser.add_argument("--dry-run", action="store_true", help="Print uninstall plan without modifying the host")
    parser.add_argument("--purge-data", action="store_true", help="Also delete /var/lib/hydra and /var/backups/hydra")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        result = run_uninstall(
            confirmed=bool(args.yes),
            dry_run=bool(args.dry_run),
            purge_data=bool(args.purge_data),
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result.get("dry_run"):
        print(f"dry-run: {len(result['services'])} units, {len(result['paths'])} paths, purge_data={result['purge_data']}")
    elif result.get("ok"):
        print(f"uninstalled: {len(result['removed_units'])} unit files, {len(result['removed_paths'])} paths removed")
    else:
        print(f"uninstall completed with errors: {result['failures']}", file=sys.stderr)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
