"""Static decoy-site materialization built on the 11 preserved themes."""

from __future__ import annotations

import shutil
from pathlib import Path

from hydra.decoy.themes.builder import build as build_site
from hydra.decoy.themes.builder import is_current
from hydra.decoy.themes.identity import build_identity
from hydra.decoy.themes.registry import THEMES, get_theme
from hydra.models import Inbound


def list_themes() -> list[dict[str, str]]:
    return [
        {"name": theme.name, "label": theme.label, "description": theme.description}
        for theme in THEMES.values()
    ]


def ensure_static_decoy(inbound: Inbound, decoy_root: Path) -> Path:
    """Ensure the static decoy directory for one inbound exists and matches domain+theme."""
    theme_name = str(inbound.settings.get("decoy_theme") or "landing")
    theme = get_theme(theme_name)
    identity = build_identity(inbound.domain)
    target_dir = Path(decoy_root) / inbound.id
    if is_current(target_dir, theme.name, identity):
        return target_dir
    target_dir.parent.mkdir(parents=True, exist_ok=True)
    build_site(target_dir, theme.name, theme.render, identity)
    return target_dir


def _needs_static_decoy(inbound: Inbound) -> bool:
    if not inbound.enabled:
        return False
    if inbound.protocol == "vless_xhttp":
        return True
    if inbound.protocol == "vless_cdn":
        return str(inbound.settings.get("decoy_kind") or "static") == "static"
    return False


def sync_static_decoys(inbounds: list[Inbound], decoy_root: Path) -> dict[str, Path]:
    """Build/refresh static decoy dirs for active inbounds and prune removed ones."""
    root = Path(decoy_root)
    needed = [ib for ib in inbounds if _needs_static_decoy(ib)]
    if not needed and not root.exists():
        return {}
    root.mkdir(parents=True, exist_ok=True)
    active: dict[str, Path] = {}
    for ib in needed:
        active[ib.id] = ensure_static_decoy(ib, root)
    for child in list(root.iterdir()):
        if child.is_dir() and child.name not in active:
            shutil.rmtree(child, ignore_errors=True)
    return active
