"""Read-only manager projections and local relay-profile operations."""

from __future__ import annotations

import contextlib
import copy
import json
import re
from datetime import datetime
from pathlib import Path


def external_sources(catalog: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
    return copy.deepcopy(catalog)


def external_rules_update_due(
    cache: Path,
    *,
    enabled_keys: tuple[str, ...] = (),
    forced: bool = False,
) -> bool:
    """Treat missing, stale, malformed, or incomplete caches as due.

    A cache that predates the enabled sources is the dangerous case: every rule
    for a source it does not carry renders empty, so traffic that the operator
    believes is routed goes direct instead. It counts as due for refresh.
    """
    if forced or not cache.exists():
        return True
    try:
        data = json.loads(cache.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return True
        timestamp = data.get("updated_at") or data.get("last_attempt_at")
        if not timestamp:
            return True
        value = datetime.fromisoformat(str(timestamp))
        now = datetime.now(value.tzinfo) if value.tzinfo else datetime.now()
        threshold = 86400 if data.get("updated_at") else 3600
        if (now - value).total_seconds() >= threshold:
            return True
    except (OSError, TypeError, ValueError):
        return True
    return any(key not in data for key in enabled_keys)


def remove_legacy_install(paths: tuple[Path, ...]) -> list[str]:
    """Delete the files an older release installed; report what was removed."""
    removed = []
    for path in paths:
        with contextlib.suppress(OSError):
            path.unlink()
            removed.append(str(path))
    return removed


_AMNEZIA_KEYS = {"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}


def manager_observation(
    profiles_dir: Path,
) -> dict[str, object]:
    profiles_dir.mkdir(parents=True, exist_ok=True)
    profiles: list[dict[str, object]] = []
    for path in sorted(profiles_dir.glob("*.conf")):
        if path.is_symlink() or not path.is_file():
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", path.stem):
            continue
        is_amnezia = False
        h4_warning = False
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            in_interface = False
            for raw_line in content.splitlines():
                line = re.sub(r"[#;].*$", "", raw_line).strip()
                if not line:
                    continue
                if line.startswith("[") and line.endswith("]"):
                    in_interface = line[1:-1].strip().lower() == "interface"
                    continue
                if not in_interface or "=" not in line:
                    continue
                key, value = (part.strip() for part in line.split("=", 1))
                key_l = key.lower()
                if key_l in _AMNEZIA_KEYS:
                    is_amnezia = True
                if key_l == "h4" and value.isdigit() and int(value) > 255:
                    h4_warning = True
        except Exception:
            pass
        profiles.append(
            {
                "name": path.stem,
                "is_amnezia": is_amnezia,
                "h4_warning": h4_warning,
            }
        )
    return {
        "profile_directory": str(profiles_dir),
        "profiles": profiles,
    }


def delete_local_profile(profiles_dir: Path, *, name: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        raise ValueError("invalid WARP profile name")
    path = profiles_dir / f"{name}.conf"
    existed = path.exists()
    path.unlink(missing_ok=True)
    return existed


__all__ = [
    "delete_local_profile",
    "external_rules_update_due",
    "external_sources",
    "manager_observation",
    "remove_legacy_install",
]
