"""Tolerant numeric coercion for untrusted JSON/state values.

Shared by plugins, services and UI views that read operator-editable state
files.  Booleans are rejected explicitly because ``bool`` is an ``int``
subclass and a stray ``true`` must never become a counter or a timestamp.
"""
from __future__ import annotations


def as_int(value: object, default: int = 0) -> int:
    """Return an integer from untrusted state, or ``default``."""
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return default
    if isinstance(value, str):
        try:
            return int(value.strip())
        except (TypeError, ValueError):
            return default
    return default


def as_float(value: object, default: float = 0.0) -> float:
    """Return a float from untrusted state, or ``default``."""
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        try:
            return float(value)
        except (TypeError, ValueError, OverflowError):
            return default
    if isinstance(value, str):
        try:
            return float(value.strip())
        except (TypeError, ValueError):
            return default
    return default


def positive_int(value: object, *, default: int = 0) -> int:
    """Return a non-negative integer from untrusted state, or ``default``."""
    return max(0, as_int(value, default)) if not isinstance(value, bool) else default
