"""Shared presentation helpers for registered HWID devices."""
from __future__ import annotations

from hydra.services.subscriptions.devices import NETWORK_SOURCE, device_title


ADDRESS_WIDTH = 30
_LOOPBACK = frozenset(("127.0.0.1", "::1", "::ffff:127.0.0.1"))
_SOURCE_LABELS = {
    "x-hydra-hwid": "HydraBox HWID",
    "x-hwid": "X-HWID",
    "x-device-id": "X-Device-ID",
    "x-client-id": "X-Client-ID",
    "x-installation-id": "X-Installation-ID",
    "hwid": "HWID (query)",
    "device_id": "device_id (query)",
}


def address_label(address: str) -> str:
    """Explain an internal proxy hop instead of presenting it as a device."""
    if address in _LOOPBACK:
        return "адрес скрыт мультиплексором"
    if not address:
        return "адрес неизвестен"
    if len(address) <= ADDRESS_WIDTH:
        return address
    return f"{address[:ADDRESS_WIDTH - 1]}…"


def source_label(source: str, user_agent: str = "") -> str:
    """Describe the HWID source of a registered device."""
    del user_agent
    normalized = str(source or "").strip().lower()
    if not normalized:
        return "неизвестно"
    if normalized == NETWORK_SOURCE:
        return "устаревшая (без HWID)"
    return _SOURCE_LABELS.get(normalized, source)


__all__ = ["address_label", "device_title", "source_label"]

