"""Device fingerprinting and atomic HWID subscription binding enforcement."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

from hydra.core.state import update_state
from hydra.core.state_models import AppState, User
from hydra.services.user_access import access_status


HWID_HEADERS = (
    "X-Hydra-HWID",
    "X-HWID",
    "X-Device-ID",
    "X-Client-ID",
    "X-Installation-ID",
)
HWID_META_HEADERS = ("X-Device-OS", "X-Ver-OS", "X-Device-Model")
HWID_PARAMS = ("hwid", "device_id")
NETWORK_SOURCE = "network-client"
_MAX_AGENT = 120
_MAX_META = 64
_MAX_HWID = 512
_HYDRABOX_HWID = re.compile(r"^hbx1_[A-Za-z0-9_-]{43}$")
_HYDRABOX_AGENT = re.compile(r"^HydraBox/[^\s/]+(?:\s|$)")


def _clean_text(value: object, max_len: int) -> str:
    cleaned = "".join(
        ch for ch in str(value or "") if ord(ch) >= 32 and ord(ch) != 127
    )
    return " ".join(cleaned.split())[:max_len]


def _header(headers: Mapping[str, str], name: str) -> str:
    target = name.lower()
    if hasattr(headers, "items"):
        for key, value in headers.items():
            if str(key).lower() == target and value:
                return str(value).strip()
    if hasattr(headers, "get"):
        raw = headers.get(name, "")
        return str(raw or "").strip()
    return ""


def _valid_hwid(raw: object) -> str:
    text = str(raw or "").strip()
    if not text or len(text) > _MAX_HWID:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return ""
    return text


def is_hwid_record(record: object) -> bool:
    """Return True if a stored device entry represents a real HWID binding."""
    return isinstance(record, Mapping) and str(record.get("source", "")) != NETWORK_SOURCE


def user_hwid_devices(user: User) -> dict[str, dict]:
    """Return only valid HWID device bindings stored on the user."""
    devices = getattr(user, "devices", None) or {}
    if not isinstance(devices, Mapping):
        return {}
    return {
        str(device_id): dict(record)
        for device_id, record in devices.items()
        if is_hwid_record(record)
    }


def device_title(record: Mapping[str, object]) -> str:
    """Build a human-readable device title from HWID metadata or User-Agent."""
    model = _clean_text(record.get("device_model", ""), _MAX_META)
    os_name = _clean_text(record.get("device_os", ""), _MAX_META)
    ver_os = _clean_text(record.get("ver_os", ""), _MAX_META)
    agent = _clean_text(record.get("user_agent", ""), _MAX_AGENT)
    os_label = " ".join(part for part in (os_name, ver_os) if part)
    if model and os_label:
        return f"{model} ({os_label})"
    if model:
        return model
    if os_label:
        return os_label
    if agent:
        return agent
    return "Устройство HWID"


@dataclass(frozen=True)
class DeviceFingerprint:
    """What a subscription request tells us about the client behind it."""

    device_id: str
    source: str
    user_agent: str = ""
    address: str = ""
    device_os: str = ""
    ver_os: str = ""
    device_model: str = ""

    @property
    def reported_hwid(self) -> bool:
        """Report whether the client presented a valid HWID."""
        return bool(self.device_id and self.source and self.source != NETWORK_SOURCE)

    def record(self, now: str, previous: Mapping[str, str] | None = None) -> dict:
        """Return the persisted record, keeping first_seen and existing metadata."""
        prev = previous or {}
        first_seen = str(prev.get("first_seen", "")) or now
        user_agent = self.user_agent[:_MAX_AGENT] or str(prev.get("user_agent", ""))[:_MAX_AGENT]
        device_os = self.device_os[:_MAX_META] or str(prev.get("device_os", ""))[:_MAX_META]
        ver_os = self.ver_os[:_MAX_META] or str(prev.get("ver_os", ""))[:_MAX_META]
        device_model = self.device_model[:_MAX_META] or str(prev.get("device_model", ""))[:_MAX_META]
        return {
            "first_seen": first_seen,
            "last_seen": now,
            "source": self.source,
            "user_agent": user_agent,
            "address": self.address,
            "device_os": device_os,
            "ver_os": ver_os,
            "device_model": device_model,
        }


def _normalized_agent(value: object) -> str:
    """Normalize harmless User-Agent spacing without changing its identity."""
    return _clean_text(value, _MAX_AGENT)


def _meta_fields(headers: Mapping[str, str]) -> tuple[str, str, str]:
    return (
        _clean_text(_header(headers, "X-Device-OS"), _MAX_META),
        _clean_text(_header(headers, "X-Ver-OS"), _MAX_META),
        _clean_text(_header(headers, "X-Device-Model"), _MAX_META),
    )


def subscription_fingerprint(
    headers: Mapping[str, str],
    client_ip: str,
    params: Mapping[str, list[str]],
) -> DeviceFingerprint:
    """Extract a validated HWID and metadata from a subscription request."""
    raw = ""
    source = ""
    for name in HWID_HEADERS:
        candidate = _valid_hwid(_header(headers, name))
        if candidate:
            raw = candidate
            source = name.lower()
            break
    if not raw:
        for name in HWID_PARAMS:
            values = params.get(name, [])
            candidate = _valid_hwid(values[0] if values else "")
            if candidate:
                raw = candidate
                source = name
                break
    agent = _normalized_agent(_header(headers, "User-Agent"))
    device_os, ver_os, device_model = _meta_fields(headers)
    device_id = (
        hashlib.sha256(f"{source}:{raw}".encode()).hexdigest()
        if raw and source
        else ""
    )
    return DeviceFingerprint(
        device_id=device_id,
        source=source,
        user_agent=agent,
        address=str(client_ip or ""),
        device_os=device_os,
        ver_os=ver_os,
        device_model=device_model,
    )


def hydrabox_client_fingerprint(
    headers: Mapping[str, str],
    client_ip: str,
) -> DeviceFingerprint:
    """Validate the HydraBox identity contract and hash its reported HWID."""
    agent = _normalized_agent(_header(headers, "User-Agent"))
    if not _HYDRABOX_AGENT.match(agent):
        raise ValueError("HydraBox User-Agent is required")
    raw_hwid = ""
    source = ""
    for name in HWID_HEADERS:
        candidate = _header(headers, name)
        if candidate:
            raw_hwid = candidate
            source = name.lower()
            break
    if not raw_hwid:
        raise ValueError("HydraBox HWID header is required")
    if source == "x-hydra-hwid":
        if not _HYDRABOX_HWID.fullmatch(raw_hwid):
            raise ValueError("Valid X-Hydra-HWID is required")
        identity = raw_hwid.encode("ascii")
    else:
        if not _valid_hwid(raw_hwid):
            raise ValueError("Valid HydraBox HWID header is required")
        identity = f"{source}:{raw_hwid}".encode()
    device_os, ver_os, device_model = _meta_fields(headers)
    return DeviceFingerprint(
        device_id=hashlib.sha256(identity).hexdigest(),
        source=source,
        user_agent=agent,
        address=str(client_ip or ""),
        device_os=device_os,
        ver_os=ver_os,
        device_model=device_model,
    )


def subscription_device_id(
    headers: Mapping[str, str],
    client_ip: str,
    params: Mapping[str, list[str]],
) -> str:
    """Return the stable HWID digest of a subscription client, or empty string."""
    return subscription_fingerprint(headers, client_ip, params).device_id


def register_subscription_device(
    token: str,
    device: DeviceFingerprint | str,
) -> tuple[AppState, User | None, str]:
    """Atomically register an HWID device, enforcing subscription device limits."""
    fingerprint = (
        device
        if isinstance(device, DeviceFingerprint)
        else DeviceFingerprint(
            device_id=str(device),
            source="x-hwid" if str(device) else "",
        )
    )
    now = datetime.now(timezone.utc).isoformat()
    device_id = fingerprint.device_id

    def mutate(state: AppState) -> tuple[str, str]:
        user = next((item for item in state.users if item.uuid == token), None)
        if user is None:
            return "missing", ""
        valid, _ = access_status(user)
        if not valid:
            return "invalid", user.email

        for known_id in [
            key for key, record in user.devices.items() if not is_hwid_record(record)
        ]:
            user.devices.pop(known_id, None)

        if not fingerprint.reported_hwid:
            if user.device_limit > 0:
                return "hwid_required", user.email
            return "allowed", user.email

        if (
            user.device_limit > 0
            and device_id not in user.devices
            and len(user.devices) >= user.device_limit
        ):
            return "limit", user.email

        user.devices[device_id] = fingerprint.record(
            now,
            user.devices.get(device_id),
        )
        return "allowed", user.email

    state, (status, email) = update_state(mutate)
    user = next((item for item in state.users if item.email == email), None)
    return state, user, status


__all__ = [
    "HWID_HEADERS",
    "HWID_META_HEADERS",
    "HWID_PARAMS",
    "NETWORK_SOURCE",
    "DeviceFingerprint",
    "device_title",
    "hydrabox_client_fingerprint",
    "is_hwid_record",
    "register_subscription_device",
    "subscription_device_id",
    "subscription_fingerprint",
    "user_hwid_devices",
]

