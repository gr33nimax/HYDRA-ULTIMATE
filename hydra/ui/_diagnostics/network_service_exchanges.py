"""Multi-step network exchanges for service-region diagnostics."""
from __future__ import annotations

import json

from hydra.services.diagnostic_compatibility import (
    current_diagnostic_operations,
)


_UNRESERVED_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
)
_DISNEY_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Content-Type": "application/json",
    "Authorization": (
        "Bearer "
        "ZGlzbmV5JmJyb3dzZXImMS4wLjA."
        "Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
    ),
}


def _form_encode_value(text: str) -> str:
    parts: list[str] = []
    for byte in text.encode("utf-8"):
        if byte == 0x20:
            parts.append("+")
        elif byte in _UNRESERVED_BYTES:
            parts.append(chr(byte))
        else:
            parts.append(f"%{byte:02X}")
    return "".join(parts)


def _form_urlencode(pairs: dict[str, str]) -> bytes:
    return "&".join(
        f"{_form_encode_value(key)}={_form_encode_value(value)}"
        for key, value in pairs.items()
    ).encode("ascii")


def _find_key_nested(value: object, target_key: str) -> object | None:
    if isinstance(value, dict):
        for key, nested in value.items():
            if key == target_key:
                return nested
            found = _find_key_nested(nested, target_key)
            if found is not None:
                return found
    elif isinstance(value, list):
        for nested in value:
            found = _find_key_nested(nested, target_key)
            if found is not None:
                return found
    return None


def disney_region() -> str:
    """Complete Disney's device/token/session exchange and return its region."""
    operations = current_diagnostic_operations()
    device_body = json.dumps(
        {
            "deviceFamily": "browser",
            "applicationRuntime": "chrome",
            "deviceProfile": "windows",
            "attributes": {},
        },
    ).encode()
    device_response = operations.request(
        "https://disney.api.edge.bamgrid.com/devices",
        method="POST",
        headers=_DISNEY_HEADERS,
        data=device_body,
        timeout=3.0,
    )
    if device_response.error_kind:
        return "No"
    assertion = json.loads(device_response.text()).get("assertion")
    if not assertion:
        return "No"

    token_headers = {
        **_DISNEY_HEADERS,
        "Content-Type": "application/x-www-form-urlencoded",
    }
    token_body = _form_urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "latitude": "0",
            "longitude": "0",
            "platform": "browser",
            "subject_token": str(assertion),
            "subject_token_type": "urn:bamtech:params:oauth:token-type:device",
        }
    )
    token_response = operations.request(
        "https://disney.api.edge.bamgrid.com/token",
        method="POST",
        headers=token_headers,
        data=token_body,
        timeout=3.0,
    )
    if token_response.error_kind:
        return "No"
    token_data = json.loads(token_response.text())
    refresh_token = token_data.get("refresh_token")
    access_token = token_data.get("access_token")
    if not refresh_token or not access_token:
        return "No"

    session_headers = {
        **_DISNEY_HEADERS,
        "Authorization": f"Bearer {access_token}",
    }
    session_body = json.dumps(
        {
            "query": (
                "mutation refreshToken($input: RefreshTokenInput!) {"
                " refreshToken(refreshToken: $input) {"
                " activeSession { sessionId } } }"
            ),
            "variables": {"input": {"refreshToken": refresh_token}},
        },
    ).encode()
    session_response = operations.request(
        "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql",
        method="POST",
        headers=session_headers,
        data=session_body,
        timeout=3.0,
    )
    if session_response.error_kind:
        return "No"
    region = _find_key_nested(
        json.loads(session_response.text()),
        "countryCode",
    )
    return str(region).upper() if region else "No"


__all__ = ["disney_region"]
