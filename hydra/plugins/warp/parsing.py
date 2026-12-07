"""Pure parsing and validation helpers for WireGuard-backed WARP profiles."""

from __future__ import annotations

import ipaddress
import re


def is_ip_or_cidr(token: str) -> bool:
    try:
        if "/" in token:
            ipaddress.ip_network(token, strict=False)
        else:
            ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


_LABEL_RE = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_TLD_RE = re.compile(r"(?:xn--[a-zA-Z0-9-]{1,59}|[a-zA-Z0-9-]*[a-zA-Z][a-zA-Z0-9-]*)")


def is_valid_domain(token: str) -> bool:
    """Accept a domain or a domain suffix, including IDN and punycode forms."""
    if not token or len(token) > 253:
        return False
    leading_dot = token.startswith(".")
    try:
        body = token.removeprefix(".").encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return False
    normalized = f".{body}" if leading_dot else body
    if not body or len(normalized) > 253:
        return False
    labels = body.split(".")
    if leading_dot and len(labels) == 1:
        return 2 <= len(labels[0]) <= 63 and _TLD_RE.fullmatch(labels[0]) is not None
    if len(labels) < 2:
        return False
    if any(_LABEL_RE.fullmatch(label) is None for label in labels):
        return False
    return 2 <= len(labels[-1]) <= 63 and _TLD_RE.fullmatch(labels[-1]) is not None


def parse_endpoint(raw_endpoint: str) -> tuple[str, int] | None:
    """Parse WireGuard host:port, including bracketed IPv6 addresses."""
    value = raw_endpoint.strip()
    if value.startswith("["):
        match = re.fullmatch(r"\[([^]]+)]:(\d+)", value)
        if not match:
            return None
        host, port_text = match.groups()
    else:
        if value.count(":") != 1:
            return None
        host, port_text = value.rsplit(":", 1)
    host = host.strip()
    if not host or any(ch.isspace() for ch in host):
        return None
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    return host, port


def parse_wg_conf(text: str) -> dict | None:
    """Parse the shared WireGuard/AmneziaWG subset used by the plugin."""
    result: dict[str, dict[str, str]] = {"interface": {}, "peer": {}}
    current_section: str | None = None
    peer_seen = False
    skip_section = False
    for raw_line in text.splitlines():
        line = re.sub(r"[#;].*$", "", raw_line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            if section == "peer":
                if peer_seen:
                    skip_section = True
                    continue
                peer_seen = True
            skip_section = False
            current_section = section
            continue
        if skip_section or current_section not in result or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        key = key.lower()
        current = result[current_section]
        if key in {"address", "allowedips"} and current.get(key):
            current[key] += f", {value}"
        else:
            current[key] = value

    if not all(result["interface"].get(k) for k in {"privatekey", "address"}):
        return None
    if not all(result["peer"].get(k) for k in {"publickey", "endpoint"}):
        return None
    return result


__all__ = [
    "is_ip_or_cidr",
    "is_valid_domain",
    "parse_endpoint",
    "parse_wg_conf",
]
