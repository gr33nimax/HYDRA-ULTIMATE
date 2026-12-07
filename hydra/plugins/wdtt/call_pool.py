"""Pure qWDTT link normalization and formatting helpers."""
from __future__ import annotations

from urllib.parse import quote

from hydra.core.state_creator_models import (
    MAX_QWDTT_ROOM_COUNT,
    MIN_QWDTT_ROOM_COUNT,
)


def normalize_qwdtt_hashes(
    hashes: list[str],
    *,
    expected_count: int | None = None,
) -> list[str]:
    """Validate the comma-separated hash field without changing token order."""
    if not isinstance(hashes, list):
        raise ValueError("qWDTT hashes must be a list")
    clean_hashes: list[str] = []
    for item in hashes:
        if not isinstance(item, str):
            raise ValueError("qWDTT hashes must be strings")
        token = item.strip()
        if not token or "," in token or any(char.isspace() for char in token):
            raise ValueError("qWDTT hashes must be non-empty comma-free tokens")
        clean_hashes.append(token)
    if len(set(clean_hashes)) != len(clean_hashes):
        raise ValueError("qWDTT hashes must be unique")
    if expected_count is not None and len(clean_hashes) != expected_count:
        raise ValueError(f"exactly {expected_count} unique VK call hashes are required")
    if not MIN_QWDTT_ROOM_COUNT <= len(clean_hashes) <= MAX_QWDTT_ROOM_COUNT:
        raise ValueError(
            f"between {MIN_QWDTT_ROOM_COUNT} and {MAX_QWDTT_ROOM_COUNT} "
            "VK call hashes are required",
        )
    return clean_hashes


def build_qwdtt_link(
    server_ip: str,
    dtls_port: int,
    password: str,
    hashes: list[str],
    *,
    workers: int = 16,
    local_port: int = 9000,
) -> str:
    clean_hashes = normalize_qwdtt_hashes(hashes)
    name = quote(f"qWDTT-{server_ip}", safe="-._~")
    peer_host = (
        f"[{server_ip}]"
        if ":" in server_ip and not server_ip.startswith("[")
        else server_ip
    )
    peer = quote(f"{peer_host}:{int(dtls_port)}", safe=":[]-._~")
    encoded_hashes = ",".join(quote(token, safe="-._~") for token in clean_hashes)
    encoded_password = quote(str(password), safe="-._~")
    return (
        f"qwdtt://config?name={name}&peer={peer}&hashes={encoded_hashes}"
        f"&workers={int(workers)}&port={int(local_port)}&pass={encoded_password}"
    )


__all__ = ["build_qwdtt_link", "normalize_qwdtt_hashes"]
