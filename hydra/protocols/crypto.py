"""Key and deterministic credential helpers for HYDRA protocol drivers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def generate_x25519_keypair(*, urlsafe: bool = False) -> tuple[str, str]:
    """Return (private_key, public_key). Reality uses urlsafe unpadded; WG/AWG uses std base64."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if urlsafe:
        return (
            base64.urlsafe_b64encode(priv_raw).decode("ascii").rstrip("="),
            base64.urlsafe_b64encode(pub_raw).decode("ascii").rstrip("="),
        )
    return (
        base64.b64encode(priv_raw).decode("ascii"),
        base64.b64encode(pub_raw).decode("ascii"),
    )


def generate_preshared_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def generate_short_id(length_bytes: int = 8) -> str:
    return secrets.token_hex(length_bytes)


def generate_password(length_bytes: int = 18) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(length_bytes)).decode("ascii").rstrip("=")


def generate_hex_secret(nbytes: int = 16) -> str:
    return secrets.token_hex(nbytes)


def derive_secret(seed: str, label: str, nbytes: int = 24) -> str:
    """Deterministic URL-safe secret derived via HMAC-SHA256."""
    digest = hmac.new(seed.encode("utf-8"), label.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest[:nbytes]).decode("ascii").rstrip("=")


def derive_hex(seed: str, label: str, nbytes: int = 16) -> str:
    """Deterministic lowercase hex secret derived via HMAC-SHA256."""
    digest = hmac.new(seed.encode("utf-8"), label.encode("utf-8"), hashlib.sha256).digest()
    return digest[:nbytes].hex()


def mtproxy_faketls_secret(seed: str, domain: str) -> str:
    """Return FakeTLS ee<16B key><hex(domain)> secret accepted by hydracore mtproxy."""
    key_hex = derive_hex(seed, f"mtproxy-faketls:{domain}", 16)
    dom_hex = domain.encode("ascii").hex()
    return f"ee{key_hex}{dom_hex}"
