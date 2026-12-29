"""Tests for security redaction, scanner auto-ban, ASN bans, login rate-limiter, fail2ban, and diagnostics."""

from __future__ import annotations

import asyncio
import datetime
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from hydra.db import Database
from hydra.diagnostics import run_diagnostics
from hydra.models import SecurityBan
from hydra.protocols.crypto import generate_password, generate_short_id, generate_x25519_keypair
from hydra.security import (
    REDACTED,
    LoginRateLimiter,
    SecurityManager,
    get_fail2ban_status,
    normalize_cidr,
    redact_config,
    redact_text,
)


def _write_cert(cert_dir: Path, domain: str, days_valid: int) -> None:
    d = cert_dir / domain
    d.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    if days_valid >= 0:
        nvb = now - datetime.timedelta(days=1)
        nva = now + datetime.timedelta(days=days_valid)
    else:
        nvb = now + datetime.timedelta(days=days_valid - 5)
        nva = now + datetime.timedelta(days=days_valid)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nvb)
        .not_valid_after(nva)
        .sign(key, hashes.SHA256())
    )
    (d / "fullchain.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "privkey.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )


def test_redaction_covers_all_secret_fields_and_text() -> None:
    cfg = {
        "private_key": "priv-123",
        "password": "pw-1",
        "uuid": "11111111-1111-4111-8111-111111111111",
        "secret": "sec",
        "psk": "psk-val",
        "pre_shared_key": "psk-2",
        "obfs": {"type": "salamander", "password": "obfs-pw"},
        "cookies": [{"name": "remixsid", "value": "cookie-secret"}],
        "join_link": "https://vk.com/call/join/secret123",
        "jwe_key": "k" * 43,
        "token": "tok",
        "userkey": "uk",
        "header_protection_key": "hpk",
        "custom_secret": "cs",
        "nested": {"note": "Authorization: Bearer abc.def #hydra-key=XYZ12345"},
        "public_field": "visible",
    }
    redacted = redact_config(cfg)
    for k in (
        "private_key",
        "password",
        "uuid",
        "secret",
        "psk",
        "pre_shared_key",
        "join_link",
        "jwe_key",
        "token",
        "userkey",
        "header_protection_key",
        "custom_secret",
    ):
        assert redacted[k] == REDACTED
    assert redacted["obfs"]["type"] == "salamander"
    assert redacted["obfs"]["password"] == REDACTED
    assert redacted["cookies"] == [REDACTED]
    assert "abc.def" not in redacted["nested"]["note"]
    assert "XYZ12345" not in redacted["nested"]["note"]
    assert redacted["public_field"] == "visible"

    txt = redact_text('{"password":"s3cr3t"} Cookie: remixsid=abc https://vk.com/call/join/xyz 11111111-1111-4111-8111-111111111111')
    assert "s3cr3t" not in txt
    assert "remixsid=abc" not in txt
    assert "join/xyz" not in txt
    assert "11111111-1111" not in txt


def test_security_manager_bans_whitelist_caddy_log_and_asn(tmp_path: Path) -> None:
    db = Database(tmp_path / "hydra.db")
    try:
        db.set_setting("security", {"auto_ban_decoy": True, "ban_ttl_sec": 3600, "whitelist_cidrs": ["198.51.100.7/32"]})
        applied = 0

        def _apply() -> None:
            nonlocal applied
            applied += 1

        sec = SecurityManager(db, apply_nft_fn=_apply)
        assert normalize_cidr("203.0.113.10") == "203.0.113.10/32"
        assert sec.ban_ip("127.0.0.1") is None
        assert sec.ban_ip("104.16.1.1") is None  # Cloudflare whitelist
        assert sec.ban_ip("198.51.100.7") is None  # Custom whitelist

        ban = sec.ban_ip("203.0.113.10", reason="manual", ttl_sec=600, now=1000)
        assert ban is not None and ban.expires_at == 1600
        assert applied == 1
        assert sec.unban_ip("203.0.113.10") is True
        assert applied == 2

        log_file = tmp_path / "decoy-access.json"
        lines = [
            json.dumps({"request": {"client_ip": "198.51.100.20:54321", "uri": "/.env"}}),
            json.dumps({"request": {"remote_ip": "198.51.100.21", "uri": "/index.html"}}),
            json.dumps({"request": {"client_ip": "104.16.5.5", "uri": "/wp-login.php"}}),
            json.dumps({"request": {"client_ip": "198.51.100.22", "uri": "/.git/config"}}),
            "not-json",
        ]
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        offset, added = sec.poll_caddy_log_file(log_file, offset=0, now=2000)
        assert offset > 0
        assert {b.ip_cidr for b in added} == {"198.51.100.20/32", "198.51.100.22/32"}
        assert all(b.source == "decoy" and b.expires_at == 5600 for b in added)

        # Simulated rotation (smaller file) resets offset to 0.
        log_file.write_text(json.dumps({"request": {"client_ip": "198.51.100.23", "uri": "/xmlrpc.php"}}) + "\n", encoding="utf-8")
        _, rotated_added = sec.poll_caddy_log_file(log_file, offset=offset, now=2100)
        assert [b.ip_cidr for b in rotated_added] == ["198.51.100.23/32"]

        # Async ASN ban (uses fake fetcher, outside DB tx).
        async def _fake_fetcher(digits: str):
            assert digits == "64512"
            return {"data": {"prefixes": [{"prefix": "203.0.113.0/24"}, {"prefix": "10.0.0.0/24"}]}}

        asn_bans = asyncio.run(sec.ban_asn("AS64512", ttl_sec=1200, fetcher=_fake_fetcher, now=3000))
        assert [b.ip_cidr for b in asn_bans] == ["203.0.113.0/24"]

        # Login rate limiter triggers panel_auth ban on 5th failure.
        rl = LoginRateLimiter(sec, max_attempts=3, window_sec=60, ban_ttl_sec=600)
        assert rl.record_failure("198.51.100.55", now=10.0) is True
        assert rl.record_failure("198.51.100.55", now=11.0) is True
        assert rl.record_failure("198.51.100.55", now=12.0) is False
        assert rl.check("198.51.100.55", now=13.0) is False
        assert any(b.ip_cidr == "198.51.100.55/32" and b.source == "panel_auth" for b in db.list_bans())
        rl.record_success("198.51.100.55")
        assert rl.check("198.51.100.55", now=14.0) is True
    finally:
        db.close()


def test_fail2ban_wrapper_and_diagnostics_redaction(tmp_path: Path) -> None:
    def _runner(cmd: list[str]) -> tuple[bool, str]:
        if cmd == ["fail2ban-client", "ping"]:
            return True, "Server replied: pong"
        if cmd == ["fail2ban-client", "status", "sshd"]:
            return True, "Status for the jail: sshd\n|- Filter\n`- Actions\n   |- Currently banned:\t2\n   `- Total banned:\t9"
        return False, "jail missing"

    f2b = get_fail2ban_status(runner=_runner)
    assert f2b["available"] is True
    assert f2b["jails"]["sshd"] == {"active": True, "banned_current": 2, "banned_total": 9}
    assert f2b["jails"]["recidive"]["active"] is False

    db = Database(tmp_path / "hydra.db")
    cert_dir = tmp_path / "certs"
    try:
        priv, pub = generate_x25519_keypair(urlsafe=True)
        db.create_inbound(
            name="Reality",
            protocol="vless_reality",
            listen_port=443,
            allocate_loopback=True,
            settings={"handshake_server": "www.microsoft.com", "private_key": priv, "public_key": pub, "short_id": generate_short_id()},
        )
        _write_cert(cert_dir, "hy2.example.com", days_valid=30)
        db.create_inbound(
            name="Hy2",
            protocol="hysteria2",
            listen_port=8443,
            domain="hy2.example.com",
            settings={"obfs_password": generate_password()},
        )
        db.upsert_ban(SecurityBan(ip_cidr="203.0.113.99/32", source="manual", created_at=100, expires_at=None))

        report = run_diagnostics(db, cert_dir=cert_dir, decoy_dir=tmp_path / "decoys", disk_path=str(tmp_path), fail2ban_runner=_runner)
        assert report["status"] == "ok"
        by_name = {c["name"]: c for c in report["checks"]}
        assert by_name["sqlite"]["status"] == "ok"
        assert by_name["preflight"]["status"] == "ok"
        assert by_name["certificates"]["status"] == "ok"
        assert by_name["security"]["details"]["active_bans"] == 1
        assert priv not in json.dumps(report)
    finally:
        db.close()
