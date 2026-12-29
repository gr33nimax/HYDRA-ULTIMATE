"""Integration test: validate full 14-protocol rendered config against real hydracore binary."""

from __future__ import annotations

import datetime
import json
import os
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from hydra.db import Database
from hydra.models import RoutingOutbound, RoutingRule
from hydra.protocols import get_driver
from hydra.protocols.amneziawg import generate_awg_preset
from hydra.protocols.crypto import generate_password, generate_short_id, generate_x25519_keypair
from hydra.runtime import render_hydracore_config

pytestmark = pytest.mark.skipif(not os.environ.get("HYDRACORE_BIN"), reason="HYDRACORE_BIN not set")


def _write_self_signed_cert(cert_dir: Path, domain: str) -> None:
    d = cert_dir / domain
    d.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (d / "fullchain.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "privkey.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def _run_hydracore_check(bin_path: str, config: dict, cfg_path: Path) -> None:
    cfg_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    proc = subprocess.run([bin_path, "check", "-c", str(cfg_path)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"hydracore check failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}\nCONFIG:\n{json.dumps(config, indent=2)}"


def _seed_full_db(db: Database, cert_dir: Path) -> None:
    user = db.create_user(name="alice")

    # VLESS Reality
    r_priv, r_pub = generate_x25519_keypair(urlsafe=True)
    db.create_inbound(
        name="Reality",
        protocol="vless_reality",
        listen_port=443,
        allocate_loopback=True,
        settings={"handshake_server": "www.microsoft.com", "private_key": r_priv, "public_key": r_pub, "short_id": generate_short_id()},
    )
    # VLESS XHTTP
    _write_self_signed_cert(cert_dir, "xhttp.example.com")
    db.create_inbound(
        name="XHTTP",
        protocol="vless_xhttp",
        listen_port=443,
        allocate_loopback=True,
        domain="xhttp.example.com",
        settings={"path": "/xhttp", "mode": "auto", "decoy_theme": "landing"},
    )
    # VLESS CDN
    _write_self_signed_cert(cert_dir, "origin.example.com")
    db.create_inbound(
        name="CDN",
        protocol="vless_cdn",
        listen_port=443,
        allocate_loopback=True,
        domain="origin.example.com",
        settings={"cdn_host": "cdn.example.com", "path": "/api/v1/stream", "decoy_kind": "static", "decoy_theme": "docs"},
    )
    # Hysteria2
    _write_self_signed_cert(cert_dir, "hy2.example.com")
    db.create_inbound(
        name="Hy2",
        protocol="hysteria2",
        listen_port=8443,
        domain="hy2.example.com",
        settings={"obfs_password": generate_password(), "bbr_profile": "standard"},
    )
    # AnyTLS
    _write_self_signed_cert(cert_dir, "anytls.example.com")
    db.create_inbound(
        name="AnyTLS",
        protocol="anytls",
        listen_port=443,
        allocate_loopback=True,
        domain="anytls.example.com",
        settings={"padding_profile": "default"},
    )
    # NaiveProxy
    _write_self_signed_cert(cert_dir, "naive.example.com")
    db.create_inbound(
        name="Naive",
        protocol="naive",
        listen_port=8444,
        domain="naive.example.com",
        settings={"network": "tcp+udp", "udp_over_tcp": True, "quic_congestion_control": "bbr"},
    )
    # AmneziaWG 2.0, 3.0, 3.1
    awg_driver = get_driver("amneziawg")
    for idx, (gen, strat, carrier, port) in enumerate(
        (("2.0", "wired", "none", 51820), ("3.0", "mobile", "tele2", 51821), ("3.1", "stealth", "megafon", 51822)),
        start=1,
    ):
        apriv, apub = generate_x25519_keypair(urlsafe=False)
        asettings = generate_awg_preset(generation=gen, strategy=strat, carrier=carrier, seed=idx)
        asettings.update({"private_key": apriv, "public_key": apub, "subnet": f"10.8.{idx}.1/24"})
        ib = db.create_inbound(name=f"AWG {gen}", protocol="amneziawg", listen_port=port, settings=asettings)
        creds = awg_driver.ensure_user_creds(ib, user, {}, [])
        db.set_user_inbound(user.id, ib.id, allowed=True, creds=creds)

    # ShadowTLS
    db.create_inbound(
        name="STLS",
        protocol="shadowtls",
        listen_port=443,
        allocate_loopback=True,
        settings={"handshake_server": "www.apple.com", "strict_mode": True},
    )
    # TrustTunnel
    _write_self_signed_cert(cert_dir, "tt.example.com")
    db.create_inbound(
        name="TT",
        protocol="trusttunnel",
        listen_port=443,
        allocate_loopback=True,
        domain="tt.example.com",
        settings={"mode": "both", "congestion_controller": "bbr"},
    )
    # Mieru
    db.create_inbound(
        name="Mieru",
        protocol="mieru",
        listen_port=2012,
        settings={"port_range": "2012-2022", "transport": "TCP"},
    )
    # Snell
    db.create_inbound(
        name="Snell",
        protocol="snell",
        listen_port=18443,
        settings={"version": 5, "psk": generate_password(), "obfs_mode": "http"},
    )
    # MTProxy (hybrid)
    db.create_inbound(
        name="MTProxy",
        protocol="mtproxy",
        listen_port=443,
        allocate_loopback=True,
        settings={
            "domain_fronting_host": "www.cloudflare.com",
            "web_mode": "hybrid",
            "web_domain": "mtweb.example.com",
            "ws_path": "/ws",
            "web_internal_port": 20888,
        },
    )
    # VK Calls
    db.create_inbound(
        name="Calls",
        protocol="calls",
        listen_port=56002,
        settings={"obfs_password": generate_password(), "pool_size": 4, "rotate_hours": 6, "probe_minutes": 2},
    )
    # CSQTT
    db.create_inbound(
        name="CSQTT",
        protocol="csqtt",
        listen_port=56443,
        settings={"subnet": "10.66.67.1/24", "ipv6_subnet": "fd66:0067::1/120", "dns": "1.1.1.1", "mtu": 1500, "max_workers": 64, "idle_timeout": "60s"},
    )

    # Routing: enable WARP MASQUE + ordered rules.
    db.upsert_routing_outbound(
        RoutingOutbound(id="warp", name="WARP", type="warp", enabled=True, settings={"mode": "masque", "address": "162.159.198.1", "port": 443, "use_http2": False}),
    )
    db.create_routing_rule(RoutingRule(id="", priority=10, label="Block Ads", match_type="domain_suffix", match_value="ads.example.com", outbound_id="block"))
    db.create_routing_rule(RoutingRule(id="", priority=20, label="AI via WARP", match_type="domain_suffix", match_value="openai.com", outbound_id="warp"))
    db.create_routing_rule(RoutingRule(id="", priority=30, label="CIDR", match_type="ip_cidr", match_value="198.51.100.0/24", outbound_id="direct"))


def test_real_hydracore_check_all_14_protocols_and_dns(tmp_path: Path) -> None:
    bin_path = os.environ["HYDRACORE_BIN"]
    cert_dir = tmp_path / "certs"
    db = Database(tmp_path / "hydra.db")
    try:
        _seed_full_db(db, cert_dir)
        sock_path = str(tmp_path / "core.sock")

        # 1. Check with HTTPS DNS + all 14 protocols + AWG 2.0/3.0/3.1 + WARP MASQUE.
        db.set_setting("dns", {"mode": "https", "preset": "cloudflare", "strategy": "ipv4_only"})
        cfg_https = render_hydracore_config(db, cert_dir=str(cert_dir), decoy_dir=str(tmp_path / "decoys"), hydractl_socket=sock_path)
        _run_hydracore_check(bin_path, cfg_https, tmp_path / "check_https.json")

        # 2. Check every sdns DNSCrypt preset stamp.
        for preset in ("quad9_dnscrypt", "adguard_dnscrypt"):
            db.set_setting("dns", {"mode": "sdns", "preset": preset, "strategy": "ipv4_only"})
            cfg_sdns = render_hydracore_config(db, cert_dir=str(cert_dir), decoy_dir=str(tmp_path / "decoys"), hydractl_socket=sock_path)
            _run_hydracore_check(bin_path, cfg_sdns, tmp_path / f"check_{preset}.json")

        # 3. Check WARP WireGuard endpoint mode + tls/quic DNS modes.
        db.upsert_routing_outbound(
            RoutingOutbound(id="warp", name="WARP", type="warp", enabled=True, settings={"mode": "wireguard", "address": "162.159.192.1", "port": 2408}),
        )
        for dns_mode, preset in (("tls", "quad9"), ("quic", "adguard")):
            db.set_setting("dns", {"mode": dns_mode, "preset": preset, "strategy": "ipv4_only"})
            cfg_wg = render_hydracore_config(db, cert_dir=str(cert_dir), decoy_dir=str(tmp_path / "decoys"), hydractl_socket=sock_path)
            _run_hydracore_check(bin_path, cfg_wg, tmp_path / f"check_wg_{dns_mode}.json")
    finally:
        db.close()
