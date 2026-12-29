"""Tests for isolated legacy v3 migrator, manifest uninstaller, CLI hooks, and real hydracore check."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from hydra.cli import main as cli_main
from hydra.db import Database, generate_jwe_key
from hydra.migrate_legacy import run_legacy_migration
from hydra.models import Node
from hydra.nodes import normalize_and_enrich_cascades
from hydra.protocols.crypto import generate_preshared_key, generate_x25519_keypair
from hydra.runtime import LEGACY_SYSTEMD_UNITS, MANAGED_UNITS, preflight_check
from hydra.subscriptions import build_subscription_url
from hydra.uninstall import build_uninstall_plan, run_uninstall


def _build_legacy_envelope_state() -> tuple[dict[str, Any], dict[str, str]]:
    r_priv, r_pub = generate_x25519_keypair(urlsafe=True)
    awg_priv, awg_pub = generate_x25519_keypair(urlsafe=False)
    peer_priv, peer_pub = generate_x25519_keypair(urlsafe=False)
    peer_psk = generate_preshared_key()
    alice_uuid = "11111111-2222-3333-4444-555555555555"
    alice_jwe = generate_jwe_key()
    bob_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    bob_jwe = generate_jwe_key()

    state = {
        "format_version": 1,
        "revision": 42,
        "core": {
            "install": {"installed_at": "2025-10-01T12:00:00Z"},
            "network": {
                "domain": "panel.example.com",
                "sub_domain": "sub.example.com",
                "server_ip": "198.51.100.10",
            },
            "configuration_names": {
                "vless_reality": "Main Reality",
                "amneziawg": "AWG Office",
            },
            "telegram": {
                "admin_token": "999999:LEGACY_TOKEN",
                "admin_chat_id": "12345",
                "admin_enabled": True,
                "allowed_users": [67890],
                "notifications_enabled": True,
                "notify_fail2ban": True,
                "notify_system": True,
            },
            "users": [
                {
                    "email": "alice",
                    "uuid": alice_uuid,
                    "traffic_limit_gb": 50,
                    "traffic_used_bytes": 123456,
                    "expiry_date": "2027-06-01",
                    "blocked": False,
                    "device_limit": 3,
                    "hydrabox_jwe_key": alice_jwe,
                    "disabled_protocols": ["snell"],
                    "devices": {
                        "dev-hwid-1": {
                            "first_seen": "2026-01-01T00:00:00Z",
                            "last_seen": "2026-05-01T12:00:00Z",
                            "source": "iPhone",
                            "user_agent": "HydraBox/2.0",
                            "address": "203.0.113.5",
                        },
                    },
                    "credentials": {
                        "amneziawg": {
                            "private_key": peer_priv,
                            "public_key": peer_pub,
                            "preshared_key": peer_psk,
                            "address": "10.8.0.42/32",
                        },
                    },
                },
                {
                    "email": "bob",
                    "uuid": bob_uuid,
                    "traffic_limit_gb": 0,
                    "traffic_used_bytes": 0,
                    "expiry_date": "",
                    "blocked": True,
                    "device_limit": 0,
                    "hydrabox_jwe_key": bob_jwe,
                    "disabled_protocols": [],
                    "devices": {},
                    "credentials": {},
                },
            ],
        },
        "features": {
            "kernel": {"provider": "hydracore", "channel": "stable"},
            "protocols": {
                "vless_reality": {
                    "enabled": True,
                    "port": 443,
                    "config": {
                        "sni": "www.microsoft.com",
                        "private_key": r_priv,
                        "public_key": r_pub,
                        "short_id": "aabbccdd",
                    },
                },
                "vless_xhttp": {
                    "enabled": True,
                    "port": 443,
                    "config": {"domain": "xhttp.example.com", "path": "/xh", "decoy_theme": "landing"},
                },
                "vless_cdn": {
                    "enabled": True,
                    "port": 443,
                    "config": {
                        "domain": "cdn.example.com",
                        "cdn_host": "cdn.example.com",
                        "path": "/stream",
                        "webcam_enabled": True,
                        "webcam_source": "https://cam.example.com/live.m3u8",
                    },
                },
                "hysteria2": {
                    "enabled": True,
                    "port": 8443,
                    "config": {"domain": "hy2.example.com", "obfs_password": "hy2-obfs-password"},
                },
                "anytls": {
                    "enabled": True,
                    "port": 443,
                    "config": {"domain": "any.example.com"},
                },
                "naive": {
                    "enabled": True,
                    "port": 443,
                    "config": {"domain": "naive.example.com", "udp_over_tcp": True},
                },
                "amneziawg": {
                    "enabled": True,
                    "port": 51820,
                    "config": {
                        "generation": "3.0",
                        "subnet": "10.8.0.1/24",
                        "private_key": awg_priv,
                        "public_key": awg_pub,
                        "jc": 5,
                        "jmin": 40,
                        "jmax": 120,
                    },
                },
                "shadowtls": {
                    "enabled": True,
                    "port": 443,
                    "config": {"handshake_server": "www.apple.com"},
                },
                "trusttunnel": {
                    "enabled": True,
                    "port": 443,
                    "config": {"domain": "tt.example.com", "mode": "tcp"},
                },
                "mieru": {
                    "enabled": True,
                    "port": 2012,
                    "config": {"port_range": "2012-2020", "transport": "TCP"},
                },
                "snell": {
                    "enabled": True,
                    "port": 18443,
                    "config": {"version": 5, "psk": generate_preshared_key()},
                },
                "mtproto_zig": {
                    "enabled": True,
                    "port": 443,
                    "config": {
                        "domain_fronting_host": "www.cloudflare.com",
                        "web_mode": "hybrid",
                        "web_domain": "mtp.example.com",
                        "ws_path": "/tgws",
                    },
                },
                "calls": {
                    "enabled": True,
                    "port": 56002,
                    "config": {"obfs_password": "calls-obfs-password", "room_count": 4, "pool_refresh_interval": 21600},
                },
                "wdtt": {
                    "enabled": True,
                    "port": 56443,
                    "config": {"subnet": "10.66.67.1/24"},
                },
                "warp": {
                    "enabled": True,
                    "config": {
                        "mode": "masque",
                        "endpoint": "162.159.198.1:443",
                        "domains": ["openai.com", "anthropic.com"],
                    },
                },
                "dnscrypt": {
                    "enabled": True,
                    "config": {"preset": "quad9_dnscrypt"},
                },
                "ipban": {
                    "enabled": True,
                    "config": {"bans": ["198.51.100.99/32", {"ip_cidr": "203.0.113.0/24", "reason": "scan"}]},
                },
            },
        },
    }
    expected = {
        "alice_uuid": alice_uuid,
        "alice_jwe": alice_jwe,
        "bob_uuid": bob_uuid,
        "r_priv": r_priv,
        "r_pub": r_pub,
        "peer_priv": peer_priv,
        "peer_pub": peer_pub,
        "peer_psk": peer_psk,
    }
    return state, expected


def test_full_legacy_envelope_migration_and_prevalidation_gate(tmp_path: Path) -> None:
    raw_state, exp = _build_legacy_envelope_state()
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps(raw_state), encoding="utf-8")
    cookies_file = tmp_path / "cookies-vk.json"
    cookies_file.write_text('[{"name":"remixnsid","value":"abc"}]', encoding="utf-8")
    db_path = tmp_path / "data" / "hydra.db"
    backup_dir = tmp_path / "backups"

    # 1) Pre-cutover validation failure aborts BEFORE stopping legacy units or creating db_path.
    cmds_on_fail: list[list[str]] = []
    fail_res = run_legacy_migration(
        state_path=state_file,
        db_path=db_path,
        backup_dir=backup_dir,
        cookies_path=cookies_file,
        validate_hydracore=lambda _p: (False, "bad config"),
        validate_caddy=lambda _p: (True, "ok"),
        validate_nft=lambda _p: (True, "ok"),
        run_cmd=lambda cmd: (cmds_on_fail.append(cmd) or 0, ""),
    )
    assert fail_res["ok"] is False and "hydracore validation failed" in fail_res["error"]
    assert not db_path.exists()
    assert cmds_on_fail == []
    assert (backup_dir / "legacy-state.json").is_file()

    # 2) Dry-run succeeds with summary and does not write db_path.
    dry_res = run_legacy_migration(
        state_path=state_file,
        db_path=db_path,
        backup_dir=backup_dir,
        cookies_path=cookies_file,
        dry_run=True,
        validate_hydracore=lambda _p: (True, "ok"),
        validate_caddy=lambda _p: (True, "ok"),
        validate_nft=lambda _p: (True, "ok"),
    )
    assert dry_res["ok"] is True and dry_res["dry_run"] is True
    assert dry_res["summary"]["inbounds"] == 14
    assert dry_res["summary"]["users"] == 2
    assert not db_path.exists()

    # 3) Full cutover migrates everything and runs legacy cleanup.
    cleanup_cmds: list[list[str]] = []

    def fake_run(cmd: list[str]) -> tuple[int, str]:
        cleanup_cmds.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"] and "wdtt.service" in cmd:
            return 0, "active"
        if cmd[:3] == ["ip", "link", "show"] and "awg0" in cmd:
            return 0, "awg0"
        if cmd[:2] == ["iptables-save", "-t"] and cmd[2] == "filter":
            return 0, "-A FORWARD -i awg0 -j ACCEPT\n-A INPUT -j ACCEPT\n"
        return 1, ""

    ok_res = run_legacy_migration(
        state_path=state_file,
        db_path=db_path,
        backup_dir=backup_dir,
        cookies_path=cookies_file,
        validate_hydracore=lambda _p: (True, "ok"),
        validate_caddy=lambda _p: (True, "ok"),
        validate_nft=lambda _p: (True, "ok"),
        run_cmd=fake_run,
    )
    assert ok_res["ok"] is True
    assert ok_res["summary"]["cookies_copied"] is True
    copied_cookies = db_path.parent / "cookies-vk.json"
    assert copied_cookies.is_file() and (copied_cookies.stat().st_mode & 0o777 == 0o600)
    assert "wdtt.service" in ok_res["cleanup"]["units"]
    assert "awg0" in ok_res["cleanup"]["interfaces"]
    assert any(cmd[:3] == ["iptables", "-t", "filter"] for cmd in cleanup_cmds)

    # Verify DB contents preserve subscription URLs, Reality keys, AWG peer creds, devices, rules, DNS, bans, Telegram.
    db = Database(db_path)
    try:
        alice = db.get_user_by_name("alice")
        bob = db.get_user_by_name("bob")
        assert alice is not None and alice.uuid == exp["alice_uuid"] and alice.jwe_key == exp["alice_jwe"]
        assert alice.quota_bytes == 50 * 1024**3 and alice.used_bytes == 123456 and alice.hwid_limit == 3
        assert build_subscription_url(alice, "sub.example.com") == (
            f"https://sub.example.com/sub/{exp['alice_uuid']}#hydra-key={exp['alice_jwe']}"
        )
        assert bob is not None and bob.status == "disabled" and bob.uuid == exp["bob_uuid"]
        assert len(db.list_devices(alice.id)) == 1

        inbounds = {ib.protocol: ib for ib in db.list_inbounds()}
        assert len(inbounds) == 14
        assert inbounds["vless_reality"].settings["private_key"] == exp["r_priv"]
        assert inbounds["vless_cdn"].settings["decoy_kind"] == "webcam"
        assert inbounds["mtproxy"].settings["web_mode"] == "hybrid"
        assert "csqtt" in inbounds and "wdtt" not in inbounds

        # Disabled protocol preserved.
        snell_ui = db.get_user_inbound(alice.id, inbounds["snell"].id)
        assert snell_ui is not None and snell_ui.allowed is False

        # AWG peer credentials preserved verbatim without overwrite.
        awg_ui = db.get_user_inbound(alice.id, inbounds["amneziawg"].id)
        assert awg_ui is not None
        assert awg_ui.creds["private_key"] == exp["peer_priv"]
        assert awg_ui.creds["public_key"] == exp["peer_pub"]
        assert awg_ui.creds["preshared_key"] == exp["peer_psk"]
        assert awg_ui.creds["ip"] == "10.8.0.42"

        # WARP, DNS, bans, Telegram.
        warp_ob = db.get_routing_outbound("warp")
        assert warp_ob is not None and warp_ob.enabled is True
        assert db.list_routing_rules()
        assert db.get_setting("dns", {})["mode"] == "sdns"
        assert len(db.list_bans(active_only=True)) == 2
        tg = db.get_setting("telegram", {})
        assert tg["enabled"] is True and tg["admin_chat_ids"] == ["12345", "67890"]

        # Preflight passes cleanly on migrated DB.
        bundle = preflight_check(db, node_id="local")
        assert len(bundle.hydracore_config["inbounds"]) >= 14
    finally:
        db.close()


def test_flat_legacy_state_migration(tmp_path: Path) -> None:
    flat = {
        "version": 4,
        "network": {"server_ip": "203.0.113.20", "domain": "old.example.com"},
        "users": [
            {
                "email": "eve",
                "uuid": "99999999-8888-7777-6666-555555555555",
                "devices": {"old-dev": "2024-01-01T00:00:00Z"},
            },
        ],
        "protocols": {
            "reality": {"enabled": True, "port": 443, "config": {"sni": "www.microsoft.com"}},
        },
    }
    state_file = tmp_path / "flat.json"
    state_file.write_text(json.dumps(flat), encoding="utf-8")
    db_path = tmp_path / "hydra.db"
    res = run_legacy_migration(
        state_path=state_file,
        db_path=db_path,
        backup_dir=tmp_path / "bkp",
        skip_validate=True,
        cleanup_legacy=False,
    )
    assert res["ok"] is True and res["summary"]["users"] == 1 and res["summary"]["devices"] == 1
    db = Database(db_path)
    try:
        assert db.get_user_by_name("eve") is not None
        assert db.list_inbounds()[0].protocol == "vless_reality"
    finally:
        db.close()


def test_migrate_legacy_not_imported_by_api() -> None:
    script = (
        "import sys; import hydra.api; "
        "print('BAD' if 'hydra.migrate_legacy' in sys.modules or 'hydra.uninstall' in sys.modules else 'OK')"
    )
    repo_root = str(Path(__file__).resolve().parent.parent)
    prev_pp = os.environ.get("PYTHONPATH", "")
    env = {**os.environ, "PYTHONPATH": f"{repo_root}:{prev_pp}" if prev_pp else repo_root}
    proc = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
    assert proc.stdout.strip() == "OK"


def test_uninstall_manifest_dry_run_and_purge(tmp_path: Path) -> None:
    plan_keep = build_uninstall_plan(purge_data=False)
    plan_purge = build_uninstall_plan(purge_data=True)
    for u in (*MANAGED_UNITS, *LEGACY_SYSTEMD_UNITS):
        assert u in plan_keep["services"]
    assert "/var/lib/hydra" not in plan_keep["paths"]
    assert "/var/lib/hydra" in plan_purge["paths"]

    with pytest.raises(ValueError):
        run_uninstall(confirmed=False, dry_run=False, root_dir=tmp_path)

    # Create fake host tree under tmp_path.
    for rel in (
        "etc/systemd/system/hydrad.service",
        "etc/systemd/system/wdtt.service",
        "usr/local/bin/hydra",
        "etc/sing-box/config.json",
        "etc/nftables.d/hydra.nft",
        "var/lib/hydra/hydra.db",
    ):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x", encoding="utf-8")

    # Dry-run touches nothing.
    dry = run_uninstall(confirmed=False, dry_run=True, root_dir=tmp_path)
    assert dry["ok"] is True and (tmp_path / "etc/systemd/system/hydrad.service").exists()

    # Keep data run removes units/configs/binaries and calls nft delete table inet hydra.
    cmds: list[list[str]] = []
    res_keep = run_uninstall(
        confirmed=True,
        purge_data=False,
        root_dir=tmp_path,
        run_cmd=lambda c: (cmds.append(c) or 0, ""),
    )
    assert res_keep["ok"] is True
    assert ["nft", "delete", "table", "inet", "hydra"] in cmds
    assert not (tmp_path / "etc/systemd/system/hydrad.service").exists()
    assert not (tmp_path / "usr/local/bin/hydra").exists()
    assert (tmp_path / "var/lib/hydra/hydra.db").exists()

    # Purge run deletes /var/lib/hydra.
    res_purge = run_uninstall(
        confirmed=True,
        purge_data=True,
        root_dir=tmp_path,
        run_cmd=lambda _c: (0, ""),
    )
    assert res_purge["ok"] is True
    assert not (tmp_path / "var/lib/hydra").exists()


def test_cli_hooks_and_install_sh_syntax(tmp_path: Path) -> None:
    rc_un = cli_main(["uninstall", "--dry-run", "--json"])
    assert rc_un == 0

    state_file = tmp_path / "s.json"
    state_file.write_text(json.dumps({"version": 4, "users": [], "protocols": {}}), encoding="utf-8")
    rc_mig = cli_main([
        "--db",
        str(tmp_path / "hydra.db"),
        "migrate-legacy",
        "--state",
        str(state_file),
        "--dry-run",
        "--skip-validate",
        "--json",
    ])
    assert rc_mig == 0

    repo_root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(["bash", "-n", str(repo_root / "install.sh")], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr


def _write_self_signed_cert(cert_dir: Path, domain: str) -> None:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    dest = cert_dir / domain
    dest.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (dest / "fullchain.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (dest / "privkey.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )


def test_real_hydracore_check_migrated_and_cascade(tmp_path: Path) -> None:
    hc_bin = os.environ.get("HYDRACORE_BIN", "")
    if not hc_bin or not Path(hc_bin).is_file():
        pytest.skip("HYDRACORE_BIN not set")

    raw_state, _ = _build_legacy_envelope_state()
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps(raw_state), encoding="utf-8")
    db_path = tmp_path / "hydra.db"
    cert_dir = tmp_path / "certs"
    for dom in ("hy2.example.com", "any.example.com", "naive.example.com", "tt.example.com", "cdn.example.com", "xhttp.example.com"):
        _write_self_signed_cert(cert_dir, dom)

    res = run_legacy_migration(
        state_path=state_file,
        db_path=db_path,
        backup_dir=tmp_path / "bkp",
        skip_validate=True,
        cleanup_legacy=False,
    )
    assert res["ok"] is True

    db = Database(db_path)
    try:
        # 1) Real hydracore check on migrated local config (all 14 protocols + sdns + warp).
        mig_bundle = preflight_check(db, node_id="local", cert_dir=str(cert_dir), decoy_dir=str(tmp_path / "decoys"))
        mig_cfg = tmp_path / "migrated.json"
        mig_cfg.write_text(json.dumps(mig_bundle.hydracore_config, indent=2), encoding="utf-8")
        proc = subprocess.run([hc_bin, "check", "-c", str(mig_cfg)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"migrated config rejected:\n{proc.stderr}\n{proc.stdout}"

        # 2) Real hydracore check on 2-hop cascade entry & exit configs.
        db.upsert_node(Node(id="exit-1", name="Exit", role="exit", host="198.51.100.77", status="online"))
        cascades = normalize_and_enrich_cascades(
            db,
            [{"entry_node_id": "local", "exit_node_id": "exit-1", "label": "RU -> Exit", "enabled": True}],
        )
        db.set_setting("cascades", {"items": cascades})

        for nid in ("local", "exit-1"):
            bundle = preflight_check(db, node_id=nid, cert_dir=str(cert_dir), decoy_dir=str(tmp_path / "decoys"))
            cfg_path = tmp_path / f"cascade-{nid}.json"
            cfg_path.write_text(json.dumps(bundle.hydracore_config, indent=2), encoding="utf-8")
            p2 = subprocess.run([hc_bin, "check", "-c", str(cfg_path)], capture_output=True, text=True, check=False)
            assert p2.returncode == 0, f"cascade {nid} rejected:\n{p2.stderr}\n{p2.stdout}"
    finally:
        db.close()
