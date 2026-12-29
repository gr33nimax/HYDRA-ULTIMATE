"""Tests for unified subscriptions, Hydra JWE default, AWG/MTProxy/CSQTT exporters, and Go libbox interop."""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import zlib
from pathlib import Path

import pytest

from hydra.db import Database
from hydra.protocols import get_driver
from hydra.protocols.amneziawg import generate_awg_preset
from hydra.protocols.crypto import generate_password, generate_short_id, generate_x25519_keypair
from hydra.subscriptions import (
    HYDRA_JWE_MEDIA_TYPE,
    HYDRA_SUB_API_VERSION,
    build_subscription_url,
    collect_user_endpoints,
    decrypt_hydra_jwe,
    export_individual_configs,
    serve_subscription,
)


def _seed_all_protocols(db: Database):
    db.set_setting("subscriptions", {"domain": "sub.example.com", "profile_title": "HYDRA TEST", "update_interval_hours": 6})
    db.upsert_node(db.get_node("local").__class__(id="local", name="NL", role="primary", host="nl.example.com", status="online", in_subscription=True))
    user = db.create_user(name="alice", quota_bytes=10 * 1024**3, hwid_limit=1)

    r_priv, r_pub = generate_x25519_keypair(urlsafe=True)
    db.create_inbound(
        name="Reality",
        protocol="vless_reality",
        listen_port=443,
        allocate_loopback=True,
        settings={"handshake_server": "www.microsoft.com", "private_key": r_priv, "public_key": r_pub, "short_id": generate_short_id()},
    )
    db.create_inbound(
        name="XHTTP",
        protocol="vless_xhttp",
        listen_port=443,
        allocate_loopback=True,
        domain="x.example.com",
        settings={"path": "/xhttp", "mode": "auto", "decoy_theme": "landing"},
    )
    db.create_inbound(
        name="CDN",
        protocol="vless_cdn",
        listen_port=443,
        allocate_loopback=True,
        domain="origin.example.com",
        settings={"cdn_host": "cdn.example.com", "path": "/api/v1/stream", "decoy_kind": "static", "decoy_theme": "docs"},
    )
    db.create_inbound(
        name="Hy2",
        protocol="hysteria2",
        listen_port=8443,
        domain="hy2.example.com",
        settings={"obfs_password": generate_password(), "bbr_profile": "standard"},
    )
    db.create_inbound(
        name="AnyTLS",
        protocol="anytls",
        listen_port=443,
        allocate_loopback=True,
        domain="any.example.com",
        settings={"padding_profile": "default"},
    )
    db.create_inbound(
        name="Naive",
        protocol="naive",
        listen_port=8444,
        domain="naive.example.com",
        settings={"network": "tcp+udp", "udp_over_tcp": True},
    )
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

    db.create_inbound(
        name="STLS",
        protocol="shadowtls",
        listen_port=443,
        allocate_loopback=True,
        settings={"handshake_server": "www.apple.com", "strict_mode": True},
    )
    db.create_inbound(
        name="TT",
        protocol="trusttunnel",
        listen_port=443,
        allocate_loopback=True,
        domain="tt.example.com",
        settings={"mode": "both", "congestion_controller": "bbr"},
    )
    db.create_inbound(name="Mieru", protocol="mieru", listen_port=2012, settings={"port_range": "2012-2022", "transport": "TCP"})
    db.create_inbound(name="Snell", protocol="snell", listen_port=18443, settings={"version": 5, "psk": generate_password(), "obfs_mode": "http"})
    db.create_inbound(
        name="MTProxy",
        protocol="mtproxy",
        listen_port=443,
        allocate_loopback=True,
        settings={"domain_fronting_host": "www.cloudflare.com", "web_mode": "hybrid", "web_domain": "mtweb.example.com", "ws_path": "/ws", "web_internal_port": 20888},
    )
    calls_ib = db.create_inbound(name="Calls", protocol="calls", listen_port=56002, settings={"obfs_password": generate_password()})
    db.create_inbound(name="CSQTT", protocol="csqtt", listen_port=56443, settings={"subnet": "10.66.67.1/24"})
    return user, calls_ib


def test_subscription_formats_jwe_default_hwid_zero_writes_and_exporters(tmp_path: Path) -> None:
    db = Database(tmp_path / "hydra.db")
    try:
        user, calls_ib = _seed_all_protocols(db)
        url = build_subscription_url(user, "sub.example.com")
        assert url == f"https://sub.example.com/sub/{user.uuid}#hydra-key={user.jwe_key}"

        # 1. Missing HWID for HydraBox / unknown UA with hwid_limit=1 -> 403 and ZERO DB writes.
        changes_before = db._conn.total_changes
        r_no_hwid = serve_subscription(db, user.uuid, user_agent="curl/8.5.0")
        assert r_no_hwid.status_code == 403
        assert db._conn.total_changes == changes_before

        # 2. Inactive / unknown user -> 403 and ZERO DB writes.
        r_missing = serve_subscription(db, "00000000-0000-0000-0000-000000000000", user_agent="HydraBox/1.0")
        assert r_missing.status_code == 403
        assert db._conn.total_changes == changes_before

        # 3. Valid HydraBox request -> Hydra JWE with clean api_version & Profile-Title; calls omitted without healthy pool.
        r_jwe = serve_subscription(db, user.uuid, user_agent="HydraBox/1.0", hwid="device-1")
        assert r_jwe.status_code == 200
        assert r_jwe.content_type == HYDRA_JWE_MEDIA_TYPE
        assert r_jwe.headers["Profile-Title"] == f"base64:{base64.b64encode(b'HYDRA TEST').decode()}"
        assert "Subscription-Userinfo" in r_jwe.headers

        plaintext = decrypt_hydra_jwe(r_jwe.body, user.jwe_key)
        doc = json.loads(plaintext)
        assert doc["api_version"] == HYDRA_SUB_API_VERSION
        assert "/v2" not in doc["api_version"]
        assert "call" not in doc["requirements"]["core"]["features"]
        assert "amnezia-3" in doc["requirements"]["core"]["features"]
        assert "xhttp" in doc["requirements"]["core"]["features"]

        # 4. Second device hits hwid_limit=1 -> 403 and ZERO DB writes.
        changes_before = db._conn.total_changes
        r_over = serve_subscription(db, user.uuid, user_agent="HydraBox/1.0", hwid="device-2")
        assert r_over.status_code == 403
        assert db._conn.total_changes == changes_before

        # 5. Unknown UA with existing valid hwid gets JWE by default (never leaks plaintext URIs).
        r_curl = serve_subscription(db, user.uuid, user_agent="curl/8.5.0", hwid="device-1")
        assert r_curl.status_code == 200
        assert r_curl.fmt == "jwe"
        assert "vless://" not in r_curl.body

        # 6. Healthy RoomPool injects calls outbound & required features.
        r_calls = serve_subscription(
            db,
            user.uuid,
            user_agent="HydraBox/1.0",
            hwid="device-1",
            calls_join_links={calls_ib.tag: ("https://vk.com/call/join/room1", "https://vk.com/call/join/room2")},
        )
        doc_calls = json.loads(decrypt_hydra_jwe(r_calls.body, user.jwe_key))
        assert "call" in doc_calls["requirements"]["core"]["features"]
        assert "call_vk_parasite" in doc_calls["requirements"]["core"]["features"]

        # 7. Happ / Clash / Sing-Box / HTML portal.
        r_happ = serve_subscription(db, user.uuid, user_agent="Happ/2.0", hwid="device-1")
        decoded_uris = base64.b64decode(r_happ.body).decode("utf-8")
        assert "vless://" in decoded_uris and "hysteria2://" in decoded_uris and "wg://" in decoded_uris
        assert r_happ.headers["Profile-Title"].startswith("base64:")

        r_clash = serve_subscription(db, user.uuid, user_agent="FlClash/0.8", hwid="device-1")
        clash_doc = json.loads(r_clash.body)
        assert any(p["type"] == "vless" for p in clash_doc["proxies"])
        assert any(p["type"] == "wireguard" and "amnezia-wg-option" in p for p in clash_doc["proxies"])

        r_sb = serve_subscription(db, user.uuid, user_agent="SFA/1.12", hwid="device-1")
        sb_doc = json.loads(r_sb.body)
        assert any(o["type"] == "vless" for o in sb_doc["outbounds"])
        assert len(sb_doc["endpoints"]) == 3

        r_html = serve_subscription(db, user.uuid, accept="text/html,application/xhtml+xml")
        assert r_html.status_code == 200
        assert "window.location.hash" in r_html.body
        assert user.jwe_key not in r_html.body  # Never leaks #hydra-key from server

        # 8. Individual exporters (AWG .conf / wg:// / vpn:// / sn://awg, MTProxy, CSQTT).
        eps = collect_user_endpoints(db, user)
        exported = export_individual_configs(eps)
        awg2 = [e for e in exported if e["kind"] == "amneziawg" and "2.0" in e["name"]][0]
        assert "DNS = 1.1.1.1, 8.8.8.8" in awg2["formats"]["conf"]
        assert awg2["formats"]["wg_uri"].startswith("wg://")
        assert awg2["formats"]["sn_uri"].startswith("sn://awg?")
        vpn_uri = awg2["formats"]["vpn_uri"]
        assert vpn_uri.startswith("vpn://")
        raw_vpn = vpn_uri.removeprefix("vpn://")
        blob = base64.urlsafe_b64decode(raw_vpn + "=" * (-len(raw_vpn) % 4))
        expected_len = struct.unpack(">I", blob[:4])[0]
        inflated = zlib.decompress(blob[4:])
        assert len(inflated) == expected_len
        assert json.loads(inflated.decode("utf-8"))["defaultContainer"] == "amnezia-awg"

        mt_uris = [e["formats"]["uri"] for e in exported if e["kind"] in ("mtproxy", "mtproxy_web")]
        assert any(u.startswith("tg://proxy?") for u in mt_uris)
        assert any(u.startswith("tg://webproxy?") for u in mt_uris)

        csqtt_items = [e for e in exported if e["kind"] == "csqtt"]
        assert csqtt_items and csqtt_items[0]["formats"]["json"]["port"] == 56443
    finally:
        db.close()


@pytest.mark.skipif(not os.environ.get("HYDRACORE_REPO"), reason="HYDRACORE_REPO not set")
def test_real_hydracore_libbox_opens_jwe_envelope(tmp_path: Path) -> None:
    repo = Path(os.environ["HYDRACORE_REPO"]).resolve()
    db = Database(tmp_path / "hydra.db")
    try:
        user, calls_ib = _seed_all_protocols(db)
        # Validate naive outbound schema strictly (GNU ld cannot link LLVM bitcode in cronet-go libcronet.a).
        naive_ib = next(ib for ib in db.list_inbounds() if ib.protocol == "naive")
        naive_eps = [ep for ep in collect_user_endpoints(db, user) if ep.kind == "naive"]
        assert len(naive_eps) == 1
        assert set(naive_eps[0].singbox_outbound.keys()) <= {
            "type", "tag", "server", "server_port", "username", "password", "tls", "quic", "udp_over_tcp",
        }
        naive_ib.enabled = False
        db.update_inbound(naive_ib)
        resp = serve_subscription(
            db,
            user.uuid,
            user_agent="HydraBox/1.0",
            hwid="go-interop-1",
            calls_join_links={calls_ib.tag: ("https://vk.com/call/join/room1",)},
        )
        assert resp.status_code == 200
        env_file = tmp_path / "envelope.json"
        env_file.write_text(resp.body, encoding="utf-8")

        checker_go = tmp_path / "check_jwe.go"
        checker_go.write_text(
            """package main

import (
	"fmt"
	"os"

	"github.com/sagernet/sing-box/experimental/libbox"
)

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	res := libbox.HydraCoreValidateSubscriptionJWE(string(data), os.Args[2])
	fmt.Println(res)
	out, err := libbox.HydraCoreOpenSubscriptionJWE(string(data), os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "OPEN ERROR:", err)
		os.Exit(2)
	}
	if len(out) == 0 {
		fmt.Fprintln(os.Stderr, "EMPTY PLAINTEXT")
		os.Exit(3)
	}
}
""",
            encoding="utf-8",
        )
        tags = "with_gvisor,with_quic,with_wireguard,with_utls,with_masque,with_mtproxy,with_trusttunnel,with_snell,with_call_client"
        ldflags = (repo / "release" / "LDFLAGS").read_text(encoding="utf-8").strip()
        proc = subprocess.run(
            ["go", "run", "-tags", tags, "-ldflags", ldflags, str(checker_go), str(env_file), user.jwe_key],
            cwd=str(repo),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"Go libbox rejected JWE:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        parsed = json.loads(proc.stdout.strip())
        assert parsed["valid"] is True, f"validation failed: {parsed}"
    finally:
        db.close()
