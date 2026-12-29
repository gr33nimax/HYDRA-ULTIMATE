"""Tests for all 14 protocol drivers, decoy themes, routing, firewall, and ApplyEngine."""

from __future__ import annotations

from pathlib import Path

import pytest

from hydra.db import Database
from hydra.decoy.themes.builder import build as build_decoy_site
from hydra.decoy.themes.identity import build_identity
from hydra.decoy.themes.registry import THEME_NAMES, get_theme
from hydra.firewall import render_nftables
from hydra.models import Inbound, Node, RenderContext, RoutingOutbound, RoutingRule, SecurityBan, User
from hydra.protocols import get_driver, list_drivers, schemas_json
from hydra.protocols.amneziawg import CARRIER_OVERRIDES, STRATEGIES, generate_awg_preset
from hydra.protocols.crypto import generate_password, generate_short_id, generate_x25519_keypair
from hydra.routing import render_dns, render_outbounds_and_endpoints, render_route, validate_routing
from hydra.routing import test_routing as eval_routing
from hydra.runtime import ApplyEngine, preflight_check

ALL_14_PROTOCOLS = {
    "vless_reality",
    "vless_xhttp",
    "vless_cdn",
    "hysteria2",
    "anytls",
    "naive",
    "amneziawg",
    "shadowtls",
    "trusttunnel",
    "mieru",
    "snell",
    "mtproxy",
    "calls",
    "csqtt",
}


def _make_sample_inbound(protocol: str, *, idx: int = 1, listen_port: int = 0) -> Inbound:
    driver = get_driver(protocol)
    settings = driver.default_settings()
    port = listen_port or driver.default_port
    domain = f"{protocol.replace('_', '-')}-{idx}.example.com" if driver.needs_domain else ""

    if protocol == "vless_reality":
        priv, pub = generate_x25519_keypair(urlsafe=True)
        settings.update({"private_key": priv, "public_key": pub, "short_id": generate_short_id()})
    elif protocol == "vless_cdn":
        settings.update({"cdn_host": f"cdn-{idx}.example.com", "decoy_kind": "static", "decoy_theme": "landing"})
    elif protocol == "amneziawg":
        priv, pub = generate_x25519_keypair(urlsafe=False)
        settings.update(generate_awg_preset(generation="3.0", strategy="wired", carrier="none", seed=idx))
        settings.update({"private_key": priv, "public_key": pub, "subnet": f"10.8.{idx}.1/24"})
    elif protocol == "snell":
        settings.update({"psk": generate_password()})
    elif protocol == "calls":
        settings.update({"obfs_password": generate_password()})
    elif protocol == "mtproxy":
        settings.update({"web_mode": "hybrid", "web_domain": "mtweb.example.com", "ws_path": "/tgws", "web_internal_port": 20880})

    internal_port = 20400 + idx if driver.uses_caddy else None
    return Inbound(
        id=f"ib{idx}",
        node_id="local",
        tag=f"in-ib{idx}",
        name=f"{protocol}-{idx}",
        protocol=protocol,
        listen_port=port,
        internal_port=internal_port,
        domain=domain,
        settings=settings,
    )


def test_all_14_drivers_registered_and_render() -> None:
    registered = {d.id for d in list_drivers()}
    assert registered == ALL_14_PROTOCOLS
    schemas = schemas_json()
    assert len(schemas) == 14
    assert all("fields" in s and s["id"] in ALL_14_PROTOCOLS for s in schemas)

    node = Node(id="local", name="Primary", host="edge.example.com")
    user = User(id="u1", name="alice", uuid="11111111-1111-4111-8111-111111111111", jwe_key="k" * 43)
    user_creds: dict[tuple[str, str], dict] = {}

    for idx, proto in enumerate(sorted(ALL_14_PROTOCOLS), start=1):
        driver = get_driver(proto)
        assert driver.fields()
        ib = _make_sample_inbound(proto, idx=idx)
        driver.validate(ib.settings, ib.listen_port, ib.domain)
        creds = driver.ensure_user_creds(ib, user, {}, [])
        if creds:
            user_creds[(user.id, ib.id)] = creds
        ctx = RenderContext(node=node, user_creds=user_creds)

        srv = driver.render_server(ib, [user], ctx)
        assert srv.inbounds or srv.endpoints
        sync = driver.render_sync_payload(ib, [user], ctx)
        if driver.supports_hot_sync:
            assert sync is not None
            assert sync[0] == ib.tag
        else:
            assert sync is None
        eps = driver.render_endpoints(ib, user, node, ctx)
        assert eps


def test_amneziawg_multi_profiles_and_carriers() -> None:
    assert set(STRATEGIES.keys()) == {"wired", "mobile", "stealth", "low_latency"}
    assert set(CARRIER_OVERRIDES.keys()) == {"none", "tele2", "mts", "megafon", "yota", "beeline"}

    driver = get_driver("amneziawg")
    node = Node(id="local", name="Primary", host="awg.example.com")
    user = User(id="u1", name="bob", uuid="22222222-2222-4222-8222-222222222222", jwe_key="k" * 43)

    profiles = [
        ("2.0", "wired", "none", 51820, "10.8.10.1/24"),
        ("3.0", "mobile", "tele2", 51821, "10.8.11.1/24"),
        ("3.1", "stealth", "megafon", 51822, "10.8.12.1/24"),
    ]
    user_creds: dict[tuple[str, str], dict] = {}
    for idx, (gen, strat, carrier, port, subnet) in enumerate(profiles, start=1):
        priv, pub = generate_x25519_keypair(urlsafe=False)
        settings = generate_awg_preset(generation=gen, strategy=strat, carrier=carrier, seed=42 + idx)
        settings.update({"private_key": priv, "public_key": pub, "subnet": subnet})
        if carrier == "megafon":
            assert settings["i1"] == ""
        ib = Inbound(id=f"awg{idx}", node_id="local", tag=f"in-awg{idx}", name=f"AWG {gen}", protocol="amneziawg", listen_port=port, settings=settings)
        driver.validate(ib.settings, ib.listen_port, "")
        creds = driver.ensure_user_creds(ib, user, {}, [])
        assert creds["ip"].startswith(subnet.rsplit(".", 1)[0])
        user_creds[(user.id, ib.id)] = creds
        ctx = RenderContext(node=node, user_creds=user_creds)
        ep = driver.render_endpoints(ib, user, node, ctx)[0]
        assert ep.params["dns"] == "1.1.1.1, 8.8.8.8"
        amz = driver.render_server(ib, [user], ctx).endpoints[0]["amnezia"]
        if gen == "2.0":
            assert "header_protection_key" not in amz
        elif gen == "3.0":
            assert "header_protection_key" in amz
            assert "random_trailers" not in amz
        elif gen == "3.1":
            assert amz["random_trailers"] is True
            assert "i1" not in amz


def test_vless_cdn_all_11_decoy_themes_and_webcam(tmp_path: Path) -> None:
    assert len(THEME_NAMES) == 11
    driver = get_driver("vless_cdn")
    node = Node(id="local", name="Primary", host="edge.example.com")
    user = User(id="u1", name="eve", uuid="33333333-3333-4333-8333-333333333333", jwe_key="k" * 43)
    ctx = RenderContext(node=node)
    identity = build_identity("origin.example.com")

    for theme in THEME_NAMES:
        settings = {"cdn_host": "cdn.example.com", "path": "/stream", "decoy_kind": "static", "decoy_theme": theme}
        driver.validate(settings, 443, "origin.example.com")
        out_dir = tmp_path / theme
        build_decoy_site(out_dir, theme, get_theme(theme).render, identity)
        assert (out_dir / "index.html").exists()
        ib = Inbound(id=f"cdn-{theme}", node_id="local", tag=f"in-cdn-{theme}", name=theme, protocol="vless_cdn", listen_port=443, internal_port=20500, domain="origin.example.com", settings=settings)
        srv = driver.render_server(ib, [user], ctx)
        assert srv.caddy_route["decoy"]["kind"] == "static"
        assert srv.caddy_route["decoy"]["theme"] == theme

    # Webcam mode requires webcam_source.
    with pytest.raises(ValueError):
        driver.validate({"cdn_host": "cdn.example.com", "path": "/s", "decoy_kind": "webcam", "webcam_source": ""}, 443, "cam.example.com")
    cam_ib = Inbound(
        id="cam1",
        node_id="local",
        tag="in-cam1",
        name="Cam",
        protocol="vless_cdn",
        listen_port=443,
        internal_port=20501,
        domain="cam.example.com",
        settings={"cdn_host": "cdn.example.com", "path": "/s", "decoy_kind": "webcam", "webcam_source": "rtsp://cam.local/live"},
    )
    driver.validate(cam_ib.settings, 443, "cam.example.com")
    cam_srv = driver.render_server(cam_ib, [user], ctx)
    assert cam_srv.caddy_route["decoy"]["kind"] == "webcam"
    assert cam_srv.caddy_route["decoy"]["upstream"].endswith("/cam1")


def test_mtproxy_modes() -> None:
    driver = get_driver("mtproxy")
    node = Node(id="local", name="Primary", host="tg.example.com")
    user = User(id="u1", name="tg", uuid="44444444-4444-4444-8444-444444444444", jwe_key="k" * 43)
    ctx = RenderContext(node=node)

    # off
    ib_off = Inbound(id="m1", node_id="local", tag="in-m1", name="MT", protocol="mtproxy", listen_port=443, internal_port=20600, settings={"domain_fronting_host": "www.cloudflare.com", "web_mode": "off"})
    driver.validate(ib_off.settings, 443, "")
    srv_off = driver.render_server(ib_off, [user], ctx)
    assert srv_off.inbounds[0]["users"][0]["secret"].startswith("ee")
    assert "web" not in srv_off.inbounds[0]
    assert len(driver.render_endpoints(ib_off, user, node, ctx)) == 1

    # hybrid
    ib_hyb = Inbound(id="m2", node_id="local", tag="in-m2", name="MT", protocol="mtproxy", listen_port=443, internal_port=20600, settings={"domain_fronting_host": "www.cloudflare.com", "web_mode": "hybrid", "web_domain": "w.example.com", "ws_path": "/ws", "web_internal_port": 20601})
    driver.validate(ib_hyb.settings, 443, "")
    srv_hyb = driver.render_server(ib_hyb, [user], ctx)
    assert srv_hyb.caddy_route["mode"] == "mtproxy_bundle"
    assert srv_hyb.caddy_route["faketls"] is not None
    assert srv_hyb.caddy_route["web"] is not None
    assert len(driver.render_endpoints(ib_hyb, user, node, ctx)) == 2

    # web-only
    ib_web = Inbound(id="m3", node_id="local", tag="in-m3", name="MT", protocol="mtproxy", listen_port=443, internal_port=20600, settings={"domain_fronting_host": "www.cloudflare.com", "web_mode": "web-only", "web_domain": "w.example.com", "ws_path": "/ws", "web_internal_port": 20601})
    driver.validate(ib_web.settings, 443, "")
    srv_web = driver.render_server(ib_web, [user], ctx)
    assert srv_web.inbounds[0]["users"][0]["secret"].startswith("dd")
    assert srv_web.caddy_route["faketls"] is None
    assert len(driver.render_endpoints(ib_web, user, node, ctx)) == 1


def test_routing_modes_fail_closed_and_dry_run() -> None:
    import base64

    from hydra.routing import DNS_PRESETS

    for mode, preset in (("https", "cloudflare"), ("tls", "quad9"), ("quic", "adguard"), ("sdns", "quad9_dnscrypt")):
        doc = render_dns({"mode": mode, "preset": preset, "strategy": "ipv4_only"})
        assert doc["servers"][0]["type"] == mode
        assert doc["final"] == "dns-main"

    for key in ("quad9_dnscrypt", "adguard_dnscrypt"):
        raw = DNS_PRESETS[key]["stamp"].removeprefix("sdns://")
        data = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        assert data[0] == 0x01  # DNSCrypt v2
        pos = 9  # 1 byte proto + 8 bytes props
        addr_len = data[pos]
        pos += 1
        addr = data[pos : pos + addr_len].decode("ascii")
        pos += addr_len
        pk_len = data[pos]
        pos += 1
        assert pk_len == 32
        pos += pk_len
        prov_len = data[pos]
        pos += 1
        prov = data[pos : pos + prov_len].decode("ascii")
        assert pos + prov_len == len(data)
        assert ":" in addr and prov.startswith("2.dnscrypt")

    obs_disabled = [
        RoutingOutbound(id="direct", name="Direct", type="direct", enabled=True),
        RoutingOutbound(id="block", name="Block", type="block", enabled=True),
        RoutingOutbound(id="warp", name="WARP", type="warp", enabled=False, settings={"mode": "masque"}),
    ]
    bad_rule = [RoutingRule(id="r1", priority=1, label="Bad", match_type="domain_suffix", match_value="openai.com", outbound_id="warp")]
    with pytest.raises(ValueError, match="disabled"):
        validate_routing(obs_disabled, bad_rule, {"mode": "https"})

    obs_masque = [
        RoutingOutbound(id="direct", name="Direct", type="direct", enabled=True),
        RoutingOutbound(id="block", name="Block", type="block", enabled=True),
        RoutingOutbound(id="warp", name="WARP", type="warp", enabled=True, settings={"mode": "masque", "address": "162.159.198.1", "port": 443}),
    ]
    out_m, ep_m = render_outbounds_and_endpoints(obs_masque)
    assert any(o["type"] == "masque" for o in out_m)
    assert ep_m == []

    obs_wg = [
        RoutingOutbound(id="direct", name="Direct", type="direct", enabled=True),
        RoutingOutbound(id="warp", name="WARP", type="warp", enabled=True, settings={"mode": "wireguard", "address": "162.159.192.1", "port": 2408}),
    ]
    _, ep_w = render_outbounds_and_endpoints(obs_wg)
    assert ep_w[0]["type"] == "warp"

    rules = [
        RoutingRule(id="r1", priority=10, label="Ads", match_type="domain_suffix", match_value="ads.example.com", outbound_id="block"),
        RoutingRule(id="r2", priority=20, label="AI", match_type="domain_suffix", match_value="example.com", outbound_id="warp"),
        RoutingRule(id="r3", priority=30, label="Net", match_type="ip_cidr", match_value="10.20.0.0/16", outbound_id="warp"),
    ]
    route_doc = render_route(obs_masque, rules, {"mode": "https"})
    assert route_doc["rules"][0]["action"] == "reject"
    assert route_doc["rules"][1]["outbound"] == "warp"
    assert route_doc["default_domain_resolver"] == "dns-main"

    assert eval_routing("tracker.ads.example.com", rules, obs_masque)["outbound_id"] == "block"
    assert eval_routing("api.example.com", rules, obs_masque)["outbound_id"] == "warp"
    assert eval_routing("10.20.1.5", rules, obs_masque)["outbound_id"] == "warp"
    assert eval_routing("other.net", rules, obs_masque)["outbound_id"] == "direct"


def test_firewall_renders_single_table_with_ranges_and_bans() -> None:
    now = 1_800_000_000
    bans = [
        SecurityBan(ip_cidr="198.51.100.5/32", source="decoy", created_at=now, expires_at=now + 300),
        SecurityBan(ip_cidr="2001:db8::1/128", source="manual", created_at=now, expires_at=None),
        SecurityBan(ip_cidr="203.0.113.9/32", source="old", created_at=now - 100, expires_at=now - 1),
    ]
    script = render_nftables(tcp_ports=[(2012, 2022), 18443], udp_ports=[8443, 51820], bans=bans, ssh_port=2222, now=now)
    assert "table inet hydra {" in script
    assert "2012-2022" in script
    assert "2222" in script
    assert "198.51.100.5 timeout 300s" in script
    assert "2001:db8::1" in script
    assert "203.0.113.9" not in script


def test_preflight_collisions_and_apply_engine_rollback(tmp_path: Path) -> None:
    db = Database(tmp_path / "hydra.db")
    try:
        # TCP range overlap collision.
        db.create_inbound(name="M1", protocol="mieru", listen_port=2012, settings={"port_range": "2012-2020", "transport": "TCP"})
        db.create_inbound(name="S1", protocol="snell", listen_port=2015, settings={"version": 5, "psk": generate_password()})
        with pytest.raises(ValueError, match="TCP port conflict"):
            preflight_check(db)

        # Clean up conflict, test duplicate singleton.
        for ib in db.list_inbounds():
            db.delete_inbound(ib.id)
        db.create_inbound(name="Snell 1", protocol="snell", listen_port=18443, settings={"version": 5, "psk": generate_password()})
        db.create_inbound(name="Snell 2", protocol="snell", listen_port=18444, settings={"version": 5, "psk": generate_password()})
        with pytest.raises(ValueError, match="singleton"):
            preflight_check(db)

        # Clean up, test duplicate SNI.
        for ib in db.list_inbounds():
            db.delete_inbound(ib.id)
        priv1, pub1 = generate_x25519_keypair(urlsafe=True)
        priv2, pub2 = generate_x25519_keypair(urlsafe=True)
        db.create_inbound(name="R1", protocol="vless_reality", listen_port=443, allocate_loopback=True, settings={"handshake_server": "www.microsoft.com", "private_key": priv1, "public_key": pub1, "short_id": "aabb"})
        db.create_inbound(name="R2", protocol="vless_reality", listen_port=443, allocate_loopback=True, settings={"handshake_server": "www.microsoft.com", "private_key": priv2, "public_key": pub2, "short_id": "ccdd"})
        with pytest.raises(ValueError, match="SNI conflict"):
            preflight_check(db)

        # Valid single inbound for ApplyEngine tests.
        for ib in db.list_inbounds():
            db.delete_inbound(ib.id)
        db.create_inbound(name="R1", protocol="vless_reality", listen_port=443, allocate_loopback=True, settings={"handshake_server": "www.microsoft.com", "private_key": priv1, "public_key": pub1, "short_id": "aabb"})
        db.increment_pending("added R1")

        hc_path = tmp_path / "etc" / "sing-box.json"
        caddy_path = tmp_path / "etc" / "caddy.json"
        nft_path = tmp_path / "etc" / "hydra.nft"
        hc_path.parent.mkdir(parents=True, exist_ok=True)
        hc_path.write_text('{"old":true}\n', encoding="utf-8")
        caddy_path.write_text('{"old":true}\n', encoding="utf-8")
        nft_path.write_text("# old\n", encoding="utf-8")

        # 1. Validation failure leaves live files untouched.
        eng_val_fail = ApplyEngine(
            db,
            hydracore_config_path=hc_path,
            caddy_config_path=caddy_path,
            nft_config_path=nft_path,
            validate_hydracore=lambda _: (False, "invalid syntax"),
            validate_caddy=lambda _: (True, "ok"),
            validate_nft=lambda _: (True, "ok"),
            apply_nft=lambda _: (True, "ok"),
            reload_services=lambda: (True, "ok"),
            healthcheck=lambda: (True, "ok"),
        )
        j1 = eng_val_fail.apply()
        assert j1.status == "failed"
        assert hc_path.read_text(encoding="utf-8") == '{"old":true}\n'
        assert db.get_setting("pending_changes")["count"] == 1

        # 2. Post-apply healthcheck failure rolls back live files & reloads.
        reloads = 0

        def _reload() -> tuple[bool, str]:
            nonlocal reloads
            reloads += 1
            return True, "ok"

        eng_hc_fail = ApplyEngine(
            db,
            hydracore_config_path=hc_path,
            caddy_config_path=caddy_path,
            nft_config_path=nft_path,
            validate_hydracore=lambda _: (True, "ok"),
            validate_caddy=lambda _: (True, "ok"),
            validate_nft=lambda _: (True, "ok"),
            apply_nft=lambda _: (True, "ok"),
            reload_services=_reload,
            healthcheck=lambda: (False, "socket down"),
        )
        j2 = eng_hc_fail.apply()
        assert j2.status == "failed"
        assert reloads == 2
        assert hc_path.read_text(encoding="utf-8") == '{"old":true}\n'
        assert nft_path.read_text(encoding="utf-8") == "# old\n"
        assert "rollback: completed" in j2.log_text

        # 3. Successful apply writes new files and clears pending.
        eng_ok = ApplyEngine(
            db,
            hydracore_config_path=hc_path,
            caddy_config_path=caddy_path,
            nft_config_path=nft_path,
            validate_hydracore=lambda _: (True, "ok"),
            validate_caddy=lambda _: (True, "ok"),
            validate_nft=lambda _: (True, "ok"),
            apply_nft=lambda _: (True, "ok"),
            reload_services=lambda: (True, "ok"),
            healthcheck=lambda: (True, "ok"),
        )
        j3 = eng_ok.apply()
        assert j3.status == "ok"
        assert '"old"' not in hc_path.read_text(encoding="utf-8")
        assert db.get_setting("pending_changes")["count"] == 0
    finally:
        db.close()
