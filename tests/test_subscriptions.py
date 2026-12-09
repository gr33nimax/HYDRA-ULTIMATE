"""tests/test_subscriptions.py — Тесты для генератора подписок v2."""

from pathlib import Path
from unittest.mock import patch, MagicMock
import base64
import json
import sys
import urllib.parse
import zlib

sys.path.insert(0, str(Path(__file__).parent.parent))

from hydra.services.subscriptions.access import SubscriptionPluginService
from hydra.services.subscriptions.client_configs import (
    generate_client_config,
    generate_nekobox_sub,
    generate_singbox_config,
    generate_throne_sub,
)
from hydra.services.subscriptions.links import (
    generate_base64_sub,
    generate_links,
    generate_shadowrocket_sub,
)
from hydra.services.subscriptions.metadata import (
    get_subscription_urls,
    get_user_access_status,
    resolve_subscription_format,
)
from hydra.services.subscriptions.serialization import (
    clean_link_to_sn,
    serialize_nekobox_config,
)
from hydra.services.subscriptions.shadowrocket import build_shadowrocket_https_link
from hydra.services.subscriptions.server import SubscriptionHandler
from hydra.core.state import AppState, PluginState, User
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    PluginCategory,
    PluginMeta,
    PluginStateAccess,
    PluginStatus,
)


class MockTransport(BasePlugin):
    """Тестовый TRANSPORT-плагин."""

    meta = PluginMeta(
        name="mock-transport",
        description="Mock transport",
        category=PluginCategory.TRANSPORT,
        version="1.0.0",
    )

    def install(self) -> bool:
        return True

    def uninstall(self) -> bool:
        return True

    def status(self, state=None) -> PluginStatus:
        return PluginStatus(installed=True, enabled=True, running=True)

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        return ConfigFragment()

    def client_link(self, user: User, state: PluginStateAccess) -> str:
        return f"mock://{user.email}@example.com"

    def generate_client_config(self, user: User, state: PluginStateAccess) -> str:
        return json.dumps(
            {
                "outbounds": [
                    {
                        "type": "mock",
                        "tag": f"mock-{user.email}",
                        "server": "example.com",
                    }
                ],
            }
        )


class MockNoLink(BasePlugin):
    """Транспорт без client_link."""

    meta = PluginMeta(
        name="mock-no-link",
        description="No link transport",
        category=PluginCategory.TRANSPORT,
        version="1.0.0",
    )

    def install(self) -> bool:
        return True

    def uninstall(self) -> bool:
        return True

    def status(self, state=None) -> PluginStatus:
        return PluginStatus(installed=True, enabled=True, running=True)

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        return ConfigFragment()

    def client_link(self, user: User, state: PluginStateAccess) -> str:
        return ""

    def generate_client_config(self, user: User, state: PluginStateAccess) -> str:
        return ""


class MockEndpointTransport(MockTransport):
    """Transport with a plugin-owned sing-box endpoint projection."""

    def generate_client_config(self, user: User, state: PluginStateAccess) -> str:
        return "[Interface]\nPrivateKey = not-json"

    def generate_singbox_client_config(
        self,
        user: User,
        state: PluginStateAccess,
    ) -> str:
        return json.dumps(
            {
                "endpoints": [
                    {
                        "type": "wireguard",
                        "tag": f"endpoint-{user.email}",
                    }
                ],
                "route": {"final": f"endpoint-{user.email}"},
            }
        )


def _make_state(users: list | None = None) -> AppState:
    state = AppState()
    if users:
        state.users = users
    return state


def _make_user(email: str, uuid: str = "uu1", blocked: bool = False) -> User:
    return User(email=email, uuid=uuid, blocked=blocked)


def _plugins(*items: BasePlugin) -> SubscriptionPluginService:
    def get_plugin(name: str) -> BasePlugin | None:
        return next((item for item in items if item.meta.name == name), None)

    return SubscriptionPluginService(
        enabled_plugins=lambda state, category: list(items),
        get_plugin=get_plugin,
    )


# ═════════════════════════════════════════════════════════════════════════════
#  generate_links
# ═════════════════════════════════════════════════════════════════════════════


def test_generate_links_with_enabled_plugin():
    p = MockTransport()
    user = _make_user("a@x.com")
    state = _make_state([user])

    links = generate_links(user, state, plugins=_plugins(p))
    assert links == ["mock://a@x.com@example.com"]


def test_generate_links_empty_when_no_plugins():
    user = _make_user("a@x.com")
    state = _make_state([user])

    links = generate_links(user, state, plugins=_plugins())
    assert links == []


def test_generate_links_skips_empty():
    p1 = MockTransport()
    p2 = MockNoLink()
    user = _make_user("a@x.com")
    state = _make_state([user])

    links = generate_links(user, state, plugins=_plugins(p1, p2))
    assert links == ["mock://a@x.com@example.com"]


def test_generate_links_deduplicates_and_excludes_system_wdtt():
    duplicate = MockTransport()
    duplicate.client_links = MagicMock(return_value=["mock://same", "mock://same", ""])
    wdtt = MockTransport()
    wdtt.meta = PluginMeta(
        name="wdtt",
        description="System-wide qWDTT",
        category=PluginCategory.TRANSPORT,
        version="1.0.0",
        subscription_enabled=False,
    )
    user = _make_user("a@x.com")
    state = _make_state([user])

    assert generate_links(
        user,
        state,
        plugins=_plugins(duplicate, wdtt),
    ) == ["mock://same"]


def test_subscription_urls_escape_token_and_offer_canonical_formats():
    user = _make_user("a@x.com", uuid="token/with space")
    state = _make_state([user])
    state.network.sub_domain = "sub.example.com"

    urls = get_subscription_urls(user, state)

    assert urls["auto"] == "https://sub.example.com/sub/token%2Fwith%20space"
    assert urls["nekobox"].endswith("?format=nekobox")
    assert urls["shadowrocket"].endswith("?format=shadowrocket")
    assert urls["throne"].endswith("?format=throne")
    assert urls["singbox"].endswith("?format=singbox")


def test_user_access_status_reports_real_restriction_reason():
    blocked = _make_user("blocked@x.com", blocked=True)
    expired = _make_user("expired@x.com", blocked=True)
    expired.expiry_date = "2000-01-01T00:00:00Z"
    exhausted = _make_user("quota@x.com")
    exhausted.traffic_limit_gb = 1
    exhausted.traffic_used_bytes = 1073741824

    assert get_user_access_status(blocked) == (False, "заблокирован")
    assert get_user_access_status(expired) == (False, "срок истёк")
    assert get_user_access_status(exhausted) == (False, "лимит исчерпан")


# ═════════════════════════════════════════════════════════════════════════════
#  generate_base64_sub
# ═════════════════════════════════════════════════════════════════════════════


def test_generate_base64_sub():
    import base64

    p = MockTransport()
    user = _make_user("a@x.com")
    state = _make_state([user])

    encoded = generate_base64_sub(user, state, plugins=_plugins(p))
    decoded = base64.b64decode(encoded).decode()
    assert "mock://a@x.com@example.com" in decoded


def test_shadowrocket_name_prefers_user_override_then_global_name():
    plugin = MockTransport()
    plugin.client_links = MagicMock(
        return_value=[
            "naive+https://user:password@example.com:443#ignored",
        ]
    )
    user = _make_user("alice@example.com")
    state = _make_state([user])
    state.configuration_names["naive"] = "Общее имя"

    encoded = generate_shadowrocket_sub(user, state, plugins=_plugins(plugin))
    link, http2_link = base64.b64decode(encoded).decode().splitlines()
    assert urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)["remarks"] == [
        "Общее имя",
    ]
    assert urllib.parse.parse_qs(urllib.parse.urlsplit(http2_link).query)["remarks"] == [
        "Общее имя HTTP/2",
    ]

    user.configuration_name_overrides["naive"] = "Личное имя"
    encoded = generate_shadowrocket_sub(user, state, plugins=_plugins(plugin))
    link, http2_link = base64.b64decode(encoded).decode().splitlines()
    assert urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)["remarks"] == [
        "Личное имя",
    ]
    assert urllib.parse.parse_qs(urllib.parse.urlsplit(http2_link).query)["remarks"] == [
        "Личное имя HTTP/2",
    ]


def test_build_shadowrocket_https_link_uses_unpadded_urlsafe_credentials():
    link = build_shadowrocket_https_link(
        "naive+https://user:p%40ss@example.com:443?security=tls&sni=example.com#Alice%20NaiveProxy",
    )

    parsed = urllib.parse.urlsplit(link)
    encoded = parsed.netloc
    padded = encoded + "=" * (-len(encoded) % 4)

    assert parsed.scheme == "https"
    assert base64.urlsafe_b64decode(padded).decode() == ("user:p@ss@example.com:443")
    assert not {"+", "/", "="} & set(encoded)
    assert urllib.parse.parse_qs(parsed.query)["remarks"] == [
        "Alice NaiveProxy",
    ]


def test_generate_shadowrocket_sub_replaces_naive_https_link():
    plugin = MockTransport()
    plugin.client_links = MagicMock(
        return_value=[
            "naive+https://user:password@example.com:443?security=tls&sni=example.com#ignored",
            "naive+quic://user:password@example.com:443#ignored-quic",
            "vless://token@example.com:443#preserved",
        ]
    )
    user = _make_user("alice@example.com")
    state = _make_state([user])

    encoded = generate_shadowrocket_sub(
        user,
        state,
        plugins=_plugins(plugin),
    )
    links = base64.b64decode(encoded).decode().splitlines()

    assert not any(link.startswith("naive+https://") for link in links)
    assert not any(link.startswith("naive+quic://") for link in links)
    assert any(link.startswith("vless://") for link in links)
    for scheme in ("https", "http2", "http3"):
        parsed_variant = urllib.parse.urlsplit(next(link for link in links if link.startswith(f"{scheme}://")))
        query = urllib.parse.parse_qs(parsed_variant.query)
        assert "alpn" not in query
        assert "peer" not in query
        assert query["padding"] == ["1"]
        if scheme == "http3":
            assert "uot" not in query
            assert "tfo" not in query
        else:
            assert query["uot"] == ["2"]
            assert query["tfo"] == ["1"]
        encoded_auth = parsed_variant.netloc
        assert base64.urlsafe_b64decode(encoded_auth + "=" * (-len(encoded_auth) % 4)).decode() == (
            "user:password@example.com:443"
        )
    native = next(link for link in links if link.startswith("https://"))
    parsed = urllib.parse.urlsplit(native)
    padded = parsed.netloc + "=" * (-len(parsed.netloc) % 4)
    assert base64.urlsafe_b64decode(padded).decode() == ("user:password@example.com:443")
    assert urllib.parse.parse_qs(parsed.query)["remarks"] == [
        "alice@example.com NaiveProxy",
    ]


def test_shadowrocket_naive_drops_uot_when_the_server_does_not_serve_it():
    plugin = MockTransport()
    plugin.client_links = MagicMock(
        return_value=[
            "naive+https://user:password@example.com:443?security=tls&sni=example.com#ignored",
        ]
    )
    user = _make_user("alice@example.com")
    state = _make_state([user])
    state.protocols["naive"] = PluginState(config={"network": "tcp", "uot": False})

    encoded = generate_shadowrocket_sub(user, state, plugins=_plugins(plugin))
    links = base64.b64decode(encoded).decode().splitlines()

    for scheme in ("https", "http2"):
        parsed_variant = urllib.parse.urlsplit(next(link for link in links if link.startswith(f"{scheme}://")))
        query = urllib.parse.parse_qs(parsed_variant.query)
        assert "uot" not in query
        assert query["tfo"] == ["1"]
        assert query["padding"] == ["1"]


def test_shadowrocket_subscription_converts_only_snell_to_cipher_password():
    plugin = MockTransport()
    plugin.client_links = MagicMock(
        return_value=[
            "snell://secret@example.com:32000?version=4&udp-relay=true#Snell",
        ]
    )
    user = _make_user("alice@example.com")
    state = _make_state([user])

    generic = (
        base64.b64decode(
            generate_base64_sub(user, state, plugins=_plugins(plugin)),
        )
        .decode()
        .strip()
    )
    shadowrocket = (
        base64.b64decode(
            generate_shadowrocket_sub(user, state, plugins=_plugins(plugin)),
        )
        .decode()
        .strip()
    )
    parsed = urllib.parse.urlsplit(shadowrocket)

    assert generic == ("snell://secret@example.com:32000?version=4&udp-relay=true#alice%40example.com%20Snell")
    assert base64.b64decode(parsed.netloc).decode() == ("chacha20-ietf-poly1305:secret@example.com:32000")
    assert urllib.parse.parse_qs(parsed.query) == {
        "version": ["4"],
        "udp": ["1"],
    }
    assert urllib.parse.unquote(parsed.fragment) == "alice@example.com Snell"


def test_shadowrocket_subscription_maps_awg_and_skips_other_awg_formats():
    plugin = MockTransport()
    plugin.client_links = MagicMock(
        return_value=[
            "wg://203.0.113.10:52017?private_key=private&local_address=10.67.67.11/32"
            "&enable_amnezia=true&jc=2&public_key=public&pre_shared_key=shared"
            "&persistent_keepalive_interval=25#AWG",
            "vpn://official-amnezia",
            "sn://awg?nekobox-payload",
        ]
    )
    user = _make_user("alice@example.com")
    state = _make_state([user])

    links = (
        base64.b64decode(
            generate_shadowrocket_sub(user, state, plugins=_plugins(plugin)),
        )
        .decode()
        .splitlines()
    )
    awg = next(link for link in links if link.startswith("wg://"))
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(awg).query)

    assert query["obfs"] == ["amneziawg"]
    assert query["obfsParam"]
    assert len([link for link in links if link.startswith("wg://")]) == 1
    assert not any(link.startswith("vpn://") for link in links)
    assert not any(link.startswith("sn://awg") for link in links)


def test_nekobox_subscription_carries_the_generation_link_for_awg_3_1():
    """A 3.1 profile reaches NekoBox as a complete `wg://` link.

    The native `sn://awg` format is published only for 2.0 (its 3.x importer
    compatibility is unverified), while a NekoBox-family client imports `wg://`
    as AmneziaWG.  So the generation fields must survive into the NekoBox
    subscription through `wg://`: that is the link a device import uses.
    """
    plugin = MockTransport()
    plugin.client_links = MagicMock(
        return_value=[
            "wg://203.0.113.10:52017?private_key=private&local_address=10.67.67.11/32"
            "&enable_amnezia=true&header_protection_key=k&random_trailers=true"
            "&disable_cookies=true&public_key=public&persistent_keepalive_interval=25#AWG",
            "vpn://official-amnezia",
        ]
    )
    user = _make_user("alice@example.com")
    state = _make_state([user])

    payload = base64.b64decode(
        generate_nekobox_sub(user, state, plugins=_plugins(plugin)),
    ).decode()
    awg = next(line for line in payload.splitlines() if line.startswith("wg://"))
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(awg).query)

    assert query["enable_amnezia"] == ["true"]
    assert query["random_trailers"] == ["true"]
    assert query["disable_cookies"] == ["true"]


def test_shadowrocket_subscription_passes_a_generation_six_snell_link_through():
    plugin = MockTransport()
    plugin.client_links = MagicMock(
        return_value=[
            "snell://secret@example.com:32000?version=6&mode=unshaped&udp-relay=true#Snell",
        ]
    )
    user = _make_user("alice@example.com")
    state = _make_state([user])

    shadowrocket = (
        base64.b64decode(
            generate_shadowrocket_sub(user, state, plugins=_plugins(plugin)),
        )
        .decode()
        .strip()
    )

    # Shadowrocket imports the classic pair only, so a generation 6 profile keeps its
    # own shape instead of becoming a link the client would misread.
    assert "version=6" in shadowrocket
    assert "mode=unshaped" in shadowrocket
    assert "chacha20-ietf-poly1305" not in shadowrocket


def test_subscription_handler_routes_shadowrocket_format_to_native_builder():
    user = _make_user("alice@example.com")
    state = _make_state([user])
    plugins = _plugins(MockTransport())
    handler = object.__new__(SubscriptionHandler)

    with patch(
        "hydra.services.subscriptions.server.generate_shadowrocket_sub",
        return_value="encoded-subscription",
    ) as generate:
        result = handler._subscription(
            "shadowrocket",
            user,
            state,
            plugins,
        )

    assert result == (
        "encoded-subscription",
        "text/plain; charset=utf-8",
        "shadowrocket.txt",
    )
    generate.assert_called_once_with(user, state, plugins=plugins, node_exports=None)


# ═════════════════════════════════════════════════════════════════════════════
#  generate_singbox_config
# ═════════════════════════════════════════════════════════════════════════════


def test_generate_singbox_config_includes_outbounds():
    p = MockTransport()
    user = _make_user("a@x.com")
    state = _make_state([user])

    config = generate_singbox_config(user, state, plugins=_plugins(p))
    assert len(config["outbounds"]) >= 2
    assert config["outbounds"][0]["type"] == "mock"
    assert config["outbounds"][0]["tag"] == "mock-a@x.com"
    assert config["outbounds"][-1]["type"] == "direct"
    assert config["route"]["final"] == "mock-a@x.com"


def test_generate_singbox_config_deduplicates_direct_outbound():
    p = MockTransport()
    user = _make_user("a@x.com")
    state = _make_state([user])
    p.generate_client_config = MagicMock(
        return_value=json.dumps(
            {
                "outbounds": [
                    {"type": "trojan", "tag": "trojan-out"},
                    {"type": "direct", "tag": "direct"},
                ],
            }
        )
    )

    config = generate_singbox_config(user, state, plugins=_plugins(p))

    assert [o["tag"] for o in config["outbounds"]].count("direct") == 1
    assert config["route"]["final"] == "trojan-out"


def test_generate_singbox_config_base_structure():
    user = _make_user("a@x.com")
    state = _make_state([user])

    config = generate_singbox_config(user, state, plugins=_plugins())
    assert "log" in config
    assert "inbounds" in config
    assert "outbounds" in config
    assert "route" in config
    assert config["outbounds"] == [{"type": "direct", "tag": "direct"}]


def test_generate_singbox_config_includes_plugin_owned_endpoints():
    plugin = MockEndpointTransport()
    user = _make_user("a@x.com")
    state = _make_state([user])

    config = generate_singbox_config(user, state, plugins=_plugins(plugin))

    assert config["endpoints"] == [
        {
            "type": "wireguard",
            "tag": "endpoint-a@x.com",
        }
    ]
    assert config["route"]["final"] == "endpoint-a@x.com"
    assert config["outbounds"] == [{"type": "direct", "tag": "direct"}]


def test_generate_throne_sub_wraps_shadowtls_chain_as_custom_config():
    user = _make_user("a@x.com")
    state = _make_state([user])
    p = MockTransport()
    p.meta = PluginMeta(
        name="shadowtls",
        description="ShadowTLS",
        category=PluginCategory.TRANSPORT,
        version="1.0.0",
    )
    p.generate_client_config = MagicMock(
        return_value=json.dumps(
            {
                "outbounds": [
                    {"type": "trojan", "tag": "trojan-out", "detour": "shadowtls-out"},
                    {"type": "shadowtls", "tag": "shadowtls-out"},
                ],
                "route": {"final": "trojan-out"},
            }
        )
    )
    raw_links = "\n".join(
        [
            "naive+https://u:p@example.com:443#naive",
            "trojan://inner@203.0.113.10:443?plugin=shadow-tls&plugin-opts=x#shadow",
            "",
        ]
    )

    with patch(
        "hydra.services.subscriptions.client_configs.generate_base64_sub",
        return_value=base64.b64encode(raw_links.encode()).decode(),
    ):
        subscription = generate_throne_sub(
            user,
            state,
            plugins=_plugins(p),
        )

    links = base64.b64decode(subscription).decode().splitlines()
    assert links[0].startswith("naive+https://")
    assert not any(link.startswith("trojan://") for link in links)
    custom_link = next(link for link in links if link.startswith("json://shadowtls#"))
    encoded = custom_link.split("#", 1)[1]
    encoded += "=" * (-len(encoded) % 4)
    wrapper = json.loads(base64.urlsafe_b64decode(encoded))
    config = json.loads(wrapper["config"])

    assert wrapper["type"] == "custom"
    assert wrapper["subtype"] == "fullconfig"
    assert config["route"]["final"] == "trojan-out"
    assert config["outbounds"][0]["detour"] == "shadowtls-out"
    assert config["inbounds"][0]["type"] == "mixed"


def test_serialize_nekobox_config_matches_configbean_kryo_format():
    config = '{"outbounds":[{"type":"trojan","tag":"trojan-out","detour":"shadowtls-out"}]}'
    assert serialize_nekobox_config(config, "test ShadowTLS") == (
        "sn://config?eNpjYGBgMDQy1zMAwo0WLAxgcI6xWim_tCQpvzQvpVjJKrpaqaSyIFXJSqmkKD8r"
        "MU9JR6kkMR3O1QUqBQqlpJbklxYBRYszElPyy0tyisEStbG1jEAjS1KLSxSCwTIhP"
        "pcbGwHRcCU0"
    )


def test_generate_nekobox_sub_wraps_shadowtls_chain_as_native_config():
    user = _make_user("a@x.com")
    state = _make_state([user])
    p = MockTransport()
    p.meta = PluginMeta(
        name="shadowtls",
        description="ShadowTLS",
        category=PluginCategory.TRANSPORT,
        version="1.0.0",
    )
    p.generate_client_config = MagicMock(
        return_value=json.dumps(
            {
                "outbounds": [
                    {"type": "trojan", "tag": "trojan-out", "detour": "shadowtls-out"},
                    {"type": "shadowtls", "tag": "shadowtls-out"},
                ],
                "route": {"final": "trojan-out"},
            }
        )
    )
    raw_links = "\n".join(
        [
            "naive+https://u:p@example.com:443#naive",
            "trojan://inner@203.0.113.10:443?plugin=shadow-tls&plugin-opts=x#shadow",
            "",
        ]
    )

    with patch(
        "hydra.services.subscriptions.client_configs.generate_base64_sub",
        return_value=base64.b64encode(raw_links.encode()).decode(),
    ):
        subscription = generate_nekobox_sub(
            user,
            state,
            plugins=_plugins(p),
        )

    links = base64.b64decode(subscription).decode().splitlines()
    assert links[0].startswith("naive+https://")
    assert not any(link.startswith("trojan://") for link in links)
    assert links[1].startswith("sn://config?")

    encoded = links[1].split("?", 1)[1] + "=" * (-len(links[1].split("?", 1)[1]) % 4)
    data = zlib.decompress(base64.urlsafe_b64decode(encoded))
    assert b'"detour":"shadowtls-out"' in data
    assert b'"auto_detect_interface":true' in data
    assert b'"type":"tun"' in data
    assert b'"address":["172.19.0.1/30"]' in data
    assert b"fdfe:dcba:9876" not in data
    assert b"inet4_address" not in data
    assert b"inet6_address" not in data


def _trusttunnel_plugin_with_tcp_and_quic() -> MockTransport:
    plugin = MockTransport()
    plugin.meta = PluginMeta(
        name="trusttunnel",
        description="TrustTunnel",
        category=PluginCategory.TRANSPORT,
        version="1.0.0",
    )
    plugin.generate_client_config = MagicMock(
        return_value=json.dumps(
            {
                "log": {"level": "info"},
                "dns": {
                    "servers": [
                        {"tag": "local", "address": "1.1.1.1", "detour": "direct"},
                    ]
                },
                "outbounds": [
                    {"type": "trusttunnel", "tag": "tt-tcp"},
                    {
                        "type": "trusttunnel",
                        "tag": "tt-quic",
                        "server": "tt.example.com",
                        "quic": True,
                        "tls": {
                            "enabled": True,
                            "server_name": "tt.example.com",
                            "alpn": ["h3"],
                        },
                    },
                    {"type": "direct", "tag": "direct"},
                ],
                "route": {"final": "tt-tcp"},
            }
        )
    )
    return plugin


def test_trusttunnel_quic_link_is_not_lossily_serialized_for_nekobox():
    user = _make_user("a@x.com")
    tcp = "tt://u:p@tt.example.com:443?sni=tt.example.com&alpn=h2#tcp"
    quic = "tt://u:p@tt.example.com:443?sni=tt.example.com&alpn=h3#quic"

    tcp_link = clean_link_to_sn(tcp, user)
    assert tcp_link is not None
    assert tcp_link.startswith("sn://trusttunnel?")
    assert clean_link_to_sn(quic, user) is None


def test_generate_throne_sub_wraps_only_trusttunnel_quic_as_custom_config():
    user = _make_user("a@x.com")
    state = _make_state([user])
    state.network.server_ip = "203.0.113.10"
    plugin = _trusttunnel_plugin_with_tcp_and_quic()
    raw_links = "\n".join(
        [
            "tt://u:p@tt.example.com:443?sni=tt.example.com&alpn=h2#tcp",
            "tt://u:p@tt.example.com:443?sni=tt.example.com&alpn=h3#quic",
            "",
        ]
    )

    with patch(
        "hydra.services.subscriptions.client_configs.generate_base64_sub",
        return_value=base64.b64encode(raw_links.encode()).decode(),
    ):
        subscription = generate_throne_sub(
            user,
            state,
            plugins=_plugins(plugin),
        )

    links = base64.b64decode(subscription).decode().splitlines()
    assert any("alpn=h2" in link for link in links)
    assert not any("alpn=h3" in link for link in links if link.startswith("tt://"))
    custom = next(link for link in links if link.startswith("json://trusttunnel-quic#"))
    encoded = custom.split("#", 1)[1] + "=" * (-len(custom.split("#", 1)[1]) % 4)
    wrapper = json.loads(base64.urlsafe_b64decode(encoded))
    config = json.loads(wrapper["config"])

    assert [outbound["tag"] for outbound in config["outbounds"]] == ["tt-quic", "direct"]
    assert config["outbounds"][0]["quic"] is True
    assert config["outbounds"][0]["server"] == "203.0.113.10"
    assert config["outbounds"][0]["tls"]["server_name"] == "tt.example.com"
    assert config["outbounds"][0]["tls"]["alpn"] == ["h3"]
    assert config["route"]["final"] == "tt-quic"
    assert config["route"]["default_domain_resolver"] == "local"
    assert config["inbounds"][0]["type"] == "mixed"


def test_generate_nekobox_sub_wraps_trusttunnel_quic_as_native_config():
    user = _make_user("a@x.com")
    state = _make_state([user])
    plugin = _trusttunnel_plugin_with_tcp_and_quic()
    raw_links = "\n".join(
        [
            "sn://trusttunnel?tcp-profile",
            "tt://u:p@tt.example.com:443?sni=tt.example.com&alpn=h3#quic",
            "",
        ]
    )

    with patch(
        "hydra.services.subscriptions.client_configs.generate_base64_sub",
        return_value=base64.b64encode(raw_links.encode()).decode(),
    ):
        subscription = generate_nekobox_sub(
            user,
            state,
            plugins=_plugins(plugin),
        )

    links = base64.b64decode(subscription).decode().splitlines()
    assert links[0] == "sn://trusttunnel?tcp-profile"
    assert not any("alpn=h3" in link for link in links)
    custom = next(link for link in links if link.startswith("sn://config?"))
    encoded = custom.split("?", 1)[1] + "=" * (-len(custom.split("?", 1)[1]) % 4)
    data = zlib.decompress(base64.urlsafe_b64decode(encoded))

    assert b'"tag":"tt-quic"' in data
    assert b'"server":"tt.example.com"' in data
    assert b'"quic":true' in data
    assert b'"alpn":["h3"]' in data
    assert b'"default_domain_resolver":"local"' in data
    assert b'"address":["172.19.0.1/30"]' in data


def test_resolve_subscription_format_uses_explicit_override_then_user_agent():
    assert resolve_subscription_format("base64", "NekoBox/Android/1.4.2") == "base64"
    assert resolve_subscription_format(None, "NekoBox/Android/1.4.2") == "nekobox"
    assert resolve_subscription_format("auto", "Throne/1.0") == "throne"
    assert resolve_subscription_format(None, "Shadowrocket/2.2.68") == ("shadowrocket")
    assert resolve_subscription_format(None, "curl/8") == "base64"


# ═════════════════════════════════════════════════════════════════════════════
#  generate_client_config
# ═════════════════════════════════════════════════════════════════════════════


def test_generate_client_config_unknown_protocol():
    user = _make_user("a@x.com")
    state = _make_state([user])
    result = generate_client_config(
        user,
        state,
        "nonexistent",
        plugins=_plugins(),
    )
    assert result == ""


def test_generate_client_config_mock():
    p = MockTransport()
    user = _make_user("a@x.com")
    state = _make_state([user])

    result = generate_client_config(
        user,
        state,
        "mock-transport",
        plugins=_plugins(p),
    )
    parsed = json.loads(result)
    assert parsed["outbounds"][0]["type"] == "mock"


def test_kryo_length_prefixed_string_encoding():
    from hydra.services.subscriptions.serialization import _serialize_string_len

    assert _serialize_string_len("") == b"\x81"
    assert _serialize_string_len("abc") == b"\x84abc"
    assert _serialize_string_len("ä") == b"\x82\xc3\xa4"
    assert _serialize_string_len("😀") == bytes.fromhex("83eda0bdedb880")


def test_awg_31_does_not_append_a_lossy_sn_link():
    from hydra.services.subscriptions.links import _awg_links

    user = _make_user("awg31@example.com")
    state = _make_state([user])
    plugin = MagicMock()
    access = MagicMock()
    access.get.return_value = plugin
    access.status.return_value = PluginStatus(installed=True, enabled=True, running=True)
    access.profiles.return_value = [{"name": "desktop", "label": "Desktop"}]
    access.client_config.return_value = """[Interface]
PrivateKey = private
Address = 10.67.67.3/32
RandomTrailers = true
DisableCookies = true

[Peer]
PublicKey = public
Endpoint = 203.0.113.10:51820
"""

    assert _awg_links(user, state, access) == []


def test_awg_30_keeps_the_legacy_sn_link():
    from hydra.services.subscriptions.links import _awg_links

    user = _make_user("awg30@example.com")
    state = _make_state([user])
    plugin = MagicMock()
    access = MagicMock()
    access.get.return_value = plugin
    access.status.return_value = PluginStatus(installed=True, enabled=True, running=True)
    access.profiles.return_value = [{"name": "desktop", "label": "Desktop"}]
    access.client_config.return_value = """[Interface]
PrivateKey = private
Address = 10.67.67.3/32
HeaderProtectionKey = key

[Peer]
PublicKey = public
Endpoint = 203.0.113.10:51820
"""

    assert len(_awg_links(user, state, access)) == 1


def test_generate_awg_sn_link():
    conf = """[Interface]
PrivateKey = MOaSN+H5tfDmpWIGmv2nXBZwV5NEezzjoDu6mZyvqXI=
Address = 10.68.68.3/32
DNS = 1.1.1.1
MTU = 1280
Jc = 3
Jmin = 49
Jmax = 114
S1 = 0
S2 = 0
S3 = 0
S4 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = 7e8ef37f3541bf9be0d39ec98635bc6190e26e818ffbe5bede1b39a3612c81

[Peer]
PublicKey = C0reEXAcpsdLQvUDhukTJLc2g5iq0QP3pEg3wTspkn0=
PresharedKey = rHbKMxS+vx+lecmMFErDnwPy+av9zJFbBmsXpxQLnnI=
Endpoint = 31.77.203.66:51821
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
"""
    from hydra.services.subscriptions.serialization import generate_awg_sn_link

    expected = "sn://awg?eNpFjrFSg0AYhE8dH8JnYAbv-MNxFBRGiCFCDJOoTDoOjqjxkIABQhfeh8bC1t6nEhvd2Z1vq509RQgBUQ1D1TCo9FN-I0SwStmv4RI-ev8uWs6Vqf6e2jJ_dG9kpWXheF0_6HNHtO3Lm72ncn2odqFr9de4EE54Fedl4gXVvf20365mXqxt9OcdDhaQOxuoV2W-zbDVF1N-6zdLpWqUVxFLf-IUdlYvDkpUme1swseyDPMm8LLMtS6Gn-gcoePZQDKkQP_qSKf9dehGX4ZgIgUjBX1EeGpygRMwRWwyCjqPKTGx0KhghKUpFzoXiSAczAgo0WJGjoNOhqkBP0NhUSE"
    assert generate_awg_sn_link(conf, "") == expected

    name = "🇫🇮 AWG 2.0"
    link = generate_awg_sn_link(conf, name)
    assert link is not None
    payload = link.split("?", 1)[1]
    encoded = payload + "=" * (-len(payload) % 4)
    data = zlib.decompress(base64.urlsafe_b64decode(encoded))
    # Kryo writes each Java UTF-16 char separately, including surrogate pairs.
    kryo_name = bytes.fromhex("eda0bcedb7abeda0bcedb7ae2041574720322e30")
    assert data.endswith(b"\x8d" + kryo_name + b"\x81\x81")
    assert name.encode() not in data


def test_generation_requires_explicit_plugin_access():
    import inspect
    from hydra.services.subscriptions.hydrabox import generate_hydrabox_subscription

    functions = (
        generate_links,
        generate_base64_sub,
        generate_shadowrocket_sub,
        generate_throne_sub,
        generate_nekobox_sub,
        generate_singbox_config,
        generate_hydrabox_subscription,
        generate_client_config,
    )
    for function in functions:
        parameter = inspect.signature(function).parameters["plugins"]
        assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
        assert parameter.default is inspect.Parameter.empty
