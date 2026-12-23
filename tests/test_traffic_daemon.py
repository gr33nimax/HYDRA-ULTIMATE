"""tests/test_traffic_daemon.py — Тесты для фонового демона трафика."""
import json
import pytest
from unittest.mock import patch, MagicMock

from hydra.core.state import AppState, PluginState, User
from hydra.services.active_connections import tracked_active_connections
from hydra.services.traffic_daemon import (
    _apply_connection_snapshot, _parse_hysteria2_users, _write_log, run_daemon,
)
from hydra.services.traffic_accounting import apply_connection_snapshot
from hydra.services.traffic_attribution import evidence_from_journal


def test_custom_log_is_bounded_and_keeps_recent_tail(tmp_path):
    from hydra.services import traffic_daemon

    log = tmp_path / "traffic-daemon.log"
    backup = tmp_path / "traffic-daemon.log.1"
    log.write_text("old event\n" * 100, encoding="utf-8")

    with patch.object(traffic_daemon, "TRAFFIC_LOG", log), \
         patch.object(traffic_daemon, "TRAFFIC_LOG_BACKUP", backup), \
         patch.object(traffic_daemon, "TRAFFIC_LOG_MAX_BYTES", 128):
        _write_log("new event")

    assert "new event" in log.read_text(encoding="utf-8")
    assert backup.exists()
    assert backup.stat().st_size <= 128
    assert "old event" in backup.read_text(encoding="utf-8")


def test_connection_counters_survive_daemon_restart_without_double_counting():
    state = AppState(users=[User(email="user@example.com", uuid="u1")])
    connection = {
        "id": "stable-id",
        "metadata": {"user": "user@example.com", "inboundTag": "anytls-in"},
        "upload": 100,
        "download": 200,
    }

    assert _apply_connection_snapshot(state, [connection], {}, {}, {}) is True
    assert state.users[0].traffic_used_bytes == 300

    # A daemon restart reloads the counters from AppState; the same totals
    # must not be charged a second time.
    assert _apply_connection_snapshot(state, [connection], {}, {}, {}) is False
    assert state.users[0].traffic_used_bytes == 300

    connection["download"] = 350
    assert _apply_connection_snapshot(state, [connection], {}, {}, {}) is True
    assert state.users[0].traffic_used_bytes == 450


def test_transient_empty_snapshot_keeps_connection_baseline():
    state = AppState(users=[User(email="user@example.com", uuid="u1")])
    connection = {
        "id": "stable-id",
        "metadata": {"user": "user@example.com", "inboundTag": "anytls-in"},
        "upload": 100,
        "download": 200,
    }
    _apply_connection_snapshot(state, [connection], {}, {}, {})
    _apply_connection_snapshot(state, [], {}, {}, {})
    connection["download"] = 250
    _apply_connection_snapshot(state, [connection], {}, {}, {})
    assert state.users[0].traffic_used_bytes == 350


def test_late_user_attribution_backfills_uncredited_bytes():
    state = AppState(users=[User(email="user@example.com", uuid="u1")])
    connection = {
        "id": "late-user",
        "metadata": {"inboundTag": "anytls-in", "sourcePort": "12345"},
        "upload": 100,
        "download": 200,
    }
    _apply_connection_snapshot(state, [connection], {}, {}, {})
    assert state.users[0].traffic_used_bytes == 0
    connection["download"] = 250
    _apply_connection_snapshot(
        state, [connection], {"12345": "user@example.com"}, {}, {},
    )
    assert state.users[0].traffic_used_bytes == 350


def test_shadowtls_connection_is_attributed_to_authenticated_user():
    state = AppState(users=[User(email="shadow@example.com", uuid="u-shadow")])
    connection = {
        "id": "shadow-connection",
        "metadata": {
            "inboundTag": "shadowtls-trojan-in",
            "host": "cp.cloudflare.com",
            "destinationPort": "80",
        },
        "upload": 120,
        "download": 480,
    }
    shadowtls_users: dict[tuple[str, str], str | None] = {
        ("__id__", "shadow-connection"): "shadow@example.com",
    }

    assert _apply_connection_snapshot(
        state, [connection], {}, {}, {}, shadowtls_users,
    ) is True
    assert state.users[0].traffic_used_bytes == 600
    assert state.users[0].credentials["shadowtls"]["traffic_used_bytes"] == 600


def test_hysteria2_uses_authenticated_clash_metadata():
    state = AppState(users=[User(email="hy2@example.com", uuid="hy2-user")])
    connection = {
        "id": "hy2-connection",
        "metadata": {"inboundTag": "hysteria2-in", "user": "hy2@example.com"},
        "upload": 200,
        "download": 500,
    }
    assert _apply_connection_snapshot(state, [connection], {}, {}, {}) is True
    assert state.users[0].credentials["hysteria2"]["traffic_used_bytes"] == 700


def test_calls_uses_authenticated_clash_metadata_with_runtime_type():
    state = AppState(users=[User(email="calls@example.com", uuid="calls-user")])
    connection = {
        "id": "calls-connection",
        "metadata": {"type": "call", "user": "calls@example.com"},
        "upload": 300,
        "download": 700,
    }

    assert _apply_connection_snapshot(state, [connection], {}, {}, {}) is True
    assert state.users[0].traffic_used_bytes == 1000
    assert state.users[0].credentials["calls"]["traffic_used_bytes"] == 1000


def test_hysteria2_real_clash_metadata_is_attributed_from_logs():
    state = AppState(users=[User(email="hy2@example.com", uuid="hy2-user")])
    connection = {
        "id": "clash-generated-uuid",
        "metadata": {
            "type": "hysteria2/hysteria2-in",
            "sourceIP": "198.51.100.20",
            "sourcePort": "43123",
        },
        "upload": 200,
        "download": 500,
    }
    users = {("198.51.100.20", "43123"): "hy2@example.com"}

    assert _apply_connection_snapshot(
        state, [connection], {}, {}, {}, {}, users,
    ) is True
    record = state.install["traffic_connection_counters"]["clash-generated-uuid"]
    assert record["protocol"] == "hysteria2"
    assert record["user"] == "hy2@example.com"


def test_vless_xhttp_real_clash_metadata_is_attributed_from_logs():
    state = AppState(users=[User(email="vless@example.com", uuid="vless-user")])
    connection = {
        "id": "clash-generated-uuid",
        "metadata": {
            "type": "vless/vless-xhttp-in",
            "sourceIP": "127.0.0.1",
            "sourcePort": "43123",
        },
        "upload": 300,
        "download": 700,
    }
    evidence = evidence_from_journal(
        [
            "INFO [123456 0ms] inbound/vless[vless-xhttp-in]: "
            "inbound connection from 127.0.0.1:43123",
            "INFO [123456 1ms] inbound/vless[vless-xhttp-in]: "
            "[vless@example.com] inbound connection to cp.cloudflare.com:80",
        ],
    )

    with patch(
        "hydra.services.traffic_accounting.resolve_mapping",
        return_value="198.51.100.42",
    ) as resolve:
        assert apply_connection_snapshot(state, [connection], evidence) is True
    assert state.users[0].traffic_used_bytes == 1000
    assert state.users[0].credentials["vless"]["traffic_used_bytes"] == 1000
    record = state.install["traffic_connection_counters"]["clash-generated-uuid"]
    assert record["protocol"] == "vless"
    assert record["user"] == "vless@example.com"
    assert record["address"] == "198.51.100.42"
    resolve.assert_called_once_with("vless", 43123)


def test_vless_xhttp_does_not_cross_attribute_unrelated_log_contexts():
    state = AppState(users=[User(email="vless@example.com", uuid="vless-user")])
    connection = {
        "id": "clash-generated-uuid",
        "metadata": {
            "type": "vless/vless-xhttp-in",
            "sourceIP": "127.0.0.1",
            "sourcePort": "43123",
        },
        "upload": 300,
        "download": 700,
    }
    evidence = evidence_from_journal(
        [
            "INFO [123456 0ms] inbound/vless[vless-xhttp-in]: "
            "inbound connection from 127.0.0.1:43123",
            "INFO [654321 1ms] inbound/vless[vless-xhttp-in]: "
            "[vless@example.com] inbound connection to cp.cloudflare.com:80",
        ],
    )

    assert apply_connection_snapshot(state, [connection], evidence) is False
    assert state.users[0].traffic_used_bytes == 0
    record = state.install["traffic_connection_counters"]["clash-generated-uuid"]
    assert record["protocol"] == "vless"
    assert record["user"] == ""


def test_parse_hysteria2_users_correlates_tcp_and_udp_log_contexts():
    lines = [
        "INFO [123456 0ms] inbound/hysteria2[hysteria2-in]: "
        "inbound connection from [::ffff:198.51.100.20]:43123",
        "INFO [123456 1ms] inbound/hysteria2[hysteria2-in]: "
        "[hy2@example.com] inbound connection to example.com:443",
        "INFO [789012 0ms] inbound/hysteria2[hysteria2-in]: "
        "inbound packet connection from 2001:db8::10:53100",
        "INFO [789012 1ms] inbound/hysteria2[hysteria2-in]: "
        "[udp@example.com] inbound packet connection to 1.1.1.1:53",
    ]

    users = _parse_hysteria2_users(lines)

    assert users[("::ffff:198.51.100.20", "43123")] == "hy2@example.com"
    assert users[("198.51.100.20", "43123")] == "hy2@example.com"
    assert users[("2001:db8::10", "53100")] == "udp@example.com"


def test_vless_and_anytls_helpers_keep_their_flat_source_port_contract():
    from hydra.services.traffic_attribution import parse_anytls_users, parse_vless_users

    lines = [
        "INFO [123456 0ms] inbound/vless[vless-cdn-in]: inbound connection from 127.0.0.1:43123",
        "INFO [123456 1ms] inbound/vless[vless-cdn-in]: [cdn@example.com] inbound connection to origin.example.com:443",
        "INFO [123457 0ms] inbound/vless[vless-xhttp-in]: inbound connection from 127.0.0.1:43124",
        "INFO [123457 1ms] inbound/vless[vless-xhttp-in]: "
        "[vless@example.com] inbound connection to cp.cloudflare.com:80",
    ]

    assert parse_vless_users(lines) == {
        "43123": "cdn@example.com",
        "43124": "vless@example.com",
    }
    assert parse_anytls_users([]) == {}

    reused_port = [
        "INFO [123456 0ms] inbound/vless[vless-xhttp-in]: inbound connection from 127.0.0.1:43123",
        "INFO [123456 1ms] inbound/vless[vless-xhttp-in]: [first@example.com] inbound connection to example.com:443",
        "INFO [654321 0ms] inbound/vless[vless-cdn-in]: inbound connection from 127.0.0.1:43123",
        "INFO [654321 1ms] inbound/vless[vless-cdn-in]: [last@example.com] inbound connection to example.com:443",
    ]
    assert parse_vless_users(reused_port) == {"43123": "last@example.com"}


def test_snell_inbound_tag_maps_back_to_its_isolated_user():
    from hydra.plugins.snell.plugin import SnellPlugin

    user = User(email="snell@example.com", uuid="snell-user")
    state = AppState(users=[user])
    connection = {
        "id": "snell-connection",
        "metadata": {"inboundTag": SnellPlugin()._tag(user)},
        "upload": 300,
        "download": 600,
    }
    assert _apply_connection_snapshot(state, [connection], {}, {}, {}) is True
    assert state.users[0].credentials["snell"]["traffic_used_bytes"] == 900

def test_daemon_collects_traffic_from_clash_api():
    state = AppState()
    state.network.clash_api_enabled = True
    state.network.clash_api_port = 9090
    state.network.clash_api_secret = "mysecret"
    
    user1 = User(email="user1@example.com", uuid="u1")
    user2 = User(email="user2@example.com", uuid="u2")
    state.users = [user1, user2]
    
    api_response_1 = {
        "connections": [
            {
                "id": "conn1",
                "metadata": {"user": "user1@example.com", "inboundTag": "anytls-in"},
                "upload": 100,
                "download": 200
            },
            {
                "id": "conn2",
                "metadata": {"user": "user2@example.com", "inboundTag": "mieru-in"},
                "upload": 50,
                "download": 50
            }
        ]
    }
    
    api_response_2 = {
        "connections": [
            {
                "id": "conn1",
                "metadata": {"user": "user1@example.com", "inboundTag": "anytls-in"},
                "upload": 150,
                "download": 250
            },
            {
                "id": "conn3",
                "metadata": {"user": "user2@example.com", "inboundTag": "mieru-in"},
                "upload": 200,
                "download": 200
            }
        ]
    }
    
    response1 = MagicMock()
    response1.__enter__.return_value = response1
    response1.read.return_value = json.dumps(api_response_1).encode("utf-8")
    
    response2 = MagicMock()
    response2.__enter__.return_value = response2
    response2.read.return_value = json.dumps(api_response_2).encode("utf-8")
    
    responses = [response1, response2]

    
    sleep_count = 0
    def mock_sleep(seconds):
        nonlocal sleep_count
        sleep_count += 1
        if sleep_count >= 2:
            raise SystemExit()
            
    saved_states = []
    def mock_update(mutator):
        result = mutator(state)
        saved_states.append(state)
        return state, result
        
    # We patch _log by patching the print or log function if needed, or by allowing it to fail silently.
    
    with patch("hydra.services.traffic_daemon.load_state", return_value=state), \
         patch("hydra.services.traffic_daemon.update_state", side_effect=mock_update), \
         patch("hydra.services.traffic_daemon.urllib.request.urlopen") as mock_urlopen, \
         patch("hydra.services.traffic_daemon.HOST.run", return_value=MagicMock(returncode=1, stdout="")), \
         patch("hydra.services.traffic_daemon.time.monotonic", side_effect=[100.0, 121.0, 200.0]), \
         patch("time.sleep", side_effect=mock_sleep), \
         patch("hydra.services.traffic_daemon.Path") as mock_path:
         
        # Set up path mock to avoid FileNotFoundError on /var/log/
        mock_path.return_value.open.return_value.__enter__.return_value = MagicMock()
        mock_urlopen.side_effect = responses
        
        with pytest.raises(SystemExit):
            run_daemon()
            
        assert user1.traffic_used_bytes == 400
        assert user2.traffic_used_bytes == 500
        assert user1.credentials["anytls"]["traffic_used_bytes"] == 400
        assert user2.credentials["mieru"]["traffic_used_bytes"] == 500
        assert len(saved_states) >= 2


def test_daemon_collects_anytls_traffic_using_journalctl():
    state = AppState()
    state.network.clash_api_enabled = True
    state.network.clash_api_port = 9090
    state.network.clash_api_secret = "mysecret"
    
    user = User(email="tester2", uuid="u2")
    state.users = [user]
    
    api_response = {
        "connections": [
            {
                "id": "conn-anytls-1",
                "metadata": {
                    "destinationIP": "",
                    "destinationPort": "443",
                    "dnsMode": "normal",
                    "host": "ogs.google.com",
                    "network": "tcp",
                    "processPath": "",
                    "sourceIP": "127.0.0.1",
                    "sourcePort": "38308",
                    "type": "anytls/anytls-in"
                },
                "upload": 100,
                "download": 300
            }
        ]
    }
    
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(api_response).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    
    fake_journal = """
Jul 03 19:42:56 sing-box[222339]: +0300 2026-07-03 19:42:56 INFO [2371721395 0ms] inbound/anytls[anytls-in]: inbound connection from 127.0.0.1:38308
Jul 03 19:42:56 sing-box[222339]: +0300 2026-07-03 19:42:56 INFO [2371721395 89ms] inbound/anytls[anytls-in]: [tester2] inbound connection to rr2---sn-oj5hn5-5v.googlevideo.com:443
"""
    
    mock_sub = MagicMock()
    mock_sub.returncode = 0
    mock_sub.stdout = fake_journal
    
    call_count = 0
    def mock_sleep(secs):
        nonlocal call_count
        call_count += 1
        if call_count >= 1:
            raise SystemExit()
            
    saved_states = []
    def mock_update(mutator):
        result = mutator(state)
        saved_states.append(state)
        return state, result
        
    with patch("hydra.services.traffic_daemon.load_state", return_value=state), \
         patch("hydra.services.traffic_daemon.update_state", side_effect=mock_update), \
         patch("hydra.services.traffic_daemon.urllib.request.urlopen", return_value=mock_resp), \
         patch("time.sleep", side_effect=mock_sleep), \
         patch("subprocess.run", return_value=mock_sub), \
         patch("hydra.services.traffic_daemon.Path") as mock_path:
         
        mock_path.return_value.open.return_value.__enter__.return_value = MagicMock()
        
        with pytest.raises(SystemExit):
            run_daemon()
            
        assert user.traffic_used_bytes == 400
        assert user.credentials["anytls"]["traffic_used_bytes"] == 400
        assert len(saved_states) >= 1


def test_daemon_credits_cdn_from_journal_when_clash_user_is_empty():
    state = AppState()
    state.network.clash_api_enabled = True
    state.network.clash_api_port = 9090
    state.network.clash_api_secret = "mysecret"
    user = User(email="cdn@example.com", uuid="u-cdn")
    state.users = [user]

    api_response = {
        "connections": [
            {
                "id": "conn-cdn-1",
                "metadata": {
                    "inboundTag": "vless-cdn-in",
                    "user": "",
                    "sourceIP": "127.0.0.1",
                    "sourcePort": "43123",
                },
                "upload": 120,
                "download": 880,
            }
        ]
    }

    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(api_response).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp

    fake_journal = (
        "INFO [123456 0ms] inbound/vless[vless-cdn-in]: "
        "inbound connection from 127.0.0.1:43123\n"
        "INFO [123456 1ms] inbound/vless[vless-cdn-in]: "
        "[cdn@example.com] inbound connection to origin.example.com:443\n"
    )
    mock_sub = MagicMock()
    mock_sub.returncode = 0
    mock_sub.stdout = fake_journal

    def mock_sleep(_secs):
        raise SystemExit()

    def mock_update(mutator):
        return state, mutator(state)

    with (
        patch("hydra.services.traffic_daemon.load_state", return_value=state),
        patch("hydra.services.traffic_daemon.update_state", side_effect=mock_update),
        patch("hydra.services.traffic_daemon.urllib.request.urlopen", return_value=mock_resp),
        patch("hydra.services.traffic_daemon.HOST.run", return_value=mock_sub),
        patch("time.sleep", side_effect=mock_sleep),
        patch("hydra.services.traffic_daemon.Path") as mock_path,
    ):
        mock_path.return_value.open.return_value.__enter__.return_value = MagicMock()

        with pytest.raises(SystemExit):
            run_daemon()

    assert user.traffic_used_bytes == 1000
    assert user.credentials["vless_cdn"]["traffic_used_bytes"] == 1000
    rows = tracked_active_connections(state)
    assert [(row["plugin"], row["email"]) for row in rows] == [
        ("vless_cdn", "cdn@example.com"),
    ]


def test_daemon_collects_trusttunnel_traffic_using_journalctl():
    state = AppState()
    state.network.clash_api_enabled = True
    state.network.clash_api_port = 9090
    state.network.clash_api_secret = "mysecret"
    
    user = User(email="tester_tt@example.com", uuid="u_tt")
    state.users = [user]
    
    api_response = {
        "connections": [
            {
                "id": "1284697157",
                "metadata": {
                    "destinationIP": "",
                    "destinationPort": "443",
                    "dnsMode": "normal",
                    "host": "google.com",
                    "network": "tcp",
                    "processPath": "",
                    "sourceIP": "95.84.12.34",
                    "sourcePort": "54321",
                    "inboundTag": "trusttunnel-in"
                },
                "upload": 100,
                "download": 300
            }
        ]
    }
    
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(api_response).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    
    fake_journal = """
Jul 03 19:42:56 sing-box[222339]: +0300 2026-07-03 19:42:56 INFO inbound/trusttunnel[trusttunnel-in]: [tester_tt@example.com] inbound connection to google.com:443
"""
    
    mock_sub = MagicMock()
    mock_sub.returncode = 0
    mock_sub.stdout = fake_journal
    
    call_count = 0
    def mock_sleep(secs):
        nonlocal call_count
        call_count += 1
        if call_count >= 1:
            raise SystemExit()
            
    saved_states = []
    def mock_update(mutator):
        result = mutator(state)
        saved_states.append(state)
        return state, result
        
    with patch("hydra.services.traffic_daemon.load_state", return_value=state), \
         patch("hydra.services.traffic_daemon.update_state", side_effect=mock_update), \
         patch("hydra.services.traffic_daemon.urllib.request.urlopen", return_value=mock_resp), \
         patch("time.sleep", side_effect=mock_sleep), \
         patch("subprocess.run", return_value=mock_sub), \
         patch("hydra.services.traffic_daemon.Path") as mock_path:
         
        mock_path.return_value.open.return_value.__enter__.return_value = MagicMock()
        
        with pytest.raises(SystemExit):
            run_daemon()
            
        assert user.traffic_used_bytes == 400
        assert user.credentials["trusttunnel"]["traffic_used_bytes"] == 400
        assert len(saved_states) >= 1


def test_daemon_collects_mieru_traffic_using_journalctl():
    state = AppState()
    state.network.clash_api_enabled = True
    state.network.clash_api_port = 9090
    state.network.clash_api_secret = "mysecret"
    
    user = User(email="tester_mieru@example.com", uuid="u_mieru")
    state.users = [user]
    
    api_response = {
        "connections": [
            {
                "id": "conn-mieru-1",
                "metadata": {
                    "destinationIP": "1.1.1.1",
                    "destinationPort": "443",
                    "dnsMode": "normal",
                    "host": "cloudflare.com",
                    "network": "tcp",
                    "processPath": "",
                    "sourceIP": "::ffff:5.180.242.78",
                    "sourcePort": "6481",
                    "type": "mieru/mieru-in"
                },
                "upload": 200,
                "download": 800
            }
        ]
    }
    
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(api_response).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    
    fake_journal = """
Jul 04 17:13:23 sing-box[222339]: +0300 2026-07-04 17:13:23 INFO [898639574 1ms] inbound/mieru[mieru-in]: inbound TCP connection from [::ffff:5.180.242.78]:6481 to cloudflare.com:443
Jul 04 17:13:23 sing-box[222339]: +0300 2026-07-04 17:13:23 INFO [898639574 1ms] inbound/mieru[mieru-in]: [tester_mieru@example.com] inbound TCP connection
"""
    
    mock_sub = MagicMock()
    mock_sub.returncode = 0
    mock_sub.stdout = fake_journal
    
    call_count = 0
    def mock_sleep(secs):
        nonlocal call_count
        call_count += 1
        if call_count >= 1:
            raise SystemExit()
            
    saved_states = []
    def mock_update(mutator):
        result = mutator(state)
        saved_states.append(state)
        return state, result
        
    with patch("hydra.services.traffic_daemon.load_state", return_value=state), \
         patch("hydra.services.traffic_daemon.update_state", side_effect=mock_update), \
         patch("hydra.services.traffic_daemon.urllib.request.urlopen", return_value=mock_resp), \
         patch("time.sleep", side_effect=mock_sleep), \
         patch("subprocess.run", return_value=mock_sub), \
         patch("hydra.services.traffic_daemon.Path") as mock_path:
         
        mock_path.return_value.open.return_value.__enter__.return_value = MagicMock()
        
        with pytest.raises(SystemExit):
            run_daemon()
            
        assert user.traffic_used_bytes == 1000
        assert user.credentials["mieru"]["traffic_used_bytes"] == 1000
        assert len(saved_states) >= 1


def test_run_daemon_throttles_idle_state_writes():
    from hydra.services import traffic_daemon

    state = AppState()
    state.network.clash_api_enabled = True
    state.install["traffic_connection_counters"] = {}

    mono_times = iter([100.0, 120.0, 146.0])
    sleep_calls = 0

    def fake_sleep(_secs):
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls >= 3:
            raise SystemExit()

    update_calls = 0

    def fake_update(mutator):
        nonlocal update_calls
        update_calls += 1
        return state, mutator(state)

    with patch("hydra.services.traffic_daemon.load_state", return_value=state), \
         patch("hydra.services.traffic_daemon.update_state", side_effect=fake_update), \
         patch("hydra.services.traffic_daemon._fetch_connections", return_value=[]), \
         patch("hydra.services.traffic_daemon.collect_traffic_evidence") as journal, \
         patch("hydra.services.traffic_daemon.apply_connection_snapshot", return_value=False), \
         patch("hydra.services.traffic_daemon._log_summary"), \
         patch.object(traffic_daemon.time, "monotonic", side_effect=lambda: next(mono_times, 200.0)), \
         patch.object(traffic_daemon.time, "sleep", side_effect=fake_sleep):
        with pytest.raises(SystemExit):
            run_daemon()

    # Poll at t=100 persists, t=120 skips (idle < 45s), t=146 persists (>= 45s).
    assert update_calls == 2
    journal.assert_not_called()


def test_run_daemon_batches_active_traffic_and_preserves_short_connections():
    from hydra.services import traffic_daemon

    user = User(email="alice@example.com", uuid="u-alice")
    state = AppState(users=[user], protocols={"vless": PluginState(enabled=True)})
    state.network.clash_api_enabled = True

    conn_long_t1 = {
        "id": "c-long",
        "metadata": {"user": "alice@example.com", "inboundTag": "vless-in"},
        "upload": 100,
        "download": 200,
    }
    conn_short_t2 = {
        "id": "c-short",
        "metadata": {"user": "alice@example.com", "inboundTag": "vless-in"},
        "upload": 500,
        "download": 1500,
    }
    conn_long_t3 = {
        "id": "c-long",
        "metadata": {"user": "alice@example.com", "inboundTag": "vless-in"},
        "upload": 400,
        "download": 600,
    }
    snapshots = iter([[conn_long_t1], [conn_long_t1, conn_short_t2], [conn_long_t3]])
    mono_times = iter([100.0, 102.0, 121.0])
    sleep_calls = 0

    def fake_sleep(_secs):
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls >= 3:
            raise SystemExit()

    update_calls = 0

    def fake_update(mutator):
        nonlocal update_calls
        update_calls += 1
        return state, mutator(state)

    with patch("hydra.services.traffic_daemon.load_state", return_value=state), \
         patch("hydra.services.traffic_daemon.update_state", side_effect=fake_update), \
         patch("hydra.services.traffic_daemon._fetch_connections", side_effect=lambda *_: next(snapshots)), \
         patch("hydra.services.traffic_daemon.collect_traffic_evidence") as journal, \
         patch("hydra.services.traffic_daemon._log_summary"), \
         patch.object(traffic_daemon.time, "monotonic", side_effect=lambda: next(mono_times, 200.0)), \
         patch.object(traffic_daemon.time, "sleep", side_effect=fake_sleep):
        with pytest.raises(SystemExit):
            run_daemon()

    # t=100 flushes initial poll, t=102 buffers short conn in RAM, t=121 (>= 20s) flushes both.
    assert update_calls == 2
    assert user.traffic_used_bytes == 3000
    assert user.credentials["vless"]["traffic_used_bytes"] == 3000
    # All connections carried metadata.user, so journalctl did not need to run.
    journal.assert_not_called()



