"""Operator views of HWID devices and the subscription fingerprints behind them."""
from __future__ import annotations

import hashlib
from unittest.mock import MagicMock, patch

import pytest

from hydra.core.state import AppState, User
from hydra.core.status import public_user
from hydra.services.subscriptions.devices import (
    NETWORK_SOURCE,
    device_title,
    hydrabox_client_fingerprint,
    register_subscription_device,
    subscription_fingerprint,
)
from hydra.ui._menus import monitoring_traffic as monitoring_devices, users_links as users_devices


def _user(*, limit: int = 2, **devices: dict) -> User:
    return User("alice@example.com", "uuid-a", device_limit=limit, devices=devices)


def test_reported_hwid_is_extracted_and_missing_hwid_does_not_fabricate_id():
    reported = subscription_fingerprint(
        {"X-HWID": "device-42", "User-Agent": "v2rayNG/1.9"},
        "198.51.100.7",
        {},
    )
    missing = subscription_fingerprint(
        {"User-Agent": "v2rayNG/1.9"},
        "198.51.100.7",
        {},
    )

    assert reported.source == "x-hwid"
    assert reported.reported_hwid is True
    assert reported.user_agent == "v2rayNG/1.9"
    assert reported.address == "198.51.100.7"
    assert missing.source == ""
    assert missing.reported_hwid is False
    assert missing.device_id == ""


def test_hydrabox_identity_accepts_v2_and_legacy_hwid_headers():
    hwid = "hbx1_" + "a" * 43
    legacy = hydrabox_client_fingerprint(
        {"User-Agent": "HydraBox/0.3.0", "X-Hydra-HWID": hwid},
        "198.51.100.7",
    )
    current = hydrabox_client_fingerprint(
        {"User-Agent": "HydraBox/0.4.0-beta.1", "X-HWID": "android-id"},
        "198.51.100.7",
    )

    assert legacy.device_id == hashlib.sha256(hwid.encode()).hexdigest()
    assert legacy.source == "x-hydra-hwid"
    assert current.device_id == hashlib.sha256(
        b"x-hwid:android-id",
    ).hexdigest()
    assert current.source == "x-hwid"
    with pytest.raises(ValueError, match="User-Agent"):
        hydrabox_client_fingerprint({"X-Hydra-HWID": hwid}, "")
    with pytest.raises(ValueError, match="HWID header"):
        hydrabox_client_fingerprint({"User-Agent": "HydraBox/0.3.0"}, "")
    with pytest.raises(ValueError, match="Valid HydraBox HWID"):
        hydrabox_client_fingerprint(
            {"User-Agent": "HydraBox/0.4.0", "X-HWID": "bad\nvalue"},
            "",
        )


def test_registration_keeps_the_first_sighting_and_updates_os_metadata():
    first = subscription_fingerprint(
        {
            "X-HWID": "device-42",
            "User-Agent": "Happ/1.0",
            "X-Device-OS": "iOS",
            "X-Ver-OS": "18.3",
            "X-Device-Model": "iPhone 15 Pro",
        },
        "198.51.100.7",
        {},
    )
    record = first.record("2026-07-01T10:00:00+00:00")
    later = subscription_fingerprint(
        {"X-HWID": "device-42", "User-Agent": "Happ/1.1"},
        "203.0.113.9",
        {},
    )

    updated = later.record("2026-07-20T12:00:00+00:00", record)

    assert updated["first_seen"] == "2026-07-01T10:00:00+00:00"
    assert updated["last_seen"] == "2026-07-20T12:00:00+00:00"
    assert updated["user_agent"] == "Happ/1.1"
    assert updated["address"] == "203.0.113.9"
    assert updated["device_model"] == "iPhone 15 Pro"
    assert device_title(updated) == "iPhone 15 Pro (iOS 18.3)"


def test_public_user_publishes_only_hwid_devices_without_the_full_identifier():
    user = _user(
        **{
            "a" * 64: {
                "first_seen": "2026-07-01T10:00:00+00:00",
                "last_seen": "2026-07-20T12:00:00+00:00",
                "source": "x-hwid",
                "user_agent": "Happ/2.0",
                "device_os": "Android",
                "ver_os": "15",
                "device_model": "Pixel 9",
                "address": "198.51.100.7",
            },
            "legacy": {
                "first_seen": "2026-07-01T10:00:00+00:00",
                "last_seen": "2026-07-02T10:00:00+00:00",
                "source": NETWORK_SOURCE,
                "user_agent": "Mozilla/5.0",
                "address": "198.51.100.8",
            },
        },
    )

    payload = public_user(user)

    assert payload["devices_registered"] == 1
    assert payload["devices"] == [
        {
            "id": "a" * 12,
            "source": "x-hwid",
            "client": "Happ/2.0",
            "device_os": "Android",
            "ver_os": "15",
            "device_model": "Pixel 9",
            "address": "198.51.100.7",
            "first_seen": "2026-07-01T10:00:00+00:00",
            "last_seen": "2026-07-20T12:00:00+00:00",
        },
    ]
    assert "credentials" not in payload


def test_device_screen_shows_numbered_hwid_list_and_stays_inside_panel():
    from hydra.ui.tui import PANEL_W, visible_width

    user = _user(
        **{
            "b" * 64: {
                "first_seen": "2026-07-01T10:00:00+00:00",
                "last_seen": "2026-07-20T12:00:00+00:00",
                "source": "x-hwid",
                "user_agent": "Happ/2.1 (Android 14; SM-G998B)",
                "device_os": "Android",
                "ver_os": "14",
                "device_model": "Galaxy S21 Ultra Long Edition",
                "address": "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            },
        },
    )
    lines = users_devices.device_lines(AppState(users=[user]), user)
    text = "\n".join(lines)

    assert "1 / 2" in text
    assert "bbbbbbbbbbbb" in text
    assert "Galaxy S21 Ultra" in text
    assert "X-HWID" in text
    assert "Подключены сейчас" not in text
    for line in lines:
        assert visible_width(line) <= PANEL_W - 4, line


def test_device_screen_changes_limit_and_removes_single_device():
    dev_id = "b" * 64
    user = _user(
        **{
            dev_id: {
                "first_seen": "2026-07-01T10:00:00+00:00",
                "last_seen": "2026-07-20T12:00:00+00:00",
                "source": "x-hwid",
                "device_model": "iPhone 15",
            },
        },
    )
    state = AppState(users=[user])
    app = MagicMock()
    app.admin.load_state.return_value = state

    with patch.object(users_devices, "prompt", side_effect=["3", "", "1", ""]), \
         patch.object(users_devices, "confirm", return_value=True), \
         patch.object(users_devices, "success"), \
         patch.object(users_devices, "clear"), \
         patch.object(users_devices, "panel"), \
         patch.object(users_devices, "menu", side_effect=["1", "2", "0"]):
        users_devices.open_menu(state, user, app)

    app.set_user_device_limit.assert_called_once_with(
        state,
        "alice@example.com",
        3,
        reset=False,
    )
    app.remove_user_device.assert_called_once_with(
        state,
        "alice@example.com",
        dev_id,
    )
    assert user.device_limit == 3
    assert dev_id not in user.devices


def test_device_screen_rejects_a_nonsense_limit():
    user = _user()
    state = AppState(users=[user])
    app = MagicMock()
    app.admin.load_state.return_value = state

    with patch.object(users_devices, "prompt", return_value="-1"), \
         patch.object(users_devices, "error") as report, \
         patch.object(users_devices, "clear"), \
         patch.object(users_devices, "panel"), \
         patch.object(users_devices, "menu", side_effect=["1", "0"]):
        users_devices.open_menu(state, user, app)

    app.set_user_device_limit.assert_not_called()
    report.assert_called_once()


def test_monitoring_summary_counts_hwid_bindings_and_limit_saturation():
    user = _user(
        limit=2,
        **{
            "a" * 64: {"source": "x-hwid", "device_model": "iPhone"},
            "b" * 64: {"source": "x-hydra-hwid", "device_model": "MacBook"},
        },
    )
    bob = User(
        "bob@example.com",
        "uuid-b",
        device_limit=0,
        devices={"old": {"source": NETWORK_SOURCE}},
    )
    state = AppState(users=[user, bob])

    summary = monitoring_devices.summarize(state)

    assert summary.bound_devices == 2
    assert summary.users_with_devices == 1
    assert summary.limited_users == 1
    assert summary.at_limit_users == 1
    assert "у лимита" in summary.headline


def test_monitoring_summary_is_quiet_when_nobody_is_bound():
    summary = monitoring_devices.summarize(AppState(users=[User("alice", "u1", device_limit=0)]))

    assert summary.bound_devices == 0
    assert "привязок пока нет" in summary.headline


def test_subscription_registration_stores_the_full_record():
    from hydra.core.state import save_state

    state = AppState()
    state.users = [User("alice@example.com", "token", device_limit=1)]
    save_state(state)

    fingerprint = subscription_fingerprint(
        {
            "X-Hydra-HWID": "phone-1",
            "User-Agent": "hydra-client/2",
            "X-Device-OS": "Android",
        },
        "198.51.100.7",
        {},
    )
    _state_after, user, status = register_subscription_device(
        "token",
        fingerprint,
    )

    assert status == "allowed"
    record = user.devices[fingerprint.device_id]
    assert record["source"] == "x-hydra-hwid"
    assert record["user_agent"] == "hydra-client/2"
    assert record["device_os"] == "Android"
    assert record["address"] == "198.51.100.7"
    assert record["first_seen"] == record["last_seen"]


def test_loopback_address_is_explained_not_shown_as_the_device():
    user = _user(
        **{
            "d" * 64: {
                "first_seen": "2026-07-01T10:00:00+00:00",
                "last_seen": "2026-07-20T12:00:00+00:00",
                "source": "x-hwid",
                "user_agent": "Happ/2.0",
                "address": "127.0.0.1",
            },
        },
    )

    text = "\n".join(users_devices.device_lines(AppState(users=[user]), user))

    assert "адрес скрыт мультиплексором" in text
    assert "127.0.0.1" not in text


def test_subscription_handler_recovers_the_peer_behind_the_multiplexer():
    import socket
    import struct

    from hydra.services.subscriptions.proxy_protocol import (
        SIGNATURE,
        read_source_address,
    )

    payload = (
        socket.inet_aton("198.51.100.7")
        + socket.inet_aton("10.0.0.1")
        + struct.pack("!HH", 54321, 443)
    )
    header = SIGNATURE + bytes([0x21, 0x11]) + struct.pack("!H", len(payload))
    listener, client = socket.socketpair()
    try:
        client.sendall(header + payload + b"GET / HTTP/1.1\r\n\r\n")
        assert read_source_address(listener) == ("198.51.100.7", 54321)
        assert listener.recv(16).startswith(b"GET / HTTP/1.1")
    finally:
        listener.close()
        client.close()


def test_a_direct_request_is_left_alone():
    import socket

    from hydra.services.subscriptions.proxy_protocol import read_source_address

    listener, client = socket.socketpair()
    try:
        client.sendall(b"GET /sub/token HTTP/1.1\r\n\r\n")
        assert read_source_address(listener) is None
        assert listener.recv(5) == b"GET /"
    finally:
        listener.close()
        client.close()
