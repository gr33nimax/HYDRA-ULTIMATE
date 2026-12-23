from io import BytesIO

from hydra.core.state import AppState, User, load_state, save_state
from hydra.services.subscriptions.devices import (
    NETWORK_SOURCE,
    register_subscription_device,
    subscription_device_id,
    subscription_fingerprint,
)
from hydra.services.subscriptions.server import SubscriptionHandler


def test_device_identifier_prefers_hwid_and_never_contains_raw_value():
    fingerprint = subscription_device_id(
        {"X-HWID": "phone-serial-123", "User-Agent": "Karing"},
        "203.0.113.10",
        {},
    )
    assert len(fingerprint) == 64
    assert "phone-serial-123" not in fingerprint


def test_fingerprint_is_case_insensitive_and_extracts_os_and_model():
    fp = subscription_fingerprint(
        {
            "x-hwid": "Happ-Device-999",
            "x-device-os": "iOS",
            "x-ver-os": "18.3",
            "x-device-model": "iPhone 15 Pro",
            "user-agent": "Happ/2.1.0",
        },
        "198.51.100.2",
        {},
    )
    assert fp.reported_hwid is True
    assert fp.source == "x-hwid"
    assert fp.device_os == "iOS"
    assert fp.ver_os == "18.3"
    assert fp.device_model == "iPhone 15 Pro"
    assert fp.user_agent == "Happ/2.1.0"


def test_subscription_device_limit_is_atomic_and_allows_known_device():
    state = AppState(users=[
        User(email="alice", uuid="token", device_limit=1),
    ])
    save_state(state)

    _, user, status = register_subscription_device("token", "device-a")
    assert status == "allowed"
    assert user is not None
    assert list(user.devices) == ["device-a"]

    _, _, status = register_subscription_device("token", "device-b")
    assert status == "limit"
    assert list(load_state().users[0].devices) == ["device-a"]

    _, _, status = register_subscription_device("token", "device-a")
    assert status == "allowed"


def test_missing_hwid_with_limit_requires_hwid_and_unlimited_ignores_non_hwid():
    save_state(AppState(users=[
        User(email="limited", uuid="tok-lim", device_limit=2),
        User(email="open", uuid="tok-open", device_limit=0),
    ]))

    fp_no_hwid = subscription_fingerprint({"User-Agent": "Mozilla/5.0"}, "198.51.100.5", {})
    assert fp_no_hwid.reported_hwid is False
    assert fp_no_hwid.device_id == ""

    _, _, status_lim = register_subscription_device("tok-lim", fp_no_hwid)
    assert status_lim == "hwid_required"
    assert load_state().users[0].devices == {}

    _, _, status_open = register_subscription_device("tok-open", fp_no_hwid)
    assert status_open == "allowed"
    assert load_state().users[1].devices == {}


def test_blocked_user_cannot_consume_device_slots_and_legacy_records_are_purged():
    save_state(AppState(users=[
        User(email="blocked", uuid="tok-blk", device_limit=1, blocked=True),
        User(
            email="legacy",
            uuid="tok-leg",
            device_limit=1,
            devices={"old-ua": {"source": NETWORK_SOURCE, "user_agent": "Throne"}},
        ),
    ]))

    fp_blk = subscription_fingerprint({"X-HWID": "abc-12345"}, "198.51.100.1", {})
    _, _, status_blk = register_subscription_device("tok-blk", fp_blk)
    assert status_blk == "invalid"
    assert load_state().users[0].devices == {}

    fp_leg = subscription_fingerprint({"X-HWID": "real-phone-1"}, "198.51.100.1", {})
    _, user_leg, status_leg = register_subscription_device("tok-leg", fp_leg)
    assert status_leg == "allowed"
    assert user_leg is not None
    assert "old-ua" not in user_leg.devices
    assert list(user_leg.devices) == [fp_leg.device_id]


def test_zero_device_limit_accepts_multiple_hwid_devices():
    save_state(AppState(users=[User(email="default", uuid="token")]))
    for device in ("a", "b", "c"):
        _, _, status = register_subscription_device("token", device)
        assert status == "allowed"


def test_device_updates_merge_into_stale_settings_without_revision_conflict():
    save_state(AppState(users=[
        User(email="alice", uuid="token", device_limit=2),
    ]))
    stale = load_state()
    initial_revision = stale.revision

    registered, _, status = register_subscription_device("token", "device-a")
    assert status == "allowed"
    assert registered.revision == initial_revision

    stale.network.domain = "settings.example"
    save_state(stale)
    persisted = load_state()

    assert persisted.network.domain == "settings.example"
    assert list(persisted.users[0].devices) == ["device-a"]
    assert persisted.revision == initial_revision + 1


def _request_handler(
    *,
    hwid: str | None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[SubscriptionHandler, list[int], dict[str, str], list[tuple[int, str, dict[str, str]]]]:
    handler = object.__new__(SubscriptionHandler)
    handler.plugins = object()
    handler.path = "/sub/token"
    hdrs = {"User-Agent": "Happ/2.0"}
    if hwid is not None:
        hdrs["x-hwid"] = hwid
    if extra_headers:
        hdrs.update(extra_headers)
    handler.headers = hdrs
    handler.client_address = ("203.0.113.10", 12345)
    handler.wfile = BytesIO()
    responses: list[int] = []
    sent_headers: dict[str, str] = {}
    errors: list[tuple[int, str, dict[str, str]]] = []
    handler.send_response = responses.append
    handler.send_header = lambda k, v: sent_headers.update({k: v})
    handler.end_headers = lambda: None

    def capture_error(code: int, message: str) -> None:
        extra = dict(getattr(handler, "_pending_error_headers", None) or {})
        handler._pending_error_headers = None
        errors.append((code, message, extra))

    handler._send_error = capture_error
    handler._subscription = lambda *_args: (
        "subscription",
        "text/plain; charset=utf-8",
        "sub.txt",
    )
    return handler, responses, sent_headers, errors


def test_subscription_handler_emits_remnawave_and_3xui_hwid_headers():
    save_state(AppState(users=[
        User(email="alice", uuid="token", device_limit=1),
    ]))

    missing, responses, _, errors = _request_handler(hwid=None)
    missing.do_GET()
    assert responses == []
    assert errors == [(
        403,
        "HWID header is required",
        {"X-Hwid-Active": "true", "X-Hwid-Not-Supported": "true"},
    )]

    first, responses, sent_headers, errors = _request_handler(
        hwid="phone-hwid-1",
        extra_headers={"X-Device-OS": "iOS", "X-Ver-OS": "18.3", "X-Device-Model": "iPhone 15"},
    )
    first.do_GET()
    expected = subscription_device_id(first.headers, "203.0.113.10", {})
    assert responses == [200]
    assert errors == []
    assert sent_headers.get("X-Hwid-Active") == "true"
    saved_record = load_state().users[0].devices[expected]
    assert saved_record["device_os"] == "iOS"
    assert saved_record["device_model"] == "iPhone 15"

    second, responses, _, errors = _request_handler(hwid="tablet-hwid-2")
    second.do_GET()
    assert responses == []
    assert errors == [(
        403,
        "Device limit reached",
        {
            "X-Hwid-Active": "true",
            "X-Hwid-Max-Devices-Reached": "true",
            "X-Hwid-Limit": "true",
        },
    )]


def test_admin_can_remove_single_device_and_reset_without_stale_restore():
    from hydra.plugins.invoker import PluginInvoker
    from hydra.services.user_lifecycle import UserLifecycleOperations

    state = AppState(users=[
        User(
            email="alice",
            uuid="token",
            device_limit=2,
            devices={
                "dev-one-123456": {
                    "first_seen": "2026-07-24T00:00:00+00:00",
                    "last_seen": "2026-07-24T00:00:00+00:00",
                    "source": "x-hwid",
                },
                "dev-two-654321": {
                    "first_seen": "2026-07-25T00:00:00+00:00",
                    "last_seen": "2026-07-25T00:00:00+00:00",
                    "source": "x-hwid",
                },
            },
        ),
    ])
    save_state(state)
    ops = UserLifecycleOperations(
        transports=lambda: [],
        apply_config=lambda _state: True,
        save_state=save_state,
        last_apply_error=lambda: "",
        log_rollback_error=lambda _msg: None,
        invoker=PluginInvoker(),
    )
    stale = load_state()
    ops.remove_device(stale, "alice", "dev-one")

    loaded = load_state()
    assert list(loaded.users[0].devices) == ["dev-two-654321"]
    assert "_device_binding_removals" not in loaded.install

    ops.set_device_limit(loaded, "alice", 1, reset=True)
    reloaded = load_state()
    assert reloaded.users[0].device_limit == 1
    assert reloaded.users[0].devices == {}
    assert "_device_binding_resets" not in reloaded.install
