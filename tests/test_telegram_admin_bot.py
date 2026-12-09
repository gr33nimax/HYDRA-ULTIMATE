"""Tests for the Telegram Admin Bot and notification integration.

Handlers are exercised against duck-typed stand-ins for ``telegram.Update``
built from ``SimpleNamespace``.  Those doubles are annotated ``Any`` at their
definition so a reader sees the intent once, instead of a suppression at every
call site: the point is that the handler only touches the fields it is given.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, call, patch

import pytest

from hydra.core.state import AppState, TelegramConfig, load_state, save_state
from hydra.plugins.base import PluginStatus
from hydra.services.admin import SystemOverview
from hydra.services.security_notifications import (
    notification_allowed,
    send_admin_notification,
)
from hydra.services.telegram import security as security_actions
from hydra.services.telegram.controller import (
    AdminBot,
    run_admin_bot,
)
from hydra.services.telegram.dashboards import (
    _parse_fail2ban_ban_lines,
    _parse_fail2ban_jail,
    fail2ban_bans_view,
    get_antidpi_status_text,
    get_fail2ban_dashboard_text,
    get_home_summary_text,
    get_honeypot_status_text,
    get_system_info_text,
    user_card_text,
    user_links_text,
    users_view,
)
from hydra.services.telegram.security import (
    _main_keyboard,
    _notification_keyboard,
    _notification_settings_text,
    _process_fail2ban_log_line,
    _process_honeypot_log_line,
    _toggle_notification,
    quiet_hours_keyboard,
    unban_ip_everywhere,
)
from hydra.plugins.antidpi.plugin import AntiDPIPlugin


@pytest.fixture
def application():
    state = AppState()
    statuses = {
        name: PluginStatus(
            installed=False,
            enabled=False,
            running=False,
        )
        for name in ("antidpi", "honeypot", "fail2ban")
    }
    protocols = SimpleNamespace(
        status=MagicMock(side_effect=lambda name: statuses[name]),
        statuses=MagicMock(return_value={}),
        enable=MagicMock(return_value=True),
        disable=MagicMock(return_value=True),
    )
    admin = SimpleNamespace(
        load_state=MagicMock(return_value=state),
        system_overview=MagicMock(
            return_value=SystemOverview(hostname="hydra-test"),
        ),
        run_command=MagicMock(
            return_value=subprocess.CompletedProcess([], 1, "", ""),
        ),
    )
    snapshots = {
        ("antidpi", "management_snapshot"): {
            "banned": {},
            "events": 0,
        },
        ("honeypot", "management_snapshot"): {
            "port": 9999,
            "banned": {},
            "whitelist": [],
        },
        ("fail2ban", "jail_options"): {},
        ("fail2ban", "recent_logs"): [],
    }
    plugin_query = MagicMock(
        side_effect=lambda plugin, query, **_parameters: snapshots[(plugin, query)],
    )
    return SimpleNamespace(
        protocols=protocols,
        admin=admin,
        plugin_query=plugin_query,
        plugin_action=MagicMock(return_value=False),
    )


def test_send_admin_notification_without_token():
    state = AppState(telegram=TelegramConfig(admin_token="", admin_chat_id=""))
    assert send_admin_notification("test", state=state) is False


def test_send_admin_notification_success():
    state = AppState(telegram=TelegramConfig(admin_token="123:TOKEN", admin_chat_id="999888"))

    with patch("urllib.request.urlopen") as mock_urlopen:
        mock_response = MagicMock()
        mock_response.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_response

        result = send_admin_notification("Hello Admin", state=state)
        assert result is True

        mock_urlopen.assert_called_once()
        req = mock_urlopen.call_args[0][0]
        assert "123:TOKEN" in req.full_url
        data = json.loads(req.data.decode("utf-8"))
        assert data["chat_id"] == "999888"
        assert data["text"] == "Hello Admin"


def test_send_admin_notification_includes_inline_keyboard():
    state = AppState(telegram=TelegramConfig(admin_token="123:TOKEN", admin_chat_id="999888"))
    keyboard = {
        "inline_keyboard": [
            [
                {
                    "text": "🚫 Заблокировать",
                    "callback_data": "antidpi-ban:198.51.100.22",
                }
            ]
        ],
    }
    with patch("urllib.request.urlopen") as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value.status = 200
        assert send_admin_notification("Alert", state=state, reply_markup=keyboard) is True
    request = mock_urlopen.call_args.args[0]
    assert json.loads(request.data.decode("utf-8"))["reply_markup"] == keyboard


def test_notification_categories_can_be_disabled():
    state = AppState(
        telegram=TelegramConfig(
            admin_token="123:TOKEN",
            admin_chat_id="999888",
            notify_antidpi=False,
        )
    )
    assert notification_allowed(state, "antidpi") is False
    with patch("urllib.request.urlopen") as mock_urlopen:
        assert send_admin_notification("probe", state=state, category="antidpi") is False
    mock_urlopen.assert_not_called()


def test_master_notification_switch_can_be_forced():
    state = AppState(
        telegram=TelegramConfig(
            admin_token="123:TOKEN",
            admin_chat_id="999888",
            notifications_enabled=False,
        )
    )
    with patch("urllib.request.urlopen") as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value.status = 200
        assert send_admin_notification("test", state=state) is False
        assert send_admin_notification("test", state=state, force=True) is True
    assert mock_urlopen.call_count == 1


def test_send_admin_notification_does_not_log_token(capsys):
    state = AppState(telegram=TelegramConfig(admin_token="123:SECRET", admin_chat_id="999888"))
    error = RuntimeError("https://api.telegram.org/bot123:SECRET/sendMessage")
    with patch("urllib.request.urlopen", side_effect=error):
        assert send_admin_notification("test", state=state) is False
    assert "123:SECRET" not in capsys.readouterr().err


def test_get_system_info_text(application):
    info = get_system_info_text(application)
    assert "Сервер" in info
    assert "hydra-test" in info
    assert "Load" in info
    assert "RAM" in info
    assert "Диск" in info
    assert "Сервисы" in info
    application.admin.system_overview.assert_called_once_with(
        application.admin.load_state.return_value,
    )


def test_get_antidpi_status_text(application):
    text = get_antidpi_status_text(application)
    assert "AntiDPI › Статистика" in text
    assert "Баны: <b>0</b>" in text


def test_get_home_summary_and_fail2ban_bans_views(application):
    summary = get_home_summary_text(application)
    assert "HYDRA" in summary
    assert "hydra-test" in summary
    assert "Пользователи" in summary

    application.protocols.status.side_effect = None
    application.protocols.status.return_value = PluginStatus(
        installed=True,
        enabled=True,
        running=True,
    )
    overall = MagicMock(returncode=0, stdout="Jail list: hydra-sshd")
    detail = MagicMock(
        returncode=0,
        stdout="Banned IP list: 198.51.100.9 203.0.113.10\n",
    )
    application.admin.run_command.side_effect = [overall, detail]
    view = fail2ban_bans_view(application)
    assert view.addresses == ("198.51.100.9", "203.0.113.10")
    assert "hydra-sshd" in view.text


def test_run_admin_bot_uses_an_injected_application(application):
    with patch("hydra.services.telegram.controller.AdminBot") as bot_type:
        run_admin_bot(
            "123:TOKEN",
            "999888",
            application=application,
        )

    bot_type.assert_called_once_with("123:TOKEN", "999888", application)
    bot_type.return_value.run.assert_called_once_with()


def test_admin_bot_entrypoint_composes_the_application(application):
    from hydra.services.telegram import admin_bot_entrypoint

    state = SimpleNamespace(
        telegram=SimpleNamespace(
            admin_token="123:TOKEN",
            admin_chat_id="999888",
        ),
    )
    with (
        patch.object(admin_bot_entrypoint, "load_state", return_value=state),
        patch.object(
            admin_bot_entrypoint,
            "production_application",
            return_value=application,
        ) as compose,
        patch.object(admin_bot_entrypoint, "run_admin_bot") as run,
    ):
        admin_bot_entrypoint.main()

    compose.assert_called_once_with()
    run.assert_called_once_with(
        "123:TOKEN",
        "999888",
        application=application,
    )


def test_fail2ban_log_processor():
    with patch("hydra.services.telegram.security.send_admin_notification") as mock_notify:
        _process_fail2ban_log_line("2026-07-20 12:00:00 fail2ban.actions [1234]: NOTICE [hydra-sshd] Ban 192.168.1.50")
        mock_notify.assert_called_once()
        msg = mock_notify.call_args[0][0]
        assert mock_notify.call_args.kwargs["category"] == "fail2ban"
        assert "Fail2ban · BAN" in msg
        assert "hydra-sshd" in msg
        assert "192.168.1.50" in msg


def test_security_event_formatter_escapes_all_dynamic_fields():
    from hydra.services.security_notifications import format_security_event

    message = format_security_event("Anti<DPI", "alert", [("Source", "a&b")])
    assert message == "<b>Anti&lt;DPI · ALERT</b>\n<b>Source:</b> <code>a&amp;b</code>"


def test_antidpi_proven_reject_sends_one_ban_notification(tmp_path):
    """A ban notification is still emitted for evidence that remains provable.

    The decoy scanner path is the surviving automatic input; the Snell record is
    deliberately no longer one (see the Snell amendment in the AntiScan spec).
    """
    mock_notify = MagicMock(return_value=True)
    plugin = AntiDPIPlugin(notifier=mock_notify)
    evidence = {
        "kind": "decoy_scan",
        "protocol": "https",
        "reason": "scanner_path",
        "source": "caddy-decoy",
        "attribution": "direct",
    }
    state_file = tmp_path / "antidpi.json"
    accepted = MagicMock(returncode=0, stdout="", stderr="")

    with (
        patch("hydra.plugins.antidpi.plugin.STATE_FILE", state_file),
        patch("hydra.plugins.antidpi.plugin._run", return_value=accepted),
    ):
        assert plugin.observe_event("198.51.100.22", evidence, now=1000) is True
        plugin._drain_notifications()

    mock_notify.assert_called_once()
    component, action, fields = mock_notify.call_args.args[:3]
    assert mock_notify.call_args.kwargs["category"] == "antidpi"
    assert (component, action) == ("AntiDPI", "BAN")
    assert ("IP", "198.51.100.22") in fields
    assert ("Protocol", "https") in fields
    assert ("Reason", "scanner_path") in fields
    # A ban is an action, not an offer, so it carries no block button.
    assert "reply_markup" not in mock_notify.call_args.kwargs


def test_antidpi_alert_ban_callback_updates_original_message(application):
    bot = AdminBot.__new__(AdminBot)
    bot.admin_chat_id = "999888"
    bot.application = application
    query = SimpleNamespace(
        data="antidpi-ban:198.51.100.22",
        message=SimpleNamespace(text_html="<b>AntiDPI · ALERT</b>", text="AntiDPI · ALERT"),
        answer=AsyncMock(),
        edit_message_text=AsyncMock(),
    )
    update: Any = SimpleNamespace(
        effective_user=SimpleNamespace(id="999888"),
        effective_message=query.message,
        callback_query=query,
    )
    result = {
        "ok": True,
        "already_active": False,
        "duration": 0,
        "permanent": True,
        "offense_count": 1,
    }
    with patch(
        "hydra.services.telegram.security.ban_ip_antidpi",
        return_value=result,
    ):
        asyncio.run(bot.handle_callback(update, MagicMock()))

    edited = query.edit_message_text.call_args.args[0]
    assert "AntiDPI · ALERT" in edited
    assert "manual_ban" in edited
    assert "бессрочно" in edited
    assert query.edit_message_text.call_args.kwargs["reply_markup"] is None
    query.answer.assert_awaited_once_with("IP заблокирован")


def test_configured_group_admin_can_use_antidpi_ban_callback(application):
    bot = AdminBot.__new__(AdminBot)
    bot.admin_chat_id = "-1001234567890"
    bot.application = application
    telegram_bot = SimpleNamespace(
        get_chat_member=AsyncMock(
            return_value=SimpleNamespace(status="administrator"),
        )
    )
    query = SimpleNamespace(
        data="antidpi-ban:198.51.100.23",
        message=SimpleNamespace(text_html="<b>AntiDPI · ALERT</b>", text="AntiDPI · ALERT"),
        answer=AsyncMock(),
        edit_message_text=AsyncMock(),
    )
    update: Any = SimpleNamespace(
        effective_user=SimpleNamespace(id=777),
        effective_chat=SimpleNamespace(id=-1001234567890),
        effective_message=query.message,
        callback_query=query,
        get_bot=MagicMock(return_value=telegram_bot),
    )
    result = {
        "ok": True,
        "already_active": False,
        "duration": 600,
        "offense_count": 1,
    }
    with patch(
        "hydra.services.telegram.security.ban_ip_antidpi",
        return_value=result,
    ):
        asyncio.run(bot.handle_callback(update, MagicMock()))

    telegram_bot.get_chat_member.assert_awaited_once_with(
        chat_id=-1001234567890,
        user_id=777,
    )
    assert "manual_ban" in query.edit_message_text.call_args.args[0]
    query.answer.assert_awaited_once_with("IP заблокирован")


def test_configured_group_regular_member_is_denied_admin_actions():
    bot = AdminBot.__new__(AdminBot)
    bot.admin_chat_id = "-1001234567890"
    telegram_bot = SimpleNamespace(
        get_chat_member=AsyncMock(
            return_value=SimpleNamespace(status="member"),
        )
    )
    query = SimpleNamespace(answer=AsyncMock())
    update: Any = SimpleNamespace(
        effective_user=SimpleNamespace(id=778),
        effective_chat=SimpleNamespace(id=-1001234567890),
        callback_query=query,
        effective_message=None,
        get_bot=MagicMock(return_value=telegram_bot),
    )

    assert asyncio.run(bot._check_admin(update)) is False
    query.answer.assert_awaited_once_with("Доступ запрещён", show_alert=True)


def test_discarded_input_neither_bans_nor_notifies(tmp_path):
    """The removed ALERT contract: unproven input must be completely silent."""
    notify = MagicMock(return_value=True)
    plugin = AntiDPIPlugin(notifier=notify)
    state_file = tmp_path / "antidpi-auth.json"
    result = MagicMock(returncode=0, stdout="", stderr="")
    with (
        patch("hydra.plugins.antidpi.plugin.STATE_FILE", state_file),
        patch("hydra.plugins.antidpi.plugin._run", return_value=result) as runner,
    ):
        banned = plugin.observe_event(
            "198.51.100.44",
            {"kind": "auth_failure", "protocol": "naive", "source": "caddy-naive"},
            now=1000,
        )
        plugin._drain_notifications()

    assert banned is False
    notify.assert_not_called()
    assert runner.call_count == 0
    assert plugin._load_state().get("banned", {}) == {}


def test_unban_ip_everywhere(application):
    application.plugin_action.side_effect = [True, True]
    application.admin.run_command.return_value = subprocess.CompletedProcess(
        [],
        0,
        "1.1.1.1 unbanned",
        "",
    )

    res = unban_ip_everywhere("1.1.1.1", application)

    assert "Разблокировка <code>1.1.1.1</code>" in res
    assert "AntiDPI: ✅ Разблокирован" in res
    assert "Honeypot: ✅ Разблокирован" in res
    assert "Fail2ban: ✅ Разблокирован" in res
    assert application.plugin_action.call_args_list == [
        call("antidpi", "unban", raw="1.1.1.1"),
        call("honeypot", "unban", raw="1.1.1.1"),
    ]
    application.admin.run_command.assert_called_once_with(
        ["fail2ban-client", "unban", "1.1.1.1"],
        timeout=10,
        text=True,
    )


def test_unban_rejects_invalid_input_before_host_command(application):
    res = unban_ip_everywhere("--help", application)

    assert "Некорректный IP" in res
    application.plugin_action.assert_not_called()
    application.admin.run_command.assert_not_called()


def test_manual_antidpi_ban_uses_action_boundary(application):
    expected = {
        "ok": True,
        "already_active": False,
        "permanent": True,
    }
    application.plugin_action.return_value = expected

    assert security_actions.ban_ip_antidpi("198.51.100.9", application) == expected
    application.plugin_action.assert_called_once_with(
        "antidpi",
        "manual_ban",
        raw="198.51.100.9",
        source="telegram-admin",
    )


def test_controller_unban_everywhere_and_singbox_restart(application):
    application.plugin_action.return_value = True
    application.admin.restart_unit = MagicMock(return_value=True)
    bot = AdminBot.__new__(AdminBot)
    bot.application = application
    bot._show = AsyncMock()
    update: Any = SimpleNamespace()

    asyncio.run(bot._unban_everywhere(update, "unban:198.51.100.10"))

    assert (call("antidpi", "unban", raw="198.51.100.10")) in application.plugin_action.call_args_list
    assert (call("honeypot", "unban", raw="198.51.100.10")) in application.plugin_action.call_args_list
    show_call = bot._show.await_args
    assert show_call is not None
    assert "Разблокирован" in show_call.args[1]

    bot._show.reset_mock()
    asyncio.run(bot._restart_singbox(update))
    application.admin.restart_unit.assert_called_once_with("sing-box")
    assert "перезапущен" in bot._show.await_args.args[1]


def test_projected_log_follower_processes_only_new_lines():
    class StopAfterTwoPolls:
        def __init__(self):
            self.polls = 0

        def is_set(self):
            return self.polls >= 2

        def wait(self, _timeout):
            self.polls += 1
            return self.is_set()

    fetch = MagicMock(
        side_effect=[
            ["old record"],
            ["old record", "new record"],
        ],
    )
    process = MagicMock()

    # The follower only needs the Event surface, not a real Event.
    stop_event: Any = StopAfterTwoPolls()
    security_actions._follow_plugin_log(
        stop_event,
        fetch,
        process,
    )

    process.assert_called_once_with("new record")


def test_notification_toggle_persists_in_state():
    state = AppState()
    save_state(state)
    assert _toggle_notification("notify_antidpi") is False
    updated = load_state().telegram
    assert updated.notify_antidpi is False
    labels = [btn.text for row in _notification_keyboard(updated).inline_keyboard for btn in row]
    assert "❌ AntiDPI" in labels
    assert "AntiDPI" not in _notification_settings_text()


def test_main_keyboard_callback_payloads_fit_telegram_limit():
    keyboard = _main_keyboard()
    callbacks: list[Any] = [
        button.callback_data for row in keyboard.inline_keyboard for button in row if button.callback_data
    ]
    urls = [getattr(button, "url", None) for row in keyboard.inline_keyboard for button in row if getattr(button, "url", None)]
    assert {
        "view:system",
        "view:users",
        "view:security",
        "view:notifications",
        "view:home",
    } <= set(callbacks)
    assert all(len(value.encode("utf-8")) <= 64 for value in callbacks)
    assert urls == []


def test_honeypot_notification_is_separate_category(application):
    with patch("hydra.services.telegram.security.send_admin_notification") as notify:
        _process_honeypot_log_line(
            "[2026-07-21T10:00:00] CONNECT 198.51.100.55:45678",
            application,
        )
        _process_honeypot_log_line(
            "[2026-07-21T10:00:00] BAN 198.51.100.55 backend=iptables result=FAIL",
            application,
        )
        _process_honeypot_log_line(
            "[2026-07-21T10:00:00] BAN 198.51.100.55 backend=iptables result=OK",
            application,
        )
    notify.assert_called_once()
    assert notify.call_args.kwargs["category"] == "honeypot"
    message = notify.call_args.args[0]
    assert "Honeypot · BAN" in message
    assert "198.51.100.55" in message
    assert "поймал подключение" not in message
    application.plugin_query.assert_called_with(
        "honeypot",
        "management_snapshot",
    )


def test_fail2ban_jail_parser_extracts_full_status():
    parsed = _parse_fail2ban_jail(
        "Currently failed: 2\nTotal failed: 14\nCurrently banned: 1\nTotal banned: 5\nBanned IP list: 198.51.100.9\n"
    )
    assert parsed == {
        "currently_failed": 2,
        "total_failed": 14,
        "currently_banned": 1,
        "total_banned": 5,
        "ips": ["198.51.100.9"],
    }


def test_compact_fail2ban_dashboard_includes_policy_and_latest_ban(
    application,
):
    overall = MagicMock(returncode=0, stdout="Jail list: hydra-sshd")
    detail = MagicMock(
        returncode=0,
        stdout=(
            "Currently failed: 2\nTotal failed: 14\nCurrently banned: 1\n"
            "Total banned: 5\nBanned IP list: 198.51.100.9\n"
        ),
    )
    application.protocols.status.side_effect = None
    application.protocols.status.return_value = PluginStatus(
        installed=True,
        enabled=True,
        running=True,
    )
    application.admin.run_command.side_effect = [overall, detail]
    application.plugin_query.side_effect = None
    application.plugin_query.return_value = {
        "hydra-sshd": {
            "maxretry": "5",
            "findtime": "600",
            "bantime": "3600",
        },
    }
    with (
        patch(
            "hydra.services.telegram.dashboards._recent_fail2ban_bans",
            return_value=[
                {
                    "ip": "198.51.100.9",
                    "jail": "hydra-sshd",
                    "when": "2026-07-21 11:42:03",
                }
            ],
        ),
        patch(
            "hydra.services.telegram.dashboards._lookup_security_intel",
            return_value={
                "198.51.100.9": {
                    "flag": "🇷🇺",
                    "asn": "AS64500",
                    "owner": "Example Net",
                },
            },
        ),
    ):
        text = get_fail2ban_dashboard_text(application)
    assert "Баны: <b>1</b>" in text
    assert "hydra-sshd</code> — банов 1 · 5/10м → 1ч" in text
    assert "198.51.100.9" in text
    assert "🇷🇺" in text
    assert "21.07.2026 11:42" in text
    assert "AS64500 Example Net" not in text
    assert "Всего ошибок" not in text
    assert "Всего банов" not in text
    application.plugin_query.assert_called_once_with(
        "fail2ban",
        "jail_options",
        state=application.admin.load_state.return_value,
    )


def test_recent_fail2ban_parser_returns_five_unique_latest_bans():
    lines = [
        f"2026-07-21 10:0{index}:00 fail2ban.actions [1]: NOTICE [hydra-sshd] Ban 198.51.100.{index}"
        for index in range(1, 7)
    ]
    lines.append("2026-07-21 10:07:00 fail2ban.actions [1]: NOTICE [hydra-recidive] Ban 198.51.100.6")
    parsed = _parse_fail2ban_ban_lines(lines, 5)
    assert len(parsed) == 5
    assert parsed[0] == {
        "ip": "198.51.100.6",
        "jail": "hydra-recidive",
        "when": "2026-07-21 10:07:00",
    }
    assert parsed[-1]["ip"] == "198.51.100.2"


def test_compact_honeypot_dashboard_keeps_ip_rows_in_the_list(application):
    banned = {
        f"198.51.100.{index}": {
            "banned_at": f"2026-07-21T10:0{index}:00",
            "backend": "iptables",
        }
        for index in range(1, 7)
    }
    intel = {f"198.51.100.{index}": {"flag": "🇩🇪", "asn": "AS64501", "owner": "Test Network"} for index in range(2, 7)}
    application.protocols.status.side_effect = None
    application.protocols.status.return_value = PluginStatus(
        installed=True,
        enabled=True,
        running=True,
        port=9999,
    )
    application.plugin_query.side_effect = None
    application.plugin_query.return_value = {
        "port": 9999,
        "banned": banned,
        "whitelist": [],
    }
    with patch(
        "hydra.services.telegram.dashboards._lookup_security_intel",
        return_value=intel,
    ):
        text = get_honeypot_status_text(application)
    assert "<b>Honeypot</b> · 🟢 работает" in text
    assert "Баны: <b>6</b>" in text
    assert "198.51.100." not in text
    application.plugin_query.assert_called_once_with(
        "honeypot",
        "management_snapshot",
    )


def test_admin_bot_installer_starts_and_verifies_service():
    from hydra.ui._menus import telegram

    state = AppState(
        telegram=TelegramConfig(
            admin_token="123:TOKEN",
            admin_chat_id="999888",
        )
    )
    install = MagicMock(return_value=SimpleNamespace(ok=True, code=""))
    app = SimpleNamespace(admin=SimpleNamespace(install_admin_bot=install))
    with patch.object(telegram, "success") as success_message, patch.object(telegram, "prompt"):
        telegram._install_admin_bot(state, app)

    install.assert_called_once_with(state)
    success_message.assert_called_once_with(
        "Admin-бот запущен (hydra-tg-admin)",
    )


def test_users_views_and_card_actions(application):
    from hydra.core.state_models import NetworkConfig, User

    alice = User(
        email="alice",
        uuid="uuid-alice-1",
        traffic_limit_gb=10,
        traffic_used_bytes=2 * 1024**3,
        expiry_date="2027-01-15",
    )
    state = AppState(
        network=NetworkConfig(sub_domain="sub.example.com"),
        users=[alice],
    )
    application.admin.load_state.return_value = state
    application.users = SimpleNamespace(
        list=lambda st: list(st.users),
        access_status=lambda u: (False, "заблокирован") if u.blocked else (True, "активен"),
    )
    application.user_result = MagicMock(return_value=SimpleNamespace(ok=True))
    application.traffic = SimpleNamespace(reset_user_traffic_state=MagicMock())

    view = users_view(application, page=1)
    assert view.extra["users"] == [("uuid-alice-1", "alice", True)]
    assert "alice" in view.text

    card = user_card_text(application, "uuid-alice-1")
    assert "alice" in card
    assert "15.01.2027" in card
    assert "https://sub.example.com/sub/uuid-alice-1" in card

    links = user_links_text(application, "uuid-alice-1")
    assert "Auto:" in links
    assert "format=happ" in links

    bot = AdminBot.__new__(AdminBot)
    bot.admin_chat_id = "999888"
    bot.application = application
    bot._show = AsyncMock()
    query = SimpleNamespace(
        data="uact:toggle:1:uuid-alice-1",
        answer=AsyncMock(),
        edit_message_text=AsyncMock(),
        message=SimpleNamespace(text="alice", text_html="<b>alice</b>"),
    )
    update: Any = SimpleNamespace(
        effective_user=SimpleNamespace(id="999888"),
        effective_message=query.message,
        callback_query=query,
    )
    asyncio.run(bot.handle_callback(update, MagicMock()))
    application.user_result.assert_called_once_with("block", state, "alice")

    bot._show.reset_mock()
    query.data = "uact:reset:1:uuid-alice-1"
    asyncio.run(bot.handle_callback(update, MagicMock()))
    application.traffic.reset_user_traffic_state.assert_called_once_with("alice")
    assert "Трафик сброшен" in bot._show.await_args.args[1]


def test_notification_keyboards_and_log_alerts_include_state_and_actions(application):
    cfg = TelegramConfig(
        notifications_enabled=True,
        notify_antidpi=False,
        quiet_hours_enabled=True,
        notify_only_blocks=True,
    )
    notify_kb = _notification_keyboard(cfg)
    notify_labels = [btn.text for row in notify_kb.inline_keyboard for btn in row]
    assert "✅ Все" in notify_labels
    assert "❌ AntiDPI" in notify_labels
    assert "🌙 Тихие часы" in notify_labels
    assert "✅ Только баны" in notify_labels

    quiet_kb = quiet_hours_keyboard("quiet", cfg)
    quiet_labels = [btn.text for row in quiet_kb.inline_keyboard for btn in row]
    assert "✅ Тихие часы" in quiet_labels
    assert "✅ Только баны" in quiet_labels

    with patch("hydra.services.telegram.security.send_admin_notification") as notify:
        _process_fail2ban_log_line(
            "2026-07-20 12:00:00 fail2ban.actions [1]: NOTICE [hydra-sshd] Ban 192.0.2.5",
            notify=notify,
        )
        _process_honeypot_log_line(
            "[2026-07-21T10:00:00] BAN 198.51.100.55 backend=iptables result=OK",
            application,
            notify=notify,
        )
    assert notify.call_count == 2
    for call_item in notify.call_args_list:
        markup = call_item.kwargs.get("reply_markup", {})
        buttons = [btn["callback_data"] for row in markup.get("inline_keyboard", []) for btn in row]
        assert any(cb.startswith("ip:") for cb in buttons)
        assert any(cb.startswith("ask-unban:") for cb in buttons)


def test_address_card_ban_preserves_navigation_and_tolerates_errors(application):
    bot = AdminBot.__new__(AdminBot)
    bot.admin_chat_id = "999888"
    bot.application = application
    query = SimpleNamespace(
        data="antidpi-ban:198.51.100.22",
        message=SimpleNamespace(text="198.51.100.22", text_html="<b>198.51.100.22</b>"),
        answer=AsyncMock(),
        edit_message_text=AsyncMock(),
    )
    update: Any = SimpleNamespace(
        effective_user=SimpleNamespace(id="999888"),
        effective_message=query.message,
        callback_query=query,
    )
    with patch(
        "hydra.services.telegram.security.ban_ip_antidpi",
        return_value={"ok": True, "already_active": False, "permanent": True},
    ):
        asyncio.run(bot.handle_callback(update, MagicMock()))
    markup = query.edit_message_text.call_args.kwargs["reply_markup"]
    assert markup is not None
    query.answer.assert_awaited_once_with("IP заблокирован")

    query.edit_message_text.reset_mock()
    query.answer.reset_mock()
    with patch(
        "hydra.services.telegram.security.ban_ip_antidpi",
        side_effect=RuntimeError("boom"),
    ):
        asyncio.run(bot.handle_callback(update, MagicMock()))
    query.answer.assert_awaited_once_with("Не удалось заблокировать IP", show_alert=True)
    query.edit_message_text.assert_not_called()


def test_tui_telegram_validation_runtime_status_and_test_notification():
    from hydra.ui._menus import telegram

    assert telegram._is_valid_bot_token("123456:ABC_xyz") is True
    assert telegram._is_valid_bot_token("bad token") is False
    assert telegram._is_valid_bot_token("abc:xyz") is False
    assert telegram._is_valid_chat_id("999888") is True
    assert telegram._is_valid_chat_id("-100123456") is True
    assert telegram._is_valid_chat_id("admin") is False

    state = AppState(
        telegram=TelegramConfig(
            admin_token="123:TOKEN",
            admin_chat_id="999888",
            admin_enabled=True,
        ),
    )
    app = SimpleNamespace(admin=SimpleNamespace(unit_active=MagicMock(return_value=False)))
    assert telegram._bot_running(state, app) is False

    with (
        patch.object(telegram, "send_admin_notification", return_value=True) as send_mock,
        patch.object(telegram, "info"),
        patch.object(telegram, "success") as success_mock,
        patch.object(telegram, "prompt"),
    ):
        telegram._send_test_notification(state)
    send_mock.assert_called_once()
    success_mock.assert_called_once_with("Тестовое уведомление отправлено")


def _cb_update(data: str, *, message_text: str = "panel") -> Any:
    query = SimpleNamespace(
        data=data,
        answer=AsyncMock(),
        edit_message_text=AsyncMock(),
        message=SimpleNamespace(text=message_text, text_html=message_text),
    )
    return SimpleNamespace(
        effective_user=SimpleNamespace(id="999888"),
        effective_chat=SimpleNamespace(id="999888"),
        effective_message=query.message,
        callback_query=query,
    )


def _msg_update(text: str) -> Any:
    msg = SimpleNamespace(text=text, reply_text=AsyncMock())
    return SimpleNamespace(
        effective_user=SimpleNamespace(id="999888"),
        effective_chat=SimpleNamespace(id="999888"),
        effective_message=msg,
        callback_query=None,
    )


def test_full_user_lifecycle_crud_settings_and_search(application):
    from hydra.core.state_models import NetworkConfig, PluginState, User

    alice = User(email="alice", uuid="uuid-alice-12345678")
    state = AppState(
        network=NetworkConfig(sub_domain="sub.example.com"),
        protocols={"naive": PluginState(enabled=True), "vless_xhttp": PluginState(enabled=True)},
        users=[alice],
    )
    application.admin.load_state.return_value = state
    application.admin.save_state = MagicMock()
    application.apply = MagicMock(return_value=True)
    application.users = SimpleNamespace(
        list=lambda st: list(st.users),
        access_status=lambda u: (False, "заблокирован") if u.blocked else (True, "активен"),
    )
    application.protocols.inventory = MagicMock(
        return_value=[
            {"name": "naive", "display_name": "NaiveProxy", "status": {"enabled": True}},
            {"name": "vless_xhttp", "display_name": "VLESS XHTTP", "status": {"enabled": True}},
        ],
    )
    application.user_result = MagicMock(return_value=SimpleNamespace(ok=True))

    bot = AdminBot.__new__(AdminBot)
    bot.admin_chat_id = "999888"
    bot.application = application
    bot._show = AsyncMock()
    ctx = MagicMock()
    ctx.args = ["alice"]

    # /user <name> direct open
    asyncio.run(bot.cmd_user_lookup(_msg_update("/user alice"), ctx))
    assert "alice" in bot._show.await_args.args[1]

    # Add user flow: duplicate / invalid / valid
    asyncio.run(bot.handle_callback(_cb_update("uact:add:1:_"), ctx))
    asyncio.run(bot.handle_message(_msg_update(""), ctx))
    assert "Имя пустое" in bot._show.await_args.args[1]
    asyncio.run(bot.handle_message(_msg_update("alice"), ctx))
    assert "уже существует" in bot._show.await_args.args[1]
    asyncio.run(bot.handle_message(_msg_update("ivan 100 +30d"), ctx))
    assert application.user_result.call_args.args[:3] == ("add", state, "ivan")
    created_user = application.user_result.call_args.kwargs["user"]
    assert created_user.traffic_limit_gb == 100.0
    assert created_user.expiry_date.endswith("T23:59:59Z")

    # Search flow via pending input
    asyncio.run(bot.handle_callback(_cb_update("uact:find:1:_"), ctx))
    asyncio.run(bot.handle_message(_msg_update("alice"), ctx))
    assert "alice" in bot._show.await_args.args[1]

    # Limit preset & custom text
    asyncio.run(bot.handle_callback(_cb_update("us:l:50:1:uuid-alice-1234"), ctx))
    assert alice.traffic_limit_gb == 50.0
    asyncio.run(bot.handle_callback(_cb_update("uact:limit:1:uuid-alice-1234"), ctx))
    asyncio.run(bot.handle_message(_msg_update("250"), ctx))
    assert alice.traffic_limit_gb == 250.0

    # Expiry preset & date text
    asyncio.run(bot.handle_callback(_cb_update("us:e:30:1:uuid-alice-1234"), ctx))
    assert alice.expiry_date.endswith("T23:59:59Z")
    asyncio.run(bot.handle_callback(_cb_update("uact:expiry:1:uuid-alice-1234"), ctx))
    asyncio.run(bot.handle_message(_msg_update("2028-05-01"), ctx))
    assert alice.expiry_date == "2028-05-01T23:59:59Z"

    # Devices view, pending input, single device deletion, and reset
    alice.devices = {"aabbccddeeff1122": {"source": "x-hwid", "device_model": "iPhone 15"}}
    asyncio.run(bot.handle_callback(_cb_update("uact:devs:1:uuid-alice-1234"), ctx))
    assert "привязано: <b>1</b>" in bot._show.await_args.args[1]
    asyncio.run(bot.handle_message(_msg_update("3"), ctx))
    assert call("set_device_limit", state, "alice", limit=3) in application.user_result.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("us:dr:aabbccddeeff:1:uuid-alice-1234"), ctx))
    assert call("remove_device", state, "alice", device_id="aabbccddeeff") in application.user_result.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("us:dx:all:1:uuid-alice-1234"), ctx))
    assert call("set_device_limit", state, "alice", limit=alice.device_limit, reset=True) in application.user_result.call_args_list

    # Protocol toggle
    asyncio.run(bot.handle_callback(_cb_update("us:p:naive:1:uuid-alice-1234"), ctx))
    assert call("set_protocol_enabled", state, "alice", protocol="naive", enabled=False) in application.user_result.call_args_list

    # Rename & JWE key rotation & Delete confirm + remove
    asyncio.run(bot.handle_callback(_cb_update("uact:rename:1:uuid-alice-1234"), ctx))
    asyncio.run(bot.handle_message(_msg_update("alice2"), ctx))
    assert call("rename", state, "alice", new_email="alice2") in application.user_result.call_args_list

    asyncio.run(bot.handle_callback(_cb_update("uact:rotkey:1:uuid-alice-1234"), ctx))
    assert call("rotate_hydrabox_key", state, "alice") in application.user_result.call_args_list

    asyncio.run(bot.handle_callback(_cb_update("uact:ask_del:1:uuid-alice-1234"), ctx))
    assert "Удалить пользователя" in bot._show.await_args.args[1]
    asyncio.run(bot.handle_callback(_cb_update("uact:del:1:uuid-alice-1234"), ctx))
    assert call("remove", state, "alice") in application.user_result.call_args_list


def test_full_guard_modules_hub_bans_ipban_and_quiet_stay(application):
    from hydra.core.state_models import PluginState
    from hydra.services.telegram import guards, navigation

    state = AppState(
        protocols={
            "fail2ban": PluginState(enabled=True, config={"whitelist": ["10.0.0.0/24"]}),
        },
    )
    application.admin.load_state.return_value = state
    application.protocols.status.side_effect = None
    application.protocols.status.return_value = PluginStatus(installed=True, enabled=True, running=True, port=9999)
    application.protocols.apply_runtime = MagicMock(return_value=True)
    application.protocols.install = MagicMock(return_value=True)
    application.protocols.enable = MagicMock(return_value=True)
    application.protocols.disable = MagicMock(return_value=True)
    application.plugin_command = MagicMock(return_value=True)
    application.plugin_action = MagicMock(return_value=True)

    ad_snap = {
        "now": 1_800_000_000.0,
        "ban_rows": [{"ip": "198.51.100.5", "protocol": "https", "remaining_label": "10м", "reason": "scan"}],
        "whitelist": ["127.0.0.1/32", "192.0.2.0/24"],
        "events": 5,
        "counters": {"signals": [], "sources": []},
    }
    hp_snap = {
        "port": 9999,
        "banned": {"198.51.100.6": {"banned_at": "2026-07-21T10:00:00"}},
        "whitelist": ["127.0.0.0/8", "198.51.100.77"],
    }
    ib_entries = [
        {"display": "198.51.100.7", "kind": "ip", "cidrs": ["198.51.100.7/32"], "comment": "spam"},
        {"display": "10.20.0.0/16", "kind": "cidr", "cidrs": ["10.20.0.0/16"], "comment": ""},
    ]
    f2_options = {"hydra-sshd": {"enabled": "true", "maxretry": "5", "findtime": "600", "bantime": "3600"}}

    def query_router(plugin, query, **_kwargs):
        if plugin == "antidpi" and query == "management_snapshot":
            return ad_snap
        if plugin == "antidpi" and query == "address_details":
            return {"valid": True, "tracked": False}
        if plugin == "honeypot" and query == "management_snapshot":
            return hp_snap
        if plugin == "ipban" and query == "list_banned":
            return ib_entries
        if plugin == "fail2ban" and query == "jail_options":
            return f2_options
        if query == "recent_logs":
            return ["log line 1"]
        return {}

    application.plugin_query.side_effect = query_router
    application.admin.run_command.side_effect = lambda args, **_kw: SimpleNamespace(
        returncode=0,
        stdout="Jail list: hydra-sshd"
        if args == ["fail2ban-client", "status"]
        else ("Banned IP list: 198.51.100.8\n" if args[:2] == ["fail2ban-client", "status"] else "ok"),
    )

    hub = guards.security_hub_text(application)
    assert "AntiDPI" in hub and "Fail2ban" in hub and "Honeypot" in hub and "IPBan" in hub

    with patch("hydra.services.telegram.dashboards._lookup_security_intel", return_value={}):
        all_view = guards.all_bans_view(application)
        card = guards.address_card_text(application, "198.51.100.8")
        card_ib = guards.address_card_text(application, "198.51.100.7")
    assert all_view.addresses == ("198.51.100.5", "198.51.100.8", "198.51.100.6", "198.51.100.7")
    assert "Fail2ban: 🔴 бан" in card
    assert "IPBan: 🔴 бан" in card_ib

    bot = AdminBot.__new__(AdminBot)
    bot.admin_chat_id = "999888"
    bot.application = application
    bot._show = AsyncMock()
    ctx = MagicMock()

    # AntiDPI sync & whitelist add/remove
    asyncio.run(bot.handle_callback(_cb_update("g:ad:sync"), ctx))
    assert call("antidpi", "sync_runtime", state=state) in application.plugin_action.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("g:ad:wa"), ctx))
    asyncio.run(bot.handle_message(_msg_update("203.0.113.0/24"), ctx))
    assert call(state, "antidpi", "add_whitelist", network="203.0.113.0/24") in application.plugin_command.call_args_list
    tok_ad = navigation.item_token("192.0.2.0/24")
    asyncio.run(bot.handle_callback(_cb_update(f"g:ad:wr:{tok_ad}"), ctx))
    assert call(state, "antidpi", "remove_whitelist", network="192.0.2.0/24") in application.plugin_command.call_args_list

    # Fail2ban apply, jail toggle, jail options, reset, manual ban, clear_logs
    asyncio.run(bot.handle_callback(_cb_update("g:f2:app"), ctx))
    application.protocols.apply_runtime.assert_called_once_with(state, "fail2ban")
    asyncio.run(bot.handle_callback(_cb_update("g:f2:jt:hydra-sshd"), ctx))
    assert call(state, "fail2ban", "set_jail_enabled", jail="hydra-sshd", enabled=False) in application.plugin_command.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("g:f2:jo:hydra-sshd"), ctx))
    asyncio.run(bot.handle_message(_msg_update("3 300 1800"), ctx))
    assert call(state, "fail2ban", "set_jail_options", jail="hydra-sshd", maxretry="3", findtime="300", bantime="1800") in application.plugin_command.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("g:f2:rst"), ctx))
    assert call(state, "fail2ban", "reset_jails") in application.plugin_command.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("g:f2:ban"), ctx))
    asyncio.run(bot.handle_message(_msg_update("198.51.100.30 hydra-sshd"), ctx))
    assert call(["fail2ban-client", "set", "hydra-sshd", "banip", "198.51.100.30"], timeout=10, text=True) in application.admin.run_command.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("g:f2:clr"), ctx))
    assert call("fail2ban", "clear_logs") in application.plugin_action.call_args_list

    # Honeypot port change
    asyncio.run(bot.handle_callback(_cb_update("g:hp:port"), ctx))
    asyncio.run(bot.handle_message(_msg_update("2222"), ctx))
    assert call(state, "honeypot", "set_port", port=2222) in application.plugin_command.call_args_list

    # IPBan add, remove, restore, reset
    asyncio.run(bot.handle_callback(_cb_update("g:ib:add"), ctx))
    asyncio.run(bot.handle_message(_msg_update("10.10.0.0/16 scan"), ctx))
    assert call(state, "ipban", "add_ban", raw="10.10.0.0/16", comment="scan") in application.plugin_command.call_args_list
    tok_ib = navigation.item_token("10.20.0.0/16")
    asyncio.run(bot.handle_callback(_cb_update(f"g:ib:rm:{tok_ib}"), ctx))
    assert call(state, "ipban", "remove_ban", display="10.20.0.0/16") in application.plugin_command.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("g:ib:rst"), ctx))
    assert call(state, "ipban", "restore_bans") in application.plugin_command.call_args_list
    asyncio.run(bot.handle_callback(_cb_update("g:ib:clr"), ctx))
    assert call(state, "ipban", "reset_bans") in application.plugin_command.call_args_list

    # Whitelist IP everywhere from card
    asyncio.run(bot.handle_callback(_cb_update("g:sc:wl:198.51.100.5"), ctx))
    assert call(state, "honeypot", "add_whitelist", network="198.51.100.5") in application.plugin_command.call_args_list

    # Quiet hours toggle stays on Quiet Hours screen
    save_state(AppState())
    bot._show.reset_mock()
    asyncio.run(
        bot.handle_callback(
            _cb_update("notify:quiet_hours_enabled", message_text="Уведомления › Тихие часы"),
            ctx,
        ),
    )
    assert "Тихие часы" in bot._show.await_args.args[1]
    assert "Начало" in str([b.text for row in bot._show.await_args.args[2].inline_keyboard for b in row])

    # Every generated keyboard's callbacks fit <= 64 UTF-8 bytes
    for markup in (
        _main_keyboard(),
        security_actions._system_keyboard(application),
        guards.security_hub_keyboard(application),
        guards.all_bans_keyboard(all_view),
        guards._antidpi_keyboard(application),
        guards._fail2ban_keyboard(application),
        guards.fail2ban_jails_view(application)[1],
        guards._honeypot_keyboard(application),
        guards.ipban_keyboard(application),
        guards.whitelist_keyboard(guards.antidpi_wl_view(application)),
        _notification_keyboard(state.telegram),
        quiet_hours_keyboard("quiet", state.telegram),
    ):
        for row in markup.inline_keyboard:
            for btn in row:
                if btn.callback_data:
                    assert len(btn.callback_data.encode("utf-8")) <= 64


def test_graphical_cards_blockquote_balance_and_progress_bars(application):
    from hydra.core.state_models import User
    from hydra.services.telegram import guards

    alice = User(
        email="alice",
        uuid="uuid-alice-1",
        traffic_limit_gb=10,
        traffic_used_bytes=2 * 1024**3,
        expiry_date="2027-01-15",
    )
    state = AppState(users=[alice])
    application.admin.load_state.return_value = state
    application.admin.system_overview.return_value = SystemOverview(
        hostname="hydra-node",
        public_ip="203.0.113.10",
        load_averages=(0.25, 0.30, 0.35),
        memory_total=4 * 1024**3,
        memory_used=2 * 1024**3,
        disk_total=20 * 1024**3,
        disk_used=10 * 1024**3,
        uptime_seconds=3600,
    )
    application.protocols.status.side_effect = None
    application.protocols.status.return_value = PluginStatus(
        installed=True,
        enabled=True,
        running=True,
        port=9999,
    )
    application.plugin_query.side_effect = None
    application.plugin_query.return_value = {
        "now": 1_800_000_000.0,
        "ban_rows": [],
        "whitelist": [],
        "banned": {},
        "port": 9999,
        "events": 0,
        "counters": {"signals": [], "sources": []},
    }

    home_text = get_home_summary_text(application)
    sys_text = get_system_info_text(application)
    hub_text = guards.security_hub_text(application)
    u_card = user_card_text(application, "uuid-alice-1")
    with patch("hydra.services.telegram.dashboards._lookup_security_intel", return_value={}):
        addr_card = guards.address_card_text(application, "198.51.100.10")

    for rendered in (home_text, sys_text, hub_text, u_card, addr_card):
        assert rendered.count("<blockquote>") >= 1
        assert rendered.count("<blockquote>") == rendered.count("</blockquote>")
        assert rendered.count("<b>") == rendered.count("</b>")

    for with_bars in (home_text, sys_text, u_card):
        assert "▰" in with_bars and "▱" in with_bars


def test_delete_user_updates_message_even_if_callback_answer_expires(application):
    from hydra.core.state_models import User

    alice = User(email="alice", uuid="uuid-alice-1")
    state = AppState(users=[alice])
    application.admin.load_state.return_value = state
    application.users = SimpleNamespace(
        list=lambda st: list(st.users),
        access_status=lambda _u: (True, "активен"),
    )

    def _remove(_op, st, email):
        st.users = [u for u in st.users if u.email != email]
        return SimpleNamespace(ok=True)

    application.user_result = MagicMock(side_effect=_remove)

    bot = AdminBot.__new__(AdminBot)
    bot.admin_chat_id = "999888"
    bot.application = application
    query = SimpleNamespace(
        data="uact:del:1:uuid-alice-1",
        answer=AsyncMock(side_effect=RuntimeError("Query is too old and response timeout expired")),
        edit_message_text=AsyncMock(),
        message=SimpleNamespace(text="⚠️ Подтверждение", text_html="⚠️ Подтверждение"),
    )
    update = SimpleNamespace(
        effective_user=SimpleNamespace(id=999888),
        effective_chat=SimpleNamespace(id=999888),
        effective_message=query.message,
        callback_query=query,
    )

    asyncio.run(bot.handle_callback(update, MagicMock()))

    assert state.users == []
    query.edit_message_text.assert_awaited_once()
    edited_text = query.edit_message_text.await_args.args[0]
    assert "✅ Удалён: alice" in edited_text
    assert "Пользователи" in edited_text
