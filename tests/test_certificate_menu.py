"""Certificate TUI delegates to the application port and confirms destructive actions."""

from unittest.mock import MagicMock, patch

import pytest

from hydra.core.state_models import AppState
from hydra.services.admin import AdminCommandResult
from hydra.services.certificate_management import IssuedCertificate
from hydra.ui._menus import monitoring
from hydra.ui._menus import monitoring as controller


@pytest.fixture
def screen(monkeypatch):
    for name in ("clear", "panel", "info", "warn", "error", "success", "confirm", "menu", "prompt"):
        monkeypatch.setattr(controller, name, MagicMock())
    return controller


def _certificate(*, managed=True):
    return IssuedCertificate(
        "vpn.example.org",
        ("vpn.example.org",),
        "/etc/letsencrypt/live/vpn.example.org/fullchain.pem",
        "ok",
        "2026-12-01T00:00:00+00:00",
        60,
        ("anytls", "subscriptions"),
        managed,
    )


def test_certificate_submenu_lives_in_services_and_certs():
    state = AppState()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.admin.unit_active.return_value = False
    app.logs.source_info.return_value = None
    app.certificates.inventory.return_value = [_certificate()]
    with (
        patch.object(monitoring, "clear"),
        patch.object(monitoring, "panel"),
        patch.object(monitoring, "menu", side_effect=["1", "0"]) as choose,
        patch.object(monitoring, "_menu_certificates") as submenu,
    ):
        monitoring._menu_services_and_certs(state, app)
    submenu.assert_called_once_with(state, app)
    assert any(item[0] == "1" and "сертификат" in item[1].lower() for item in choose.call_args_list[0].args[0])


def test_monitoring_overview_renders_disk_nodes_and_real_warnings():
    from types import SimpleNamespace

    state = AppState()
    state.network.clash_api_enabled = True
    state.install["sync_config_pending"] = True
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.admin.unit_active.return_value = False
    app.monitoring.load_averages.return_value = (0.5, 0.4)
    app.monitoring.memory_usage.return_value = (500, 1000, 50.0)
    app.monitoring.snapshot.return_value = SimpleNamespace(disk_total=1000, disk_percent=91.0)
    app.protocols.enabled_names.return_value = {"vless"}
    app.protocols.statuses.return_value = {"vless": {"running": False}}
    app.nodes.list.return_value = [
        SimpleNamespace(management_check=SimpleNamespace(outcome="ok")),
        SimpleNamespace(management_check=SimpleNamespace(outcome="error")),
    ]
    app.certificates.inventory.return_value = [
        IssuedCertificate("vpn.example.org", ("vpn.example.org",), "/cert.pem", "expiring", "", 5, ("anytls",), True),
    ]

    with (
        patch.object(monitoring, "clear"),
        patch.object(monitoring, "panel") as panel_mock,
        patch.object(monitoring, "menu", return_value="0"),
    ):
        monitoring.menu_monitoring(state, app)

    panel_lines = "\n".join(panel_mock.call_args.args[1])
    assert "Диск" in panel_lines and "91%" in panel_lines
    assert "Ноды" in panel_lines and "1 онлайн" in panel_lines
    assert "Не работают протоколы: VLESS" in panel_lines
    assert "демон статистики не отвечает" in panel_lines
    assert "Диск заполнен на 91%" in panel_lines
    assert "истекает через 5 дн." in panel_lines
    assert "неприменённые изменения" in panel_lines


def test_services_panel_discovers_plugins_and_web_relay():
    from types import SimpleNamespace
    from hydra.plugins.base import PluginCategory
    from hydra.services.logs import LogSourceInfo

    state = AppState()
    app = MagicMock()
    zig = SimpleNamespace(meta=SimpleNamespace(name="mtproto_zig", display_name="MTProto Zig"))
    app.protocols.list.side_effect = lambda cat: [zig] if cat == PluginCategory.TRANSPORT else []
    app.protocols.statuses.return_value = {
        "mtproto_zig": {
            "installed": True,
            "enabled": True,
            "running": True,
            "info": {"web_state": "inactive"},
        }
    }
    app.logs.source_info.side_effect = lambda _t, u: (
        LogSourceInfo(available=True, active=True, loaded=True)
        if u in {"sing-box", "hydra-sync-agent.timer"}
        else LogSourceInfo(available=False, active=False, loaded=False)
    )

    text = "\n".join(monitoring._services_panel_lines(state, app))
    assert "sing-box" in text
    assert "MTProto Zig" in text
    assert "MTProto Zig WEB" in text
    assert "sync-agent" in text


def test_sync_agent_menu_toggles_certificates_check():
    from hydra.services.logs import LogReadResult, LogSourceInfo

    state = AppState()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.admin.unit_active.return_value = True
    app.monitoring.sync_agent_log_path.return_value = "/var/log/hydra/sync-agent.log"
    app.logs.read.return_value = LogReadResult(("ok",), "")
    app.logs.source_info.return_value = LogSourceInfo(available=True, size_bytes=100, modified_at=1000.0)
    app.maintenance.jobs.return_value = []

    with (
        patch.object(monitoring, "clear"),
        patch.object(monitoring, "panel"),
        patch.object(monitoring, "menu", side_effect=["6", "0"]),
    ):
        monitoring._menu_sync_agent(state, app)

    app.admin.set_install_flag.assert_called_once_with("sync_certificates_enabled", False)


def test_inventory_refresh_does_not_issue_or_delete_certificates(screen):
    app = MagicMock()
    app.certificates.inventory.return_value = [_certificate()]
    screen.menu.side_effect = ["R", "0"]
    screen._menu_certificates(AppState(), app)
    assert app.certificates.inventory.call_count == 2
    app.certificates.reissue.assert_not_called()
    app.certificates.delete.assert_not_called()


def test_reissue_requires_confirmation(screen):
    app = MagicMock()
    app.certificates.reissue.return_value = AdminCommandResult(True, message="renewed")
    screen.menu.return_value = "1"
    screen.confirm.return_value = False
    screen._certificate_detail(_certificate(), app)
    app.certificates.reissue.assert_not_called()
    screen.confirm.return_value = True
    screen._certificate_detail(_certificate(), app)
    app.certificates.reissue.assert_called_once_with("vpn.example.org")
    screen.success.assert_called_once_with("renewed")


def test_used_certificate_delete_requires_exact_typed_name(screen):
    app = MagicMock()
    screen.menu.return_value = "2"
    screen.prompt.side_effect = ["wrong", ""]
    screen._certificate_detail(_certificate(), app)
    app.certificates.delete.assert_not_called()
    app.certificates.delete.return_value = AdminCommandResult(True, message="deleted")
    screen.prompt.side_effect = ["vpn.example.org", ""]
    screen._certificate_detail(_certificate(), app)
    app.certificates.delete.assert_called_once_with("vpn.example.org", confirmation="vpn.example.org")
    warnings = [call.args[0] for call in screen.warn.call_args_list]
    assert any("anytls" in text for text in warnings)
    assert any("Автопроверка" in text for text in warnings)


def test_external_tls_file_has_no_destructive_actions(screen):
    app = MagicMock()
    screen._certificate_detail(_certificate(managed=False), app)
    screen.menu.assert_not_called()
    app.certificates.delete.assert_not_called()
    app.certificates.reissue.assert_not_called()


def test_inventory_failure_returns_to_caller_without_mutation(screen):
    app = MagicMock()
    app.certificates.inventory.side_effect = OSError("denied")
    screen._menu_certificates(AppState(), app)
    screen.error.assert_called_once()
    screen.menu.assert_not_called()
    app.certificates.delete.assert_not_called()
