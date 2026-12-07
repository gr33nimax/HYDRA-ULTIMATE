from datetime import datetime, timezone

from hydra.contracts.managed_node_models import NodeDefinition, Operation, ProtocolAssignment
from hydra.contracts.managed_node_observations import CheckResult, NodeView
from hydra.core.host import HOST
from hydra.core.state_models import AppState
from hydra.services.managed_nodes.observations import ManagedNodeObservationStore, NodeObservation
from hydra.services.managed_nodes.records import ManagedNodeRecords
from hydra.services.managed_nodes.status import ManagedNodeStatusService
from hydra.ui._menus.managed_nodes import render_node_card


def test_node_card_uses_clock_users_sub_and_protocol_label_fallback():
    definition = NodeDefinition(
        "de-1",
        "Germany",
        "203.0.113.4",
        "root",
        "dev",
        "a" * 40,
        25555,
        [ProtocolAssignment("vless")],
        "credential-de-1",
    )
    view = NodeView(
        definition,
        management_check=CheckResult("management", "de-1", "ok", "2026-10-01T22:34:00+00:00"),
        users_applied=3,
        users_total=4,
        sub_state="wait",
        protocol_checks={"vless": CheckResult("connection", "de-1", "error", reason="connection refused")},
    )

    text = render_node_card(view, now=datetime(2026, 10, 1, 22, 35, tzinfo=timezone.utc), display_names={"vless": ""})
    assert "22:34" in text
    assert "Пользователи 3/4" in text
    assert "SUB : ⏳WAIT" in text
    assert "VLESS" in text
    assert "connection refused" in text
    assert "контакт" not in text and "публикация" not in text
    assert "\\n" not in text
    assert text.splitlines() == [
        "Germany · 22:34", "Управление: 🟢 Online", "Пользователи 3/4",
        "SUB : ⏳WAIT", "VLESS: ❌", "ошибка: connection refused",
    ]


def test_online_management_with_failed_apply_renders_subscription_error(tmp_path):
    now = datetime.now(timezone.utc)
    definition = NodeDefinition(
        "de-1",
        "Germany",
        "203.0.113.4",
        "root",
        "dev",
        "a" * 40,
        25555,
        [ProtocolAssignment("vless")],
        "credential-de-1",
    )
    failed_apply = Operation(
        "apply-1",
        "apply",
        "de-1",
        "b" * 64,
        "failed",
        error={"stage": "apply", "reason": "runtime config rejected"},
    )
    observation = NodeObservation(
        "de-1",
        CheckResult("management", "de-1", "ok", now.isoformat()),
        checked_at=now.isoformat(),
    )
    state = AppState()

    def update(mutate):
        result = mutate(state)
        return state, result

    records = ManagedNodeRecords(state_reader=lambda: state, state_updater=update)
    records.put_definition(definition)
    records.begin_operation(failed_apply)
    observations = ManagedNodeObservationStore(host=HOST, root=tmp_path / "observations")
    observations.write(observation)
    service = ManagedNodeStatusService(records=records, observations=observations, state_reader=lambda: state)

    view = service.list()[0]
    text = render_node_card(view, now=now)

    assert view.management_check is not None and view.management_check.outcome == "ok"
    assert view.operation == failed_apply
    assert view.sub_state == "error"
    assert "Управление: 🟢 Online" in text
    assert "SUB : ❌ERROR" in text


def test_stale_management_check_is_no_data_not_offline():
    definition = NodeDefinition(
        "de-1",
        "Germany",
        "203.0.113.4",
        "root",
        "dev",
        "a" * 40,
        25555,
        [ProtocolAssignment("vless")],
        "credential-de-1",
    )
    view = NodeView(
        definition,
        management_check=CheckResult("management", "de-1", "error", "2026-10-01T22:34:00+00:00"),
    )

    text = render_node_card(view, now=datetime(2026, 10, 1, 23, 0, tzinfo=timezone.utc))

    assert "нет данных" in text
    assert "Offline" not in text


def test_diagnostic_report_has_separate_readable_checks(monkeypatch):
    from hydra.contracts.managed_node_observations import DiagnosticReport
    from hydra.ui._menus import managed_nodes

    ok = CheckResult("management", "uk-1", "ok")
    report = DiagnosticReport(
        ok, ok,
        CheckResult("users", "uk-1", "error", reason="applied user identities or restrictions differ from the base"),
        CheckResult("subscription", "uk-1", "unknown", reason="no committed apply receipt"),
        {"amneziawg": {"configuration": CheckResult("configuration", "uk-1", "error",
                                                   reason="configured inbound is not confirmed")}},
    )
    captured = []
    monkeypatch.setattr(managed_nodes, "panel", lambda title, lines, **kwargs: captured.extend(lines))
    managed_nodes._show_report("ДИАГНОСТИКА", report)
    text = "\n".join(captured)
    assert "Управление: ✅ OK" in captured
    assert "Пользователи: ❌ Ошибка" in captured
    assert "Применение конфигурации ещё не подтверждено" in text
    assert "AmneziaWG" in captured
    assert "CheckResult(" not in text and "DiagnosticReport(" not in text


def test_resume_install_keeps_original_operation_and_ssh_key(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from hydra.ui._menus import managed_nodes

    operation = Operation("install-original", "install", "uk-1", "a" * 64, "running")
    view = SimpleNamespace(operation=operation, definition=SimpleNamespace(name="Великобритания"))
    app = MagicMock()
    monkeypatch.setattr(managed_nodes, "confirm", lambda *args, **kwargs: True)
    monkeypatch.setattr(managed_nodes, "ask_secret", lambda *args: "")
    monkeypatch.setattr(managed_nodes, "_show_report", lambda *args: None)
    managed_nodes._resume_install(view, app)
    app.nodes.resume.assert_called_once_with("install-original", None)
    app.nodes.install.assert_not_called()


def test_sync_report_includes_operation_and_actual_failure(monkeypatch):
    from hydra.contracts.managed_node_observations import SyncReport
    from hydra.ui._menus import managed_nodes

    captured = []
    monkeypatch.setattr(managed_nodes, "panel", lambda title, lines, **kwargs: captured.extend(lines))
    managed_nodes._show_report("СИНХРОНИЗАЦИЯ", SyncReport(
        {"uk-1": {"status": "failed", "operation_id": "apply-1", "error": "profile export failed"}},
        errors=["profile export failed"],
    ))
    assert captured == ["uk-1: Ошибка", "Операция: apply-1", "Причина: profile export failed"]


def test_confirmation_timeout_report_explains_automatic_resume(monkeypatch):
    from hydra.contracts.managed_node_observations import SyncReport
    from hydra.services.managed_nodes.sync_operations import CONFIRMATION_TIMEOUT
    from hydra.ui._menus import managed_nodes
    captured = []
    monkeypatch.setattr(managed_nodes, "panel", lambda title, lines, **kwargs: captured.extend(lines))
    managed_nodes._show_report("НАСТРОЙКИ ПРОТОКОЛА", SyncReport(
        {"uk-1": {"status": "pending", "operation_id": "apply-1", "error": CONFIRMATION_TIMEOUT}},
        pending_operations=["apply-1"],
    ))
    assert "Операция: apply-1" in captured
    assert any("не подтвердила" in line for line in captured)
    assert any("автоматическая синхронизация" in line for line in captured)
    assert CONFIRMATION_TIMEOUT not in str(captured)


def test_awg_card_reports_configuration_when_native_connection_probe_is_unavailable(tmp_path):
    now = datetime.now(timezone.utc)
    state = AppState()
    def update(mutate):
        return state, mutate(state)
    records = ManagedNodeRecords(state_reader=lambda: state, state_updater=update)
    records.put_definition(NodeDefinition("uk-1", "UK", "203.0.113.4", "root", "dev", "a" * 40,
                                         24443, [ProtocolAssignment("amneziawg")], "node/uk-1"))
    observations = ManagedNodeObservationStore(host=HOST, root=tmp_path / "observations")
    configuration = CheckResult("configuration", "uk-1", "ok", now.isoformat())
    observations.write(NodeObservation(
        "uk-1", CheckResult("management", "uk-1", "ok", now.isoformat()),
        protocols={"amneziawg": {"configuration": configuration,
            "connection": CheckResult("connection", "uk-1", "not_applicable", now.isoformat())}},
        checked_at=now.isoformat(),
    ))
    view = ManagedNodeStatusService(records=records, observations=observations, state_reader=lambda: state).list()[0]
    assert view.protocol_checks["amneziawg"] == configuration
    assert "AmneziaWG: ✅ (конфигурация)" in render_node_card(view, now=now)


def test_tui_upgrade_node_and_offline_forget_and_cascade_actions(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from hydra.contracts.managed_node_models import CascadeDefinition
    from hydra.ui._menus import managed_nodes

    definition = NodeDefinition("uk-1", "UK", "203.0.113.4", "root", "dev", "a" * 40, 24443, [], "node/uk-1")
    view = SimpleNamespace(definition=definition, operation=None)
    cascade = CascadeDefinition("c1", "EU", "base", "uk-1", ["vless"])
    app = MagicMock()
    app.nodes.upgrade.return_value = {"updated": True, "revision": "b" * 40, "sync_status": "ok"}
    app.nodes.list_cascades.return_value = [cascade]
    app.nodes.forget.return_value = Operation("op-f", "forget", "uk-1", "a" * 64, "succeeded")
    app.nodes.check_cascade.return_value = {"ok": True, "protocols": {"vless": {"outcome": "ok", "reason": ""}}}
    app.nodes.remove_cascade.side_effect = [
        Operation("op-r1", "cascade_remove", "c1", "a" * 64, "failed", error={"stage": "remove", "reason": "offline"}),
        Operation("op-r2", "cascade_remove", "c1", "a" * 64, "succeeded"),
    ]

    messages = []
    monkeypatch.setattr(managed_nodes, "confirm", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(managed_nodes, "ask_secret", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(managed_nodes, "info", lambda msg: messages.append(msg))
    monkeypatch.setattr(managed_nodes, "success", lambda msg: messages.append(msg))
    monkeypatch.setattr(managed_nodes, "panel", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(managed_nodes, "prompt", lambda *_args, **_kwargs: "")

    managed_nodes._upgrade_node(view, app)
    app.nodes.upgrade.assert_called_once_with("uk-1", None)
    assert any("обновлена" in m for m in messages)

    monkeypatch.setattr(managed_nodes, "menu", lambda *_args, **_kwargs: "2")
    assert managed_nodes._remove_node(view, app) is True
    app.nodes.forget.assert_called_once_with("uk-1", True, remove_cascades=True)

    monkeypatch.setattr(managed_nodes, "menu", lambda *_args, **_kwargs: "1")
    managed_nodes._cascade_card(cascade, app)
    app.nodes.check_cascade.assert_called_once_with("c1")

    monkeypatch.setattr(managed_nodes, "menu", lambda *_args, **_kwargs: "3")
    managed_nodes._cascade_card(cascade, app)
    assert app.nodes.remove_cascade.call_count == 2
    assert app.nodes.remove_cascade.call_args_list[1].kwargs == {"confirmed": True, "force": True}


def test_tui_cascade_soft_error_handling_and_exit_filtering(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from hydra.ui._menus import managed_nodes

    definition = NodeDefinition("uk-1", "UK", "203.0.113.4", "root", "dev", "a" * 40, 24443, [], "node/uk-1")
    view = SimpleNamespace(definition=definition, operation=None)
    app = MagicMock()
    app.nodes.list_cascades.return_value = []
    app.nodes.list.return_value = [view]

    # Case 1: _create_cascade must exclude chosen entry ('base') from exit candidates
    captured_menus = []
    errors = []
    prompts = []
    choices = iter(["1", "1"])

    def fake_menu(options, header=""):
        captured_menus.append((header, options))
        return next(choices)

    app.nodes.cascade_options.return_value = []
    monkeypatch.setattr(managed_nodes, "menu", fake_menu)
    monkeypatch.setattr(managed_nodes, "error", lambda msg: errors.append(msg))
    monkeypatch.setattr(managed_nodes, "prompt", lambda msg="": prompts.append(msg) or "")

    managed_nodes._create_cascade(app, [view])
    exit_header, exit_options = captured_menus[1]
    assert exit_header == "ВЫХОД"
    assert all(desc != "основа" for _key, _label, desc in exit_options)
    app.nodes.cascade_options.assert_called_once_with("base", "uk-1")
    assert prompts

    # Case 2: menu_cascades must catch ValueError softly without crashing
    errors.clear()
    prompts.clear()
    menu_choices = iter(["A", "0"])
    monkeypatch.setattr(managed_nodes, "menu", lambda *_args, **_kwargs: next(menu_choices))
    monkeypatch.setattr(
        managed_nodes,
        "_create_cascade",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError("cascade participants must be different")),
    )
    managed_nodes.menu_cascades(app)
    assert any("Вход и выход каскада должны быть разными серверами" in msg for msg in errors)
    assert len(prompts) == 1


