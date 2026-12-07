from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from hydra.core.state_models import AppState
from hydra.ui._menus import core


def _make_app(
    state: AppState,
    *,
    installed: bool = True,
    running: bool = True,
    version: str = "1.13.16-extended-hydracore.9",
    provider: str = "hydracore",
    config_exists: bool = True,
    config_check_ok: bool | None = True,
    tuning_applied: bool = False,
) -> MagicMock:
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.admin.network_tuning_status.return_value = tuning_applied
    app.admin.singbox_diagnostics.return_value = SimpleNamespace(
        installed=installed,
        running=running,
        version=version,
        config_exists=config_exists,
        config_check_ok=config_check_ok,
        config_check_detail="",
    )
    app.kernel.status.return_value = SimpleNamespace(
        runtime=SimpleNamespace(
            installed=installed,
            running=running,
            version=version,
            provider=provider,
        ),
    )
    app.kernel.switch.return_value = SimpleNamespace(
        ok=True,
        message="kernel switched to hydracore",
        status=SimpleNamespace(
            runtime=SimpleNamespace(version="hydracore-sbe-1.14.0"),
        ),
    )
    app.apply.return_value = True
    return app


def test_core_menu_shows_selected_channel_candidate_and_statuses(monkeypatch) -> None:
    state = AppState()
    state.kernel.channel = "debug"
    state.install["singbox_latest_version"] = "hydracore-sbe-1.14.0-rc-1"
    app = _make_app(state, tuning_applied=True)
    captured = {}

    monkeypatch.setattr(core, "clear", lambda: None)
    monkeypatch.setattr(core, "kv", lambda label, value: f"{label} {value}")
    monkeypatch.setattr(core, "_ok", lambda ok: "✓" if ok else "✗")
    monkeypatch.setattr(core, "panel", lambda title, lines, **kwargs: captured.update(title=title, lines=lines))
    monkeypatch.setattr(core, "menu", lambda *_: "0")

    core.menu_core(state, app)

    assert captured["title"] == "Ядро и система"
    assert "Канал: debug" in captured["lines"]
    assert "Кандидат: hydracore-sbe-1.14.0-rc-1" in captured["lines"]
    assert any("валиден" in line for line in captured["lines"])
    assert any("применён" in line for line in captured["lines"])


def test_core_menu_shows_no_candidate_before_first_update_check(monkeypatch) -> None:
    state = AppState()
    app = _make_app(state, installed=False, running=False, version="", provider="unknown", config_exists=False)
    captured = {}

    monkeypatch.setattr(core, "clear", lambda: None)
    monkeypatch.setattr(core, "kv", lambda label, value: f"{label} {value}")
    monkeypatch.setattr(core, "_ok", lambda ok: "✓" if ok else "✗")
    monkeypatch.setattr(core, "panel", lambda title, lines, **kwargs: captured.update(title=title, lines=lines))
    monkeypatch.setattr(core, "menu", lambda *_: "0")

    core.menu_core(state, app)

    assert "Канал: stable" in captured["lines"]
    assert "Кандидат: —" in captured["lines"]
    assert any("не создан" in line for line in captured["lines"])


def test_core_menu_reinstall_requires_confirmation(monkeypatch) -> None:
    state = AppState()
    app = _make_app(state, installed=True, running=True)
    choices = iter(["1", "0"])

    monkeypatch.setattr(core, "clear", lambda: None)
    monkeypatch.setattr(core, "panel", lambda *args, **kwargs: None)
    monkeypatch.setattr(core, "menu", lambda *_: next(choices))
    monkeypatch.setattr(core, "confirm", lambda *args, **kwargs: False)

    core.menu_core(state, app)

    app.kernel.switch.assert_not_called()


def test_core_menu_switches_hydracore_stable_to_debug_and_back(monkeypatch) -> None:
    for start_channel, expected_target in (("stable", "debug"), ("debug", "stable")):
        state = AppState()
        state.kernel.channel = start_channel
        app = _make_app(state)
        choices = iter(["5", "0"])

        monkeypatch.setattr(core, "clear", lambda: None)
        monkeypatch.setattr(core, "panel", lambda *args, **kwargs: None)
        monkeypatch.setattr(core, "menu", lambda *_: next(choices))
        monkeypatch.setattr(core, "confirm", lambda *args, **kwargs: True)
        monkeypatch.setattr(core, "info", lambda *_: None)
        monkeypatch.setattr(core, "success", lambda *_: None)
        monkeypatch.setattr(core, "prompt", lambda *_: "")

        core.menu_core(state, app)

        app.kernel.switch.assert_called_once_with(
            state,
            "hydracore",
            channel=expected_target,
            force=True,
        )
        app.apply.assert_called_once_with(state)


def test_core_menu_check_updates_offers_install_when_newer(monkeypatch) -> None:
    state = AppState()
    app = _make_app(state, version="hydracore-sbe-1.14.0-rc-1")
    app.kernel.check_updates.return_value = SimpleNamespace(
        ok=True,
        current_version="hydracore-sbe-1.14.0-rc-1",
        latest_version="hydracore-sbe-1.14.0",
        update_available=True,
        message="",
    )
    choices = iter(["2", "0"])

    monkeypatch.setattr(core, "clear", lambda: None)
    monkeypatch.setattr(core, "panel", lambda *args, **kwargs: None)
    monkeypatch.setattr(core, "menu", lambda *args, **kwargs: next(choices))
    monkeypatch.setattr(core, "confirm", lambda *args, **kwargs: True)
    monkeypatch.setattr(core, "info", lambda *_: None)
    monkeypatch.setattr(core, "success", lambda *_: None)
    monkeypatch.setattr(core, "prompt", lambda *_: "")

    core.menu_core(state, app)

    app.kernel.check_updates.assert_called_once_with(state)
    app.kernel.switch.assert_called_once_with(state, "hydracore", channel="stable", force=True)


def test_core_menu_reports_stop_failure(monkeypatch) -> None:
    state = AppState()
    app = _make_app(state, installed=True, running=True)
    app.admin.stop_singbox.return_value = False
    choices = iter(["3", "0"])
    errors: list[str] = []
    successes: list[str] = []

    monkeypatch.setattr(core, "clear", lambda: None)
    monkeypatch.setattr(core, "panel", lambda *args, **kwargs: None)
    monkeypatch.setattr(core, "menu", lambda *_: next(choices))
    monkeypatch.setattr(core, "error", errors.append)
    monkeypatch.setattr(core, "success", successes.append)
    monkeypatch.setattr(core, "prompt", lambda *_: "")

    core.menu_core(state, app)

    assert errors == ["Не удалось остановить Sing-Box"]
    assert successes == []


def test_core_menu_runs_system_check_and_log_viewer(monkeypatch) -> None:
    state = AppState()
    app = _make_app(state)
    app.check.return_value = {
        "ok": True,
        "changes": {
            "valid": True,
            "conflicts": [],
            "changes": {"inbounds": 2, "outbounds": 1},
            "tls_mux": {"ok": True, "required": True, "actual": ["example.com", "cdn.example.com"]},
        },
        "host": {"checks": [{"name": "systemctl", "ok": True, "required": True, "detail": "/bin/systemctl"}]},
    }
    app.system.upgrade_check.return_value = {
        "ready": True,
        "current_version": "3.0.1",
        "state_schema": 1,
        "checks": [{"name": "git_worktree", "ok": True, "detail": "clean"}],
    }
    choices = iter(["7", "8", "0"])
    shown_logs: list[tuple[str, str, str]] = []
    panels: list[tuple[str, list[str]]] = []

    monkeypatch.setattr(core, "clear", lambda: None)
    monkeypatch.setattr(core, "kv", lambda label, value: f"{label} {value}")
    monkeypatch.setattr(core, "_ok", lambda ok: "✓" if ok else "✗")
    monkeypatch.setattr(core, "panel", lambda title, lines, **_kwargs: panels.append((title, lines)))
    monkeypatch.setattr(core, "menu", lambda *_: next(choices))
    monkeypatch.setattr(core, "info", lambda *_: None)
    monkeypatch.setattr(core, "prompt", lambda *_: "")
    monkeypatch.setattr(
        core,
        "show_source",
        lambda title, source_type, source, *_args, **_kwargs: shown_logs.append((title, source_type, source)),
    )

    core.menu_core(state, app)

    app.check.assert_called_once_with(state)
    app.system.upgrade_check.assert_called_once_with(state)
    system_panel = next(lines for title, lines in panels if title == "Проверка системы и конфига")
    assert any("активен (2 SNI)" in line for line in system_panel)
    assert shown_logs == [("Sing-Box", "journal", "sing-box")]
