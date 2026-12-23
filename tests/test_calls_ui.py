from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from hydra.core.errors import ServiceResult
from hydra.core.state_models import AppState, PluginState
from hydra.ui.plugin_managers import calls


def test_calls_install_dispatch_uses_injected_application_service() -> None:
    state = AppState()
    operations = SimpleNamespace(
        enable_native_vk=Mock(return_value=ServiceResult(True)),
    )
    app = SimpleNamespace(calls=operations)

    with patch.object(calls, "_show_result") as show:
        assert calls._dispatch("1", state, app) is True

    operations.enable_native_vk.assert_called_once_with(state)
    show.assert_called_once()


def test_calls_reinstall_dispatch_recreates_room_through_application_service() -> None:
    state = AppState(
        protocols={"calls": PluginState(installed=True, enabled=True)},
    )
    operations = SimpleNamespace(
        reinstall_native_vk=Mock(return_value=ServiceResult(True)),
    )
    app = SimpleNamespace(calls=operations)

    with (
        patch.object(calls, "confirm", return_value=True),
        patch.object(calls, "_show_result"),
    ):
        assert calls._dispatch("1", state, app) is True

    operations.reinstall_native_vk.assert_called_once_with(state)


def test_calls_uninstall_dispatch_uses_transactional_application_operation() -> None:
    state = AppState(
        protocols={"calls": PluginState(installed=True, enabled=True)},
    )
    operations = SimpleNamespace(
        uninstall_native_vk=Mock(return_value=ServiceResult(True)),
    )
    app = SimpleNamespace(calls=operations)

    with (
        patch.object(calls, "confirm", return_value=True),
        patch.object(calls, "_show_result", return_value=True),
    ):
        assert calls._dispatch("9", state, app) is False

    operations.uninstall_native_vk.assert_called_once_with(state)


def test_calls_profile_is_only_rendered_after_explicit_confirmation() -> None:
    state = AppState()
    operations = SimpleNamespace(
        native_client_profile=Mock(
            return_value=SimpleNamespace(config='{"secret":"join-link"}'),
        ),
    )
    app = SimpleNamespace(calls=operations)

    with (
        patch.object(calls, "confirm", return_value=False),
        patch("builtins.print") as output,
    ):
        calls._show_profile(state, app)

    operations.native_client_profile.assert_not_called()
    output.assert_not_called()


def test_calls_cookie_import_dispatch_is_available_before_installation() -> None:
    state = AppState()
    app = SimpleNamespace(calls=SimpleNamespace())

    with patch.object(calls, "_import_cookies") as imported:
        assert calls._dispatch("2", state, app) is True

    imported.assert_called_once_with(state, app)


def test_calls_cookie_import_passes_local_path_without_rendering_contents() -> None:
    state = AppState()
    operations = SimpleNamespace(import_vk_cookies=Mock(return_value=ServiceResult(True)))
    app = SimpleNamespace(calls=operations)

    with (
        patch.object(calls, "prompt", return_value="~/vk-cookies.json"),
        patch.object(calls, "_show_result") as show,
    ):
        calls._import_cookies(state, app)

    operations.import_vk_cookies.assert_called_once_with(
        state,
        "~/vk-cookies.json",
    )
    show.assert_called_once()


def test_calls_status_uses_minimal_protocol_panel(monkeypatch) -> None:
    state = AppState(
        protocols={"calls": PluginState(installed=True, enabled=True)},
    )
    app = SimpleNamespace(calls=SimpleNamespace(status=lambda _state: SimpleNamespace(
        native_running=True,
        native_port=56002,
        native_pool_ready=True,
        creator_installed=True,
        cookies_ready=True,
        room_count=4,
    )))
    captured = {}
    monkeypatch.setattr(
        calls,
        "protocol_status_panel",
        lambda *args, **kwargs: captured.update({"args": args, **kwargs}),
    )

    calls._status_panel(state, app)

    assert captured == {
        "args": ("calls",),
        "installed": True,
        "enabled": True,
        "running": True,
        "port": 56002,
        "details": [
            ("Платформа", "VK"),
            ("Режим", "vk_parasite"),
            ("Пул", "готов"),
            ("VK-звонков", "4"),
            ("Автопересоздание", "выключено"),
            ("Интервал пула", "24 ч"),
            ("Creator", "установлен"),
            ("VK cookies", "готовы"),
        ],
    }


def test_calls_menu_contains_cookie_import_before_calls_installation() -> None:
    assert [option[1] for option in calls._menu_options(installed=False)] == [
        "🔧 Установить",
        "📥 Импортировать VK cookies",
        "↩ Назад",
    ]
    assert [option[1] for option in calls._menu_options(installed=True)] == [
        "🔄 Переустановить",
        "📥 Импортировать VK cookies",
        "📄 Показать admin-профиль",
        "🔢 Число workers",
        "♻️ Пересоздать VK-пул",
        "🔄 Переключить автопересоздание",
        "⏱ Интервал автопересоздания",
        "❌ Удалить",
        "↩ Назад",
    ]
    source = Path(calls.__file__).read_text(encoding="utf-8")
    assert "Включить" not in source
    assert "Выключить" not in source


def test_calls_tui_has_no_host_or_plugin_runtime_dependencies() -> None:
    path = Path(calls.__file__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
        elif isinstance(node, ast.Name):
            names.add(node.id)

    assert "hydra.core.host" not in imported
    assert not any(module.startswith("hydra.plugins") for module in imported)
    assert "HOST" not in names
    assert "subprocess" not in names


def test_calls_pool_actions_use_calls_application_service() -> None:
    state = AppState(
        protocols={"calls": PluginState(installed=True, enabled=True)},
    )
    operations = SimpleNamespace(
        rotate_native_vk=Mock(return_value=ServiceResult(True)),
    )
    app = SimpleNamespace(calls=operations)

    with (
        patch.object(calls, "confirm", return_value=True),
        patch.object(calls, "_show_result"),
        patch.object(calls, "_toggle_pool_auto") as toggle,
        patch.object(calls, "_set_pool_interval") as interval,
    ):
        calls._dispatch("5", state, app)
        calls._dispatch("6", state, app)
        calls._dispatch("7", state, app)

    operations.rotate_native_vk.assert_called_once_with(state)
    toggle.assert_called_once_with(state, app)
    interval.assert_called_once_with(state, app)
