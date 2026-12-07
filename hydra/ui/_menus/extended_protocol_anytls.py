"""Controllers for extended transport menus and client status."""
from __future__ import annotations

from hydra.core.state_models import AppState, PluginState
from hydra.services.application import ApplicationService
from hydra.ui.protocol_ui import protocol_menu_title, protocol_status_panel
from hydra.ui.tui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    NC,
    PANEL_W,
    RED,
    WHITE,
    YELLOW,
    _bytes_auto,
    clear,
    confirm,
    error,
    info,
    menu,
    panel,
    prompt,
    success,
)

from hydra.ui._menus.extended_protocol_common import (
    _application,
    _apply_error_text,
    _desired_state,
    _show_plugin_traffic,
)
from hydra.ui._menus.decoy_theme import (
    choose_theme,
    decoy_option,
    open_decoy_menu,
)
from hydra.ui._menus.protocol_activation import run_lifecycle_action

def _menu_anytls(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    app = _application(app)

    while True:
        # Keep the action label and subsequent save aligned with the state
        # committed by the preceding enable/disable transaction.
        state = app.admin.load_state()
        clear()
        ps = _desired_state(state, p.meta.name)

        # Статус
        preset_label = "по умолчанию"
        try:
            st = app.protocols.status(p.meta.name)
            current_preset = app.plugin_query(
                "anytls",
                "get_current_preset",
                state=state,
            )
            from hydra.plugins.anytls.presets import get_preset
            preset_label = get_preset(current_preset)["label"]

            details = [("Обфускация", f"{BOLD}{CYAN}{preset_label}{NC}")]
            details.extend((st.info or {}).items())
            protocol_status_panel(
                p.meta.name, installed=st.installed, enabled=st.enabled,
                running=st.running, port=st.port, details=details,
            )
        except Exception as exc:
            protocol_status_panel(
                p.meta.name, installed=ps.installed, enabled=ps.enabled,
                running=False, port=ps.port,
                error=str(exc) or exc.__class__.__name__,
            )

        options = []
        if not ps.installed:
            options.append(("1", "🔧 Установить", p.meta.description))
        else:
            if ps.enabled:
                options.append(("1", "⏸️  Выключить", "Отключить протокол"))
                options.append(("2", "📊 Трафик протокола", "Учтённые байты по пользователям"))
                options.append(("3", "🔒 Обфускация трафика", f"Текущий режим: {preset_label}"))
            else:
                options.append(("1", "▶️  Включить", "Активировать протокол"))
            if decoy := decoy_option(p, ps):
                options.append(("4", *decoy))

            options.append(("8", "🔄 Переустановить", "Переустановка протокола"))
            options.append(("9", "❌ Удалить", "Полное удаление"))

        options.append(("0", "↩ Назад", ""))

        choice = menu(options, protocol_menu_title(p.meta.name))

        if choice == "0":
            break

        elif choice == "1":
            run_lifecycle_action(
                state,
                p,
                ps,
                app,
                ask=prompt,
                report_error=error,
                report_info=info,
                report_success=success,
                pause=prompt,
                choose_decoy=choose_theme,
            )

        elif choice == "2" and ps.installed and ps.enabled:
            _show_plugin_traffic(state, p, app)

        elif choice == "3" and ps.installed and ps.enabled:
            _menu_anytls_obfuscation(state, p, app)

        elif choice == "4" and ps.installed:
            open_decoy_menu(state, p, app)

        elif choice == "8" and ps.installed:
            if confirm("Переустановить?", default=False):
                if app.protocols.reinstall(state, p.meta.name):
                    success("Переустановлено!")
                else:
                    error(_apply_error_text("Ошибка переустановки", app))
                prompt("Нажмите Enter")

        elif choice == "9" and ps.installed:
            if confirm("Вы уверены, что хотите полностью удалить AnyTLS?", default=False):
                if app.protocols.uninstall(state, p.meta.name):
                    success("Удалено")
                    prompt("Нажмите Enter")
                    return
                error(_apply_error_text("Ошибка удаления", app))
                prompt("Нажмите Enter")


def _menu_anytls_obfuscation(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    app = _application(app)
    from hydra.plugins.anytls.presets import list_presets, get_preset

    while True:
        clear()
        current_preset = app.plugin_query(
            "anytls",
            "get_current_preset",
            state=state,
        )
        presets = list_presets()
        preset_label = get_preset(current_preset)["label"]

        lines = [
            f"Текущий режим обфускации: {BOLD}{CYAN}{preset_label}{NC}",
            "",
            "Смена режима перегенерирует конфигурацию sing-box.",
            "Клиенты получат новые настройки при подключении/обновлении.",
        ]
        panel("🔒 ОБФУСКАЦИЯ ТРАФИКА ANYTLS", lines)
        print()

        options = []
        for idx, pr in enumerate(presets, 1):
            marker = "  "
            if pr["name"] == current_preset:
                marker = "• "
            options.append((str(idx), f"{marker}{pr['label']}", pr["description"]))

        options.append(("0", "↩ Назад", ""))

        choice = menu(options, "ОБФУСКАЦИЯ ANYTLS")
        if choice == "0":
            break

        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(presets):
                preset_name = presets[idx]["name"]
                info(f"Применяю пресет обфускации {preset_name}...")
                if app.plugin_command(
                    state,
                    "anytls",
                    "set_preset",
                    preset_name=preset_name,
                ):
                    success(f"Пресет {preset_name} успешно применён!")
                else:
                    error(
                        _apply_error_text(
                            "Не удалось применить пресет",
                            app,
                        ),
                    )
                prompt("Нажмите Enter")
