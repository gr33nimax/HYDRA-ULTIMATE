"""Controllers for extended transport menus (AnyTLS, Mieru, TrustTunnel, VLESS, AWG)."""

from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.plugins.vless_xhttp import presets, tuning
from hydra.plugins.vless_xhttp.security import (
    handshake_target,
    is_reality,
    security_mode,
)
from hydra.services.application import ApplicationService
from hydra.ui._menus.client_status import (
    _application,
    _apply_error_text,
    _desired_state,
    _show_plugin_clients,
    _show_plugin_traffic,
)
from hydra.ui._menus.decoy_theme import (
    choose_theme,
    decoy_option,
    open_decoy_menu,
)
from hydra.ui._menus.extended_protocol_awg import (
    _awg_generate_wizard,
    _awg_generate_wizard_menu,
    _awg_switch_version,
    _manage_awg_profiles,
    _menu_amneziawg,
    _rotate_awg_obfuscation,
    _tune_awg_hardware,
)
from hydra.ui._menus.protocol_activation import run_lifecycle_action
from hydra.ui._menus.vless_xhttp_settings import (
    open_menu as open_settings_menu,
    open_profiles_menu,
    reinstall as reinstall_vless,
)
from hydra.ui.protocol_ui import protocol_menu_title, protocol_status_panel
from hydra.ui.tui import (
    BOLD,
    CYAN,
    NC,
    clear,
    confirm,
    error,
    info,
    menu,
    panel,
    prompt,
    success,
)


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
                p.meta.name,
                installed=st.installed,
                enabled=st.enabled,
                running=st.running,
                port=st.port,
                details=details,
            )
        except Exception as exc:
            protocol_status_panel(
                p.meta.name,
                installed=ps.installed,
                enabled=ps.enabled,
                running=False,
                port=ps.port,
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
    del p
    app = _application(app)
    from hydra.plugins.anytls.presets import get_preset, list_presets

    while True:
        clear()
        current_preset = app.plugin_query(
            "anytls",
            "get_current_preset",
            state=state,
        )
        preset_list = list_presets()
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
        for idx, pr in enumerate(preset_list, 1):
            marker = "• " if pr["name"] == current_preset else "  "
            options.append((str(idx), f"{marker}{pr['label']}", pr["description"]))

        options.append(("0", "↩ Назад", ""))

        choice = menu(options, "ОБФУСКАЦИЯ ANYTLS")
        if choice == "0":
            break

        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(preset_list):
                preset_name = preset_list[idx]["name"]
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


def _menu_mieru(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    app = _application(app)

    while True:
        state = app.admin.load_state()
        clear()
        ps = _desired_state(state, p.meta.name)

        current_preset = "по умолчанию"
        try:
            st = app.protocols.status(p.meta.name)
            current_preset = app.plugin_query(
                "mieru",
                "get_current_preset",
                state=state,
            )

            details = [("Обфускация", f"{BOLD}{CYAN}{current_preset}{NC}")]
            details.extend((st.info or {}).items())
            protocol_status_panel(
                p.meta.name,
                installed=st.installed,
                enabled=st.enabled,
                running=st.running,
                port=st.port,
                details=details,
            )
        except Exception as exc:
            protocol_status_panel(
                p.meta.name,
                installed=ps.installed,
                enabled=ps.enabled,
                running=False,
                port=ps.port,
                error=str(exc) or exc.__class__.__name__,
            )

        options = []
        if not ps.installed:
            options.append(("1", "🔧 Установить", p.meta.description))
        else:
            if ps.enabled:
                options.append(("1", "⏸️  Выключить", "Отключить протокол"))
                options.append(("2", "📊 Трафик протокола", "Учтённые байты по пользователям"))
                options.append(("3", "🔒 Обфускация трафика", f"Текущий пресет: {current_preset}"))
            else:
                options.append(("1", "▶️  Включить", "Активировать протокол"))

            options.append(("8", "🔄 Переустановить", "Переустановка протокола"))
            options.append(("9", "❌ Удалить", "Полное удаление"))

        options.append(("0", "↩ Назад", ""))

        choice = menu(options, protocol_menu_title(p.meta.name))

        if choice == "0":
            break

        elif choice == "1":
            if ps.enabled:
                if app.protocols.disable(state, p.meta.name):
                    success("Протокол выключен")
                else:
                    error(_apply_error_text(app=app))
            else:
                if not ps.installed:
                    info("Установка...")
                try:
                    if app.protocols.activate(state, p.meta.name):
                        success(
                            "Протокол установлен, включён и применён"
                            if not ps.installed
                            else "Протокол включён",
                        )
                    else:
                        error(_apply_error_text(app=app))
                except Exception as e:
                    error(f"Ошибка активации протокола: {e}")
            prompt("Нажмите Enter")

        elif choice == "2" and ps.installed and ps.enabled:
            _show_plugin_traffic(state, p, app)

        elif choice == "3" and ps.installed and ps.enabled:
            _menu_mieru_obfuscation(state, p, app)

        elif choice == "8" and ps.installed:
            if confirm("Переустановить?", default=False):
                if app.protocols.reinstall(state, p.meta.name):
                    success("Переустановлено!")
                else:
                    error(_apply_error_text("Ошибка переустановки", app))
                prompt("Нажмите Enter")

        elif choice == "9" and ps.installed:
            if confirm("Вы уверены, что хотите полностью удалить Mieru?", default=False):
                if app.protocols.uninstall(state, p.meta.name):
                    success("Удалено")
                    prompt("Нажмите Enter")
                    return
                error(_apply_error_text("Ошибка удаления", app))
                prompt("Нажмите Enter")


def _menu_mieru_obfuscation(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    del p
    app = _application(app)
    from hydra.plugins.mieru.presets import list_presets

    while True:
        state = app.admin.load_state()
        clear()
        current_preset = app.plugin_query(
            "mieru",
            "get_current_preset",
            state=state,
        )
        preset_list = list_presets()

        lines = [
            f"Текущий пресет обфускации: {BOLD}{CYAN}{current_preset}{NC}",
            "",
            "Смена пресета перегенерирует конфигурацию sing-box.",
            "Клиенты получат новые настройки при обновлении подписки.",
        ]
        panel("🔒 ОБФУСКАЦИЯ ТРАФИКА MIERU", lines)
        print()

        options = []
        for idx, pr in enumerate(preset_list, 1):
            marker = "• " if pr["name"] == current_preset else "  "
            options.append((str(idx), f"{marker}{pr['label']}", pr["description"]))

        options.append(("0", "↩ Назад", ""))

        choice = menu(options, "ОБФУСКАЦИЯ MIERU")
        if choice == "0":
            break

        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(preset_list):
                preset_name = preset_list[idx]["name"]
                info(f"Применяю пресет обфускации {preset_name}...")
                if app.plugin_command(
                    state,
                    "mieru",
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


def _menu_trusttunnel(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    """Подменю управления TrustTunnel."""
    app = _application(app)

    while True:
        state = app.admin.load_state()
        clear()
        ps = _desired_state(state, p.meta.name)

        try:
            st = app.protocols.status(p.meta.name)
            domain = ps.config.get("domain", "") if ps.config else ""
            transport = ps.config.get("transport", "tcp") if ps.config else "tcp"
            transport_labels = {
                "tcp": "HTTP/2 TCP",
                "quic": "QUIC UDP",
                "both": "HTTP/2 + QUIC",
            }
            details = [
                ("Домен", domain),
                ("Транспорт", transport_labels.get(transport, "HTTP/2 TCP")),
            ]
            details.extend((st.info or {}).items())
            protocol_status_panel(
                p.meta.name,
                installed=st.installed,
                enabled=st.enabled,
                running=st.running,
                port=st.port,
                details=details,
            )
        except Exception as exc:
            protocol_status_panel(
                p.meta.name,
                installed=ps.installed,
                enabled=ps.enabled,
                running=False,
                port=ps.port,
                error=str(exc) or exc.__class__.__name__,
            )

        options = []
        if not ps.installed:
            options.append(("1", "🔧 Установить", p.meta.description))
        else:
            if ps.enabled:
                options.append(("1", "⏸️  Выключить", "Отключить протокол"))
                options.append(("2", "📊 Трафик протокола", "Учтённые байты по пользователям"))
            else:
                options.append(("1", "▶️  Включить", "Активировать протокол"))

            options.append(("3", "🌐 Транспорт", "HTTP/2 TCP / QUIC UDP / оба"))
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
            if confirm("Вы уверены, что хотите полностью удалить TrustTunnel?", default=False):
                if app.protocols.uninstall(state, p.meta.name):
                    success("Удалено")
                    prompt("Нажмите Enter")
                    return
                error(_apply_error_text("Ошибка удаления", app))
                prompt("Нажмите Enter")

        elif choice == "3" and ps.installed:
            current = ps.config.get("transport", "tcp")
            mode_choice = menu(
                [
                    ("1", "HTTP/2 TCP", "Стабильный режим по умолчанию"),
                    ("2", "QUIC UDP", "Экспериментальный HTTP/3 через Caddy UDP proxy"),
                    ("3", "HTTP/2 + QUIC", "Две клиентские ссылки"),
                    ("0", "Отмена", "Оставить текущий режим"),
                ],
                "ТРАНСПОРТ TRUSTTUNNEL",
            )
            selected = {"1": "tcp", "2": "quic", "3": "both"}.get(mode_choice)
            if selected is not None:
                if selected == current:
                    info("Этот транспорт уже выбран")
                elif app.plugin_command(
                    state,
                    "trusttunnel",
                    "set_transport",
                    transport=selected,
                ):
                    success("Транспорт изменён")
                else:
                    error(
                        "Не удалось применить транспорт. Проверьте конфликт UDP/443, "
                        "сертификат и журнал sing-box; прежняя конфигурация восстановлена."
                    )
                prompt("Нажмите Enter")


def _endpoint_details(config: dict) -> list[tuple[str, str]]:
    """Show what a client actually needs for the configured security mode."""
    if not is_reality(config):
        return [
            ("Домен", str(config.get("domain", "")) or "не настроен"),
        ]
    return [
        ("Чужое рукопожатие", handshake_target(config)),
        ("Reality pbk", str(config.get("reality_public_key", "")) or "нет"),
        ("Reality sid", str(config.get("reality_short_id", "")) or "нет"),
    ]


def _menu_vless(
    state: AppState,
    plugin: object,
    app: ApplicationService | None = None,
) -> None:
    """Render VLESS with the same first-class workflow as AnyTLS."""
    app = _application(app)

    while True:
        state = app.admin.load_state()
        desired = _desired_state(state, plugin.meta.name)
        clear()

        preset_name = "custom"
        try:
            runtime = app.protocols.status(plugin.meta.name, state)
            tuning_info = app.plugin_query(
                "vless",
                "get_tuning",
                state=state,
            )
            if not isinstance(tuning_info, dict):
                raise ValueError("VLESS XHTTP tuning query returned no data")
            preset_name = str(tuning_info.get("preset", "custom"))
            details = [
                (
                    "TLS-режим",
                    f"{BOLD}{CYAN}{security_mode(desired.config)}{NC}",
                ),
                *_endpoint_details(desired.config),
                ("XHTTP path", str(tuning_info.get("path", "/xhttp"))),
                ("Режим XHTTP", str(tuning_info.get("mode", "stream-up"))),
                (
                    "Профиль XHTTP",
                    f"{BOLD}{CYAN}{presets.preset_title(preset_name)}{NC}",
                ),
            ]
            if preset_name == presets.CUSTOM_PRESET:
                details.append(
                    ("Параметры", tuning.summary(desired.config)),
                )
            protocol_status_panel(
                plugin.meta.name,
                installed=runtime.installed,
                enabled=runtime.enabled,
                running=runtime.running,
                port=runtime.port,
                details=details,
                display_name=plugin.meta.display_name,
            )
        except Exception as exc:
            protocol_status_panel(
                plugin.meta.name,
                installed=desired.installed,
                enabled=desired.enabled,
                running=False,
                port=desired.port,
                error=str(exc) or exc.__class__.__name__,
                display_name=plugin.meta.display_name,
            )

        options: list[tuple[str, str, str]] = []
        if not desired.installed:
            options.append(
                ("1", "🔧 Установить", plugin.meta.description),
            )
        else:
            options.append(
                (
                    "1",
                    "⏸️  Выключить"
                    if desired.enabled
                    else "▶️  Включить",
                    "Отключить протокол"
                    if desired.enabled
                    else "Активировать протокол",
                ),
            )
            if desired.enabled:
                options.append(
                    (
                        "2",
                        "📊 Трафик протокола",
                        "Учтённые байты по пользователям",
                    ),
                )
            options.extend(
                [
                    (
                        "3",
                        "🌐 Профиль транспорта",
                        presets.PRESETS[preset_name].details
                        if preset_name in presets.PRESETS
                        else tuning.summary(desired.config),
                    ),
                    (
                        "4",
                        "⚙️  Настройки XHTTP",
                        "TLS-режим, домен, путь, uTLS и заглушка",
                    ),
                    (
                        "8",
                        "🔄 Переустановить",
                        "Переустановка протокола",
                    ),
                    ("9", "❌ Удалить", "Полное удаление"),
                ],
            )
        options.append(("0", "↩ Назад", ""))

        choice = menu(
            options,
            protocol_menu_title(
                plugin.meta.name,
                plugin.meta.display_name,
            ),
        )
        if choice == "0":
            return
        if choice == "1":
            run_lifecycle_action(
                state,
                plugin,
                desired,
                app,
                ask=prompt,
                report_error=error,
                report_info=info,
                report_success=success,
                pause=prompt,
                choose_decoy=choose_theme,
            )
        elif choice == "2" and desired.installed and desired.enabled:
            _show_plugin_traffic(state, plugin, app)
        elif choice == "3" and desired.installed:
            open_profiles_menu(state, app)
        elif choice == "4" and desired.installed:
            open_settings_menu(state, plugin, app)
        elif choice == "8" and desired.installed:
            reinstall_vless(
                state,
                plugin,
                app,
                ask=confirm,
                report_error=error,
                report_success=success,
                pause=prompt,
            )
        elif choice == "9" and desired.installed:
            if not confirm(
                "Полностью удалить VLESS + XHTTP?",
                default=False,
            ):
                continue
            if app.protocols.uninstall(state, plugin.meta.name):
                success("Удалено")
                prompt("Нажмите Enter")
                return
            error("Ошибка удаления")
            prompt("Нажмите Enter")


__all__ = [
    "_application",
    "_apply_error_text",
    "_awg_generate_wizard",
    "_awg_generate_wizard_menu",
    "_awg_switch_version",
    "_desired_state",
    "_endpoint_details",
    "_manage_awg_profiles",
    "_menu_amneziawg",
    "_menu_anytls",
    "_menu_anytls_obfuscation",
    "_menu_mieru",
    "_menu_mieru_obfuscation",
    "_menu_trusttunnel",
    "_menu_vless",
    "_rotate_awg_obfuscation",
    "_show_plugin_clients",
    "_show_plugin_traffic",
    "_tune_awg_hardware",
]
