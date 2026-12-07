"""TUI controller for AmneziaWG: menu, profiles, obfuscation wizard, and version switch."""

from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.ui._menus.client_status import (
    _application,
    _apply_error_text,
    _desired_state,
    _show_plugin_traffic,
)
from hydra.ui.protocol_ui import protocol_menu_title, protocol_status_panel
from hydra.ui.tui import (
    GREEN,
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


def _menu_amneziawg(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    app = _application(app)

    while True:
        state = app.admin.load_state()
        clear()
        ps = _desired_state(state, p.meta.name)

        try:
            st = app.protocols.status(p.meta.name)
            profiles = (
                app.plugin_query("amneziawg", "get_issued_profiles", state=state)
                if st.installed
                else []
            )
            mode = (
                app.plugin_query("amneziawg", "protocol_mode_status", state=state)
                if st.installed
                else {}
            )
            details: list[tuple[str, object]] = [("Профили", len(profiles))]
            if mode:
                details.append(("AWG", f"{mode['desired']} / {mode['observed']}"))
            details.extend(
                (
                    "",
                    f"{prof['label']} · {prof['interface']} · :{prof['port']} · {prof['preset']}",
                )
                for prof in profiles
            )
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
                options.append(("3", "👤 Профили AWG", "Управление профилями (Desktop/Mobile)"))
                options.append(("4", "🔄 Ротация обфускации", "Ротировать параметры обфускации без downtime"))
                options.append(("5", "⚙️ Оптимизация VPS", "Hardware-aware sysctl/swap/NIC автотюнинг"))
                options.append(("6", "🎲 Генератор обфускации", "Пошаговый мастер генерации обфускации"))
                options.append(("7", "🧬 Версия AWG", "Переключить 2.0 / 3.0 / 3.1"))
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
            _manage_awg_profiles(state, p, app)

        elif choice == "4" and ps.installed and ps.enabled:
            _rotate_awg_obfuscation(state, p, app)

        elif choice == "5" and ps.installed and ps.enabled:
            _tune_awg_hardware(state, p, app)

        elif choice == "6" and ps.installed and ps.enabled:
            _awg_generate_wizard_menu(state, p, app)

        elif choice == "7" and ps.installed and ps.enabled:
            _awg_switch_version(state, p, app)

        elif choice == "8" and ps.installed:
            if confirm("Переустановить?", default=False):
                if app.protocols.reinstall(state, p.meta.name):
                    success("Переустановлено!")
                else:
                    error(_apply_error_text("Ошибка переустановки", app))
                prompt("Нажмите Enter")

        elif choice == "9" and ps.installed:
            if confirm("Вы уверены, что хотите полностью удалить AmneziaWG?", default=False):
                if app.protocols.uninstall(state, p.meta.name):
                    success("Удалено")
                    prompt("Нажмите Enter")
                    return
                error(_apply_error_text("Ошибка удаления", app))
                prompt("Нажмите Enter")


def _tune_awg_hardware(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    del state, p
    app = _application(app)
    if not confirm(
        "Применить оптимальный сетевой профиль HYDRA? Текущие значения будут сохранены",
        default=True,
    ):
        return
    info("Анализ и оптимизация VPS...")
    report = app.admin.apply_network_tuning()

    lines = []

    sysctl_changed = sum(1 for v in report["sysctl"].values() if v.get("changed"))
    lines.append("🎛️  Параметры sysctl:")
    if sysctl_changed:
        lines.append(f"     Применено {sysctl_changed} новых оптимизаций.")
    else:
        lines.append("     Все параметры sysctl уже оптимальны.")

    lines.append(
        "🚀 BBR: " + ("доступен" if report["bbr_available"] else "не поддерживается"),
    )
    lines.append(f"💾 Постоянный профиль: {report['config_path']}")
    lines.extend(f"⚠ {message}" for message in report["errors"][:5])

    panel("✅ VPS TUNING REPORT", lines)
    prompt("Нажмите Enter")


def _awg_switch_version(state: AppState, p, app: ApplicationService) -> None:
    """Ask for a generation and switch the server to it.

    The command answers False for two very different things: "the generation is already what was
    asked for" and "the apply was refused and the state was rolled back". Reporting both as "this
    version is already active" is what hid a real refusal from the operator, so the stored
    generation is read before the call to tell the two apart.
    """
    del p
    target = menu(
        [
            ("1", "AWG 2.0", "Максимальная совместимость"),
            ("2", "AWG 3.0", "Нужны совместимые клиенты"),
            ("3", "AWG 3.1", "Нужны совместимые клиенты"),
        ],
        "ВЕРСИЯ AMNEZIAWG",
    )
    selected = {"1": "2.0", "2": "3.0", "3": "3.1"}.get(target)
    if not selected or not confirm(f"Переключить сервер на AWG {selected}?", default=False):
        return

    protocol = state.protocols.get("amneziawg")
    before = str((protocol.config.get("protocol_mode") if protocol else None) or "2.0")
    try:
        changed = app.plugin_command(state, "amneziawg", "set_protocol_mode", mode=selected)
        if changed:
            success("Версия AWG применена")
        elif before == selected:
            success("Эта версия уже активна")
        else:
            error(f"Не применено: {_apply_error_text(app=app)}")
    except (RuntimeError, ValueError, OSError) as exc:
        error(f"Не удалось переключить AWG: {exc}")
    prompt("Нажмите Enter")


def _manage_awg_profiles(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    app = _application(app)
    while True:
        state = app.admin.load_state()
        clear()
        profiles = app.plugin_query(
            "amneziawg",
            "get_profiles",
            state=state,
        )
        lines = []
        for i, prof in enumerate(profiles, 1):
            lines.append(f"  {i}. {prof['label']} ({prof['interface']}) on port {prof['port']}")
            lines.append(f"     Preset: {prof['preset']}")
            lines.append(f"     Network: {prof['network']}")
        panel("📁 УПРАВЛЕНИЕ ПРОФИЛЯМИ AWG", lines)

        options = []
        has_mobile = any(prof["name"] == "mobile" for prof in profiles)
        if not has_mobile:
            options.append(("1", "➕ Добавить мобильный профиль", "Создать профиль с мобильным пресетом"))
        else:
            options.append(("2", "❌ Удалить мобильный профиль", "Удалить профиль с мобильным пресетом"))

        options.append(("0", "↩ Назад", ""))

        choice = menu(options, "AWG PROFILES")
        if choice == "0":
            break

        elif choice == "1" and not has_mobile:
            res = _awg_generate_wizard(state, p)
            if res:
                strategy, carrier = res
                carrier_str = carrier if carrier else "generic"
                preset_name = f"{strategy}:{carrier_str}"
                info(f"Создание профиля с пресетом {preset_name}...")
                if app.plugin_command(
                    state,
                    "amneziawg",
                    "add_profile",
                    name="mobile",
                    preset=preset_name,
                ):
                    success("Мобильный профиль успешно создан!")
                else:
                    error("Не удалось создать мобильный профиль")
                prompt("Нажмите Enter")

        elif choice == "2" and has_mobile:
            if confirm("Удалить мобильный профиль?", default=False):
                info("Удаление...")
                if app.plugin_command(
                    state,
                    "amneziawg",
                    "remove_profile",
                    name="mobile",
                ):
                    success("Профиль удален")
                else:
                    error("Ошибка удаления")
                prompt("Нажмите Enter")


def _rotate_awg_obfuscation(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    app = _application(app)
    profiles = app.plugin_query(
        "amneziawg",
        "get_profiles",
        state=state,
    )
    options = []
    for idx, prof in enumerate(profiles, 1):
        options.append((str(idx), f"Ротировать {prof['label']} ({prof['interface']})", f"Текущий пресет: {prof['preset']}"))
    options.append(("0", "Отмена", ""))

    choice = menu(options, "РОТАЦИЯ ОБФУСКАЦИИ")
    if choice == "0" or not choice.isdigit():
        return

    p_idx = int(choice) - 1
    if 0 <= p_idx < len(profiles):
        prof = profiles[p_idx]

        res = _awg_generate_wizard(state, p)
        if res:
            strategy, carrier = res
            carrier_str = carrier if carrier else "generic"
            preset_name = f"{strategy}:{carrier_str}"
            info("Генерация новых параметров обфускации и hot-reload...")
            if app.plugin_command(
                state,
                "amneziawg",
                "rotate_obfuscation",
                profile=prof["name"],
                preset=preset_name,
            ):
                success("Параметры успешно ротированы без downtime!")
                info("Клиенты автоматически получат новые настройки при обновлении подписки.")
            else:
                error("Ошибка ротации")
            prompt("Нажмите Enter")


def _awg_generate_wizard_menu(
    state: AppState,
    p,
    app: ApplicationService | None = None,
):
    app = _application(app)
    profiles = app.plugin_query(
        "amneziawg",
        "get_profiles",
        state=state,
    )
    options = []
    for idx, prof in enumerate(profiles, 1):
        options.append((str(idx), f"Применить к {prof['label']} ({prof['interface']})", f"Текущий пресет: {prof['preset']}"))
    options.append(("0", "Отмена", ""))

    choice = menu(options, "ВЫБЕРИТЕ ПРОФИЛЬ ДЛЯ ГЕНЕРАЦИИ")
    if choice == "0" or not choice.isdigit():
        return

    p_idx = int(choice) - 1
    if 0 <= p_idx < len(profiles):
        prof = profiles[p_idx]
        res = _awg_generate_wizard(state, p)
        if res:
            strategy, carrier = res
            carrier_str = carrier if carrier else "generic"
            preset_name = f"{strategy}:{carrier_str}"
            info("Генерация новых параметров обфускации и hot-reload...")
            if app.plugin_command(
                state,
                "amneziawg",
                "rotate_obfuscation",
                profile=prof["name"],
                preset=preset_name,
            ):
                success("Параметры успешно применены!")
                info("Клиенты автоматически получат новые настройки при обновлении подписки.")
            else:
                error(_apply_error_text("Ошибка применения параметров", app))
            prompt("Нажмите Enter")


def _awg_generate_wizard(state: AppState, p) -> tuple[str, str | None] | None:
    from hydra.plugins.amneziawg.presets import (
        CARRIER_OVERRIDES,
        STRATEGIES,
        generate_params,
        list_carriers,
        list_strategies,
    )

    del state, p

    strategies = list_strategies()
    strat_opts = []
    for idx, s in enumerate(strategies, 1):
        strat_opts.append((str(idx), s["label"], s["description"]))
    strat_opts.append(("0", "Отмена", ""))

    choice = menu(strat_opts, "ШАГ 1: ВЫБЕРИТЕ СТРАТЕГИЮ (ТИП СЕТИ)")
    if choice == "0" or not choice.isdigit():
        return None

    s_idx = int(choice) - 1
    if not (0 <= s_idx < len(strategies)):
        return None

    strategy = strategies[s_idx]["name"]
    carrier = None

    if strategy == "mobile":
        carriers = list_carriers(strategy)
        carrier_opts = []
        for idx, c in enumerate(carriers, 1):
            carrier_opts.append((str(idx), c["label"], c["description"]))
        carrier_opts.append(("0", "Отмена", ""))

        c_choice = menu(carrier_opts, "ШАГ 2: ВЫБЕРИТЕ ОПЕРАТОРА СВЯЗИ")
        if c_choice == "0" or not c_choice.isdigit():
            return None

        c_idx = int(c_choice) - 1
        if not (0 <= c_idx < len(carriers)):
            return None

        carrier = carriers[c_idx]["name"]
        if carrier == "generic":
            carrier = None

    while True:
        params = generate_params(strategy=strategy, carrier=carrier)

        strat_label = STRATEGIES[strategy].label
        carrier_label = "Универсальный мобильный"
        if carrier:
            carrier_label = CARRIER_OVERRIDES[carrier].label
        elif strategy != "mobile":
            carrier_label = "Не требуется (проводной/stealth)"

        lines = [
            f"  Стратегия:  {strat_label}",
            f"  Оператор:   {carrier_label}",
            "",
            f"  Jc   = {params['Jc']:<6}  S1 = {params['S1']:<6}  H1 = {params['H1']}",
            f"  Jmin = {params['Jmin']:<6}  S2 = {params['S2']:<6}  H2 = {params['H2']}",
            f"  Jmax = {params['Jmax']:<6}  S3 = {params['S3']:<6}  H3 = {params['H3']}",
            f"                  S4 = {params['S4']:<6}  H4 = {params['H4']}",
            "",
            f"  I1   = {params['I1'] if params['I1'] else 'Отсутствует'}",
            "",
            f"  {GREEN}ⓘ{NC}  S1({params['S1']}) + 56 = {int(params['S1'])+56} != S2({params['S2']}) — сигнатура WireGuard устранена",
            f"  {GREEN}ⓘ{NC}  Заголовки H1-H4 полностью уникальны и рандомизированы",
        ]

        clear()
        panel("🎲 СГЕНЕРИРОВАННЫЕ ПАРАМЕТРЫ ОБФУСКАЦИИ", lines)

        confirm_opts = [
            ("1", "✅ Применить эти параметры", "Сохранить и перезапустить туннель с ними"),
            ("2", "🔄 Перегенерировать", "Сгенерировать другие случайные значения"),
            ("0", "❌ Отмена", "Выйти без сохранения"),
        ]

        ans = menu(confirm_opts, "ПОДТВЕРЖДЕНИЕ ГЕНЕРАЦИИ")
        if ans == "1":
            return strategy, carrier
        elif ans == "2":
            continue
        else:
            return None


__all__ = [
    "_awg_generate_wizard",
    "_awg_generate_wizard_menu",
    "_awg_switch_version",
    "_manage_awg_profiles",
    "_menu_amneziawg",
    "_rotate_awg_obfuscation",
    "_tune_awg_hardware",
]
