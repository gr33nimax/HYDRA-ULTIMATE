"""hydra/ui/plugin_managers/warp.py — TUI-консоль управления Cloudflare WARP."""

from __future__ import annotations

from hydra.core.state_models import AppState, PluginState
from hydra.services.application import ApplicationService
from hydra.ui.plugin_managers._warp_routing import (
    _external_sources,
    _menu_number,
    _menu_routing_rules,
    _menu_rules_lists,
    _show_diagnostic_info,
    _warp_observation,
)
from hydra.ui.tui import (
    BLUE,
    BOLD,
    CYAN,
    DIM,
    GREEN,
    NC,
    RED,
    YELLOW,
    clear,
    confirm,
    error,
    info,
    menu,
    panel,
    prompt,
    success,
    warn,
)


def _menu_geo_profiles(
    state: AppState,
    ps,
    app: ApplicationService,
) -> None:
    while True:
        clear()
        observation = _warp_observation(app)
        profile_directory = str(observation.get("profile_directory", ""))
        profile_rows = sorted(
            (row for row in observation.get("profiles", []) if isinstance(row, dict) and row.get("name")),
            key=lambda row: str(row["name"]),
        )
        profiles = [str(row["name"]) for row in profile_rows]
        list_targets = ps.config.setdefault("list_targets", {})

        status_lines = [
            f"  {BOLD}Каталог профилей:{NC} {profile_directory}",
            "  Для добавления нового релея загрузите .conf файл в этот каталог.",
            "  " + "─" * 60,
        ]

        if not profiles:
            status_lines.append(f"  {YELLOW}Нет обнаруженных профилей релеев.{NC}")
            status_lines.append("  Доступен только стандартный дефолтный WARP.")
        else:
            for idx, row in enumerate(profile_rows, 1):
                name = str(row["name"])
                is_amnezia = bool(row.get("is_amnezia"))
                h4_warning = bool(row.get("h4_warning"))

                type_str = f"{CYAN}AmneziaWG{NC}" if is_amnezia else f"{BLUE}WireGuard{NC}"
                warn_str = f" {RED}(⚠ H4 > 255){NC}" if h4_warning else ""

                mapped_lists = []
                for k, target in list_targets.items():
                    if target == f"warp_{name}":
                        list_name = k.split(":", 1)[1]
                        mapped_lists.append(list_name)

                routes_str = (
                    f"Направлены списки: {', '.join(mapped_lists)}" if mapped_lists else "Нет привязанных списков"
                )

                status_lines.append(
                    f"  {idx}. {BOLD}warp_{name:<12}{NC} [{type_str}]{warn_str} │ {DIM}{routes_str}{NC}"
                )

        panel("⚙️ УПРАВЛЕНИЕ ПРОФИЛЯМИ РЕЛЕЕВ", status_lines)

        options = []
        if profiles:
            options.append(("1", "🗑️  Удалить файл профиля релея", "Удалить .conf файл с диска"))
        options.append(("2", "💡 Показать инструкцию по установке", "Как получить конфиг и скопировать на сервер"))
        options.append(("0", "↩ Назад", ""))

        choice = menu(options, "ПРОФИЛИ РЕЛЕЕВ")
        if choice == "0":
            break

        elif choice == "1" and profiles:
            opts_prof = []
            for i, name in enumerate(profiles, start=1):
                opts_prof.append((str(i), name, f"УДАЛИТЬ {name}.conf"))
            opts_prof.append(("0", "Назад", ""))

            p_choice = menu(opts_prof, "ВЫБЕРИТЕ ПРОФИЛЬ ДЛЯ УДАЛЕНИЯ")
            index = _menu_number(p_choice)
            if index is None:
                continue
            idx = index - 1
            if 0 <= idx < len(profiles):
                name = profiles[idx]
                if any(target == f"warp_{name}" for target in list_targets.values()):
                    error("Сначала перенаправьте списки с этого релея через настройки маршрутизации.")
                    prompt("Нажмите Enter для продолжения")
                    continue
                if confirm(f"Вы действительно хотите удалить релей '{name}' ({name}.conf)?", default=False):
                    app.plugin_action(
                        "warp",
                        "delete_local_profile",
                        name=name,
                    )
                    success(f"Релей warp_{name} успешно удален.")
                    if ps.enabled:
                        info("Обновляю конфигурацию Sing-Box...")
                        if not app.apply(state):
                            error("Ошибка применения нового конфига.")
                            _show_diagnostic_info(app)
                prompt("Нажмите Enter для продолжения")

        elif choice == "2":
            clear()
            lines = [
                f"  {BOLD}Как настроить гео-WARP релей:{NC}",
                "",
                "  1. Сгенерируйте профиль через Telegram-бота",
                f"     {GREEN}@warp_generator_bot{NC} или сайт.",
                "  2. Скачайте полученный .conf файл",
                "     (например, 'russia.conf' или 'finland.conf').",
                "  3. Подключитесь к VPS по SFTP (FileZilla, WinSCP и др.).",
                "  4. Скопируйте файл в каталог на сервере:",
                f"     {GREEN}{profile_directory}{NC}",
                "     Имя файла (без .conf) будет именем релея.",
                "  5. Свяжите нужные списки правил с этим релеем в меню",
                "     'Настройка маршрутизации'.",
                "  6. Включите WARP для применения конфигурации.",
                "",
                f"  {BOLD}Важно:{NC} Имя файла должно содержать только",
                "  английские буквы, цифры и дефис.",
                "  Пример: russia.conf, finland.conf, nl-amsterdam.conf",
            ]
            panel("ИНСТРУКЦИЯ ПО УСТАНОВКЕ", lines)
            prompt("Нажмите Enter, чтобы вернуться")


def _label(selected: object) -> str:
    if isinstance(selected, dict) and selected.get("address") and selected.get("port"):
        return f"{selected['address']}:{selected['port']}"
    return "автоматический выбор"


def _result_lines(rows: list[dict], selected: object, *, page: int) -> list[str]:
    start = page * 20
    shown = rows[start : start + 20]
    pages = (len(rows) + 19) // 20
    lines = [
        f"  Рабочих адресов: {len(rows)} · страница {page + 1} из {pages}",
        f"  Сейчас: {_label(selected)}",
        "  " + "─" * 50,
        "   №  АДРЕС                    ЗАДЕРЖКА  ПОТЕРИ  УЗЕЛ",
    ]
    for index, row in enumerate(shown, start + 1):
        address = _label(row)
        current = (
            " ← выбран сейчас"
            if isinstance(selected, dict)
            and row["address"] == selected.get("address")
            and row["port"] == selected.get("port")
            else ""
        )
        lines.append(
            f"  {index:>2}. {address:<24} {row['ping_ms']:>5g} мс  {row['loss_percent']:>3}%  {row['node']}{current}"
        )
    lines.extend(
        [
            "  " + "─" * 50,
            "  Смена адреса не гарантирует смену страны выхода.",
            "  Номер — выбрать · [n]/[p] — страницы",
            "  [r] — повторить поиск · [0] — назад",
        ]
    )
    return lines


def _switch(
    state: AppState, app: ApplicationService, *, address: str, port: int, measurement: dict | None = None
) -> bool:
    selected = state.protocols["warp"].config.get("masque_endpoint")
    if selected == ({"address": address, "port": port} if address else None):
        info("Этот адрес уже выбран.")
        prompt("Нажмите Enter для продолжения")
        return False
    clear()
    lines = [
        f"  Сейчас: {_label(selected)}",
        f"  Новый адрес: {address}:{port}" if address else "  Новый режим: автоматический выбор",
    ]
    if measurement is not None:
        lines.append(f"  Поиск: {measurement['ping_ms']:g} мс · {measurement['loss_percent']}% потерь")
    lines.extend(["  " + "─" * 50, "  Если адрес не заработает, прежний выбор вернётся."])
    panel("ПЕРЕКЛЮЧИТЬ WARP?", lines)
    if not confirm("Переключить?", default=False):
        return False
    try:
        changed = app.plugin_command(state, "warp", "set_masque_endpoint", address=address, port=port)
    except Exception:
        error("Прежний выбор не удалось подтвердить — WARP может быть недоступен.")
        prompt("Нажмите Enter для продолжения")
        return False
    if changed:
        if not state.protocols["warp"].enabled:
            success("Адрес сохранён; WARP выключен.")
        elif address:
            success(f"WARP подключён к {address}:{port}.")
        else:
            success("Автоматический выбор восстановлен.")
    else:
        error("Новый адрес не заработал. Прежний выбор восстановлен.")
    prompt("Нажмите Enter для продолжения")
    return changed


def _results(state: AppState, app: ApplicationService, rows: list[dict]) -> bool:
    page = 0
    while True:
        clear()
        panel(
            "РЕЗУЛЬТАТЫ ПОИСКА WARP",
            _result_lines(rows, state.protocols["warp"].config.get("masque_endpoint"), page=page),
        )
        choice = prompt("Номер адреса", "0").strip().lower()
        if choice == "0":
            return False
        if choice == "r":
            return True
        if choice == "n":
            page = min(page + 1, (len(rows) - 1) // 20)
        elif choice == "p":
            page = max(page - 1, 0)
        else:
            try:
                index = int(choice)
            except ValueError:
                index = 0
            if 1 <= index <= len(rows):
                row = rows[index - 1]
                if _switch(state, app, address=row["address"], port=row["port"], measurement=row):
                    return False
                continue
            warn("Такого номера нет.")
            prompt("Нажмите Enter для продолжения")


def _install_scout(app: ApplicationService) -> bool:
    if not confirm("Скачать и установить warpscout с GitHub?", default=False):
        return False
    try:
        app.plugin_action("warp", "install_warpscout_binary")
    except Exception:
        error("Не удалось установить warpscout.")
        prompt("Нажмите Enter для продолжения")
        return False
    success("warpscout установлен.")
    prompt("Нажмите Enter для продолжения")
    return True


def _remove_scout(app: ApplicationService) -> None:
    if not confirm("Удалить warpscout с VPS?", default=False):
        return
    try:
        app.plugin_action("warp", "remove_warpscout_binary")
    except Exception:
        error("Не удалось удалить warpscout.")
        prompt("Нажмите Enter для продолжения")
        return
    success("warpscout удалён.")
    prompt("Нажмите Enter для продолжения")


def _scan(state: AppState, app: ApplicationService) -> None:
    status = app.plugin_query("warp", "masque_scanner_status")
    if not status["installed"]:
        panel(
            "WARPSCOUT НЕ УСТАНОВЛЕН",
            [
                "  Для поиска адресов нужен сканер warpscout.",
                "  Он ставится и удаляется здесь же, в меню WARP.",
            ],
        )
        if not _install_scout(app):
            return
        status = app.plugin_query("warp", "masque_scanner_status")
        if not status["installed"]:
            return
    if not status["account_ready"]:
        panel(
            "ПОДГОТОВКА ПОИСКА WARP",
            [
                "  Для поиска нужен отдельный аккаунт warpscout.",
                "  Рабочее устройство WARP в Hydra не меняется.",
            ],
        )
        if not confirm("Создать аккаунт для поиска?", default=False):
            return
        try:
            app.plugin_action("warp", "register_masque_scanner")
        except Exception:
            error("Не удалось подготовить поиск WARP.")
            prompt("Нажмите Enter для продолжения")
            return
    if not confirm("Проверить адреса с этой VPS? Текущий WARP не изменится.", default=False):
        return
    while True:
        clear()
        panel(
            "ПОИСК АДРЕСОВ WARP",
            ["  Проверяю MASQUE и передачу данных...", "  Текущий WARP не меняется. Ctrl+C — остановить поиск."],
        )
        try:
            rows = app.plugin_action("warp", "scan_masque_endpoints")
        except KeyboardInterrupt:
            warn("Поиск остановлен. Текущий адрес не изменён.")
            prompt("Нажмите Enter для продолжения")
            return
        except Exception:
            error("Поиск не удался. Текущий адрес не изменён.")
            prompt("Нажмите Enter для продолжения")
            return
        if not rows:
            warn("Рабочих адресов не найдено. Текущий адрес не изменён.")
            prompt("Нажмите Enter для продолжения")
            return
        if not _results(state, app, rows):
            return


def _menu_masque(state: AppState, app: ApplicationService) -> None:
    while True:
        clear()
        selected = state.protocols["warp"].config.get("masque_endpoint")
        installed = app.plugin_query("warp", "masque_scanner_status")["installed"]
        panel(
            "СЕРВЕР ПОДКЛЮЧЕНИЯ WARP",
            [
                f"  Режим: {'выбран вручную' if selected else 'автоматический'}",
                f"  Адрес: {_label(selected)}",
                f"  Сканер: {'warpscout установлен' if installed else 'не установлен'}",
                f"  WARP: {'включён' if state.protocols['warp'].enabled else 'выключен'}",
            ],
        )
        scout_option = (
            ("3", "Удалить warpscout", "Убрать сканер MASQUE с VPS")
            if installed
            else ("3", "Установить warpscout", "Скачать сканер MASQUE с GitHub")
        )
        choice = menu(
            [
                ("1", "Найти рабочие адреса", "Проверить MASQUE с этой VPS, не меняя WARP"),
                (
                    "2",
                    "Вернуть автоматический выбор",
                    "Ядро снова само выберет адрес" if selected else "Уже используется",
                ),
                scout_option,
                ("0", "Назад", ""),
            ],
            "СЕРВЕР ПОДКЛЮЧЕНИЯ WARP",
        )
        if choice == "0":
            return
        if choice == "1":
            _scan(state, app)
        elif choice == "2" and selected:
            _switch(state, app, address="", port=0)
        elif choice == "3":
            if installed:
                _remove_scout(app)
            else:
                _install_scout(app)


def _runtime(app: ApplicationService):
    status = app.protocols.status("warp")
    observation = _warp_observation(app)
    profile_rows = observation.get("profiles", [])
    profiles = sorted(str(row["name"]) for row in profile_rows if isinstance(row, dict) and row.get("name"))
    destinations = [
        "direct",
        "warp",
        *(f"warp_{profile}" for profile in profiles),
    ]
    return (
        status,
        profiles,
        destinations,
        _external_sources(app),
    )


def _route_name(
    key: str,
    external_sources: dict[str, dict[str, str]],
) -> str:
    if key.startswith("ext:"):
        source = key.split(":", 1)[1]
        return external_sources.get(source, {}).get("name", source) + " (внешн.)"
    return key.split(":", 1)[1] + " (локал.)"


def _status_lines(
    status,
    profiles: list[str],
    destinations: list[str],
    list_targets: dict,
    external_sources: dict[str, dict[str, str]],
) -> list[str]:
    lines = [
        f"  Статус:      {(GREEN + '● активен') if status.running else (DIM + '○ остановлен (выключен)')}{NC}",
        f"  Включён:     {GREEN if status.enabled else DIM}{'да' if status.enabled else 'нет'}{NC}",
        "  " + "─" * 45,
        f"  {BOLD}Точки выхода (Egress):{NC}",
        f"  • direct:         {GREEN}работает{NC}",
        f"  • warp (MASQUE):  {GREEN if status.enabled else DIM}{'включён' if status.enabled else 'выключен'}{NC}",
    ]
    lines.extend(
        f"  • warp_{profile}:       {CYAN}{'активен (релей)' if status.enabled else 'настроен (не активен)'}{NC}"
        for profile in profiles
    )
    lines.extend(
        [
            "  " + "─" * 45,
            f"  {BOLD}Маршруты списков правил:{NC}",
        ]
    )
    if not status.enabled:
        lines.append(
            f"  {YELLOW}WARP выключен: маршруты WARP сейчас не применяются.{NC}",
        )
    # Маршрут в direct не маршрут: трафик и так идёт мимо WARP, и в списке он только
    # занимает чужое место. Само правило остаётся в конфиге — скрыт только показ.
    active = [
        (key, target)
        for key, target in list_targets.items()
        if target and target not in ("none", "direct")
    ]
    for key, target in active:
        if target not in destinations:
            rendered_target = f"{target} (недоступен)"
            color = RED
        elif not status.enabled:
            rendered_target = f"{target} (не применяется)"
            color = DIM
        else:
            rendered_target = target
            color = GREEN
        lines.append(
            f"  • {_route_name(key, external_sources):<22} → {color}{rendered_target}{NC}",
        )
    if not active:
        lines.append(
            f"  {YELLOW}Нет маршрутов через WARP. Настройте их ниже.{NC}",
        )
    return lines


def _options(
    status,
) -> list[tuple[str, str, str]]:
    if not status.installed:
        options = [
            (
                "1",
                "🔧 Установить WARP",
                "Подготовить транспорт и заранее загрузить списки правил",
            ),
        ]
    else:
        options = [
            (
                "1",
                f"{'⏸️  Выключить' if status.enabled else '▶️  Включить'} WARP",
                "Переключить статус службы в Sing-Box",
            ),
            (
                "2",
                "📋 Управление списками правил",
                "Добавление/редактирование локальных и внешних списков",
            ),
            (
                "3",
                "🔀 Настройка маршрутизации",
                "Связать списки правил с точками выхода (WARP/релеи)",
            ),
            (
                "4",
                "🌐 Сервер подключения WARP",
                "Найти адрес или вернуть автоматический выбор",
            ),
            (
                "5",
                "⚙️ Управление профилями релеев",
                "Добавить/удалить кастомные профили релеев",
            ),
            (
                "6",
                "🔄 Обновить внешние списки сейчас",
                "Загрузить свежие списки правил с GitHub",
            ),
            ("-", "", ""),
            (
                "8",
                "🔄 Переустановить",
                "Переустановка с сохранением маршрутов",
            ),
            (
                "9",
                "❌ Удалить",
                "Снять маршруты, кэш правил и остатки прежнего установщика",
            ),
        ]
    options.append(("0", "↩ Назад", ""))
    return options


def _install(state: AppState, app: ApplicationService) -> None:
    info("Устанавливаю WARP...")
    if app.protocols.install(state, "warp"):
        success("WARP установлен и готов к работе.")
    else:
        error("Ошибка при установке.")
    prompt("Нажмите Enter для продолжения")


def _reinstall(state: AppState, app: ApplicationService) -> None:
    warn("ПЕРЕУСТАНОВКА WARP!")
    if confirm("Продолжить?", default=False):
        info("Восстанавливаю установку с сохранением маршрутов...")
        if app.protocols.reinstall(state, "warp"):
            success("Успешно переустановлено!")
        else:
            error("Ошибка при переустановке.")
    prompt("Нажмите Enter для продолжения")


def _uninstall(state: AppState, app: ApplicationService) -> None:
    warn("ПОЛНОЕ УДАЛЕНИЕ WARP!")
    if confirm("Вы уверены?", default=False):
        info("Удаляю...")
        if not app.protocols.disable(state, "warp"):
            error("Не удалось отключить WARP перед удалением.")
        elif app.protocols.uninstall(state, "warp"):
            success("WARP полностью удалён.")
        else:
            error("Ошибка при удалении.")
    prompt("Нажмите Enter для продолжения")


def _toggle(
    state: AppState,
    app: ApplicationService,
    status,
) -> None:
    info("Выключаю WARP..." if status.enabled else "Включаю WARP...")
    changed = app.protocols.disable(state, "warp") if status.enabled else app.protocols.enable(state, "warp")
    if changed:
        success(
            "WARP успешно выключен." if status.enabled else "WARP успешно включен.",
        )
    else:
        error(
            "Ошибка при выключении WARP." if status.enabled else "Ошибка при включении WARP.",
        )
        _show_diagnostic_info(app)
    prompt("Нажмите Enter для продолжения")


def _update_external_rules(
    state: AppState,
    app: ApplicationService,
    plugin_state: PluginState,
) -> None:
    info("Обновляю внешние списки правил...")
    ok, message = app.plugin_action(
        "warp",
        "update_external_rules",
        state=state,
    )
    if ok:
        success(message)
        if plugin_state.enabled:
            info("Применяю новые правила в Sing-Box...")
            if not app.apply(state):
                error("Ошибка применения нового конфига.")
                _show_diagnostic_info(app)
    else:
        error(message)
    prompt("Нажмите Enter для продолжения")


def _dispatch(
    choice: str,
    state: AppState,
    app: ApplicationService,
    plugin_state: PluginState,
    status,
    destinations: list[str],
) -> None:
    if choice == "1":
        if status.installed:
            _toggle(state, app, status)
        else:
            _install(state, app)
    elif choice == "2" and status.installed:
        _menu_rules_lists(state, plugin_state, app)
    elif choice == "3" and status.installed:
        _menu_routing_rules(
            state,
            plugin_state,
            destinations,
            app,
        )
    elif choice == "4" and status.installed:
        _menu_masque(state, app)
    elif choice == "5" and status.installed:
        _menu_geo_profiles(state, plugin_state, app)
    elif choice == "6" and status.installed:
        _update_external_rules(state, app, plugin_state)
    elif choice == "8" and status.installed:
        _reinstall(state, app)
    elif choice == "9" and status.installed:
        _uninstall(state, app)


def run(state: AppState, app: ApplicationService) -> None:
    plugin_state = state.protocols.setdefault("warp", PluginState())
    if not plugin_state.config:
        plugin_state.config = {}
    while True:
        clear()
        (
            status,
            profiles,
            destinations,
            external_sources,
        ) = _runtime(app)
        plugin_state.config.setdefault("local_lists", {})
        list_targets = plugin_state.config.get("list_targets")
        if not isinstance(list_targets, dict):
            list_targets = {}
            plugin_state.config["list_targets"] = list_targets
        panel(
            "🌐 УПРАВЛЕНИЕ WARP ROUTING & RELAYS",
            _status_lines(
                status,
                profiles,
                destinations,
                list_targets,
                external_sources,
            ),
        )
        choice = menu(
            _options(status),
            "УПРАВЛЕНИЕ WARP",
        )
        if choice == "0":
            return
        _dispatch(
            choice,
            state,
            app,
            plugin_state,
            status,
            destinations,
        )


def menu_warp(
    state: AppState,
    app: ApplicationService,
) -> None:
    """Интерактивное меню управления Cloudflare WARP."""
    run(state, app)


__all__ = ["menu_warp", "run"]
