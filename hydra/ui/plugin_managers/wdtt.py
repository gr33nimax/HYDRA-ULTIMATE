"""hydra/ui/plugin_managers/wdtt.py — TUI-консоль управления qWDTT."""
from __future__ import annotations

import secrets
from datetime import datetime

from hydra.core.errors import HostOperationError
from hydra.core.state_models import AppState, get_protocol
from hydra.plugins.wdtt.plugin import (
    DEFAULT_DTLS_PORT,
    DEFAULT_WG_PORT,
    LOCAL_TUN_PORT,
    SERVICE_NAME,
)
from hydra.services.application import ApplicationService
from hydra.ui.protocol_ui import protocol_menu_title, protocol_status_panel
from hydra.ui.tui import (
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
    title,
    warn,
)


def _load_passwords(app: ApplicationService) -> dict:
    return app.plugin_query("wdtt", "password_registry")


def _save_passwords(
    data: dict,
    app: ApplicationService,
) -> None:
    app.plugin_action("wdtt", "save_password_registry", data=data)


def _hot_reload(app: ApplicationService) -> bool:
    return bool(app.plugin_action("wdtt", "hot_reload"))


def _get_server_ip(app: ApplicationService) -> str:
    return str(app.plugin_query("wdtt", "public_server_ip"))


def _save_link_to_file(
    link: str,
    filename: str,
    app: ApplicationService,
) -> None:
    try:
        path = app.plugin_action(
            "wdtt",
            "save_client_link",
            link=link,
            filename=filename,
        )
        print(
            f"\n  {DIM}📄 Ссылка сохранена в файл: "
            f"{NC}{CYAN}{path}{NC}",
        )
    except Exception:
        pass


def _diagnostic_output(
    app: ApplicationService,
    command: list[str],
    empty_message: str,
    timeout: int = 5,
) -> str:
    """Run a read-only diagnostic command without freezing the TUI."""
    try:
        result = app.admin.run_command(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except HostOperationError:
        return (
            f"Команда не ответила за {timeout} сек. "
            "Вывод пропущен."
        )
    except FileNotFoundError:
        return f"Команда {command[0]} не найдена."
    except OSError as exc:
        return f"Не удалось выполнить {command[0]}: {exc}"
    except Exception:
        return (
            f"Команда не ответила за {timeout} сек. "
            "Вывод пропущен."
        )
    return (result.stdout or result.stderr or empty_message).strip()


# ── Установка / настройка ────────────────────────────────────────────────────
def _preserve_existing(app: ApplicationService) -> bool | None:
    if not app.protocols.status("wdtt").installed:
        return True
    warn("qWDTT уже установлен.")
    choice = menu(
        [
            (
                "1",
                "Переустановить с сохранением паролей и конфига",
                "",
            ),
            (
                "2",
                "Установить полностью заново (сбросить пароли)",
                "",
            ),
            ("0", "Отмена", ""),
        ],
        "ПЕРЕУСТАНОВКА",
    )
    if choice == "0" or not choice:
        return None
    return choice != "2"


def _existing_settings(
    app: ApplicationService,
    *,
    preserve: bool,
) -> dict[str, object]:
    settings: dict[str, object] = {
        "main_password": "",
        "dtls_port": DEFAULT_DTLS_PORT,
        "wg_port": DEFAULT_WG_PORT,
        "admin_id": "",
        "bot_token": "",
    }
    if not preserve:
        return settings
    runtime = app.plugin_query("wdtt", "observe_runtime")
    passwords = _load_passwords(app)
    settings.update(
        {
            "main_password": passwords.get(
                "main_password",
                runtime.main_password,
            ),
            "dtls_port": runtime.dtls_port,
            "wg_port": runtime.wg_port,
            "admin_id": passwords.get("admin_id", runtime.admin_id),
            "bot_token": passwords.get("bot_token", runtime.bot_token),
        },
    )
    return settings


def _port(label: str, default: object) -> int | None:
    value = prompt(label, default=str(default)).strip()
    if not value.isdigit() or not 1 <= int(value) <= 65535:
        error(f"Некорректный порт: {value} (допустимо 1..65535)")
        prompt("Нажмите Enter...")
        return None
    return int(value)


def _port_conflicts(state: AppState, *ports: int) -> list[str]:
    targets = set(ports)
    conflicts: list[str] = []
    for name, protocol in state.protocols.items():
        if name == "wdtt" or not protocol or not protocol.enabled:
            continue
        cfg = getattr(protocol, "config", {})
        if protocol.port in targets or (
            isinstance(cfg, dict) and targets & {cfg.get("dtls_port"), cfg.get("wg_port")}
        ):
            conflicts.append(name)
    if state.network and targets & {state.network.dnscrypt_port, state.network.tproxy_port}:
        conflicts.append("network")
    return conflicts


def _collect_settings(
    current: dict[str, object],
    state: AppState | None = None,
) -> dict[str, object] | None:
    main_password = prompt(
        "Главный пароль (оставьте пустым для автогенерации)",
        default=str(current["main_password"]),
    )
    if not main_password:
        main_password = (
            str(current["main_password"])
            or secrets.token_urlsafe(16)
        )
    dtls_port = _port(
        "UDP порт DTLS (входящий от TURN-сервера)",
        current["dtls_port"],
    )
    if dtls_port is None:
        return None
    wg_port = _port(
        "UDP порт WireGuard (внутренний)",
        current["wg_port"],
    )
    if wg_port is None:
        return None
    if dtls_port == wg_port:
        error("Порты DTLS и WireGuard не должны совпадать!")
        prompt("Нажмите Enter...")
        return None
    if state is not None:
        conflicts = _port_conflicts(state, dtls_port, wg_port)
        if conflicts:
            error(f"Порт уже занят: {', '.join(conflicts)}!")
            prompt("Нажмите Enter...")
            return None
    admin_id = prompt(
        "Telegram Admin ID (для управления паролями, пропустить)",
        default=str(current["admin_id"] or ""),
    )
    bot_token = ""
    if admin_id:
        bot_token = prompt(
            "Telegram Bot Token (для управления паролями, пропустить)",
            default=str(current["bot_token"] or ""),
        )
    return {
        "main_password": main_password,
        "dtls_port": dtls_port,
        "wg_port": wg_port,
        "admin_id": admin_id,
        "bot_token": bot_token,
    }


def _client_link(
    server_ip: str,
    dtls_port: int,
    password: str,
    *,
    vk_hash: str | list[str] = "ВК_ХЕШ_ЗВОНКА",
) -> str:
    from hydra.plugins.wdtt.call_pool import build_qwdtt_link

    hashes = vk_hash if isinstance(vk_hash, list) else [vk_hash]
    return build_qwdtt_link(
        server_ip,
        dtls_port,
        password,
        hashes,
        local_port=LOCAL_TUN_PORT,
    )


def _run_install(
    state: AppState,
    app: ApplicationService,
) -> None:
    clear()
    title("Установка / Настройка qWDTT")
    preserve = _preserve_existing(app)
    if preserve is None:
        return
    current = _existing_settings(app, preserve=preserve)
    print(
        f"\n  {CYAN}"
        f"--- Настройка портов и паролей ---{NC}\n",
    )
    settings = _collect_settings(current, state)
    if settings is None:
        return
    protocol = get_protocol(state, "wdtt")
    protocol.config.update(settings)
    app.admin.save_state(state)
    info(
        "Сборка wdtt-server из исходников "
        "(это может занять 1-2 минуты)...",
    )
    if not app.protocols.install(state, "wdtt"):
        error("Не удалось скомпилировать или запустить wdtt-server.")
        prompt("Нажмите Enter...")
        return
    try:
        enabled = bool(app.protocols.enable(state, "wdtt"))
    except RuntimeError as exc:
        error(f"Не удалось запустить qWDTT: {exc}")
        prompt("Нажмите Enter...")
        return
    if not enabled:
        error("Не удалось активировать и запустить службу qWDTT.")
        prompt("Нажмите Enter...")
        return
    success("Установка и запуск qWDTT завершены успешно!")
    server_ip = state.network.server_ip or _get_server_ip(app)
    link = _client_link(
        server_ip,
        int(settings["dtls_port"]),
        str(settings["main_password"]),
    )
    panel(
        "БЫСТРАЯ ССЫЛКА",
        [
            "Ссылка qwdtt:// для импорта в Android-клиент:",
            "Замените ВК_ХЕШ_ЗВОНКА на хеш "
            "из ссылки vk.com/call/join/ХЕШ",
        ],
    )
    print(f"\n  {YELLOW}{link}{NC}\n")
    _save_link_to_file(link, "qwdtt_link.txt", app)
    prompt("Нажмите Enter...")


# ── Управление временными паролями ───────────────────────────────────────────
def _device_count(entry: dict) -> int:
    device_ids = entry.get("device_ids", [])
    if device_ids:
        return len(device_ids)
    return 1 if entry.get("device_id") else 0


def _password_status(
    entry: dict,
    *,
    expired: bool,
) -> str:
    if entry.get("is_deactivated", False):
        return f"{RED}отключён{NC}"
    if expired:
        return f"{YELLOW}истёк{NC}"
    return f"{GREEN}активен{NC}"


def _password_lines(
    data: dict,
    app: ApplicationService,
) -> list[str]:
    passwords = data.get("passwords", {})
    lines = [
        f"  Главный пароль:    {data.get('main_password', '—')}",
        f"  Временных паролей: {len(passwords)} / 10",
        "───────────────────────────────────────────────",
    ]
    active = [
        (
            password,
            entry,
            bool(
                entry.get("expires_at", 0) > 0
                and app.monitoring.now() > entry.get("expires_at", 0)
            ),
        )
        for password, entry in passwords.items()
        if entry
    ]
    if not active:
        lines.append(f"  {YELLOW}Временных паролей нет.{NC}")
        return lines
    lines.extend(
        [
            (
                f"  {BOLD}{CYAN}"
                f"{'Пароль':<18} {'Истекает':<14} {'Уст.':<6} "
                f"{'Статус'}{NC}"
            ),
            "  " + "─" * 46,
        ],
    )
    for password, entry, expired in active:
        expires = entry.get("expires_at", 0)
        expires_label = (
            "бессрочный"
            if expires == 0
            else datetime.fromtimestamp(expires).strftime("%d.%m.%Y")
        )
        devices = _device_count(entry)
        maximum = entry.get("max_devices", 1) or 1
        status = _password_status(entry, expired=expired)
        lines.append(
            f"  {CYAN}{password[:16]:<18}{NC} "
            f"{DIM}{expires_label:<14}{NC} "
            f"{devices}/{maximum:<4} {status}",
        )
    return lines


def _new_password_entry(
    app: ApplicationService,
    *,
    days: int,
    max_devices: int,
    vk_hash: str,
) -> tuple[str, dict]:
    alphabet = (
        "ABCDEFGHJKLMNPQRSTUVWXYZ"
        "abcdefghjkmnpqrstuvwxyz"
        "23456789"
    )
    password = "".join(secrets.choice(alphabet) for _ in range(16))
    expires_at = int(app.monitoring.now() + (days * 86_400))
    return password, {
        "device_ids": [],
        "max_devices": max_devices,
        "expires_at": expires_at,
        "down_bytes": 0,
        "up_bytes": 0,
        "vk_hash": vk_hash,
        "ports": "",
        "is_deactivated": False,
    }


def _create_password_wizard(
    state: AppState,
    app: ApplicationService,
) -> None:
    clear()
    title("Создание временного пароля")
    raw_days = prompt("Дней действия (1-365)", default="30")
    days = int(raw_days) if raw_days.isdigit() else 30
    days = max(1, min(365, days))
    raw_devices = prompt(
        "Макс. устройств (1-10)",
        default="1",
    )
    max_devices = int(raw_devices) if raw_devices.isdigit() else 1
    max_devices = max(1, min(10, max_devices))
    vk_hash = prompt("VK хеш звонка (пропустить)").strip()

    data = _load_passwords(app)
    passwords = data.setdefault("passwords", {})
    if len(passwords) >= 10:
        error("Превышен лимит: максимум 10 паролей!")
        prompt("Нажмите Enter...")
        return
    password, entry = _new_password_entry(
        app,
        days=days,
        max_devices=max_devices,
        vk_hash=vk_hash,
    )
    passwords[password] = entry
    _save_passwords(data, app)
    _hot_reload(app)
    success("Пароль успешно создан и применён!")

    server_ip = state.network.server_ip or _get_server_ip(app)
    protocol = get_protocol(state, "wdtt")
    link = _client_link(
        server_ip,
        protocol.config.get("dtls_port", DEFAULT_DTLS_PORT),
        password,
        vk_hash=vk_hash or "ВК_ХЕШ",
    )
    expires_label = datetime.fromtimestamp(
        entry["expires_at"],
    ).strftime("%d.%m.%Y")
    panel(
        "ПАРАМЕТРЫ ПОДКЛЮЧЕНИЯ",
        [
            f"Временный пароль: {YELLOW}{password}{NC}",
            f"Действует до:     {expires_label}",
            f"Устройств:        {max_devices}",
            "",
            "Ссылка qwdtt:// для клиента:",
        ],
    )
    print(f"\n  {YELLOW}{link}{NC}\n")
    _save_link_to_file(
        link,
        f"link_{password[:8]}.txt",
        app,
    )
    prompt("Нажмите Enter...")


def _password_selection(
    passwords: dict,
    *,
    title: str,
    include_hash: bool,
) -> str | None:
    password_list = list(passwords)
    options = []
    for index, password in enumerate(password_list, 1):
        detail = ""
        if include_hash:
            vk_hash = passwords[password].get("vk_hash", "") or "—"
            detail = f"хеш: {vk_hash[:15]}"
        options.append((str(index), password[:16], detail))
    options.append(("0", "Отмена", ""))
    choice = menu(options, title)
    if choice == "0" or not choice:
        return None
    try:
        index = int(choice) - 1
    except ValueError:
        error("Неверный ввод.")
        return None
    if not 0 <= index < len(password_list):
        return None
    return password_list[index]


def _show_password_link_wizard(
    state: AppState,
    passwords: dict,
    app: ApplicationService,
) -> None:
    if not passwords:
        warn("Нет созданных паролей.")
        prompt("Нажмите Enter...")
        return
    clear()
    title("Показать ссылку для пароля")
    password = _password_selection(
        passwords,
        title="ВЫБЕРИТЕ ПАРОЛЬ",
        include_hash=True,
    )
    if password is None:
        return
    entry = passwords[password]
    server_ip = state.network.server_ip or _get_server_ip(app)
    protocol = get_protocol(state, "wdtt")
    link = _client_link(
        server_ip,
        protocol.config.get("dtls_port", DEFAULT_DTLS_PORT),
        password,
        vk_hash=entry.get("vk_hash", "") or "ВК_ХЕШ",
    )
    panel(
        "ССЫЛКА ПОДКЛЮЧЕНИЯ",
        [
            f"Пароль: {YELLOW}{password}{NC}",
            "",
            "Ссылка для клиента:",
        ],
    )
    print(f"\n  {YELLOW}{link}{NC}\n")
    _save_link_to_file(
        link,
        f"link_{password[:8]}.txt",
        app,
    )
    prompt("Нажмите Enter...")


def _delete_password_wizard(
    passwords: dict,
    app: ApplicationService,
) -> None:
    if not passwords:
        warn("Нет созданных паролей.")
        prompt("Нажмите Enter...")
        return
    clear()
    title("Удалить временный пароль")
    password = _password_selection(
        passwords,
        title="УДАЛИТЬ ПАРОЛЬ",
        include_hash=False,
    )
    if password and confirm(f"Удалить пароль {password[:8]}...?"):
        data = _load_passwords(app)
        registry = data.get("passwords", {})
        if password in registry:
            del registry[password]
            _save_passwords(data, app)
            _hot_reload(app)
            success("Пароль успешно удалён!")
    prompt("Нажмите Enter...")


def _passwords_menu(
    state: AppState,
    app: ApplicationService,
) -> None:
    while True:
        clear()
        data = _load_passwords(app)
        passwords = data.get("passwords", {})
        panel(
            "🔑 УПРАВЛЕНИЕ ВРЕМЕННЫМИ ПАРОЛЯМИ",
            _password_lines(data, app),
        )
        choice = menu(
            [
                ("1", "➕ Создать временный пароль", ""),
                ("2", "🔗 Показать ссылку для пароля", ""),
                ("3", "❌ Удалить пароль", ""),
                ("0", "↩ Назад", ""),
            ],
            "ПАРОЛИ",
        )
        if choice == "0":
            return
        if choice == "1":
            _create_password_wizard(state, app)
        elif choice == "2":
            _show_password_link_wizard(state, passwords, app)
        elif choice == "3":
            _delete_password_wizard(passwords, app)


# ── Операции службы и ссылки ─────────────────────────────────────────────────
def _show_master_link(
    link: str,
    app: ApplicationService,
    *,
    save: bool = True,
) -> None:
    """Keep the explicit secret renderer for tests and direct callers."""
    panel(
        "qWDTT MASTER LINK",
        [
            "Ссылка содержит актуальные VK-хэши и общий пароль.",
            str(link),
        ],
        wrap=True,
    )
    if save:
        _save_link_to_file(str(link), "qwdtt_link.txt", app)


def _show_main_link(
    state: AppState,
    app: ApplicationService,
) -> None:
    clear()
    protocol = get_protocol(state, "wdtt")
    pool_link = str(app.plugin_query("wdtt", "qwdtt_call_pool_link"))
    server_ip = state.network.server_ip or _get_server_ip(app)
    main_password = str(protocol.config.get("main_password", "") or "")
    if not main_password:
        main_password = str(_load_passwords(app).get("main_password", "") or "")
    link = _client_link(
        server_ip,
        protocol.config.get("dtls_port", DEFAULT_DTLS_PORT),
        main_password,
        vk_hash="ВК_ХЕШ",
    )
    if pool_link:
        link = pool_link
    instructions = (
        ["Ссылка содержит актуальные VK-хеши и главный пароль."]
        if pool_link
        else [
            "Замените ВК_ХЕШ на хеш из ссылки "
            "vk.com/call/join/ХЕШ",
        ]
    )
    panel(
        "ГЛАВНАЯ ССЫЛКА",
        ["Ссылка qwdtt:// (Главный пароль):", *instructions],
    )
    print(f"\n  {YELLOW}{link}{NC}\n")
    _save_link_to_file(link, "qwdtt_link.txt", app)
    prompt("Нажмите Enter...")


def _restart_service(app: ApplicationService) -> None:
    info("Перезапускаю wdtt-server...")
    app.admin.restart_unit(SERVICE_NAME)
    app.monitoring.sleep(1.5)
    if app.admin.unit_active(SERVICE_NAME):
        success("Сервис успешно перезапущен!")
    else:
        error("Ошибка перезапуска сервиса. Проверьте статус/логи.")
    prompt("Нажмите Enter...")


def _show_status_logs(app: ApplicationService) -> None:
    clear()
    title("Статус и Логи qWDTT")
    status = _diagnostic_output(
        app,
        [
            "systemctl",
            "status",
            SERVICE_NAME,
            "--no-pager",
            "--full",
        ],
        "Нет данных о состоянии службы.",
    )
    print(
        f"\n{CYAN}"
        f"=== systemctl status wdtt ==={NC}\n",
    )
    print(status)
    print(
        f"\n{CYAN}"
        f"=== Последние 20 строк journalctl ==={NC}\n",
    )
    journal = _diagnostic_output(
        app,
        [
            "journalctl",
            "-u",
            SERVICE_NAME,
            "-n",
            "20",
            "--no-pager",
            "--output=short-iso",
        ],
        "В журнале пока нет записей.",
    )
    print(journal)
    prompt("Нажмите Enter, чтобы вернуться")


def _uninstall_wdtt(
    state: AppState,
    app: ApplicationService,
) -> None:
    clear()
    title("Удаление qWDTT")
    warn("Это полностью удалит qWDTT с вашего сервера.")
    if not confirm("Вы уверены, что хотите удалить qWDTT?"):
        return
    info("Удаляю...")
    if app.protocols.uninstall(state, "wdtt"):
        success("qWDTT успешно удалён с сервера.")
    else:
        error("Ошибка при удалении плагина.")
    prompt("Нажмите Enter...")


# ── Справочные экраны и главное меню ─────────────────────────────────────────
def _guide_android() -> None:
    clear()
    print(
        f"""
  {BOLD}{CYAN}📱 ПРИЛОЖЕНИЕ qWDTT{NC}

  qWDTT — форк нетРКН с поддержкой WireGuard/TURN профилей и qwdtt:// ссылок.

  {BOLD}Скачать APK:{NC}
  Скачайте APK с официального релиза на GitHub:
  {YELLOW}https://github.com/SpaceNeuroX/proxy-turn-vk-android/releases{NC}

  Установите на устройство, разрешив установку из внешних источников.
  Требуется Android 8.0+.
""",
    )
    prompt("Нажмите Enter...")


def _guide_vk_hash() -> None:
    clear()
    print(
        f"""
  {BOLD}{CYAN}🔑 ПОЛУЧЕНИЕ VK-ХЕША ЗВОНКА{NC}

  Хеш звонка — часть ссылки-приглашения после /join/ в звонках ВКонтакте.

  {BOLD}Инструкция:{NC}
  1. В приложении VK перейдите в «Звонки» → «Создать звонок».
  2. Скопируйте ссылку вида https://vk.com/call/join/ХЕШ.
  3. Скопируйте часть после /join/ — это и есть ваш хеш.

  Можно указать до 4 хешей через запятую для балансировки нагрузки.
  При выходе выбирайте «Просто выйти», а не «Завершить для всех».
""",
    )
    prompt("Нажмите Enter...")


def _guide_telegram() -> None:
    clear()
    print(
        f"""
  {BOLD}{CYAN}🤖 НАСТРОЙКА TELEGRAM-БОТА{NC}

  Telegram-бот позволяет управлять паролями из мессенджера без SSH.

  {BOLD}Инструкция:{NC}
  1. Напишите @BotFather и создайте нового бота (/newbot).
  2. Получите Token вашего бота.
  3. Узнайте Chat ID через @userinfobot или аналогичного бота.
  4. Укажите эти данные при установке/настройке qWDTT.

  {BOLD}Команды бота:{NC}
  • /new  — создать временный пароль
  • /list — список активных паролей и управление устройствами
""",
    )
    prompt("Нажмите Enter...")


def _show_guide() -> None:
    while True:
        clear()
        title("Руководство по qWDTT")
        choice = menu(
            [
                ("1", "📱 Приложение на Android", ""),
                ("2", "🔑 Получение VK-хеша звонка", ""),
                ("3", "🤖 Настройка Telegram-бота", ""),
                ("0", "↩ Назад", ""),
            ],
            "РУКОВОДСТВО",
        )
        if choice == "0":
            return
        if choice == "1":
            _guide_android()
        elif choice == "2":
            _guide_vk_hash()
        elif choice == "3":
            _guide_telegram()


def _render_status(
    state: AppState,
    app: ApplicationService,
) -> bool:
    protocol = get_protocol(state, "wdtt")
    runtime = app.plugin_query("wdtt", "observe_runtime")
    details: list[tuple[str, object]] = []
    if runtime.installed:
        details.append(("WG порт", runtime.wg_port))
        passwords = _load_passwords(app)
        details.extend(
            [
                ("Паролей", len(passwords.get("passwords", {}))),
                ("Устройств", len(passwords.get("devices", {}))),
            ],
        )
        telegram = "✓ настроен" if passwords.get("bot_token") else "не настроен"
        color = GREEN if passwords.get("bot_token") else DIM
        details.append(("Telegram", f"{color}{telegram}{NC}"))
    protocol_status_panel(
        "wdtt",
        installed=runtime.installed,
        enabled=protocol.enabled,
        running=runtime.running,
        port=runtime.dtls_port if runtime.installed else None,
        details=details,
    )
    return runtime.installed


def _options(installed: bool) -> list[tuple[str, str, str]]:
    options: list[tuple[str, str, str]] = []
    if not installed:
        options.append(
            (
                "1",
                "🚀 Установить qWDTT",
                "Сборка wdtt-server, настройка службы и NAT",
            ),
        )
    else:
        options.extend(
            [
                (
                    "1",
                    "🚀 Переустановить",
                    "Пересобрать и переустановить службу",
                ),
                (
                    "2",
                    "🔑 Управление паролями",
                    "Просмотр, добавление и удаление паролей",
                ),
                (
                    "3",
                    "🔗 Показать ссылку (главный пароль)",
                    "qwdtt:// ссылка администратора",
                ),
                (
                    "4",
                    "🔄 Перезапустить сервис",
                    "Выполнить systemctl restart wdtt",
                ),
                (
                    "5",
                    "📊 Статус / логи",
                    "Просмотр логов systemd и journalctl",
                ),
                (
                    "9",
                    "❌ Удалить qWDTT",
                    "Полное удаление бинарников, конфигов и правил",
                ),
            ],
        )
    options.extend(
        [
            (
                "G",
                "📖 Гайд",
                "Руководство по установке, VK-хешам и боту",
            ),
            ("0", "↩ Назад", ""),
        ],
    )
    return options


def _dispatch(
    choice: str,
    state: AppState,
    app: ApplicationService,
    *,
    installed: bool,
) -> bool:
    if choice == "0":
        return False
    if choice == "1":
        _run_install(state, app)
    elif choice == "2" and installed:
        _passwords_menu(state, app)
    elif choice == "3" and installed:
        _show_main_link(state, app)
    elif choice == "4" and installed:
        _restart_service(app)
    elif choice == "5" and installed:
        _show_status_logs(app)
    elif choice == "9" and installed:
        _uninstall_wdtt(state, app)
    elif choice.upper() == "G":
        _show_guide()
    return True


def menu_wdtt(
    state: AppState,
    app: ApplicationService,
) -> None:
    """Интерактивное меню управления qWDTT."""
    while True:
        clear()
        installed = _render_status(state, app)
        choice = menu(
            _options(installed),
            protocol_menu_title("wdtt"),
        )
        if not _dispatch(
            choice,
            state,
            app,
            installed=installed,
        ):
            return
