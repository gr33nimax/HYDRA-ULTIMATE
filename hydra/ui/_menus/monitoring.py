"""Consolidated monitoring menu controller without facade-binding magic."""
from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.plugins.base import PluginCategory
from hydra.services.application import ApplicationService
from hydra.services.certificate_management import IssuedCertificate
from hydra.services.system_monitoring_compatibility import (
    legacy_system_monitoring,
    monitoring_from_application,
)
from hydra.ui import system_monitor
from hydra.ui._menus.monitoring_logs import (
    _log_source_status,
    _menu_logs,
    _read_log_source,
    _show_log_file,
    _show_log_source,
    _sync_agent_log_snapshot,
    _watch_journal,
    _watch_log_file,
)
from hydra.ui._menus.monitoring_support import (
    _application,
    _apply_error_text,
    _is_enter_pressed,
    _unit_active,
    _unit_known,
)
from hydra.ui._menus.monitoring_traffic import (
    DeviceSummary,
    _show_connections,
    _show_devices,
    _show_traffic_combined,
    summarize as _device_summary,
)
from hydra.ui.tui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    NC,
    YELLOW,
    _bytes_auto,
    clear,
    confirm,
    error,
    info,
    kv,
    menu,
    panel,
    prompt,
    success,
    title,
    warn,
)

_CERT_STATUS = {
    "ok": "действителен",
    "expiring": "скоро истекает",
    "expired": "истёк",
    "missing": "файлы отсутствуют",
    "unreadable": "не удалось прочитать",
}


def _monitoring(app: ApplicationService | None):
    return (
        monitoring_from_application(app)
        if app is not None
        else legacy_system_monitoring()
    )


def _read_proc_cpu(
    app: ApplicationService | None = None,
) -> tuple[float, float]:
    return _monitoring(app).cpu_counters()


def _read_proc_mem(
    app: ApplicationService | None = None,
) -> tuple[int, int, float]:
    return _monitoring(app).memory_usage()


def _read_proc_net(
    app: ApplicationService | None = None,
) -> tuple[int, int]:
    return _monitoring(app).network_counters()


def _show_status(app: ApplicationService | None = None):
    app = _application(app)
    clear()
    title("🚦 Статус протоколов")
    print()
    statuses = app.protocols.statuses()
    print(
        f"  {BOLD}{'Протокол':<15} {'Порт':<7} {'Состояние':<12} "
        f"{'Автозапуск':<12}{NC}",
    )
    print(f"  {DIM}{'─' * 55}{NC}")
    for name, status in statuses.items():
        state_text = (
            f"{GREEN}запущен{NC}" if status["running"]
            else f"{YELLOW}остановлен{NC}" if status["installed"]
            else f"{DIM}не уст.{NC}"
        )
        port = str(status["port"]) if status["port"] else "—"
        autostart = "вкл" if status.get("enabled", False) else "выкл"
        print(
            f"  {name:<15} {port:<7} {state_text:<12} {autostart:<12}",
        )
    print()
    prompt("Нажмите Enter для возврата")


def _show_realtime_sys_monitor(
    app: ApplicationService | None = None,
):
    system_monitor.show_realtime(
        enter_pressed=_is_enter_pressed,
        bytes_auto=_bytes_auto,
        monitoring=_monitoring(app),
    )


def _menu_sync_agent(state: AppState, app: ApplicationService):
    while True:
        state = app.admin.load_state()
        clear()
        timer_active = _unit_active("hydra-sync-agent.timer", app)
        log_path = monitoring_from_application(app).sync_agent_log_path()
        last_log_line, log_freshness, log_stale = (
            _sync_agent_log_snapshot(log_path, app)
        )
        log_info = app.logs.source_info("file", str(log_path))
        freshness_color = "\033[0;31m" if timer_active and log_stale else DIM
        lines = [
            kv("Таймер (5 мин):", f"{GREEN}активен 🟢{NC}" if timer_active else f"\033[0;31mотключен 🔴{NC}"),
            kv(
                "Лог-файл:",
                (
                    _bytes_auto(log_info.size_bytes)
                    if log_info.size_bytes is not None
                    else "не создан"
                ),
            ),
            kv("Последняя запись:", f"{DIM}{last_log_line}{NC}"),
            kv("Актуальность:", f"{freshness_color}{log_freshness}{NC}"),
        ]
        panel("Управление Sync Agent", lines)

        maintenance_choices: dict[str, tuple[str, bool]] = {}
        maintenance_items: list[tuple[str, str, str]] = []
        for index, job in enumerate(app.maintenance.jobs(), start=4):
            enabled = bool(state.install.get(
                job.enabled_flag,
                job.enabled_by_default,
            ))
            key = str(index)
            maintenance_choices[key] = (job.enabled_flag, enabled)
            color = GREEN if enabled else "\033[0;31m"
            marker = "ВКЛ" if enabled else "ВЫКЛ"
            maintenance_items.append(
                (
                    key,
                    f"{job.title}: {color}[{marker}]{NC}",
                    job.description,
                ),
            )
        limits_auto = state.install.get("sync_limits_enabled", True)
        updates_auto = state.install.get("sync_updates_enabled", True)
        limits_key = str(4 + len(maintenance_items))
        updates_key = str(5 + len(maintenance_items))
        toggle_label = "⏹ Отключить Sync Agent" if timer_active else "▶ Включить Sync Agent"
        toggle_desc = "Остановить периодическую синхронизацию" if timer_active else "Проверять лимиты и сроки каждые 5 минут"
        choice = menu([
            ("1", toggle_label, toggle_desc),
            ("2", "⚡ Запустить сейчас", "Проверить лимиты, задачи плагинов и обновление Sing-Box"),
            ("3", "📋 Показать лог", "Последние 30 строк sync-agent.log"),
            ("-", "", ""),
            *maintenance_items,
            (limits_key, f"👥 Автопроверка лимитов: {GREEN}[ВКЛ]{NC}" if limits_auto else f"👥 Автопроверка лимитов: \033[0;31m[ВЫКЛ]\033[0m",
             "Блокировать пользователей при превышении трафика/TTL"),
            (updates_key, f"🆙 Автопроверка обновлений ядра: {GREEN}[ВКЛ]{NC}" if updates_auto else f"🆙 Автопроверка обновлений ядра: \033[0;31m[ВЫКЛ]\033[0m",
             "Раз в 24 часа проверять наличие обновлений Sing-Box"),
            ("0", "↩ Назад", ""),
        ], "SYNC AGENT")

        if choice == "0":
            break
        if choice == "1":
            _toggle_sync_agent(timer_active, app)
        elif choice == "2":
            _run_sync_agent(app)
        elif choice == "3":
            _show_log_file("Sync Agent", str(log_path), 30, app)
        elif choice in maintenance_choices:
            flag, enabled = maintenance_choices[choice]
            state = app.admin.set_install_flag(
                flag,
                not enabled,
            )
        elif choice == limits_key:
            state = app.admin.set_install_flag(
                "sync_limits_enabled",
                not limits_auto,
            )
        elif choice == updates_key:
            state = app.admin.set_install_flag(
                "sync_updates_enabled",
                not updates_auto,
            )


def _toggle_sync_agent(
    timer_active: bool,
    app: ApplicationService,
) -> None:
    if timer_active:
        info("Отключение Sync Agent...")
        if app.admin.configure_sync_agent(False):
            success("Sync Agent отключён")
        else:
            error("Не удалось отключить Sync Agent")
    else:
        if app.admin.configure_sync_agent(True):
            success("Sync Agent включён (каждые 5 минут)")
        else:
            error("Не удалось включить Sync Agent")
    prompt("Нажмите Enter")


def _run_sync_agent(app: ApplicationService) -> None:
    info("Запуск ручной синхронизации...")
    try:
        ok, message = app.admin.run_sync_agent()
        if ok:
            success("Синхронизация успешно выполнена")
        else:
            warn(f"Синхронизация завершена с ошибками: {message}")
    except Exception as exc:
        error(f"Ошибка при синхронизации: {exc}")
    prompt("Нажмите Enter")


def _menu_clash_api(
    state: AppState,
    app: ApplicationService | None = None,
):
    app = _application(app)
    while True:
        state = app.admin.load_state()
        clear()
        enabled_status = getattr(state.network, "clash_api_enabled", False)
        daemon_active = _unit_active("hydra-traffic-daemon.service", app)
        lines = [
            kv("Clash API:", f"{GREEN}активно 🟢{NC}" if enabled_status and daemon_active else f"{DIM}неактивно ⚪{NC}"),
            kv("Демон статистики:", f"{GREEN}активно 🟢{NC}" if daemon_active else f"{DIM}неактивно ⚪{NC}"),
        ]
        panel("Clash API", lines)
        toggle_label = "⏹ Отключить Clash API" if enabled_status else "▶ Включить Clash API"
        toggle_desc = "Отключить Clash API и демон статистики" if enabled_status else "Включить локальный Clash API и демон статистики"
        choice = menu([
            ("1", toggle_label, toggle_desc),
            ("0", "↩ Назад", ""),
        ], "CLASH API")
        if choice == "0":
            break
        if choice == "1":
            desired = not enabled_status
            state = app.admin.set_clash_api(desired)
            info("Пересборка конфигурации Sing-Box...")
            if app.apply(state):
                success(
                    "Clash API включён"
                    if desired else "Clash API отключён",
                )
            else:
                state = app.admin.set_clash_api(enabled_status)
                app.apply(state)
                error(_apply_error_text(
                    "Не удалось применить настройку; прежнее состояние восстановлено",
                    app,
                ))
            prompt("Нажмите Enter")


def _menu_certificates(state: AppState, app: ApplicationService) -> None:
    del state
    while True:
        clear()
        try:
            certificates = app.certificates.inventory()
        except Exception as exc:
            error(f"Не удалось получить сертификаты: {exc}")
            prompt("Нажмите Enter")
            return
        panel(
            "TLS-сертификаты этого VPS",
            [
                kv("В списке:", str(len(certificates))),
                "Сертификаты Certbot, в том числе неиспользуемые, и настроенные внешние TLS-файлы.",
            ],
        )
        choices = {str(index): certificate for index, certificate in enumerate(certificates, 1)}
        items = [
            (
                key,
                f"{certificate.name} — {_CERT_STATUS.get(certificate.status, certificate.status)}",
                f"До: {certificate.expires[:10] or 'неизвестно'}; используется: {', '.join(certificate.used_by) or 'не назначен HYDRA'}",
            )
            for key, certificate in choices.items()
        ]
        choice = menu(
            [*items, ("r", "Обновить список", "Прочитать текущее состояние без изменений"), ("0", "↩ Назад", "")],
            "СЕРТИФИКАТЫ",
        )
        if choice == "0":
            return
        if choice in choices:
            _certificate_detail(choices[choice], app)


def _certificate_detail(certificate: IssuedCertificate, app: ApplicationService) -> None:
    clear()
    panel(
        f"Сертификат: {certificate.name}",
        [
            kv("Домены:", ", ".join(certificate.domains) or "не удалось прочитать"),
            kv("Статус:", _CERT_STATUS.get(certificate.status, certificate.status)),
            kv("Действует до:", certificate.expires or "неизвестно"),
            kv("Осталось дней:", str(certificate.days_left) if certificate.days_left is not None else "неизвестно"),
            kv("Файл:", certificate.certificate or "не настроен"),
            kv("Назначен:", ", ".join(certificate.used_by) or "не назначен HYDRA; другие службы не проверяются"),
            kv("Управление:", "Certbot" if certificate.managed else "внешний TLS-материал, только просмотр"),
        ],
    )
    if not certificate.managed:
        prompt("Нажмите Enter")
        return
    choice = menu(
        [
            ("1", "Перевыпустить", "Принудительный выпуск, даже если сертификат ещё действителен"),
            ("2", "Удалить", "Удалить lineage Certbot с подтверждением имени; не отзыв у CA"),
            ("0", "↩ Назад", ""),
        ],
        "УПРАВЛЕНИЕ СЕРТИФИКАТОМ",
    )
    if choice == "1":
        warn("Перевыпуск обращается к CA и расходует лимиты выпуска. Возможен краткий перерыв TLS-служб.")
        if not confirm(f"Перевыпустить {certificate.name}?"):
            return
        info("Перевыпуск сертификата...")
        result = app.certificates.reissue(certificate.name)
    elif choice == "2":
        if certificate.used_by:
            warn("Сертификат назначен: " + ", ".join(certificate.used_by))
        warn(
            "Удаление файлов может сломать TLS после reload/перезапуска. Другие службы на VPS также могут использовать сертификат."
        )
        warn("Настройки HYDRA и службы не отключаются. Автопроверка или apply могут выпустить сертификат заново.")
        typed = prompt(f"Для удаления введите точное имя {certificate.name} (пусто — отмена)")
        if typed != certificate.name:
            warn("Имя не совпало, удаление отменено")
            prompt("Нажмите Enter")
            return
        result = app.certificates.delete(certificate.name, confirmation=typed)
    else:
        return
    if result.ok:
        success(result.message)
    else:
        error(result.message or "Операция с сертификатом не выполнена")
    prompt("Нажмите Enter")


def _menu_service_settings(
    state: AppState,
    app: ApplicationService | None = None,
):
    app = _application(app)
    while True:
        state = app.admin.load_state()
        clear()
        sync_active = _unit_active("hydra-sync-agent.timer", app)
        clash_enabled = bool(getattr(state.network, "clash_api_enabled", False))
        traffic_active = _unit_active("hydra-traffic-daemon.service", app)
        panel(
            "Фоновые службы",
            [
                kv("Sync Agent:", f"{GREEN}активно 🟢{NC}" if sync_active else f"{DIM}неактивно ⚪{NC}"),
                kv(
                    "Clash API:",
                    (
                        f"{GREEN}активно 🟢{NC}"
                        if clash_enabled and traffic_active
                        else f"{YELLOW}ошибка службы 🟡{NC}"
                        if clash_enabled
                        else f"{DIM}неактивно ⚪{NC}"
                    ),
                ),
            ],
        )
        choice = menu(
            [
                ("1", "📋 Просмотр системных логов", "Sing-Box, Sync-Agent, Fail2ban и др."),
                ("2", "🔄 Sync Agent", "Проверка лимитов, сроков действия и обновление WARP-списков"),
                ("3", "📊 Clash API", "Локальный API Sing-Box и демон статистики трафика"),
                ("4", "🔐 TLS-сертификаты", "Сроки действия, принудительный перевыпуск и удаление"),
                ("0", "↩ Назад", ""),
            ],
            "СЕРВИСНЫЕ НАСТРОЙКИ",
        )

        if choice == "0":
            break
        if choice == "1":
            _menu_logs(state, app)
        elif choice == "2":
            _menu_sync_agent(state, app)
        elif choice == "3":
            _menu_clash_api(state, app)
        elif choice == "4":
            _menu_certificates(state, app)


def menu_monitoring(
    state: AppState,
    app: ApplicationService | None = None,
):
    app = _application(app)
    monitoring = monitoring_from_application(app)
    while True:
        state = app.admin.load_state()
        clear()

        load_str = "—"
        ram_str = "—"
        averages = monitoring.load_averages()
        if averages is not None:
            load_str = f"{averages[0]:.2f}, {averages[1]:.2f}"
        try:
            _, _, ram_percent = monitoring.memory_usage()
            ram_str = f"{ram_percent:.0f}%"
        except Exception:
            pass

        enabled_names = app.protocols.enabled_names(
            state,
            PluginCategory.TRANSPORT,
        )
        statuses = app.protocols.statuses(state)
        running_count = sum(int(bool(statuses.get(name, {}).get("running"))) for name in enabled_names)
        users_count = len(state.users)
        active_users = sum(not user.blocked for user in state.users)
        sync_active = _unit_active("hydra-sync-agent.timer", app)
        traffic_active = _unit_active("hydra-traffic-daemon.service", app)

        lines = [
            f"  🔌 {BOLD}Протоколы:{NC} {GREEN}{running_count} работают{NC} / {len(enabled_names)} включено",
            f"  👥 {BOLD}Пользователи:{NC} {CYAN}{active_users} активны{NC} / {users_count} всего",
            f"  🖥️  {BOLD}Система:{NC} Load Avg {YELLOW}{load_str}{NC}  │  RAM {YELLOW}{ram_str}{NC}",
            f"  📱 {BOLD}Устройства:{NC} {_device_summary(state).headline}",
            f"  ⚙️  {BOLD}Фоновые службы:{NC} Sync Agent "
            f"{f'{GREEN}●{NC}' if sync_active else f'{DIM}○{NC}'}  Clash API "
            f"{f'{GREEN}●{NC}' if traffic_active else f'{DIM}○{NC}'}",
        ]
        panel("💻  Состояние системы", lines)

        choice = menu(
            [
                ("1", "📊 Потребление трафика", "Сводная статистика по протоколам и пользователям"),
                ("2", "🔌 Подключения и активность", "Активные сессии и недавние запросы пользователей"),
                ("3", "📈 Живой монитор CPU/RAM", "Нагрузка системы, скорость сети и метрики"),
                ("4", "📱 Устройства и сессии", "Кто подключён, с каких адресов и кто вне лимита"),
                ("5", "⚙️ Фоновые службы и логи", "Учёт трафика, синхронизация и системные журналы"),
                ("0", "↩ Назад", ""),
            ],
            "МОНИТОРИНГ",
        )
        if choice == "0":
            return
        if choice == "1":
            _show_traffic_combined(state, app)
        elif choice == "2":
            _show_connections(state, app)
        elif choice == "3":
            _show_realtime_sys_monitor(app)
        elif choice == "4":
            _show_devices(state, app)
        elif choice == "5":
            _menu_service_settings(state, app)


__all__ = [
    "DeviceSummary",
    "_application",
    "_apply_error_text",
    "_certificate_detail",
    "_device_summary",
    "_is_enter_pressed",
    "_log_source_status",
    "_menu_certificates",
    "_menu_clash_api",
    "_menu_logs",
    "_menu_service_settings",
    "_menu_sync_agent",
    "_read_log_source",
    "_read_proc_cpu",
    "_read_proc_mem",
    "_read_proc_net",
    "_show_connections",
    "_show_devices",
    "_show_log_file",
    "_show_log_source",
    "_show_realtime_sys_monitor",
    "_show_status",
    "_show_traffic_combined",
    "_sync_agent_log_snapshot",
    "_unit_active",
    "_unit_known",
    "_watch_journal",
    "_watch_log_file",
    "menu_monitoring",
]
