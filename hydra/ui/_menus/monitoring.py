"""Consolidated monitoring menu controller without facade-binding magic."""
from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.plugins.base import PluginCategory
from hydra.services.active_connections import traffic_daemon_fresh
from hydra.services.application import ApplicationService
from hydra.services.certificate_management import IssuedCertificate
from hydra.services.user_access import access_status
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
from hydra.ui.protocol_ui import protocol_label
from hydra.ui.tui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    NC,
    RED,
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
    warn,
)

_CERT_STATUS = {
    "ok": "действителен",
    "expiring": "скоро истекает",
    "expired": "истёк",
    "missing": "файлы отсутствуют",
    "unreadable": "не удалось прочитать",
}

_CORE_SERVICE_GROUPS = (
    ("Ядро", (("sing-box", "sing-box"), ("caddy-l4", "caddy-l4"))),
    ("Сервисы", (("hydra-sub", "hydra-sub"), ("hydra-tg-admin", "hydra-tg-admin"))),
    (
        "Фон",
        (
            ("sync-agent", "hydra-sync-agent.timer"),
            ("traffic-daemon", "hydra-traffic-daemon"),
        ),
    ),
)


def _show_realtime_sys_monitor(
    app: ApplicationService | None = None,
):
    app = _application(app)
    system_monitor.show_realtime(
        enter_pressed=_is_enter_pressed,
        bytes_auto=_bytes_auto,
        monitoring=app.monitoring,
    )


def _menu_sync_agent(state: AppState, app: ApplicationService):
    while True:
        state = app.admin.load_state()
        clear()
        timer_active = _unit_active("hydra-sync-agent.timer", app)
        log_path = app.monitoring.sync_agent_log_path()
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
        certs_auto = state.install.get("sync_certificates_enabled", True)
        limits_key = str(4 + len(maintenance_items))
        updates_key = str(5 + len(maintenance_items))
        certs_key = str(6 + len(maintenance_items))
        toggle_label = "⏹ Отключить Sync Agent" if timer_active else "▶ Включить Sync Agent"
        toggle_desc = "Остановить периодическую синхронизацию" if timer_active else "Проверять лимиты и сроки каждые 5 минут"
        choice = menu([
            ("1", toggle_label, toggle_desc),
            ("2", "⚡ Запустить сейчас", "Проверить лимиты, задачи плагинов и обновление Sing-Box"),
            ("3", "📋 Показать лог", "Последние 30 строк sync-agent.log"),
            ("-", "", ""),
            *maintenance_items,
            (limits_key, f"👥 Автопроверка лимитов: {GREEN}[ВКЛ]{NC}" if limits_auto else "👥 Автопроверка лимитов: \033[0;31m[ВЫКЛ]\033[0m",
             "Блокировать пользователей при превышении трафика/TTL"),
            (updates_key, f"🆙 Автопроверка обновлений ядра: {GREEN}[ВКЛ]{NC}" if updates_auto else "🆙 Автопроверка обновлений ядра: \033[0;31m[ВЫКЛ]\033[0m",
             "Раз в 24 часа проверять наличие обновлений Sing-Box"),
            (certs_key, f"🔐 Автопроверка сертификатов: {GREEN}[ВКЛ]{NC}" if certs_auto else "🔐 Автопроверка сертификатов: \033[0;31m[ВЫКЛ]\033[0m",
             "Проверять сроки и обновлять TLS-сертификаты"),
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
        elif choice == certs_key:
            state = app.admin.set_install_flag(
                "sync_certificates_enabled",
                not certs_auto,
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
        enabled_status = bool(getattr(state.network, "clash_api_enabled", False))
        daemon_active = _unit_active("hydra-traffic-daemon.service", app)
        fresh = traffic_daemon_fresh(state)
        clash_text = (
            f"{GREEN}активно 🟢{NC}"
            if enabled_status and daemon_active and fresh
            else f"{YELLOW}ошибка / данные устарели 🟡{NC}"
            if enabled_status
            else f"{DIM}неактивно ⚪{NC}"
        )
        daemon_text = (
            f"{GREEN}активно 🟢{NC}"
            if daemon_active and fresh
            else f"{YELLOW}данные устарели 🟡{NC}"
            if daemon_active
            else f"{DIM}неактивно ⚪{NC}"
        )
        lines = [
            kv("Clash API:", clash_text),
            kv("Демон статистики:", daemon_text),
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
            [*items, ("R", "Обновить список", "Прочитать текущее состояние без изменений"), ("0", "↩ Назад", "")],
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


def _read_unit_state(app: ApplicationService, unit: str) -> tuple[bool, bool]:
    try:
        info_obj = app.logs.source_info("journal", unit)
        if isinstance(getattr(info_obj, "active", None), bool):
            return bool(info_obj.active), bool(getattr(info_obj, "loaded", False))
    except Exception:
        pass
    return bool(_unit_active(unit, app) is True), bool(_unit_known(unit, app) is True)


def _append_group_lines(lines: list[str], group: str, entries: list[str]) -> None:
    for idx in range(0, len(entries), 2):
        chunk = entries[idx : idx + 2]
        lines.append(kv(f"{group}:" if idx == 0 else "", "   ".join(chunk)))


def _plugin_service_entries(
    app: ApplicationService,
    statuses: dict,
    category: PluginCategory,
) -> list[str]:
    entries: list[str] = []
    for plugin in app.protocols.list(category):
        name = plugin.meta.name
        st = statuses.get(name, {}) if isinstance(statuses, dict) else {}
        if not isinstance(st, dict):
            continue
        if not (st.get("installed") or st.get("enabled") or st.get("running")):
            continue
        label = protocol_label(name, getattr(plugin.meta, "display_name", ""))
        running = bool(st.get("running"))
        enabled = bool(st.get("enabled"))
        if running:
            badge = f"{GREEN}● активно{NC}"
        elif enabled:
            badge = f"{RED}○ остановлен{NC}"
        else:
            badge = f"{DIM}○ выкл.{NC}"
        entries.append(f"{label} {badge}")
        info = st.get("info")
        if isinstance(info, dict) and info.get("web_state"):
            web_ok = info.get("web_state") == "active"
            web_badge = f"{GREEN}● активно{NC}" if web_ok else f"{RED}○ остановлен{NC}"
            entries.append(f"{label} WEB {web_badge}")
    return entries


def _services_panel_lines(state: AppState, app: ApplicationService) -> list[str]:
    lines: list[str] = []
    statuses = app.protocols.statuses(state)
    core_map: dict[str, list[str]] = {}
    for group, units in _CORE_SERVICE_GROUPS:
        entries: list[str] = []
        for label, unit in units:
            active, loaded = _read_unit_state(app, unit)
            if not (loaded or active or unit == "sing-box"):
                continue
            status = f"{GREEN}● активно{NC}" if active else f"{RED}○ остановлен{NC}"
            entries.append(f"{label} {status}")
        if entries:
            core_map[group] = entries

    if "Ядро" in core_map:
        _append_group_lines(lines, "Ядро", core_map["Ядро"])
    for title_label, category in (
        ("Транспорты", PluginCategory.TRANSPORT),
        ("Сетевые", PluginCategory.ENHANCEMENT),
        ("Защита", PluginCategory.SECURITY),
    ):
        entries = _plugin_service_entries(app, statuses, category)
        if entries:
            _append_group_lines(lines, title_label, entries)
    for group in ("Сервисы", "Фон"):
        if group in core_map:
            _append_group_lines(lines, group, core_map[group])
    return lines or [f"{DIM}Нет сведений о службах.{NC}"]


def _certs_panel_lines(app: ApplicationService) -> list[str]:
    try:
        raw = app.certificates.inventory()
    except Exception as exc:
        return [f"{RED}Не удалось прочитать сертификаты: {exc}{NC}"]
    certs = (
        [cert for cert in raw if isinstance(cert, IssuedCertificate)]
        if isinstance(raw, (list, tuple))
        else []
    )
    if not certs:
        return [f"{DIM}Сертификаты не найдены.{NC}"]
    lines: list[str] = []
    for cert in certs:
        status = _CERT_STATUS.get(cert.status, cert.status)
        if cert.status == "expired":
            status_colored = f"{RED}{status}{NC}"
        elif cert.status == "expiring" or (cert.days_left is not None and cert.days_left < 14):
            status_colored = f"{YELLOW}{status}{NC}"
        elif cert.status == "ok":
            status_colored = f"{GREEN}{status}{NC}"
        else:
            status_colored = f"{YELLOW}{status}{NC}"
        days = (
            f"осталось {cert.days_left} дн."
            if cert.days_left is not None
            else "срок неизвестен"
        )
        owners = ", ".join(cert.used_by) or "не назначен"
        lines.append(f"  {BOLD}{cert.name:<22}{NC} {status_colored} · {days} · {DIM}{owners}{NC}")
    return lines


def _menu_services_and_certs(state: AppState, app: ApplicationService | None = None) -> None:
    app = _application(app)
    while True:
        state = app.admin.load_state()
        clear()
        panel("🩺 Состояние служб HYDRA", _services_panel_lines(state, app), wrap=True)
        panel("🔐 TLS-сертификаты", _certs_panel_lines(app), wrap=True)
        choice = menu(
            [
                ("1", "🔐 Управление TLS-сертификатами", "Подробности, перевыпуск и удаление сертификатов"),
                ("R", "🔄 Обновить", ""),
                ("0", "↩ Назад", ""),
            ],
            "СЛУЖБЫ И СЕРТИФИКАТЫ",
        )
        if choice == "0":
            return
        if choice == "1":
            _menu_certificates(state, app)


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
        clash_fresh = traffic_daemon_fresh(state)
        panel(
            "Фоновые службы",
            [
                kv("Sync Agent:", f"{GREEN}активно 🟢{NC}" if sync_active else f"{DIM}неактивно ⚪{NC}"),
                kv(
                    "Clash API:",
                    (
                        f"{GREEN}активно 🟢{NC}"
                        if clash_enabled and traffic_active and clash_fresh
                        else f"{YELLOW}ошибка службы 🟡{NC}"
                        if clash_enabled
                        else f"{DIM}неактивно ⚪{NC}"
                    ),
                ),
            ],
        )
        choice = menu(
            [
                ("1", "🔄 Sync Agent", "Проверка лимитов, сроков действия и обновление WARP-списков"),
                ("2", "📊 Clash API", "Локальный API Sing-Box и демон статистики трафика"),
                ("0", "↩ Назад", ""),
            ],
            "ФОНОВЫЕ СЛУЖБЫ",
        )

        if choice == "0":
            break
        if choice == "1":
            _menu_sync_agent(state, app)
        elif choice == "2":
            _menu_clash_api(state, app)


def _nodes_summary_line(app: ApplicationService) -> str | None:
    try:
        views = app.nodes.list()
    except Exception:
        return None
    if not isinstance(views, (list, tuple)) or not views:
        return None
    real_views = [
        view for view in views
        if isinstance(getattr(getattr(view, "management_check", None), "outcome", None), str)
    ]
    if not real_views:
        return None
    online = sum(1 for view in real_views if view.management_check.outcome == "ok")
    return f"  🌐 {BOLD}Ноды:{NC} {GREEN if online == len(real_views) else YELLOW}{online} онлайн{NC} / {len(real_views)} всего"


def _monitoring_warnings(
    state: AppState,
    app: ApplicationService,
    *,
    statuses: dict,
    enabled_names: set[str],
    disk_percent: float | None,
    clash_enabled: bool,
    traffic_active: bool,
    clash_fresh: bool,
) -> list[str]:
    warnings: list[str] = []
    down = [
        protocol_label(name)
        for name in sorted(enabled_names)
        if not statuses.get(name, {}).get("running")
    ]
    if down:
        warnings.append(f"Не работают протоколы: {', '.join(down)}")
    if clash_enabled and (not traffic_active or not clash_fresh):
        warnings.append("Clash API включён, но демон статистики не отвечает")
    if disk_percent is not None and disk_percent >= 85.0:
        warnings.append(f"Диск заполнен на {disk_percent:.0f}%")
    try:
        raw_certs = app.certificates.inventory()
    except Exception:
        raw_certs = ()
    if isinstance(raw_certs, (list, tuple)):
        for cert in raw_certs:
            if not isinstance(cert, IssuedCertificate):
                continue
            if cert.status == "expired":
                warnings.append(f"Сертификат {cert.name} истёк")
            elif cert.status == "expiring" or (cert.days_left is not None and cert.days_left < 14):
                when = f"через {cert.days_left} дн." if cert.days_left is not None else "скоро"
                warnings.append(f"Сертификат {cert.name} истекает {when}")
    if state.install.get("sync_config_pending"):
        warnings.append("Есть неприменённые изменения конфигурации")
    return warnings


def menu_monitoring(
    state: AppState,
    app: ApplicationService | None = None,
):
    app = _application(app)
    monitoring = app.monitoring
    while True:
        state = app.admin.load_state()
        clear()

        load_str = "—"
        ram_str = "—"
        disk_str = "—"
        disk_percent: float | None = None
        averages = monitoring.load_averages()
        if averages is not None:
            load_str = f"{averages[0]:.2f}, {averages[1]:.2f}"
        try:
            _, _, ram_percent = monitoring.memory_usage()
            ram_str = f"{ram_percent:.0f}%"
        except Exception:
            pass
        try:
            snap = monitoring.snapshot()
            snap_disk_total = getattr(snap, "disk_total", None)
            snap_disk_pct = getattr(snap, "disk_percent", None)
            if (
                isinstance(snap_disk_total, (int, float))
                and snap_disk_total > 0
                and isinstance(snap_disk_pct, (int, float))
            ):
                disk_percent = float(snap_disk_pct)
                disk_str = f"{disk_percent:.0f}%"
        except Exception:
            pass

        enabled_names = set(app.protocols.enabled_names(
            state,
            PluginCategory.TRANSPORT,
        ))
        statuses = app.protocols.statuses(state)
        running_count = sum(int(bool(statuses.get(name, {}).get("running"))) for name in enabled_names)
        users_count = len(state.users)
        active_users = sum(1 for user in state.users if access_status(user)[0])
        sync_active = _unit_active("hydra-sync-agent.timer", app)
        clash_enabled = bool(getattr(state.network, "clash_api_enabled", False))
        traffic_active = _unit_active("hydra-traffic-daemon.service", app)
        clash_fresh = traffic_daemon_fresh(state)
        clash_dot = (
            f"{GREEN}●{NC}"
            if clash_enabled and traffic_active and clash_fresh
            else f"{YELLOW}●{NC}"
            if clash_enabled
            else f"{DIM}○{NC}"
        )

        lines = [
            f"  🔌 {BOLD}Протоколы:{NC} {GREEN}{running_count} работают{NC} / {len(enabled_names)} включено",
            f"  👥 {BOLD}Пользователи:{NC} {CYAN}{active_users} активны{NC} / {users_count} всего",
            f"  🖥️  {BOLD}Система:{NC} Load Avg {YELLOW}{load_str}{NC}  │  RAM {YELLOW}{ram_str}{NC}  │  Диск {YELLOW}{disk_str}{NC}",
            f"  📱 {BOLD}HWID-устройства:{NC} {_device_summary(state).headline}",
        ]
        if nodes_line := _nodes_summary_line(app):
            lines.append(nodes_line)
        lines.append(
            f"  ⚙️  {BOLD}Службы:{NC} Sync Agent "
            f"{f'{GREEN}●{NC}' if sync_active else f'{DIM}○{NC}'}  Clash API {clash_dot}",
        )
        warnings = _monitoring_warnings(
            state,
            app,
            statuses=statuses,
            enabled_names=enabled_names,
            disk_percent=disk_percent,
            clash_enabled=clash_enabled,
            traffic_active=traffic_active,
            clash_fresh=clash_fresh,
        )
        if warnings:
            lines.append("─" * 10)
            lines.extend(f"  {YELLOW}⚠ {msg}{NC}" for msg in warnings)
        panel("💻  Состояние системы", lines)

        choice = menu(
            [
                ("1", "📊 Потребление трафика", "Сводная статистика по протоколам, нодам и пользователям"),
                ("2", "🔌 Подключения и активность", "Активные сессии и недавние запросы пользователей"),
                ("3", "📈 Живой монитор CPU/RAM", "Нагрузка системы, скорость сети и метрики"),
                ("4", "📱 Устройства (HWID)", "Привязанные HWID-устройства и лимиты подписок"),
                ("5", "📋 Системные логи", "Журналы ядра, транспортов и фоновых служб"),
                ("6", "🩺 Службы и сертификаты", "Состояние юнитов HYDRA и сроки TLS-сертификатов"),
                ("7", "⚙️ Фоновые службы (Sync Agent / Clash API)", "Настройки учёта трафика, таймера и ручной запуск"),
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
            _menu_logs(state, app)
        elif choice == "6":
            _menu_services_and_certs(state, app)
        elif choice == "7":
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
    "_menu_services_and_certs",
    "_menu_sync_agent",
    "_read_log_source",
    "_show_connections",
    "_show_devices",
    "_show_log_file",
    "_show_log_source",
    "_show_realtime_sys_monitor",
    "_show_traffic_combined",
    "_sync_agent_log_snapshot",
    "_unit_active",
    "_unit_known",
    "_watch_journal",
    "_watch_log_file",
    "menu_monitoring",
]
