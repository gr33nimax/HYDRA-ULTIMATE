"""Core and system menu controller."""
from __future__ import annotations

from hydra.core.singbox_upgrade import newer_release_available
from hydra.core.state_models import (
    OFFERED_KERNEL_CHANNELS,
    AppState,
    resolve_kernel_channel,
)
from hydra.services.application import ApplicationService
from hydra.ui.log_viewer import show_source
from hydra.ui.tui import (
    DIM, GREEN, NC, RED, YELLOW, _ok, clear, confirm,
    enter_pressed, error, info, kv, menu, panel, prompt, success, warn,
)


def _apply_error_text(default: str, app: ApplicationService) -> str:
    return app.apply_error() or default


def _config_status_text(app: ApplicationService) -> str:
    try:
        diag = app.admin.singbox_diagnostics()
    except Exception:
        return f"{DIM}/etc/sing-box/config.json{NC}"
    if not getattr(diag, "config_exists", False):
        return f"{DIM}не создан (/etc/sing-box/config.json){NC}"
    check_ok = getattr(diag, "config_check_ok", None)
    if check_ok is True:
        return f"{GREEN}валиден{NC} {DIM}(/etc/sing-box/config.json){NC}"
    if check_ok is False:
        detail = getattr(diag, "config_check_detail", "") or "ошибка проверки"
        return f"{RED}ошибка: {detail}{NC}"
    return f"{DIM}/etc/sing-box/config.json{NC}"


def _tuning_status(app: ApplicationService) -> bool | None:
    try:
        status = app.admin.network_tuning_status()
    except Exception:
        return None
    return status if isinstance(status, bool) else None


def _install_or_switch_kernel(
    state: AppState, app: ApplicationService, *, channel: str, force: bool, status_label: str,
) -> None:
    info(f"{status_label} ({state.kernel.provider}, канал {channel})...")
    try:
        result = app.kernel.switch(state, state.kernel.provider, channel=channel, force=force)
    except Exception as exc:
        error(str(exc) or exc.__class__.__name__)
        prompt("Нажмите Enter")
        return

    if not result.ok:
        error(result.message or "Не удалось обновить ядро")
        prompt("Нажмите Enter")
        return

    version_label = result.status.runtime.version or state.kernel.provider
    active_channel = resolve_kernel_channel(state.kernel.channel)
    success(f"Hydracore {version_label} установлен (канал {active_channel})")
    if app.apply(state):
        success("Конфигурация пересобрана и применена")
    else:
        warn(_apply_error_text("Не удалось автоматически применить конфигурацию", app))
    prompt("Нажмите Enter")


def _check_updates_menu(state: AppState, app: ApplicationService, *, channel: str) -> None:
    info(f"Проверяю релизы Hydracore (канал {channel})...")
    result = app.kernel.check_updates(state)
    if not result.ok:
        error(result.message or "Не удалось проверить обновления")
        prompt("Нажмите Enter")
        return

    if result.update_available:
        success(f"Доступно обновление: {result.latest_version} (текущая: {result.current_version or '—'})")
        if confirm(f"Установить обновление {result.latest_version} сейчас?", default=True):
            _install_or_switch_kernel(
                state, app, channel=channel, force=True, status_label="Устанавливаю обновление Hydracore",
            )
            return
    else:
        current = result.current_version or result.latest_version or "—"
        success(f"Установлена актуальная версия ({current})")
    prompt("Нажмите Enter")


def _apply_network_tuning_menu(app: ApplicationService) -> None:
    if not confirm("Применить оптимальный сетевой профиль HYDRA? Текущие значения будут сохранены", default=True):
        return
    info("Настраиваю сетевой стек VPS...")
    try:
        report = app.admin.apply_network_tuning()
    except Exception as exc:
        error(f"Не удалось применить сетевой профиль: {exc}")
        prompt("Нажмите Enter")
        return
    changed = sum(1 for item in report["sysctl"].values() if item.get("changed"))
    skipped = sum(1 for item in report["sysctl"].values() if item.get("skipped"))
    lines = [
        f"  Изменено параметров: {GREEN}{changed}{NC}",
        f"  BBR: {_ok(report['bbr_available'])}",
        f"  Постоянный профиль: {DIM}{report['config_path']}{NC}",
    ]
    if skipped:
        lines.append(f"  Не поддерживается ядром: {YELLOW}{skipped}{NC}")
    lines.extend(f"  {RED}{message}{NC}" for message in report["errors"][:5])
    panel("Сетевая оптимизация", lines)
    if report["success"]:
        success("Сетевой профиль применён. Перезагрузка не требуется")
    else:
        warn("Профиль применён частично; подробности показаны выше")
    prompt("Нажмите Enter")


def _rollback_network_tuning_menu(app: ApplicationService) -> None:
    if not confirm("Восстановить сетевые параметры до оптимизации?", default=False):
        return
    try:
        report = app.admin.rollback_network_tuning()
    except Exception as exc:
        error(f"Не удалось откатить сетевой профиль: {exc}")
        prompt("Нажмите Enter")
        return
    if report["success"]:
        success(f"Восстановлено параметров: {report['restored']}")
    else:
        error("Не удалось полностью откатить сетевой профиль")
        for message in report["errors"]:
            warn(message)
    prompt("Нажмите Enter")


def _network_tuning_menu(app: ApplicationService, tuning_applied: bool | None) -> None:
    if tuning_applied is False:
        _apply_network_tuning_menu(app)
        return
    while True:
        clear()
        applied = _tuning_status(app)
        status_label = (
            f"{GREEN}применён (BBR/sysctl){NC}"
            if applied
            else f"{DIM}стандартный{NC}" if applied is False else f"{DIM}неизвестно{NC}"
        )
        panel("Сетевая оптимизация", [kv("Профиль:", status_label)])
        choice = menu(
            [
                ("1", "🚀 Применить профиль", "Включить или обновить BBR/FQ и буферы TCP/UDP"),
                ("2", "↩️  Откатить оптимизацию", "Восстановить параметры до первого применения"),
                ("0", "↩ Назад", ""),
            ],
            "СЕТЕВОЙ СТЕК",
        )
        if choice == "0":
            return
        if choice == "1":
            _apply_network_tuning_menu(app)
        elif choice == "2":
            _rollback_network_tuning_menu(app)


def _system_check_menu(state: AppState, app: ApplicationService) -> None:
    info("Проверяю конфигурацию, зависимости хоста и готовность к обновлению...")
    try:
        report = app.check(state)
    except Exception as exc:
        error(f"Не удалось выполнить проверку системы: {exc}")
        prompt("Нажмите Enter")
        return

    changes = report.get("changes", {})
    summary = changes.get("changes", {})
    lines = [
        kv(
            "Конфиг:",
            f"{_ok(bool(changes.get('valid')))}  "
            f"inbound: {summary.get('inbounds', 0)}, outbound: {summary.get('outbounds', 0)}",
        ),
        *(f"  {RED}• {conflict}{NC}" for conflict in list(changes.get("conflicts") or [])[:5]),
    ]
    tls_mux = changes.get("tls_mux", {})
    if isinstance(tls_mux, dict):
        mux_ok = bool(tls_mux.get("ok", tls_mux.get("valid", True)))
        if not tls_mux.get("required"):
            mux_detail = "не используется"
        elif mux_ok:
            routes = tls_mux.get("actual") or ()
            mux_detail = f"активен ({len(routes)} SNI)" if routes else "активен"
        else:
            problems = [*(tls_mux.get("errors") or ()), *(tls_mux.get("missing") or ()), *(tls_mux.get("certificate_errors") or ())]
            mux_detail = "; ".join(str(p) for p in problems[:2]) or "ошибка маршрутизации"
        lines.append(kv("SNI-роутер:", f"{_ok(mux_ok)}  {mux_detail}"))

    lines.append("─")
    for item in report.get("host", {}).get("checks", []):
        marker = _ok(bool(item.get("ok"))) if item.get("required", True) else (f"{GREEN}✓{NC}" if item.get("ok") else f"{YELLOW}!{NC}")
        lines.append(kv(f"{item.get('name', '?')}:", f"{marker}  {item.get('detail', '')}"))

    try:
        upgrade = app.system.upgrade_check(state)
        lines.append("─")
        lines.append(
            kv(
                "HYDRA:",
                f"{_ok(bool(upgrade.get('ready')))}  v{upgrade.get('current_version', '?')} "
                f"(state v{upgrade.get('state_schema', '?')})",
            ),
        )
        for item in upgrade.get("checks", []):
            if item.get("name") == "git_worktree":
                lines.append(kv("Репозиторий:", f"{_ok(bool(item.get('ok')))}  {item.get('detail', '')}"))
    except Exception:
        pass

    panel("Проверка системы и конфига", lines, wrap=True)
    prompt("Нажмите Enter")


def _handle_primary_kernel_action(
    state: AppState, app: ApplicationService, *,
    installed: bool, update_available: bool, latest_version: str, channel: str,
) -> None:
    if not installed:
        _install_or_switch_kernel(state, app, channel=channel, force=False, status_label="Устанавливаю Hydracore")
    elif update_available:
        if confirm(f"Обновить Hydracore до {latest_version} (канал {channel})?", default=True):
            _install_or_switch_kernel(state, app, channel=channel, force=True, status_label="Обновляю Hydracore")
    elif confirm(f"Переустановить Hydracore (канал {channel})?", default=False):
        _install_or_switch_kernel(state, app, channel=channel, force=True, status_label="Переустанавливаю Hydracore")


def menu_core(state: AppState, app: ApplicationService) -> None:
    """Interactive controller for Sing-Box kernel and host system operations."""
    while True:
        state = app.admin.load_state()
        clear()
        kernel_status = app.kernel.status(state)
        installed = kernel_status.runtime.installed
        running = kernel_status.runtime.running
        version = kernel_status.runtime.version

        channel = resolve_kernel_channel(state.kernel.channel)
        target_channel = next(c for c in OFFERED_KERNEL_CHANNELS if c != channel)
        latest_version = state.install.get("singbox_latest_version", "")
        update_available = bool(
            installed and state.install.get("singbox_update_available", False)
            and newer_release_available(version, latest_version)
        )

        version_text = (version or "—") + (f" {YELLOW}(доступно обновление){NC}" if installed and update_available else "")
        tuning_applied = _tuning_status(app)
        tuning_text = (
            f"{GREEN}применён (BBR/sysctl){NC}" if tuning_applied
            else f"{DIM}стандартный{NC}" if tuning_applied is False else f"{DIM}—{NC}"
        )
        status_text = (
            f"{_ok(False)} не установлен" if not installed
            else f"{_ok(running)} {'запущен' if running else 'остановлен'}"
        )

        panel(
            "Ядро и система",
            [
                kv("Статус:", status_text),
                kv("Версия:", version_text),
                kv("Канал:", channel),
                kv("Кандидат:", latest_version or "—"),
                kv("Конфиг:", _config_status_text(app)),
                kv("Тюнинг сети:", tuning_text),
            ],
            wrap=True,
        )

        if not installed:
            primary_label, primary_desc = "📦 Установить Hydracore", f"Скачать и проверить релиз (канал {channel})"
        elif update_available:
            primary_label, primary_desc = "🆙 Обновить Hydracore", f"Установить версию {latest_version}"
        else:
            primary_label, primary_desc = "🔄 Переустановить Hydracore", f"Переустановить текущий релиз (канал {channel})"

        choice = menu(
            [
                ("1", primary_label, primary_desc),
                ("2", "🔍 Проверить обновления", "Сверить установленную версию с релизом на GitHub"),
                ("3", "⏸️  Остановить Sing-Box" if running else "▶️  Запустить Sing-Box", "Управление службой sing-box"),
                ("4", "🔄 Применить конфиг", "Собрать /etc/sing-box/config.json и перезапустить"),
                ("5", f"🧪 Переключить канал на {target_channel}", f"Сейчас используется: {channel}"),
                (
                    "6",
                    "🚀 Сетевая оптимизация",
                    "Профиль активен · обновить или откатить"
                    if tuning_applied
                    else "Включить BBR/FQ и оптимизацию TCP/UDP-буферов",
                ),
                ("7", "🩺 Проверка системы и конфига", "Зависимости хоста, валидация конфига и состояние HYDRA"),
                ("8", "📋 Логи Sing-Box", "Просмотр journalctl -u sing-box"),
                ("0", "↩ Назад", ""),
            ],
            "ЯДРО И СИСТЕМА",
        )
        if choice == "0":
            return
        if choice == "1":
            _handle_primary_kernel_action(
                state, app, installed=installed, update_available=update_available,
                latest_version=latest_version, channel=channel,
            )
        elif choice == "2":
            _check_updates_menu(state, app, channel=channel)
        elif choice == "3":
            if not installed:
                warn("Сначала установите ядро (пункт 1)")
            elif running:
                success("Sing-Box остановлен") if app.admin.stop_singbox() else error("Не удалось остановить Sing-Box")
            elif app.admin.start_singbox():
                success("Sing-Box запущен")
            else:
                error("Не удалось запустить. Проверьте: systemctl status sing-box")
            prompt("Нажмите Enter")
        elif choice == "4":
            info("Пересобираю конфиг...")
            if app.apply(state):
                success("Конфиг применён, Sing-Box перезагружен")
            else:
                error(_apply_error_text("Ошибка применения конфигурации", app))
            prompt("Нажмите Enter")
        elif choice == "5":
            if confirm(f"Переключить Hydracore на канал {target_channel}?", default=False):
                _install_or_switch_kernel(
                    state, app, channel=target_channel, force=True, status_label="Переключаю канал Hydracore",
                )
        elif choice == "6":
            _network_tuning_menu(app, tuning_applied)
        elif choice == "7":
            _system_check_menu(state, app)
        elif choice == "8":
            show_source(
                "Sing-Box",
                "journal",
                "sing-box",
                50,
                logs=app.logs,
                enter_pressed=enter_pressed,
                sleep=app.monitoring.sleep,
            )


__all__ = ["menu_core"]
