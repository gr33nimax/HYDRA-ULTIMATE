"""Subscription server lifecycle menu controller."""
from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.ui.tui import (
    CYAN,
    GREEN,
    NC,
    RED,
    YELLOW,
    ask,
    clear,
    error,
    info,
    kv,
    menu,
    panel,
    prompt,
    success,
    title,
)


def install_sub_systemd_service(
    state: AppState,
    app: ApplicationService,
) -> bool:
    """Install the subscription unit through the application command port."""
    return app.admin.install_subscription_service(state)


def _obtain_cert_for_sub(
    state: AppState,
    app: ApplicationService,
) -> bool:
    sub_domain = getattr(state.network, "sub_domain", "")
    if not sub_domain:
        error("Сначала настройте домен подписок.")
        return False

    info(f"Получение SSL-сертификата для {sub_domain} через certbot...")
    result = app.admin.obtain_subscription_certificate(sub_domain)
    if result.ok:
        if result.code == "already_valid":
            success(f"Сертификат для {sub_domain} уже существует и действителен.")
        else:
            success("Сертификат успешно получен!")
        return True
    if result.code == "port_busy":
        error(
            "Не удалось освободить порт 80: "
            f"{result.message}: {result.detail}"
        )
    elif result.code == "certbot_install_failed":
        error("Не удалось установить certbot.")
    else:
        error("Ошибка работы certbot!")
    if result.detail:
        print(f"Вывод: {result.detail}")
    return False


def _subscription_status(
    state: AppState,
    app: ApplicationService,
) -> tuple[str, str, str, str, bool]:
    active = app.admin.unit_active("hydra-sub")
    if active:
        health = app.admin.subscription_health(state)
        reason = {
            "no_certificate": "Нет SSL-сертификата",
            "no_host": "Не настроен адрес подписок",
            "backend_unavailable": "HTTPS на 9443 не отвечает",
            "routing_unavailable": "Маршрут домена на 443 не отвечает",
        }.get(health.code, "HTTPS не отвечает")
        status = f"{GREEN}🟢 HTTPS ОТВЕЧАЕТ{NC}" if health.ok else f"{RED}🔴 {reason}{NC}"
    else:
        status = f"{RED}🔴 НЕ АКТИВЕН{NC}"
    cert_file, key_file = app.admin.subscription_certificate(state)
    cert_status = (
        f"{GREEN}Установлен ({cert_file}){NC}"
        if cert_file and key_file
        else f"{RED}Отсутствует (Необходим для HTTPS!){NC}"
    )
    sub_domain = getattr(state.network, "sub_domain", "")
    domain_status = (
        f"{CYAN}{sub_domain}{NC}"
        if sub_domain
        else f"{YELLOW}[НЕ НАСТРОЕН] (Используется IP){NC}"
    )
    host = app.admin.subscription_public_host(state)
    base_url = f"https://{host}"
    if not sub_domain:
        base_url += ":9443"
    return status, cert_status, domain_status, f"{base_url}/sub/<UUID>", bool(
        cert_file and key_file
    )


def _start_subscription_server(
    state: AppState,
    app: ApplicationService,
    *,
    has_certificate: bool,
) -> None:
    if not has_certificate:
        error(
            "Нельзя запустить сервер подписок без SSL-сертификата!"
        )
        prompt("Нажмите Enter")
        return
    if not install_sub_systemd_service(state, app):
        error("Не удалось установить службу hydra-sub")
        prompt("Нажмите Enter")
        return
    if app.admin.start_unit("hydra-sub"):
        _report_subscription_health(state, app)
    else:
        error(
            "Не удалось запустить службу. "
            "Проверьте systemctl status hydra-sub"
        )
    prompt("Нажмите Enter")


def _stop_subscription_server(app: ApplicationService) -> None:
    if app.admin.stop_unit("hydra-sub"):
        app.admin.disable_unit("hydra-sub")
        success("Служба hydra-sub остановлена и отключена из автозапуска")
    else:
        error("Не удалось остановить службу")
    prompt("Нажмите Enter")


def _restart_subscription_server(
    state: AppState,
    app: ApplicationService,
    *,
    has_certificate: bool,
) -> None:
    if not has_certificate:
        error(
            "Нельзя перезапустить сервер подписок без SSL-сертификата!"
        )
        prompt("Нажмите Enter")
        return
    if app.admin.restart_unit("hydra-sub"):
        _report_subscription_health(state, app)
    else:
        error("Не удалось перезапустить службу")
    prompt("Нажмите Enter")


def _report_subscription_health(state: AppState, app: ApplicationService) -> None:
    health = app.admin.subscription_health(state)
    if health.code == "routing_unavailable" and app.admin.refresh_subscription_routing(state):
        health = app.admin.subscription_health(state)
    if health.ok:
        success("Сервер подписок отвечает по HTTPS")
    else:
        error("Служба запущена, но HTTPS подписок недоступен")
        if health.detail:
            error(health.detail)


def menu_subscription_server(state: AppState, app: ApplicationService):
    """Управление сервером подписок."""
    while True:
        clear()
        title("Сервер подписок")
        status, cert_status, domain_status, base_url, has_certificate = (
            _subscription_status(state, app)
        )
        sub_domain = getattr(state.network, "sub_domain", "")
        panel(
            "СОСТОЯНИЕ СЕРВЕРА",
            [
                kv("Статус службы:", status),
                kv("Домен подписок:", domain_status),
                kv("SSL-сертификат:", cert_status),
                kv("Базовый URL:", f"{CYAN}{base_url}{NC}"),
            ],
        )
        print()

        options = [
            (
                "1",
                "▶️  Запустить / Включить автозапуск",
                "Запустить службу hydra-sub",
            ),
            (
                "2",
                "⏹️  Остановить / Отключить автозапуск",
                "Остановить службу hydra-sub",
            ),
            ("3", "🔄 Перезапустить", "Перезапустить службу hydra-sub"),
            ("4", "🌐 Настроить домен подписок", ""),
        ]
        if sub_domain:
            cert_desc = (
                "Проверить или перевыпустить сертификат для текущего домена"
                if has_certificate
                else "Standalone HTTP challenge"
            )
            options.append(
                (
                    "5",
                    "🔑 Получить / обновить SSL-сертификат через Certbot",
                    cert_desc,
                )
            )
        options.append(("0", "↩ Назад", ""))
        choice = menu(options, "СЕРВЕР ПОДПИСОК")

        if choice == "0":
            return
        if choice == "1":
            _start_subscription_server(
                state,
                app,
                has_certificate=has_certificate,
            )
        elif choice == "2":
            _stop_subscription_server(app)
        elif choice == "3":
            _restart_subscription_server(
                state,
                app,
                has_certificate=has_certificate,
            )
        elif choice == "4":
            hint = (
                "Домен подписок (sub.example.com; '-' — сбросить на IP)"
                if sub_domain
                else "Введите выделенный домен подписок (например, sub.example.com)"
            )
            new_domain = ask(hint, default=sub_domain)
            if new_domain is None:
                continue
            cleaned = "" if new_domain.strip() in ("-", "none") else new_domain.strip()
            try:
                result = app.admin.update_subscription_domain(state, cleaned)
            except Exception as exc:
                error(f"Не удалось обновить домен подписок: {exc}")
            else:
                if getattr(result, "ok", True):
                    if cleaned:
                        success(f"Домен подписок обновлён: {cleaned}")
                    else:
                        success("Домен подписок сброшен; используется адрес сервера")
                else:
                    error(
                        getattr(result, "detail", "")
                        or getattr(result, "message", "")
                        or "Не удалось обновить домен подписок",
                    )
            prompt("Нажмите Enter")
        elif choice == "5" and sub_domain:
            if _obtain_cert_for_sub(state, app):
                app.admin.refresh_subscription_routing(state)
                app.admin.restart_unit("hydra-sub")
            prompt("Нажмите Enter")
