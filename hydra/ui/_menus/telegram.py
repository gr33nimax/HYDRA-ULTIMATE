"""Telegram administration menu controller."""
from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.services.security_notifications import send_admin_notification
from hydra.ui.tui import (
    clear,
    error,
    info,
    kv,
    menu,
    panel,
    prompt,
    success,
    _ok,
)


def _is_valid_bot_token(token: str) -> bool:
    cleaned = token.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False
    left, sep, right = cleaned.partition(":")
    return sep == ":" and left.isdigit() and bool(right)


def _is_valid_chat_id(chat_id: str) -> bool:
    cleaned = chat_id.strip()
    if not cleaned:
        return False
    body = cleaned[1:] if cleaned.startswith("-") else cleaned
    return bool(body) and body.isdigit()


def _bot_running(state: AppState, app: ApplicationService) -> bool:
    unit_active = getattr(app.admin, "unit_active", None)
    if callable(unit_active):
        try:
            return bool(unit_active("hydra-tg-admin"))
        except Exception:
            pass
    return bool(state.telegram.admin_enabled)


def _restart_if_running(state: AppState, app: ApplicationService, was_running: bool) -> None:
    if not was_running or not state.telegram.admin_token or not state.telegram.admin_chat_id:
        return
    result = app.admin.install_admin_bot(state)
    if result.ok:
        success("Admin-бот перезапущен с новыми настройками")
    else:
        error("Настройки сохранены, но перезапустить hydra-tg-admin не удалось")


def menu_telegram(state: AppState, app: ApplicationService):
    while True:
        clear()
        tg = state.telegram
        running = _bot_running(state, app)
        panel(
            "Telegram Admin Bot",
            [
                kv("Admin токен:", _ok(bool(tg.admin_token))),
                kv("Admin Chat ID:", tg.admin_chat_id or "—"),
                kv("Admin бот:", f"{_ok(running)} {'запущен' if running else 'остановлен'}"),
            ],
        )
        choice = menu(
            [
                ("1", "🔑 Admin-токен", "@BotFather"),
                ("2", "💬 Admin Chat ID", "@userinfobot"),
                ("3", "▶️  Запустить / перезапустить", "systemd hydra-tg-admin"),
                ("4", "⏸️  Остановить Admin-бота", ""),
                ("5", "📨 Тест уведомления", "отправить проверку в Telegram"),
                ("0", "↩ Назад", ""),
            ],
            "TELEGRAM",
        )
        if choice == "0":
            return
        elif choice == "1":
            t = prompt("Токен admin-бота (формат 123456:ABC...)")
            if t:
                cleaned = t.strip()
                if not _is_valid_bot_token(cleaned):
                    error("Некорректный формат токена (ожидается id:secret без пробелов)")
                else:
                    state.telegram.admin_token = cleaned
                    app.admin.save_state(state)
                    success("Токен сохранён")
                    _restart_if_running(state, app, running)
            prompt("Нажмите Enter")
        elif choice == "2":
            c = prompt("Admin Chat ID (число или -100...)")
            if c:
                cleaned = c.strip()
                if not _is_valid_chat_id(cleaned):
                    error("Некорректный Chat ID (ожидается числовой ID, например 123456789 или -100...)")
                else:
                    state.telegram.admin_chat_id = cleaned
                    app.admin.save_state(state)
                    success("Chat ID сохранён")
                    _restart_if_running(state, app, running)
            prompt("Нажмите Enter")
        elif choice == "3":
            _install_admin_bot(state, app)
        elif choice == "4":
            app.admin.stop_admin_bot(state)
            success("Admin-бот остановлен")
            prompt("Нажмите Enter")
        elif choice == "5":
            _send_test_notification(state)


def _send_test_notification(state: AppState) -> None:
    if not state.telegram.admin_token or not state.telegram.admin_chat_id:
        error("Сначала укажите Admin-токен и Chat ID")
        prompt("Нажмите Enter")
        return
    info("Отправка тестового сообщения...")
    ok = send_admin_notification(
        "<b>🛡 HYDRA</b>\n\n✅ Тестовое уведомление работает.",
        state=state,
        category="system",
        force=True,
    )
    if ok:
        success("Тестовое уведомление отправлено")
    else:
        error("Не удалось отправить уведомление. Проверьте токен, Chat ID и доступность api.telegram.org")
    prompt("Нажмите Enter")


def _install_admin_bot(state: AppState, app: ApplicationService):
    if not state.telegram.admin_token:
        error("Сначала укажите admin-токен (пункт 1)")
        prompt("Нажмите Enter")
        return
    if not state.telegram.admin_chat_id:
        error("Сначала укажите Admin Chat ID (пункт 2)")
        prompt("Нажмите Enter")
        return
    if not _is_valid_bot_token(state.telegram.admin_token):
        error("Некорректный admin-токен (пункт 1)")
        prompt("Нажмите Enter")
        return
    if not _is_valid_chat_id(state.telegram.admin_chat_id):
        error("Некорректный Admin Chat ID (пункт 2)")
        prompt("Нажмите Enter")
        return

    info("Установка и запуск Admin-бота...")
    result = app.admin.install_admin_bot(state)
    if result.ok:
        success("Admin-бот запущен (hydra-tg-admin)")
    elif result.code == "dependency_install_failed":
        error("Не удалось установить python-telegram-bot 22.8")
    else:
        error(
            "Admin-бот не запустился. "
            "Проверьте: journalctl -u hydra-tg-admin -n 100"
        )
    prompt("Нажмите Enter")
