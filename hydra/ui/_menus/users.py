"""Consolidated user, subscription, and access-management menu controllers."""
from __future__ import annotations

import math
import re
import uuid as _uuid
from datetime import datetime
from typing import Callable

from hydra.core.state_models import (
    AppState,
    User,
    find_user,
    supports_personal_protocol_access,
)
from hydra.plugins.base import PluginCategory
from hydra.services.application import ApplicationService
from hydra.services.managed_nodes.accounting import (
    local_traffic_for_user_readonly,
    remote_traffic_for_user,
)
from hydra.services.subscriptions.devices import user_hwid_devices
from hydra.services.user_access import (
    access_status as get_user_access_status,
    entitlement_status as get_user_entitlement_status,
)
from hydra.ui._menus.users_links import (
    _artifact_name_key,
    _artifact_title,
    _client_artifacts,
    _show_subscription_links,
    _user_configs,
    open_device_menu,
)
from hydra.ui._menus.users_subscription import (
    _obtain_cert_for_sub,
    install_sub_systemd_service,
    menu_subscription_server,
)
from hydra.ui.protocol_ui import protocol_label
from hydra.ui.tui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    NC,
    RED,
    _bar,
    _bytes_auto,
    ask,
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


def _application(app: ApplicationService | None = None) -> ApplicationService:
    if app is None:
        raise ValueError("ApplicationService must be injected by the UI facade")
    return app


def _refresh_traffic_safely(app: ApplicationService, state: AppState) -> None:
    try:
        app.traffic.refresh(state)
    except Exception:
        pass


def protocol_access_choices(
    names: list[str],
    disabled: list[str],
    display_name: Callable[[str], str],
) -> list[tuple[str, str, str]]:
    """Present per-user access without deciding which transports are eligible."""
    return [
        (
            str(index),
            f"{'🔴' if name in disabled else '🟢'} {display_name(name) or name}",
            "Отключено" if name in disabled else "Разрешено",
        )
        for index, name in enumerate(names, 1)
    ]


def detail_menu_choices(
    *,
    blocked: bool,
) -> list[tuple[str, str, str]]:
    """Build the stable user-detail action list without running TUI effects."""
    block_label = "🔓 Разблокировать" if blocked else "🔒 Заблокировать"
    return [
        (
            "1",
            "🔗 Ссылки подписки",
            "Автоопределение клиента и специальные форматы",
        ),
        (
            "2",
            "📄 Ручные конфиги",
            "Ссылки и конфиги отдельных протоколов",
        ),
        (
            "3",
            block_label,
            "Переключить статус блокировки",
        ),
        (
            "4",
            "📝 Изменить лимит трафика",
            "Задать квоту трафика в GiB",
        ),
        (
            "5",
            "⏳ Изменить срок действия",
            "Задать дату окончания подписки",
        ),
        ("6", "❌ Удалить", "Удалить пользователя"),
        (
            "7",
            "✏️ Переименовать",
            "Изменить имя без смены UUID и ссылок",
        ),
        (
            "8",
            "📱 Устройства (HWID)",
            "Привязанные HWID-устройства и лимит по подписке",
        ),
        (
            "9",
            "🔑 Сменить HydraBox JWE-ключ",
            "Немедленно отозвать все старые HydraBox-ссылки",
        ),
        (
            "S",
            "📊 Статистика по протоколам",
            "Детализация потребления трафика по транспортам",
        ),
        (
            "T",
            "♻️ Сбросить счётчик трафика",
            "Начать новый период квоты пользователя",
        ),
        (
            "N",
            "✏️ Личные названия конфигураций",
            "Переопределить общие названия для пользователя",
        ),
        (
            "P",
            "🔌 Доступ к протоколам",
            "Разрешить или отозвать подключение для этого пользователя",
        ),
        ("0", "↩ Назад", ""),
    ]


def edit_configuration_name(
    state: AppState,
    user: User,
    app: ApplicationService,
    *,
    global_scope: bool = False,
    node_id: str = "",
    protocol_name: str = "",
) -> None:
    artifacts = _client_artifacts(state, user, app)
    if node_id:
        keys = {
            profile.name_key
            for profile in app.nodes.profiles_for_user(user, state)
            if profile.node_id == node_id and (not protocol_name or profile.protocol == protocol_name)
        }
        artifacts = [artifact for artifact in artifacts if _artifact_name_key(artifact) in keys]
    if not artifacts:
        warn("Нет доступных конфигураций.")
        prompt("Нажмите Enter")
        return
    names = (
        state.configuration_names
        if global_scope
        else user.configuration_name_overrides
    )
    choices = []
    for index, artifact in enumerate(artifacts, start=1):
        key = _artifact_name_key(artifact)
        default = _artifact_title(artifact)
        current = names.get(key)
        choices.append((
            str(index),
            f"{default} → {current}" if current else default,
            "",
        ))
    choices.append(("0", "↩ Назад", ""))
    selected = menu(choices, "НАЗВАНИЕ КОНФИГУРАЦИИ")
    if selected == "0":
        return
    try:
        artifact = artifacts[int(selected) - 1]
    except (ValueError, IndexError):
        return
    key = _artifact_name_key(artifact)
    label = "Общее название" if global_scope else "Личное название"
    value = prompt(
        f"{label} (пусто — вернуть стандартное)",
        default=names.get(key, ""),
    )
    try:
        if global_scope:
            app.configuration_names.set_global(state, key, value)
        else:
            app.configuration_names.set_user(state, user.email, key, value)
        app.admin.save_state(state)
        success("Название конфигурации сохранено.")
    except ValueError as exc:
        error(str(exc))
    prompt("Нажмите Enter")


def edit_global_configuration_names(
    state: AppState,
    app: ApplicationService,
    *,
    node_id: str = "",
    protocol_name: str = "",
) -> None:
    user = next((item for item in state.users if not item.blocked), None)
    if user is None and state.users:
        user = state.users[0]
    if user is None:
        user = User(email="preview", uuid="00000000-0000-0000-0000-000000000000")
    edit_configuration_name(state, user, app, global_scope=True, node_id=node_id, protocol_name=protocol_name)


def _sorted_users(state: AppState) -> list[User]:
    return sorted(state.users, key=lambda item: item.email.casefold())


def _select_user(
    state: AppState,
    prompt_text: str = "",
    app: ApplicationService | None = None,
) -> User | None:
    """Показывает нумерованный список пользователей и возвращает выбранного."""
    app = _application(app)
    if not state.users:
        warn("Нет пользователей.")
        return None

    _refresh_traffic_safely(app, state)
    ordered = _sorted_users(state)
    print(f"\n  {CYAN}Пользователи:{NC}\n")
    for i, user in enumerate(ordered, 1):
        available, reason = get_user_access_status(user)
        icon = f"{GREEN}🟢{NC}" if available else f"{RED}🔴{NC}"
        used = _bytes_auto(user.traffic_used_bytes)
        limit = f"{user.traffic_limit_gb:g} GiB" if user.traffic_limit_gb else "∞"
        expiry = user.expiry_date[:10] if user.expiry_date else "∞"
        state_text = "" if available else f"  {RED}{reason}{NC}"
        print(
            f"  {i}. {icon} {BOLD}{user.email:<24}{NC}  "
            f"{used} / {limit}  до {expiry}{state_text}"
        )
    print()

    raw = prompt(prompt_text or "Номер пользователя (0 — отмена)", "0").strip()
    if raw in ("", "0"):
        return None
    try:
        index = int(raw) - 1
    except ValueError:
        warn("Введите число.")
        return None
    if not 0 <= index < len(ordered):
        warn("Неверный номер.")
        return None
    return ordered[index]


def _show_user_detail(
    state: AppState,
    user: User,
    app: ApplicationService | None = None,
):
    """Monitoring-only user statistics without secrets or client links."""
    app = _application(app)
    clear()
    app.traffic.refresh(state)
    used = user.traffic_used_bytes
    limit = int(user.traffic_limit_gb * 1073741824) if user.traffic_limit_gb else 0
    status = (
        f"{RED}заблокирован 🔴{NC}"
        if user.blocked
        else f"{GREEN}активен 🟢{NC}"
    )
    expiry = user.expiry_date[:10] if user.expiry_date else "бессрочно"
    if user.expiry_date:
        try:
            expiry_dt = datetime.fromisoformat(user.expiry_date)
            remaining = (expiry_dt - datetime.now(expiry_dt.tzinfo)).days
            expiry = f"{expiry} · {'истёк' if remaining < 0 else f'{remaining} дн.'}"
        except (TypeError, ValueError):
            pass

    panel(
        f"👤 {user.email}",
        [
            kv("Статус:", status),
            kv("Трафик:", f"{BOLD}{_bytes_auto(used)}{NC}"),
            kv(
                "Лимит:",
                f"{user.traffic_limit_gb:g} GiB"
                if user.traffic_limit_gb
                else "без ограничений",
            ),
            *([kv("Прогресс:", _bar(used, limit))] if user.traffic_limit_gb else []),
            kv("Подписка:", expiry),
            kv("Создан:", user.created_at[:10] if user.created_at else "—"),
        ],
    )

    enabled_names = app.protocols.enabled_subscription_names(
        state,
        PluginCategory.TRANSPORT,
    )
    transport_plugins = app.protocols.list(PluginCategory.TRANSPORT)
    order = [
        plugin.meta.name
        for plugin in transport_plugins
        if (
            plugin.meta.capabilities.subscription_enabled
            or plugin.meta.capabilities.hydra_v2_subscription_enabled
        )
    ]
    excluded_known = {
        plugin.meta.name
        for plugin in transport_plugins
        if not (
            plugin.meta.capabilities.subscription_enabled
            or plugin.meta.capabilities.hydra_v2_subscription_enabled
        )
    }
    protocol_values = {
        name: max(0, int(stats.get("traffic_used_bytes", 0)))
        for name, stats in user.credentials.items()
        if isinstance(stats, dict)
    }
    names = [
        name
        for name in order
        if name in enabled_names or protocol_values.get(name, 0)
    ]
    names.extend(
        sorted(set(protocol_values) - set(names) - excluded_known),
    )
    attributed = sum(protocol_values.get(name, 0) for name in names)
    remote = remote_traffic_for_user(state, user)
    local_used = local_traffic_for_user_readonly(state, user)
    legacy = max(0, local_used - attributed)

    print()
    print(f"  {BOLD}Трафик по протоколам{NC}")
    print(f"  {BOLD}{'Протокол':<18} {'Накоплено':>14} {'Доля':>9}{NC}")
    print(f"  {DIM}{'─' * 45}{NC}")
    for name in names:
        value = protocol_values.get(name, 0)
        share = value / used * 100 if used else 0
        print(
            f"  {protocol_label(name, app.protocols.display_name(name)):<18} "
            f"{_bytes_auto(value):>14} {share:>8.1f}%"
        )
    if remote:
        share = remote / used * 100 if used else 0
        print(f"  {'Управляемые ноды':<18} {_bytes_auto(remote):>14} {share:>8.1f}%")
    if legacy:
        share = legacy / used * 100 if used else 0
        print(f"  {'Без разбивки':<18} {_bytes_auto(legacy):>14} {share:>8.1f}%")
    if not names and not remote and not legacy:
        print(f"  {DIM}Пользователь пока не расходовал трафик.{NC}")
    print(f"  {DIM}{'─' * 45}{NC}")
    print()
    prompt("Нажмите Enter")


def _show_users(
    state: AppState,
    app: ApplicationService | None = None,
):
    app = _application(app)
    while True:
        clear()
        if not state.users:
            warn("Нет пользователей.")
            prompt("Нажмите Enter")
            return
        title("Список пользователей")
        print()
        _refresh_traffic_safely(app, state)
        ordered = _sorted_users(state)
        print(
            f"  {BOLD}{'#':<3} {'Пользователь':<28} {'Статус':<17} "
            f"{'Трафик':>19} {'Действует до':>12}{NC}"
        )
        print(f"  {DIM}{'─' * 83}{NC}")
        for index, user in enumerate(ordered, 1):
            available, reason = get_user_access_status(user)
            color = GREEN if available else RED
            limit = f"{user.traffic_limit_gb:g} GiB" if user.traffic_limit_gb else "∞"
            traffic = f"{_bytes_auto(user.traffic_used_bytes)} / {limit}"
            expiry = user.expiry_date[:10] if user.expiry_date else "∞"
            print(
                f"  {index:<3d}{color}●{NC} {BOLD}{user.email:<26}{NC} "
                f"{color}{reason:<17}{NC} {traffic:>19} {expiry:>12}"
            )
        print()
        raw = prompt("Номер пользователя для управления (0 — назад)", "0").strip()
        if raw in ("", "0"):
            return
        try:
            selected_index = int(raw) - 1
        except ValueError:
            warn("Введите номер пользователя или 0 для возврата.")
            prompt("Нажмите Enter")
            continue
        if not 0 <= selected_index < len(ordered):
            warn("Пользователь с таким номером не найден.")
            prompt("Нажмите Enter")
            continue
        _user_detail_menu(state, ordered[selected_index], app)


def _add_user(state: AppState, app: ApplicationService | None = None):
    """Добавляет пользователя и делегирует генерацию конфигов приложению."""
    app = _application(app)
    clear()
    title("Добавить пользователя")

    enabled_transports = sorted(
        app.protocols.enabled_subscription_names(
            state,
            PluginCategory.TRANSPORT,
        ),
    )
    if enabled_transports:
        info(f"Конфиги будут созданы для: {', '.join(enabled_transports)}")
    else:
        warn("Нет включённых протоколов — конфиги не будут созданы")
    print()

    email = prompt("Имя или email пользователя").strip().lower()
    if not email:
        return
    if not re.fullmatch(r"\S+", email):
        error("Введите имя пользователя или email без пробелов.")
        prompt("Нажмите Enter")
        return
    if any(existing.email.casefold() == email.casefold() for existing in state.users):
        error(f"Пользователь {email} уже существует")
        prompt("Нажмите Enter")
        return

    user = User(
        email=email,
        uuid=str(_uuid.uuid4()),
        created_at=datetime.now().isoformat(),
    )
    try:
        app.add_user(state, user)
    except Exception as exc:
        error(f"Не удалось создать пользователя: {exc}")
        prompt("Нажмите Enter")
        return
    success(f"Пользователь {email} создан")
    if enabled_transports:
        success(
            f"Конфиги сгенерированы для {len(enabled_transports)} протокол(ов)"
        )
    if confirm(f"Открыть карточку {user.email}?", default=True):
        _user_detail_menu(state, user, app)


def _change_protocol_access(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    """Toggle per-user server access without touching globally enabled protocols."""
    while True:
        user = find_user(state, user.email) or user
        names = sorted(
            filter(
                supports_personal_protocol_access,
                app.protocols.enabled_names(state, PluginCategory.TRANSPORT),
            )
        )
        clear()
        title(f"Доступ к протоколам: {user.email}")
        if not names:
            warn("Нет доступных персональных протоколов.")
            prompt("Нажмите Enter")
            return
        options = protocol_access_choices(names, user.disabled_protocols, app.protocols.display_name)
        choice = menu([*options, ("0", "↩ Назад", "")], "ПРОТОКОЛЫ ПОЛЬЗОВАТЕЛЯ")
        if choice == "0":
            return
        try:
            index = int(choice)
        except ValueError:
            continue
        if not 1 <= index <= len(names):
            continue
        name = names[index - 1]
        enabled = name in user.disabled_protocols
        try:
            app.users.set_protocol_enabled(state, user.email, name, enabled)
            success(f"{name}: {'разрешён' if enabled else 'отключён'} для {user.email}")
        except Exception as exc:
            error(f"Не удалось применить доступ: {exc}")
            prompt("Нажмите Enter")


def _change_traffic_limit(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    current = f"{user.traffic_limit_gb:g}" if user.traffic_limit_gb else "0"
    new_limit = ask(
        "Лимит трафика в GiB (0 — без ограничений)",
        default=current,
    )
    if new_limit is None:
        return
    try:
        value = float(new_limit) if new_limit.strip() else 0.0
        if not math.isfinite(value) or value < 0:
            raise ValueError
    except ValueError:
        error("Лимит должен быть неотрицательным конечным числом.")
        prompt("Нажмите Enter")
        return
    previous = user.traffic_limit_gb
    user.traffic_limit_gb = value
    try:
        app.admin.save_state(state)
    except Exception as exc:
        user.traffic_limit_gb = previous
        error(f"Не удалось сохранить лимит трафика: {exc}")
        prompt("Нажмите Enter")
        return
    label = f"{value:g} GiB" if value else "без ограничений"
    success(f"Лимит трафика: {label}")
    _reconcile_user_access(state, user, app)
    prompt("Нажмите Enter")


def _change_expiry(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    current = user.expiry_date[:10] if user.expiry_date else ""
    hint = (
        "Срок действия (ГГГГ-ММ-ДД; '-' — сделать бессрочной)"
        if current
        else "Срок действия (ГГГГ-ММ-ДД; Enter — бессрочно)"
    )
    new_expiry = ask(hint, default=current)
    if new_expiry is None:
        return
    cleaned = new_expiry.strip()
    previous = user.expiry_date
    if cleaned in ("", "-", "0"):
        user.expiry_date = ""
        message = f"Подписка для {user.email} сделана бессрочной"
    else:
        try:
            datetime.strptime(cleaned, "%Y-%m-%d")
        except ValueError:
            error("Неверный формат даты! Используйте ГГГГ-ММ-ДД.")
            prompt("Нажмите Enter")
            return
        user.expiry_date = f"{cleaned}T23:59:59Z"
        message = f"Срок действия подписки для {user.email} установлен до {cleaned}"
    try:
        app.admin.save_state(state)
    except Exception as exc:
        user.expiry_date = previous
        error(f"Не удалось сохранить срок действия: {exc}")
        prompt("Нажмите Enter")
        return
    success(message)
    _reconcile_user_access(state, user, app)
    prompt("Нажмите Enter")


def _user_detail_menu(
    state: AppState,
    user: User,
    app: ApplicationService | None = None,
):
    """Детальное меню пользователя с конфигами и управлением."""
    app = _application(app)
    while True:
        clear()
        _refresh_traffic_safely(app, state)
        user = find_user(state, user.email) or user

        available, access_reason = get_user_access_status(user)
        status_icon = f"{GREEN}🟢{NC}" if available else f"{RED}🔴{NC}"
        limit = f"{user.traffic_limit_gb:g} GiB" if user.traffic_limit_gb else "∞"
        limit_bytes = int(user.traffic_limit_gb * 1073741824) if user.traffic_limit_gb else 0
        expiry = user.expiry_date[:10] if user.expiry_date else "∞"
        panel(
            f"Пользователь: {user.email}",
            [
                kv("Статус:", f"{status_icon} {access_reason}"),
                kv(
                    "Трафик:",
                    f"{_bytes_auto(user.traffic_used_bytes)} / {limit}",
                ),
                *([kv("Прогресс:", _bar(user.traffic_used_bytes, limit_bytes))] if limit_bytes else []),
                kv("Действует до:", expiry),
                kv("Создан:", user.created_at[:10] if user.created_at else "—"),
                kv(
                    "HWID-устройства:",
                    (
                        f"{len(user_hwid_devices(user))} / {user.device_limit}"
                        if user.device_limit
                        else f"{len(user_hwid_devices(user))} (без лимита)"
                    ),
                ),
            ],
        )
        print()

        enabled_transports = app.protocols.enabled_subscription_names(
            state,
            PluginCategory.TRANSPORT,
        )
        if enabled_transports:
            info("Включённые протоколы: " + ", ".join(sorted(enabled_transports)))
        else:
            warn("Нет включённых транспортных протоколов")
        disabled_personal = [
            name for name in sorted(user.disabled_protocols)
            if supports_personal_protocol_access(name)
        ]
        if disabled_personal:
            warn("Отключены для пользователя: " + ", ".join(disabled_personal))
        print()

        choice = menu(
            detail_menu_choices(blocked=user.blocked),
            f"ПОЛЬЗОВАТЕЛЬ {user.email}",
        )

        if choice == "1":
            _show_subscription_links(state, user, app)
        elif choice == "2":
            _user_configs(state, user, app)
        elif choice == "3":
            _toggle_block(state, user, app)
        elif choice == "4":
            _change_traffic_limit(state, user, app)
        elif choice == "5":
            _change_expiry(state, user, app)
        elif choice == "6":
            if confirm(f"Удалить {user.email}?", default=False):
                try:
                    app.remove_user(state, user.email)
                    success(f"Пользователь {user.email} удалён")
                    prompt("Нажмите Enter")
                    return
                except Exception as exc:
                    error(f"Не удалось удалить пользователя: {exc}")
                    prompt("Нажмите Enter")
        elif choice == "7":
            old_email = user.email
            new_email = (
                prompt(
                    "Новое имя пользователя",
                    default=old_email,
                )
                .strip()
                .lower()
            )
            try:
                app.rename_user(state, old_email, new_email)
                success(
                    f"Пользователь {old_email} переименован в {new_email}",
                )
            except Exception as exc:
                error(str(exc))
            prompt("Нажмите Enter")
        elif choice == "8":
            open_device_menu(state, user, app)
        elif choice == "9":
            if confirm(
                "Сменить JWE-ключ? Старые HydraBox-ссылки сразу перестанут работать.",
                default=False,
            ):
                try:
                    app.rotate_user_hydrabox_key(state, user.email)
                    success(
                        "HydraBox JWE-ключ обновлён; выдайте новую ссылку.",
                    )
                except Exception as exc:
                    error(f"Не удалось обновить JWE-ключ: {exc}")
                prompt("Нажмите Enter")
        elif choice.upper() == "S":
            _show_user_detail(state, user, app)
        elif choice.upper() == "T":
            if confirm(
                f"Обнулить счётчик трафика для {user.email}?",
                default=False,
            ):
                try:
                    latest = app.traffic.reset_user_traffic_state(user.email)
                    latest_user = next(item for item in latest.users if item.email == user.email)
                    user.traffic_used_bytes = latest_user.traffic_used_bytes
                    user.credentials = latest_user.credentials
                    success("Счётчик трафика пользователя обнулён.")
                except Exception as exc:
                    error(f"Не удалось сбросить счётчик трафика: {exc}")
                prompt("Нажмите Enter")
        elif choice.upper() == "N":
            edit_configuration_name(state, user, app)
        elif choice.upper() == "P":
            _change_protocol_access(state, user, app)
        elif choice == "0":
            return


def _reconcile_user_access(
    state: AppState,
    user: User,
    app: ApplicationService | None = None,
) -> None:
    """Немедленно применяет новые TTL/квоту к серверным конфигурациям."""
    app = _application(app)
    entitled, reason = get_user_entitlement_status(user)
    if not entitled and not user.blocked:
        try:
            app.block_user(state, user.email)
            warn(f"Доступ отключён: {reason}.")
        except Exception as exc:
            error(f"Не удалось отключить доступ: {exc}")
    elif entitled and user.blocked:
        if confirm(
            "Ограничения больше не превышены. Разблокировать пользователя?",
            default=True,
        ):
            try:
                app.unblock_user(state, user.email)
                success("Пользователь разблокирован")
            except Exception as exc:
                error(f"Не удалось разблокировать пользователя: {exc}")


def _toggle_block(
    state: AppState,
    user: User,
    app: ApplicationService | None = None,
):
    """Переключает блокировку пользователя."""
    app = _application(app)
    if user.blocked:
        entitled, reason = get_user_entitlement_status(user)
        if not entitled:
            error(f"Нельзя разблокировать: {reason}. Сначала измените лимит или срок действия.")
            prompt("Нажмите Enter")
            return
        try:
            app.unblock_user(state, user.email)
            success(f"{user.email} разблокирован")
        except Exception as exc:
            error(f"Не удалось разблокировать {user.email}: {exc}")
    else:
        try:
            app.block_user(state, user.email)
            success(f"{user.email} заблокирован")
        except Exception as exc:
            error(f"Не удалось заблокировать {user.email}: {exc}")
    prompt("Нажмите Enter")


def menu_users(state: AppState, app: ApplicationService | None = None):
    """Управление пользователями."""
    app = _application(app)
    while True:
        clear()
        title("Пользователи")
        _refresh_traffic_safely(app, state)

        total = len(state.users)
        active = sum(1 for user in state.users if get_user_access_status(user)[0])
        restricted = total - active
        info(f"Всего: {total}  |  Активных: {active}  |  Ограничено: {restricted}")
        print()

        choice = menu(
            [
                (
                    "1",
                    "👥 Пользователи и управление",
                    "Список, статус, ссылки, конфиги и лимиты",
                ),
                (
                    "2",
                    "➕ Добавить пользователя",
                    "Создать нового пользователя",
                ),
                (
                    "3",
                    "🔗 Сервер подписок",
                    "Управление фоновым сервисом подписок",
                ),
                (
                    "4",
                    "✏️ Общие названия конфигураций",
                    "Названия для всех пользователей",
                ),
                ("0", "↩ Назад", ""),
            ],
            "ПОЛЬЗОВАТЕЛИ",
        )

        if choice == "1":
            _show_users(state, app)
        elif choice == "2":
            _add_user(state, app)
        elif choice == "3":
            menu_subscription_server(state, app)
        elif choice == "4":
            edit_global_configuration_names(state, app)
        elif choice == "0":
            return


__all__ = [
    "_add_user",
    "_application",
    "_obtain_cert_for_sub",
    "_reconcile_user_access",
    "_select_user",
    "_show_subscription_links",
    "_show_user_detail",
    "_show_users",
    "_toggle_block",
    "_user_configs",
    "_user_detail_menu",
    "detail_menu_choices",
    "edit_configuration_name",
    "edit_global_configuration_names",
    "install_sub_systemd_service",
    "menu_subscription_server",
    "menu_users",
    "protocol_access_choices",
]
