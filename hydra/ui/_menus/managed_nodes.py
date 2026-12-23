"""Managed-node, cascade, installation wizard, reports, and node emergency screens."""

from __future__ import annotations

import ipaddress
import secrets
from contextlib import nullcontext
from datetime import datetime, timezone
from typing import Any, Mapping

from hydra.contracts.managed_node_installation import InstallPlan, InstallRequest
from hydra.contracts.managed_node_models import (
    CascadeDefinition,
    Operation,
    ProtocolAssignment,
)
from hydra.contracts.managed_node_observations import (
    CheckResult,
    DiagnosticReport,
    NodeView,
)
from hydra.core.state_models import AppState
from hydra.plugins.base import PluginCategory
from hydra.services.application import ApplicationService
from hydra.services.managed_nodes.credentials import SshPasswordChannel
from hydra.services.managed_nodes.sync_operations import CONFIRMATION_TIMEOUT
from hydra.ui._menus.node_protocols import (
    PROTOCOL_FIELDS,
    collect_protocol_config,
    manage_node_protocols,
)
from hydra.ui.protocol_ui import protocol_label
from hydra.ui.tui import (
    CYAN,
    GREEN,
    NC,
    RED,
    YELLOW,
    ask,
    ask_secret,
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
)


_SUB_LABELS = {
    "sync": "SUB : ✅SYNC",
    "wait": "SUB : ⏳WAIT",
    "error": "SUB : ❌ERROR",
    "unknown": "SUB : —",
}
_STATE_LABELS = {
    "ok": "Готово", "succeeded": "Завершено", "failed": "Ошибка",
    "pending": "Ожидает завершения", "running": "Выполняется",
    "recovery_required": "Требуется восстановление", "unknown": "Нет данных",
}
_OUTCOMES = {
    "ok": "✅ OK",
    "error": "❌ Ошибка",
    "unknown": "— Нет данных",
    "not_applicable": "— Проверка не предусмотрена",
}
_REASONS = {
    "applied user identities or restrictions differ from the base": "Пользователи или их ограничения отличаются от основы",
    "no committed apply receipt": "Применение конфигурации ещё не подтверждено",
    "configured inbound is not confirmed": "Рабочая конфигурация протокола не подтверждена",
    "no compatible native client is declared": "Автоматическая проверка соединения для этого протокола не поддерживается",
    "current technical probe material is unavailable": "Нет данных для проверки соединения: сначала завершите синхронизацию",
    "no confirmed profile bundle matches the applied receipt": "Нет подтверждённых профилей для текущей конфигурации",
    "confirmed profiles do not cover current users and protocols": "Подтверждённые профили не соответствуют пользователям и протоколам",
}


def _check_lines(label: str, check: CheckResult) -> list[str]:
    lines = [f"{label}: {_OUTCOMES.get(check.outcome, check.outcome)}"]
    if check.reason:
        lines.append(f"  {_REASONS.get(check.reason, check.reason)}")
    return lines


def diagnostic_lines(report: DiagnosticReport) -> list[str]:
    lines = []
    for label, check in (
        ("Управление", report.management), ("Работа ядра", report.runtime),
        ("Пользователи", report.users), ("Подписка ноды", report.subscription),
    ):
        lines.extend(_check_lines(label, check))
    for name, checks in report.protocols.items():
        lines.append(protocol_label(name))
        for kind, check in checks.items():
            label = {"configuration": "Конфигурация", "connection": "Соединение"}.get(kind, kind)
            lines.extend(_check_lines(f"  {label}", check))
    return lines


def _required(label: str, default: str = "") -> str | None:
    value = ask(label, default)
    if value is None or value.strip() == "0":
        return None
    value = value.strip()
    if not value:
        error(f"{label}: значение обязательно")
        return None
    return value


def _collect_protocols(app) -> list[ProtocolAssignment] | None:
    plugins = [
        plugin for plugin in app.protocols.list(PluginCategory.TRANSPORT)
        if plugin.meta.name in PROTOCOL_FIELDS
        and (plugin.meta.capabilities.subscription_enabled or plugin.meta.capabilities.hydra_v2_subscription_enabled)
    ]
    selected: dict[str, ProtocolAssignment] = {}
    while True:
        choices = {
            str(index): plugin
            for index, plugin in enumerate(plugins, 1)
        }
        options = [
            (
                key,
                protocol_label(plugin.meta.name, getattr(plugin.meta, "display_name", "")),
                "настроен" if plugin.meta.name in selected else "",
            )
            for key, plugin in choices.items()
        ]
        options.extend([(str(len(options) + 1), "Продолжить", ""), ("0", "Отмена установки", "")])
        choice = menu(options, "ПРОТОКОЛЫ НОДЫ")
        if choice == "0":
            return None
        if choice == str(len(choices) + 1):
            if selected:
                return list(selected.values())
            error("Выбери хотя бы один протокол")
            continue
        plugin = choices.get(choice)
        if plugin is None:
            continue
        name = plugin.meta.name
        previous = selected[name].parameters if name in selected else {}
        config = collect_protocol_config(name, previous)
        if config is None:
            continue
        if not any(key == "port" or key.endswith("_port") for key in config):
            config["port"] = 443
        selected[name] = ProtocolAssignment(name, config)


def install_node(state, app) -> Operation | None:
    """Collect, pin, plan and explicitly confirm before installation side effects."""
    node_id = _required("ID ноды")
    name = _required("Имя ноды", node_id or "") if node_id else None
    address = _required("IP-адрес ноды") if name else None
    ssh_user = _required("Пользователь SSH", "root") if address else None
    if node_id is None or name is None or address is None or ssh_user is None:
        return None
    try:
        ipaddress.ip_address(address)
        if node_id == "base":
            raise ValueError("ID base зарезервирован для основы")
    except ValueError as exc:
        error(f"Некорректные данные ноды: {exc}")
        return None
    ssh_port_raw = _required("SSH-порт", "22")
    if ssh_port_raw is None or not ssh_port_raw.isdecimal() or not 1 <= int(ssh_port_raw) <= 65535:
        error("Некорректный SSH-порт")
        return None
    ssh_port = int(ssh_port_raw)
    password = ask_secret("Пароль SSH (пусто — использовать SSH-ключ)")
    if password is None:
        return None
    branch = {"1": "main", "2": "dev"}.get(
        menu(
            [("1", "main", "стабильная ветка"), ("2", "dev", "ветка разработки"), ("0", "Отмена", "")],
            "ВЕТКА ДО НАСТРОЙКИ ПРОТОКОЛОВ",
        ),
    )
    if branch is None:
        return None
    port_mode = menu(
        [
            ("1", "Выбрать свободный случайный порт", "будет сохранён в плане"),
            ("2", "Задать порт вручную", ""),
            ("0", "Отмена", ""),
        ],
        "ПОРТ УПРАВЛЕНИЯ",
    )
    if port_mode == "0":
        return None
    control_port = None
    if port_mode == "2":
        raw_port = _required("TCP-порт управления (1024–65535)")
        if raw_port is None or not raw_port.isdecimal() or not 1024 <= int(raw_port) <= 65535:
            error("Порт управления должен быть числом от 1024 до 65535")
            return None
        control_port = int(raw_port)
    protocols = _collect_protocols(app)
    if protocols is None:
        return None
    auth_context = SshPasswordChannel(password) if password else nullcontext(None)
    try:
        with auth_context as auth:
            fingerprint = app.nodes.discover_host_key(address, ssh_port)
            if not confirm(f"Доверять SSH host key {fingerprint}?", default=False):
                return None
            request = InstallRequest(
                node_id, name, address, ssh_user, branch, protocols,
                fingerprint, control_port, ssh_port,
            )
            plan = app.nodes.plan(request, auth)
            if not _confirm_plan(plan, len(state.users)):
                return None
            reinstall = False
            if plan.existing_installation:
                reinstall = confirm("HYDRA будет установлена заново на этой ноде. Продолжить?", default=False)
                if not reinstall:
                    return None
            return app.nodes.install(plan, auth, True, reinstall, progress=_progress)
    except Exception as exc:
        error(f"Установка не завершена: {exc if str(exc) else type(exc).__name__}")
        return None


def _confirm_plan(plan: InstallPlan, user_count: int) -> bool:
    definition = plan.definition
    panel(
        "ПЛАН УСТАНОВКИ",
        [
            kv("ID:", definition.id), kv("Имя:", definition.name),
            kv("Адрес:", definition.address), kv("SSH:", f"{definition.ssh_user}:{definition.ssh_port}"),
            kv("Ветка:", definition.branch), kv("Ревизия:", definition.revision),
            kv("Управление:", str(definition.control_port)),
            kv("Протоколы:", ", ".join(protocol_label(item.name) for item in definition.protocols)),
            kv("Пользователи:", f"{user_count} (будут синхронизированы с основы)"),
            *(plan.warnings),
            "Пароль SSH не сохраняется.",
        ],
        wrap=True,
    )
    return confirm("Подтвердить установку?", default=False)


def _progress(event: dict[str, str]) -> None:
    state = event.get("state")
    step = event.get("step")
    reason = event.get("reason", "")
    if state == "succeeded":
        success(
            "Нода подтвердила применение настроек и обновление профилей."
            if step == "apply"
            else f"Этап {step} подтверждён",
        )
    elif state == "pending" and step == "apply":
        info("Ожидаю подтверждение применения настроек нодой — до 60 секунд.")
    elif state in {"failed", "recovery_required"}:
        error(f"Этап {step}: {reason or state}")


def render_node_card(
    view: NodeView,
    *,
    now: datetime | None = None,
    display_names: Mapping[str, str] | None = None,
) -> str:
    view.validate()
    checked = view.management_check
    current = now or datetime.now(timezone.utc)
    timestamp = _time_label(checked.checked_at if checked else None, current)
    health = _management_label(checked, current)
    applied = "—" if view.users_applied is None else str(view.users_applied)
    total = "—" if view.users_total is None else str(view.users_total)
    lines = [
        f"{view.definition.name} · {timestamp}",
        f"Управление: {health}",
        f"Пользователи {applied}/{total}",
        _SUB_LABELS[view.sub_state],
    ]
    for assignment in view.definition.protocols:
        name = assignment.name
        label = protocol_label(name, (display_names or {}).get(name, ""))
        check = view.protocol_checks.get(name)
        if check is None:
            lines.append(f"{label}: —")
        else:
            state = "✅" if check.outcome == "ok" else "❌" if check.outcome == "error" else "—"
            detail = " (конфигурация)" if check.kind == "configuration" else ""
            lines.append(f"{label}: {state}{detail}")
            if check.outcome == "error" and check.reason:
                lines.append(f"ошибка: {check.reason}")
    if view.operation and view.operation.state != "succeeded":
        lines.append(f"Операция: {view.operation.id} · {_STATE_LABELS.get(view.operation.state, view.operation.state)}")
        if view.operation.error:
            lines.append(f"Причина: {view.operation.error.get('reason', '')}")
    return "\n".join(lines)


def _time_label(value: str | None, now: datetime) -> str:
    if not value:
        return "—"
    try:
        checked = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if checked.tzinfo is None:
            checked = checked.replace(tzinfo=timezone.utc)
        checked = checked.astimezone(now.tzinfo or timezone.utc)
        return checked.strftime("%H:%M")
    except (TypeError, ValueError):
        return "—"


def _management_label(check, now: datetime) -> str:
    if check is None or not check.checked_at:
        return "⚪ нет данных"
    try:
        checked = datetime.fromisoformat(check.checked_at.replace("Z", "+00:00"))
        if checked.tzinfo is None:
            checked = checked.replace(tzinfo=timezone.utc)
        age = (now - checked.astimezone(now.tzinfo or timezone.utc)).total_seconds()
    except (TypeError, ValueError):
        return "⚪ нет данных"
    if age < 0 or age > 600:
        return "⚪ нет данных"
    return "🟢 Online" if check.outcome == "ok" else "🔴 Offline" if check.outcome == "error" else "⚪ нет данных"


def menu_nodes(state, app: ApplicationService) -> None:
    del state
    while True:
        try:
            views = app.nodes.list()
            cascades = app.nodes.list_cascades()
        except Exception as exc:
            error(f"Список управляемых нод недоступен: {_reason(exc)}")
            return
        options: list[tuple[str, str, Any]] = [
            ("1", "Добавить ноду", "проверка SSH, план, подтверждение"),
            ("2", "Каскады", f"Маршрутов: {len(cascades)}"),
        ]
        indexed = {str(index + 3): view for index, view in enumerate(views)}
        options.extend((key, view.definition.name, _summary(view)) for key, view in indexed.items())
        options.append(("0", "Назад", ""))
        clear()
        choice = menu(options, "УПРАВЛЯЕМЫЕ НОДЫ")
        if choice == "0":
            return
        if choice == "1":
            try:
                install_node(app.admin.load_state(), app)
            except Exception as exc:
                error(f"Установка не завершена: {_reason(exc)}")
            prompt("Enter — продолжить")
        elif choice == "2":
            menu_cascades(app)
        elif choice in indexed:
            _node_card(indexed[choice], app)


def _node_card(view: NodeView, app: ApplicationService) -> None:
    while True:
        current = next((item for item in app.nodes.list() if item.definition.id == view.definition.id), None)
        if current is None:
            return
        view = current
        clear()
        panel("НОДА", render_node_card(view).splitlines(), wrap=True)
        options = [
            ("1", "Протоколы", "настройки, названия конфигураций и удаление"),
            ("2", "Синхронизировать", "обновить пользователей и настройки этой ноды"),
            ("3", "Диагностика", "проверить связь, протоколы и подписки"),
            ("4", "Обновить ноду", "обновить HYDRA на сервере по SSH"),
            ("5", "Удалить ноду", "с очисткой сервера или только из панели, без SSH"),
        ]
        if _can_resume_install(view):
            options.append(("6", "Продолжить установку", "проверить незавершённый этап и применить конфигурацию"))
        options.append(("0", "Назад", ""))
        choice = menu(options, "КАРТОЧКА НОДЫ")
        if choice == "0":
            return
        try:
            if choice == "1":
                _protocols(view, app)
            elif choice == "2":
                info("Синхронизирую ноду. Ожидаю подтверждение применения — до 60 секунд.")
                report = app.nodes.sync(view.definition.id)
                _show_report("СИНХРОНИЗАЦИЯ", report)
            elif choice == "3":
                report = app.nodes.check(view.definition.id, deep=True)
                _show_report("ДИАГНОСТИКА", report)
            elif choice == "4":
                _upgrade_node(view, app)
            elif choice == "5":
                if _remove_node(view, app):
                    return
            elif choice == "6" and _can_resume_install(view):
                _resume_install(view, app)
        except Exception as exc:
            error(f"Операция не завершена: {_reason(exc)}")
        prompt("Enter — продолжить")


def _can_resume_install(view: NodeView) -> bool:
    operation = view.operation
    return bool(
        operation
        and operation.kind == "install"
        and operation.state != "succeeded"
        and not (operation.error and operation.error.get("stage") == "removal")
    )


def _resume_install(view: NodeView, app: ApplicationService) -> None:
    if not _can_resume_install(view) or view.operation is None:
        return
    if not confirm(f"Продолжить установку {view.definition.name}?", default=False):
        return
    password = ask_secret("Пароль SSH (пусто — SSH-ключ)")
    if password is None:
        return
    with SshPasswordChannel(password) if password else nullcontext(None) as auth:
        result = app.nodes.resume(view.operation.id, auth)
    _show_report("ПРОДОЛЖЕНИЕ УСТАНОВКИ", result)


def _upgrade_node(view: NodeView, app: ApplicationService) -> None:
    if not confirm(f"Обновить HYDRA на ноде {view.definition.name} (ветка {view.definition.branch})?", default=False):
        return
    password = ask_secret("Пароль SSH для обновления (пусто — SSH-ключ)")
    if password is None:
        return
    info("Обновляю ноду по SSH и синхронизирую конфигурацию...")
    with SshPasswordChannel(password) if password else nullcontext(None) as auth:
        outcome = app.nodes.upgrade(view.definition.id, auth)
    if outcome.get("updated"):
        success(f"Нода обновлена до {outcome.get('revision', '')[:12]} (синк: {outcome.get('sync_status', '')}).")
    else:
        info(f"Нода уже на актуальной ревизии (синк: {outcome.get('sync_status', '')}).")


def _protocols(view: NodeView, app: ApplicationService) -> None:
    manage_node_protocols(view, app, _show_report)


def _remove_node(view: NodeView, app: ApplicationService) -> bool:
    cascades = [
        cascade for cascade in app.nodes.list_cascades() if view.definition.id in {cascade.entry_id, cascade.exit_id}
    ]
    mode = menu(
        [
            ("1", "Удалить HYDRA с сервера и ноду", "требуется SSH-доступ к серверу"),
            ("2", "Удалить только из панели и подписок", "без SSH; подходит для недоступного сервера"),
            ("0", "Отмена", ""),
        ],
        "УДАЛЕНИЕ НОДЫ",
    )
    if mode == "2":
        if cascades:
            panel("СВЯЗАННЫЕ КАСКАДЫ", [f"{item.name}: {item.entry_id} → {item.exit_id}" for item in cascades])
        prompt_text = (
            f"Убрать ноду {view.definition.name} и {len(cascades)} каскад(ов) из панели и подписок? "
            "HYDRA на сервере останется."
            if cascades
            else f"Убрать ноду {view.definition.name} из панели и подписок? "
            "HYDRA и пользователи на её сервере останутся; для очистки нужен доступ к серверу."
        )
        if not confirm(prompt_text, default=False):
            return False
        result = app.nodes.forget(view.definition.id, True, remove_cascades=bool(cascades))
        _show_report("УДАЛЕНИЕ ИЗ ПАНЕЛИ", result)
        if result.state == "succeeded":
            info("Нода удалена из панели и подписок. Очистка сервера не выполнялась.")
        return result.state == "succeeded"
    if mode != "1":
        return False
    if cascades:
        panel("СНАЧАЛА УДАЛИТЕ КАСКАДЫ", [f"{item.name}: {item.entry_id} → {item.exit_id}" for item in cascades])
        error("Нода используется в каскадах. Сначала удалите их, затем повторите удаление ноды.")
        return False
    if not confirm(
        f"Удалить HYDRA и ноду {view.definition.name}? Профили этой ноды исчезнут из подписок.",
        default=False,
    ):
        return False
    password = ask_secret("Пароль SSH для удаления HYDRA (пусто — SSH-ключ)")
    if password is None:
        return False
    auth_context = SshPasswordChannel(password) if password else nullcontext(None)
    with auth_context as auth:
        result = app.nodes.remove(view.definition.id, True, auth)
    _show_report("УДАЛЕНИЕ НОДЫ", result)
    if result.state != "succeeded":
        info("Нода сохранена. Для удаления без SSH выберите «Удалить только из панели и подписок».")
    return result.state == "succeeded"


def menu_cascades(app: ApplicationService) -> None:
    while True:
        try:
            cascades = app.nodes.list_cascades()
            nodes = app.nodes.list()
        except Exception as exc:
            error(f"Каскады недоступны: {_reason(exc)}")
            return
        indexed = {str(index + 1): item for index, item in enumerate(cascades)}
        options = [(key, item.name, f"{item.entry_id} → {item.exit_id}") for key, item in indexed.items()]
        options.extend([("A", "Добавить каскад", "маршрут через два сервера"), ("0", "Назад", "")])
        choice = menu(options, "КАСКАДЫ")
        if choice == "0":
            return
        try:
            if choice == "A":
                _create_cascade(app, nodes)
            elif choice in indexed:
                _cascade_card(indexed[choice], app)
        except Exception as exc:
            error(f"Операция с каскадом не выполнена: {_reason(exc)}")
            prompt("Enter — продолжить")


def _create_cascade(app: ApplicationService, nodes: list[NodeView]) -> None:
    participants = [("base", "Основа"), *((item.definition.id, item.definition.name) for item in nodes)]
    if len(participants) < 2:
        error("Для каскада нужна хотя бы одна добавленная нода помимо основы.")
        prompt("Enter — продолжить")
        return
    entry = _choose_participant("ВХОД", participants)
    if entry is None:
        return
    exit_candidates = [item for item in participants if item[0] != entry]
    exit = _choose_participant("ВЫХОД", exit_candidates)
    if exit is None:
        return
    if exit == entry:
        error(_reason("cascade participants must be different"))
        prompt("Enter — продолжить")
        return
    options = app.nodes.cascade_options(entry, exit)
    supported = [item for item in options if item.supported]
    if not supported:
        error("Нет общих включённых протоколов (VLESS/AnyTLS) на обоих узлах")
        for item in options:
            error(f"{protocol_label(item.name)}: {item.reason or 'не поддержан'}")
        prompt("Enter — продолжить")
        return
    name = ask("Название профиля каскада")
    if not name or not name.strip():
        return
    selected: list[str] = []
    while True:
        options_menu = [
            (str(index), protocol_label(item.name), "выбран" if item.name in selected else "")
            for index, item in enumerate(supported, 1)
        ]
        done = str(len(options_menu) + 1)
        options_menu.extend([(done, "Готово", ""), ("0", "Отмена", "")])
        pick = menu(options_menu, "ПРОТОКОЛЫ КАСКАДА")
        if pick == "0":
            return
        if pick == done:
            break
        if pick.isdecimal() and 1 <= int(pick) <= len(supported):
            value = supported[int(pick) - 1].name
            selected.remove(value) if value in selected else selected.append(value)
    if not selected:
        error("Каскад требует хотя бы один протокол")
        prompt("Enter — продолжить")
        return
    definition = CascadeDefinition(secrets.token_hex(12), name.strip(), entry, exit, selected)
    if not confirm(f"Создать {definition.name}: {entry} → {exit}?", default=False):
        return
    _show_report("СОЗДАНИЕ КАСКАДА", app.nodes.save_cascade(definition, confirmed=True))
    prompt("Enter — продолжить")


def _cascade_card(definition: CascadeDefinition, app: ApplicationService) -> None:
    choice = menu(
        [
            ("1", "Проверить маршрут", "реальная сквозная проверка через вход и выход"),
            ("2", "Переименовать", "ID и ключи не меняются"),
            ("3", "Удалить каскад", "убрать маршрут и его профили из подписок"),
            ("0", "Назад", ""),
        ],
        f"{definition.name} · {definition.entry_id} → {definition.exit_id}",
    )
    if choice == "1":
        report = app.nodes.check_cascade(definition.id)
        lines = [
            f"{protocol_label(name)}: {item.get('outcome', 'unknown')} {_reason(item.get('reason', ''))}".strip()
            for name, item in report.get("protocols", {}).items()
        ]
        panel("ПРОВЕРКА КАСКАДА", lines or ["Нет данных"], wrap=True)
        prompt("Enter — продолжить")
    elif choice == "2":
        name = ask("Новое имя каскада", definition.name)
        if name and name.strip() and name.strip() != definition.name:
            app.nodes.rename_cascade(definition.id, name.strip())
            success("Имя профиля изменено; маршрут и ключи сохранены")
            prompt("Enter — продолжить")
    elif choice == "3" and confirm(f"Удалить каскад {definition.name}?", default=False):
        result = app.nodes.remove_cascade(definition.id, confirmed=True)
        _show_report("УДАЛЕНИЕ КАСКАДА", result)
        if result.state != "succeeded" and confirm(
            "Участник недоступен. Удалить каскад только из панели и подписок?",
            default=False,
        ):
            _show_report("УДАЛЕНИЕ КАСКАДА", app.nodes.remove_cascade(definition.id, confirmed=True, force=True))
        prompt("Enter — продолжить")


def _choose_participant(header: str, participants: list[tuple[str, str]]) -> str | None:
    choice = menu(
        [
            (str(index), label, "основа" if node_id == "base" else node_id)
            for index, (node_id, label) in enumerate(participants, 1)
        ]
        + [("0", "Отмена", "")],
        header,
    )
    return participants[int(choice) - 1][0] if choice.isdecimal() and 1 <= int(choice) <= len(participants) else None


def _summary(view: NodeView) -> str:
    card = render_node_card(view).splitlines()
    return " · ".join(card[1:4])


def _show_report(title: str, report: Any) -> None:
    if isinstance(report, DiagnosticReport):
        panel(title, diagnostic_lines(report), wrap=True)
        return
    if hasattr(report, "state"):
        lines = [f"Операция: {report.id}", f"Состояние: {_STATE_LABELS.get(report.state, report.state)}"]
        if report.error:
            lines.append(f"{report.error.get('stage')}: {_reason(report.error.get('reason', ''))}")
        panel(title, lines, wrap=True)
        return
    if hasattr(report, "nodes"):
        lines = []
        for node_id, value in report.nodes.items():
            status = value.get("status", value.get("outcome", "unknown"))
            lines.append(f"{node_id}: {_STATE_LABELS.get(status, status)}")
            if value.get("operation_id"):
                lines.append(f"Операция: {value['operation_id']}")
            if value.get("error"):
                lines.append(f"Причина: {_reason(value['error'])}")
            if status == "pending" and value.get("operation_id"):
                lines.append("Операция сохранена. Следующая автоматическая синхронизация проверит её результат.")
        shown_errors = {value.get("error") for value in report.nodes.values()}
        lines.extend(item for item in report.errors if item not in shown_errors)
        panel(title, lines or ["Нет новых данных"], wrap=True)
        return
    panel(title, [str(report)], wrap=True)


def _reason(exc: object) -> str:
    if isinstance(exc, str) and not exc:
        return ""
    reason = str(exc) if str(exc) else type(exc).__name__
    return {
        CONFIRMATION_TIMEOUT:
            "За время ожидания нода не подтвердила применение изменений.",
        "cascade participants must be different":
            "Вход и выход каскада должны быть разными серверами.",
        "cascade must select at least one protocol":
            "Каскад должен использовать хотя бы один протокол (VLESS или AnyTLS).",
        "managed-node cascades must be removed before deleting a participant":
            "Нода используется в каскадах. Сначала удалите их или используйте локальное удаление.",
        "cascade probe outbound is unavailable; sync entry node first":
            "Профиль проверки ещё не синхронизирован на входном сервере. Выполните sync и повторите проверку.",
        "remove or reconfigure affected cascades before changing this node":
            "Нода используется в каскадах. Сначала удалите их, затем измените протоколы.",
        "managed-node target already has an active operation":
            "На ноде выполняется другая операция. Дождитесь её завершения или продолжите синхронизацию.",
    }.get(reason, reason)


def _emergency_reason(exc: Exception) -> str:
    return str(exc) if str(exc) else type(exc).__name__


def _identity_lines(app: ApplicationService) -> list[str]:
    try:
        identity = app.nodes.local_identity()
    except Exception as exc:
        return [kv("Удостоверение:", f"{RED}недоступно{NC}"), kv("Причина:", _emergency_reason(exc))]
    if identity is None:
        return [kv("Удостоверение:", f"{YELLOW}отсутствует{NC}")]
    return [
        kv("Нода:", f"{CYAN}{identity.node_id}{NC}"),
        kv("Адрес:", identity.address),
        kv("Control-порт:", str(identity.control_port)),
    ]


def _runtime_lines(state: AppState, app: ApplicationService) -> list[str]:
    lines: list[str] = []
    kernel = app.kernel.status(state).runtime
    lines.append(kv("Ядро:", f"{GREEN}запущено{NC}" if kernel.running else f"{RED}не запущено{NC}"))
    try:
        control_running = app.admin.unit_active("hydra-managed-node.service")
    except Exception:
        control_running = None
    lines.append(
        kv(
            "Management service:",
            f"{GREEN}работает{NC}" if control_running is True
            else f"{RED}остановлен{NC}" if control_running is False
            else f"{YELLOW}нет данных{NC}",
        ),
    )
    apply_error = app.apply_error()
    if apply_error:
        lines.append(kv("Ошибка применения:", str(apply_error)[:256]))
    statuses = app.protocols.statuses(state)
    enabled_count = 0
    for plugin in app.protocols.list(PluginCategory.TRANSPORT):
        status = statuses.get(plugin.meta.name, {})
        if not status.get("enabled"):
            continue
        enabled_count += 1
        label = protocol_label(plugin.meta.name, getattr(plugin.meta, "display_name", ""))
        result = f"{GREEN}работает{NC}" if status.get("running") else f"{RED}остановлен{NC}"
        lines.append(kv(f"{label}:", result))
    if not enabled_count:
        lines.append(kv("Протоколы:", f"{YELLOW}не включены{NC}"))
    return lines


def run_node_emergency_menu(state: AppState, app: ApplicationService) -> None:
    """Expose local facts without opening base user, subscription or protocol management."""
    while True:
        state = app.admin.load_state()
        clear()
        title("РЕЖИМ НОДЫ · локальная диагностика")
        panel("УПРАВЛЕНИЕ", _identity_lines(app))
        print()
        panel("СОСТОЯНИЕ", _runtime_lines(state, app), wrap=True)
        print("Настройки и пользователями управляет основа; этот экран только для чтения.")
        choice = menu([("1", "Последняя ошибка применения", "только чтение"), ("0", "Выход", "")], "ДИАГНОСТИКА НОДЫ")
        if choice == "0":
            return
        if choice == "1":
            clear()
            title("Последняя ошибка применения")
            message = app.last_apply_error()
            if message:
                error(str(message)[:256])
            else:
                print("Ошибок применения не зафиксировано.")
            prompt("Нажмите Enter")


__all__ = [
    "diagnostic_lines",
    "install_node",
    "menu_cascades",
    "menu_nodes",
    "render_node_card",
    "run_node_emergency_menu",
]
