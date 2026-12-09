"""Traffic accounting, active connections, and device views for monitoring UI."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from hydra.core.state_models import AppState
from hydra.plugins.base import PluginCategory
from hydra.services.active_connections import (
    tracked_active_connections,
    traffic_daemon_fresh,
)
from hydra.services.application import ApplicationService
from hydra.services.device_sessions import user_sessions
from hydra.services.managed_nodes.accounting import (
    local_traffic_for_user_readonly,
    total_remote_traffic,
)
from hydra.services.user_access import access_status
from hydra.ui._menus.device_formatting import address_label
from hydra.ui._menus.monitoring_support import (
    ACCOUNTING_WIDTH,
    PROTOCOL_WIDTH,
    SHARE_WIDTH,
    STATUS_WIDTH,
    TABLE_WIDTH,
    TRAFFIC_WIDTH,
    _application,
    _as_int,
    _cell,
    _share_bar,
    _status_text,
)
from hydra.ui._menus.users import _select_user, _show_user_detail
from hydra.ui.protocol_ui import protocol_label
from hydra.ui.tui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    NC,
    PANEL_W,
    RED,
    WHITE,
    YELLOW,
    _bytes_auto,
    clear,
    confirm,
    kv,
    menu,
    panel,
    prompt,
    success,
    title,
)


@dataclass(frozen=True)
class DeviceSummary:
    """Aggregated device counters across every user."""

    online_devices: int = 0
    online_users: int = 0
    over_limit_users: int = 0
    registered_devices: int = 0

    @property
    def headline(self) -> str:
        """Return the one-line summary shown on the monitoring overview."""
        if not self.online_devices:
            return f"{DIM}никто не подключён{NC}"
        text = (
            f"{CYAN}{self.online_devices}{NC} у "
            f"{self.online_users} польз."
        )
        if self.over_limit_users:
            text += f"  │  {RED}{self.over_limit_users} сверх лимита{NC}"
        return text


def summarize(state: AppState) -> DeviceSummary:
    """Count online devices, users behind them and limit violations."""
    online = 0
    users_online = 0
    over_limit = 0
    for user in state.users:
        sessions = [
            session
            for session in user_sessions(state, user.email)
            if session.connections
        ]
        if not sessions:
            continue
        users_online += 1
        online += len(sessions)
        if any(not session.allowed for session in sessions):
            over_limit += 1
    return DeviceSummary(
        online_devices=online,
        online_users=users_online,
        over_limit_users=over_limit,
        registered_devices=sum(len(user.devices) for user in state.users),
    )


def _user_lines(state: AppState, user) -> list[str]:
    sessions = user_sessions(state, user.email)
    active = [session for session in sessions if session.connections]
    if not active and not user.devices:
        return []
    limit = (
        f"{user.device_limit} одновр."
        if user.device_limit
        else "без лимита"
    )
    marker = f"{GREEN}●{NC}" if active else f"{DIM}○{NC}"
    lines = [
        f"  {marker} {BOLD}{user.email[:28]:<28}{NC} "
        f"{len(active)} онлайн · {len(user.devices)} известно · {limit}",
    ]
    for session in active[:4]:
        flag = "" if session.allowed else f"  {RED}сверх лимита{NC}"
        lines.append(
            f"      {address_label(session.address):<30} "
            f"{session.connections} соед.  "
            f"{_bytes_auto(session.bytes_total)}{flag}",
        )
    if len(active) > 4:
        lines.append(f"      {DIM}… ещё {len(active) - 4}{NC}")
    return lines


def _show_devices(
    state: AppState,
    app: ApplicationService | None = None,
) -> None:
    """Show which devices are connected right now, user by user."""
    app = _application(app)
    clear()
    state = app.admin.load_state()
    summary = summarize(state)
    lines = [
        f"  📱 {BOLD}Онлайн-устройств:{NC} {summary.headline}",
        f"  🗂  {BOLD}Известно устройств:{NC} {summary.registered_devices} "
        f"{DIM}(по запросам подписки){NC}",
        "",
        f"{BOLD}{WHITE}Пользователи:{NC}",
    ]
    reported = [
        line
        for user in sorted(state.users, key=lambda item: item.email)
        for line in _user_lines(state, user)
    ]
    lines.extend(reported or [f"  {DIM}нет данных об устройствах{NC}"])
    if summary.over_limit_users:
        lines.extend(
            [
                "",
                f"  {YELLOW}Устройство сверх лимита отключается автоматически;{NC}",
                f"  {YELLOW}приоритет у тех, кто подключился раньше.{NC}",
            ],
        )
    lines.extend(
        [
            "",
            f"  {DIM}Устройство на канале данных — это адрес источника."
            f" HWID известен{NC}",
            f"  {DIM}только по запросам подписки и виден в карточке"
            f" пользователя.{NC}",
        ],
    )
    panel("📱  УСТРОЙСТВА И СЕССИИ", lines)
    print()
    prompt("Нажмите Enter")


def _collect_connections(
    state: AppState,
    app: ApplicationService,
) -> list[dict]:
    clients = list(tracked_active_connections(state))
    for plugin_name in sorted(
        app.protocols.enabled_names(state, PluginCategory.TRANSPORT),
    ):
        try:
            for client in app.protocols.connection_activity(
                state,
                plugin_name,
            ):
                row = dict(client)
                row["plugin"] = plugin_name
                clients.append(row)
        except Exception:
            pass
    clients.sort(key=lambda item: (
        str(item.get("plugin", "")),
        str(item.get("email", "")).lower(),
    ))
    return clients


def _activity_text(client: dict, now_timestamp: int) -> str:
    handshake = client.get("last_handshake", 0)
    if handshake > 0:
        elapsed = now_timestamp - handshake
        if elapsed < 0:
            return "сейчас"
        if elapsed < 60:
            return f"{elapsed} сек"
        if elapsed < 3600:
            return f"{elapsed // 60} мин"
        return f"{elapsed // 3600} ч"
    return "активен" if client.get("online", True) else "—"


def _render_connections(clients: list[dict], now_timestamp: int) -> None:
    if not clients:
        print(
            f"  {YELLOW}Нет активных подключений "
            f"в данный момент.{NC}",
        )
        print()
        return
    print(
        f"  {BOLD}{_cell('Протокол', 16)} {_cell('Пользователь', 30)} "
        f"{_cell('Rx / Tx', 20)} {'Активность':<15}{NC}",
    )
    print(f"  {DIM}{'─' * PANEL_W}{NC}")
    for client in clients:
        plugin_name = client.get("plugin", "unknown")
        email = client.get("email", "?")
        if client.get("connections", 0) > 1:
            email = f"{email} ({client['connections']} сесс.)"
        rx = client.get("rx", 0)
        tx = client.get("tx", 0)
        online = client.get("online", True)
        recent = client.get("activity_kind") == "recent"
        status = (
            f"{GREEN}●{NC}" if online
            else f"{YELLOW}◐{NC}" if recent
            else f"{DIM}●{NC}"
        )
        traffic = (
            f"{_bytes_auto(rx)} / {_bytes_auto(tx)}"
            if rx or tx else "—"
        )
        display_email = email if len(email) <= 28 else email[:25] + "..."
        print(
            f"  {_cell(protocol_label(plugin_name), 16)} {status} "
            f"{BOLD}{display_email:<28}{NC} {traffic:<20} "
            f"{_activity_text(client, now_timestamp):<15}",
        )
    print()
    print(f"  {DIM}● Активно ◐ Активно (5 мин){NC}")


def _render_connection_warning(state: AppState) -> None:
    if not state.network.clash_api_enabled:
        print(
            f"  {YELLOW}Атрибуция Sing-Box соединений недоступна: "
            f"Clash API и демон статистики выключены.{NC}",
        )
    elif not traffic_daemon_fresh(state):
        print(
            f"  {YELLOW}Данные Clash API устарели: проверьте службу "
            f"hydra-traffic-daemon.{NC}",
        )


def _show_connections(state: AppState, app: ApplicationService):
    monitoring = app.monitoring
    while True:
        clear()
        title("🔌 Подключения и активность")
        print()
        state = app.admin.load_state()
        clients = _collect_connections(state, app)
        _render_connections(clients, int(monitoring.now()))
        _render_connection_warning(state)
        choice = menu([
            ("R", "🔄 Обновить список", ""),
            ("0", "↩ Назад", ""),
        ], "ПОДКЛЮЧЕНИЯ И АКТИВНОСТЬ")
        if choice == "0":
            break


@dataclass(frozen=True)
class _TrafficView:
    state: AppState
    by_protocol: dict[str, int]
    enabled_names: set[str]
    names: list[str]
    labels: dict[str, str]
    aggregate_totals: dict[str, int]
    legacy_unattributed: int
    total_traffic: int
    runtime: dict[str, tuple[bool, bool]]
    source_reasons: dict[str, str]
    remote_nodes_traffic: int = 0
    clash_warning: str = ""


def _runtime_states(
    app: ApplicationService,
    state: AppState,
    names: list[str],
) -> dict[str, tuple[bool, bool]]:
    """Read installed/running per row through the protocol boundary."""
    runtime: dict[str, tuple[bool, bool]] = {}
    for name in names:
        try:
            status = app.protocols.status(name, state)
            runtime[name] = (bool(status.installed), bool(status.running))
        except Exception:
            runtime[name] = (False, False)
    return runtime


def _load_traffic_view(app: ApplicationService) -> _TrafficView:
    state = app.traffic.refresh_state()
    by_protocol = app.traffic.protocol_totals(state)
    enabled_names = set(app.protocols.enabled_names(
        state,
        PluginCategory.TRANSPORT,
    ))
    transports = app.protocols.list(PluginCategory.TRANSPORT)
    order = [plugin.meta.name for plugin in transports]
    names = [
        name for name in order
        if name in enabled_names or by_protocol.get(name, 0)
    ]
    names.extend(
        sorted((enabled_names | set(by_protocol)) - set(names)),
    )
    labels = {
        name: app.protocols.display_name(name)
        for name in names
    }
    aggregate_totals = {
        name: _as_int(stats.get("traffic_used_bytes", 0))
        for name, stats in state.install.get(
            "protocol_traffic_totals",
            {},
        ).items()
        if isinstance(stats, dict)
    }
    raw_remote = total_remote_traffic(state)
    remote_baseline = _as_int(state.install.get("traffic_report_remote_baseline", 0))
    remote_nodes_traffic = max(0, raw_remote - remote_baseline)
    local_user_total = sum(
        local_traffic_for_user_readonly(state, user)
        for user in state.users
    )
    attributed_user_total = sum(
        _as_int(stats.get("traffic_used_bytes", 0))
        for user in state.users
        for stats in user.credentials.values()
        if isinstance(stats, dict)
    )
    raw_legacy = max(0, local_user_total - attributed_user_total)
    legacy_baseline = _as_int(state.install.get("traffic_report_legacy_baseline", 0))
    legacy_unattributed = max(0, raw_legacy - legacy_baseline)

    source_reasons = dict(app.traffic.source_availability(state))
    tracked_names = {
        plugin.meta.name
        for plugin in transports
        if getattr(getattr(plugin.meta, "capabilities", None), "connection_source", "") == "tracked"
    }
    clash_warning = ""
    active_tracked = enabled_names & tracked_names
    if active_tracked:
        if not state.network.clash_api_enabled:
            clash_warning = "Clash API выключен — трафик Sing-Box-протоколов сейчас не обновляется."
            reason_label = "Clash API выкл."
        elif not traffic_daemon_fresh(state):
            clash_warning = "Демон статистики не отвечает — трафик Sing-Box-протоколов сейчас не обновляется."
            reason_label = "демон не активен"
        else:
            reason_label = ""
        if reason_label:
            for name in active_tracked:
                if by_protocol.get(name, 0) == 0 and not source_reasons.get(name):
                    source_reasons[name] = reason_label

    return _TrafficView(
        state=state,
        by_protocol=by_protocol,
        enabled_names=enabled_names,
        names=names,
        labels=labels,
        aggregate_totals=aggregate_totals,
        legacy_unattributed=legacy_unattributed,
        total_traffic=sum(by_protocol.values()) + remote_nodes_traffic + legacy_unattributed,
        runtime=_runtime_states(app, state, names),
        source_reasons=source_reasons,
        remote_nodes_traffic=remote_nodes_traffic,
        clash_warning=clash_warning,
    )


def _render_traffic_summary(view: _TrafficView) -> None:
    active_users = sum(1 for user in view.state.users if access_status(user)[0])
    limited_users = sum(
        user.traffic_limit_gb > 0 for user in view.state.users
    )
    panel("📊 Сводка трафика", [
        kv(
            "Всего учтено:",
            f"{BOLD}{CYAN}{_bytes_auto(view.total_traffic)}{NC}",
        ),
        kv(
            "Пользователи:",
            f"{active_users} активны / {len(view.state.users)} всего",
        ),
        kv("С лимитом:", str(limited_users)),
    ])


def _protocol_row(view: _TrafficView, name: str) -> str:
    """Render one 77-cell protocol row from the shared column widths."""
    enabled = name in view.enabled_names
    installed, running = view.runtime.get(name, (False, False))
    status = _cell(_status_text(installed, enabled, running), STATUS_WIDTH)
    value = view.by_protocol.get(name, 0)
    reason = view.source_reasons.get(name, "")
    if enabled and reason:
        traffic = _cell("—", TRAFFIC_WIDTH, ">")
        reason_text = (
            reason
            if reason in {"Clash API выкл.", "демон не активен"}
            else "источник недоступен"
        )
        share = _cell(f"{YELLOW}{reason_text}{NC}", SHARE_WIDTH)
    else:
        traffic = _cell(f"{GREEN}{_bytes_auto(value)}{NC}", TRAFFIC_WIDTH, ">")
        share = _cell(_share_bar(value, view.total_traffic), SHARE_WIDTH)
    aggregate = name in view.aggregate_totals
    accounting = _cell(
        f"{YELLOW if aggregate else DIM}"
        f"{'общий' if aggregate else 'по пользов.'}{NC}",
        ACCOUNTING_WIDTH,
    )
    return (
        f"  {_cell(protocol_label(name, view.labels.get(name, '')), PROTOCOL_WIDTH)} "
        f"{traffic}  {share} {accounting} {status}"
    )


def _remote_nodes_row(view: _TrafficView) -> str:
    value = view.remote_nodes_traffic
    return (
        f"  {_cell('Управляемые ноды', PROTOCOL_WIDTH)} "
        f"{_cell(f'{CYAN}{_bytes_auto(value)}{NC}', TRAFFIC_WIDTH, '>')}  "
        f"{_cell(_share_bar(value, view.total_traffic), SHARE_WIDTH)} "
        f"{_cell(f'{DIM}с нод{NC}', ACCOUNTING_WIDTH)} "
        f"{_cell('', STATUS_WIDTH)}"
    )


def _legacy_row(view: _TrafficView) -> str:
    value = view.legacy_unattributed
    return (
        f"  {_cell('Старая статист.', PROTOCOL_WIDTH)} "
        f"{_cell(f'{YELLOW}{_bytes_auto(value)}{NC}', TRAFFIC_WIDTH, '>')}  "
        f"{_cell(_share_bar(value, view.total_traffic), SHARE_WIDTH)} "
        f"{_cell(f'{DIM}без разбивки{NC}', ACCOUNTING_WIDTH)} "
        f"{_cell('', STATUS_WIDTH)}"
    )


def _render_protocol_traffic(view: _TrafficView) -> None:
    print()
    print(f"  {BOLD}По протоколам{NC}")
    print(
        f"  {BOLD}{_cell('Протокол', PROTOCOL_WIDTH)} "
        f"{_cell('Трафик', TRAFFIC_WIDTH, '>')}  "
        f"{_cell('Доля', SHARE_WIDTH)} "
        f"{_cell('Учёт', ACCOUNTING_WIDTH)} "
        f"{_cell('Статус', STATUS_WIDTH)}{NC}",
    )
    print(f"  {DIM}{'─' * TABLE_WIDTH}{NC}")
    for name in view.names:
        print(_protocol_row(view, name))
    if view.remote_nodes_traffic:
        print(_remote_nodes_row(view))
    if view.legacy_unattributed:
        print(_legacy_row(view))
    if view.clash_warning:
        print(f"  {DIM}{'─' * TABLE_WIDTH}{NC}")
        print(f"  {YELLOW}⚠ {view.clash_warning}{NC}")
    print()


def _sorted_users(
    state: AppState,
    sort_by: str,
    show_zero_users: bool,
) -> list:
    users = list(state.users)
    if not show_zero_users:
        users = [user for user in users if user.traffic_used_bytes > 0]
    if sort_by == "traffic":
        users.sort(key=lambda user: user.traffic_used_bytes, reverse=True)
    elif sort_by == "name":
        users.sort(key=lambda user: user.email.lower())
    elif sort_by == "limit":
        users.sort(key=lambda user: user.traffic_limit_gb, reverse=True)
    elif sort_by == "expiry":
        users.sort(key=lambda user: user.expiry_date or "9999-12-31")
    return users


def _expiry_text(user) -> str:
    if not user.expiry_date:
        return "бессрочно"
    try:
        raw = user.expiry_date[:-1] + "+00:00" if user.expiry_date.endswith("Z") else user.expiry_date
        expiry = datetime.fromisoformat(raw)
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        delta = expiry - datetime.now(timezone.utc)
        return f"{RED}истёк{NC}" if delta.total_seconds() <= 0 else f"{delta.days}дн"
    except Exception:
        return user.expiry_date[:10]


def _user_status_badge(user) -> tuple[str, str]:
    allowed, reason = access_status(user)
    if allowed:
        return "активен", GREEN
    if reason == "заблокирован":
        return "блок", RED
    if reason == "срок истёк":
        return "истёк", RED
    if reason == "лимит исчерпан":
        return "лимит", YELLOW
    return "неакт.", YELLOW


def _render_user_traffic(
    state: AppState,
    sort_by: str,
    show_zero_users: bool,
) -> None:
    users = _sorted_users(state, sort_by, show_zero_users)
    print(f"  {BOLD}По пользователям{NC}")
    print(
        f"  {BOLD}{'#':<3} {'Пользователь':<20} {'Трафик':>12} "
        f"{'Лимит':>10} {'Исп.':>7} {'Статус':<9} {'Срок':<10}{NC}",
    )
    print(f"  {DIM}{'─' * 77}{NC}")
    for index, user in enumerate(users, 1):
        used = user.traffic_used_bytes
        status_text, status_color = _user_status_badge(user)
        status_cell = _cell(f"{status_color}{status_text}{NC}", 9)
        expiry_cell = _cell(_expiry_text(user), 10)
        limit_bytes = _as_int(user.traffic_limit_gb * 1073741824)
        limit = f"{user.traffic_limit_gb:.1f} GiB" if limit_bytes else "∞"
        usage = (
            f"{min(999, used / limit_bytes * 100):.0f}%"
            if limit_bytes else "—"
        )
        email = (
            user.email if len(user.email) <= 20
            else user.email[:17] + "..."
        )
        print(
            f"  {index:<3d} {BOLD}{email:<20}{NC} "
            f"{_bytes_auto(used):>12} {limit:>10} {usage:>7} "
            f"{status_cell} {expiry_cell}",
        )
    if not users:
        print(f"  {DIM}Нет пользователей с ненулевым трафиком.{NC}")
    print(f"  {DIM}{'─' * 77}{NC}")
    print(f"  {DIM}Показано: {len(users)}/{len(state.users)}{NC}")
    print()


def _traffic_choice(
    state: AppState,
    sort_by: str,
    show_zero_users: bool,
    app: ApplicationService,
) -> tuple[str, bool, bool]:
    sort_labels = {
        "traffic": "по трафику", "name": "по имени",
        "limit": "по лимиту", "expiry": "по сроку",
    }
    choice = menu([
        ("1", f"{'✓ ' if sort_by == 'traffic' else ''}Сортировать по трафику", ""),
        ("2", f"{'✓ ' if sort_by == 'name' else ''}Сортировать по имени", ""),
        ("3", f"{'✓ ' if sort_by == 'limit' else ''}Сортировать по лимиту", ""),
        ("4", f"{'✓ ' if sort_by == 'expiry' else ''}Сортировать по сроку", ""),
        ("Z", "Показать всех пользователей" if not show_zero_users else "Скрыть пользователей без трафика", ""),
        ("D", "🔍 Статистика пользователя", ""),
        ("R", "♻️ Сбросить общую статистику", "Не меняет квоты пользователей"),
        ("0", "↩ Назад", ""),
    ], f"УПРАВЛЕНИЕ · {sort_labels[sort_by].upper()}")
    if choice in {"1", "2", "3", "4"}:
        sort_by = {
            "1": "traffic", "2": "name", "3": "limit", "4": "expiry",
        }[choice]
    elif choice.upper() == "Z":
        show_zero_users = not show_zero_users
    elif choice.upper() == "D":
        user = _select_user(
            state,
            "Выберите пользователя для просмотра деталей",
            app,
        )
        if user:
            _show_user_detail(state, user, app)
    elif choice.upper() == "R":
        if confirm(
            "Сбросить общую статистику трафика? Квоты пользователей сохранятся.",
            default=False,
        ):
            app.traffic.reset_global_report_state()
            success("Общая статистика трафика обнулена.")
            prompt("Нажмите Enter")
    return sort_by, show_zero_users, choice == "0"


def _show_traffic_combined(
    state: AppState,
    app: ApplicationService | None = None,
):
    app = _application(app)
    sort_by = "traffic"
    show_zero_users = True
    while True:
        clear()
        title("📊 Потребление трафика")
        print()
        view = _load_traffic_view(app)
        state = view.state
        _render_traffic_summary(view)
        _render_protocol_traffic(view)
        _render_user_traffic(state, sort_by, show_zero_users)
        sort_by, show_zero_users, should_exit = _traffic_choice(
            state,
            sort_by,
            show_zero_users,
            app,
        )
        if should_exit:
            break
