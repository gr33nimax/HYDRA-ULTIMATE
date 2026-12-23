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
from hydra.services.managed_nodes.accounting import (
    local_traffic_for_user_readonly,
    total_remote_traffic,
)
from hydra.services.subscriptions.devices import device_title, user_hwid_devices
from hydra.services.traffic_history import query_period_traffic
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
from hydra.ui._menus.users_links import open_device_menu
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
    """Aggregated HWID device counters across every user."""

    bound_devices: int = 0
    users_with_devices: int = 0
    limited_users: int = 0
    at_limit_users: int = 0

    @property
    def headline(self) -> str:
        """Return the one-line summary shown on the monitoring overview."""
        if not self.bound_devices and not self.limited_users:
            return f"{DIM}привязок пока нет{NC}"
        text = (
            f"{CYAN}{self.bound_devices}{NC} привяз. у "
            f"{self.users_with_devices} польз."
        )
        if self.at_limit_users:
            text += f"  │  {YELLOW}{self.at_limit_users} у лимита{NC}"
        return text


def summarize(state: AppState) -> DeviceSummary:
    """Count HWID-bound devices, users with bindings, and users at limit."""
    bound = 0
    users_with = 0
    limited = 0
    at_limit = 0
    for user in state.users:
        devices = user_hwid_devices(user)
        limit = int(getattr(user, "device_limit", 0) or 0)
        if limit > 0:
            limited += 1
        if devices:
            users_with += 1
            bound += len(devices)
        if limit > 0 and len(devices) >= limit:
            at_limit += 1
    return DeviceSummary(
        bound_devices=bound,
        users_with_devices=users_with,
        limited_users=limited,
        at_limit_users=at_limit,
    )


def _user_lines(state: AppState, user) -> list[str]:
    del state
    devices = user_hwid_devices(user)
    limit = int(getattr(user, "device_limit", 0) or 0)
    if not devices and not limit:
        return []
    limit_text = f"{len(devices)} / {limit} HWID" if limit else f"{len(devices)} / без лимита"
    at_limit = limit > 0 and len(devices) >= limit
    marker = f"{YELLOW}●{NC}" if at_limit else (f"{GREEN}●{NC}" if devices else f"{DIM}○{NC}")
    badge = f"  {YELLOW}лимит достигнут{NC}" if at_limit else ""
    lines = [
        f"  {marker} {BOLD}{user.email[:28]:<28}{NC} {limit_text}{badge}",
    ]
    ordered = sorted(
        devices.items(),
        key=lambda item: str(item[1].get("last_seen", "")),
        reverse=True,
    )
    for device_id, record in ordered[:4]:
        name = device_title(record)[:26]
        seen = str(record.get("last_seen", ""))[:10] or "—"
        addr = address_label(str(record.get("address", "")))
        lines.append(
            f"      {CYAN}{device_id[:10]}{NC}  {name:<26}  {DIM}{seen}  {addr[:18]}{NC}",
        )
    if len(ordered) > 4:
        lines.append(f"      {DIM}… ещё {len(ordered) - 4}{NC}")
    return lines


def _show_devices(
    state: AppState,
    app: ApplicationService | None = None,
) -> None:
    """Show HWID device bindings across users and allow jumping into management."""
    app = _application(app)
    while True:
        clear()
        state = app.admin.load_state()
        summary = summarize(state)
        lines = [
            f"  📱 {BOLD}HWID-устройства:{NC} {summary.headline}",
            f"  🔒 {BOLD}Пользователей с лимитом:{NC} {summary.limited_users} "
            f"{DIM}(проверка X-HWID при подписке){NC}",
            "",
            f"{BOLD}{WHITE}Пользователи:{NC}",
        ]
        reported = [
            line
            for user in sorted(state.users, key=lambda item: item.email)
            for line in _user_lines(state, user)
        ]
        lines.extend(reported or [f"  {DIM}нет привязанных HWID-устройств{NC}"])
        lines.extend(
            [
                "",
                f"  {DIM}Привязка работает по заголовкам X-HWID / X-Hydra-HWID при{NC}",
                f"  {DIM}получении подписки (Happ, v2RayTun, Streisand, HydraBox).{NC}",
            ],
        )
        panel("📱  УСТРОЙСТВА (HWID)", lines)
        print()
        choice = menu(
            [
                ("U", "🔧 Управление у пользователя", "Лимит и отвязка HWID-устройств"),
                ("R", "🔄 Обновить", ""),
                ("0", "↩ Назад", ""),
            ],
            "УСТРОЙСТВА (HWID)",
        )
        upper = choice.upper()
        if upper == "0":
            return
        if upper == "U":
            selected = _select_user(
                state,
                "Выберите пользователя для управления HWID",
                app,
            )
            if selected is not None:
                open_device_menu(state, selected, app)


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


_PERIOD_ORDER = ("all", "24h", "7d", "30d")
_PERIOD_LABELS = {
    "all": "За всё время",
    "24h": "Сутки (24ч)",
    "7d": "Неделя (7д)",
    "30d": "Месяц (30д)",
}
_SORT_ORDER = ("traffic", "name", "limit", "expiry")
_SORT_LABELS = {
    "traffic": "по трафику",
    "name": "по имени",
    "limit": "по лимиту",
    "expiry": "по сроку",
}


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
    period: str = "all"
    user_totals: dict[str, int] | None = None
    history_started_at: str = ""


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


def _load_traffic_view(app: ApplicationService, *, period: str = "all") -> _TrafficView:
    state = app.traffic.refresh_state()
    enabled_names = set(app.protocols.enabled_names(
        state,
        PluginCategory.TRANSPORT,
    ))
    transports = app.protocols.list(PluginCategory.TRANSPORT)
    order = [plugin.meta.name for plugin in transports]
    order_index = {name: idx for idx, name in enumerate(order)}

    if period == "all":
        by_protocol = app.traffic.protocol_totals(state)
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
        user_totals: dict[str, int] | None = None
        history_started_at = ""
    else:
        snapshot = query_period_traffic(state, period)
        by_protocol = snapshot.by_protocol
        remote_nodes_traffic = snapshot.remote_nodes
        legacy_unattributed = 0
        user_totals = {
            user.email: snapshot.by_user.get(user.uuid, 0)
            for user in state.users
        }
        history_started_at = snapshot.started_at

    nonzero_protocols = {name for name, val in by_protocol.items() if val > 0}
    candidates = enabled_names | nonzero_protocols
    names = sorted(
        candidates,
        key=lambda name: (
            0 if name in enabled_names else 1,
            -by_protocol.get(name, 0),
            order_index.get(name, 999),
            name,
        ),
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
        period=period,
        user_totals=user_totals,
        history_started_at=history_started_at,
    )


def _render_traffic_summary(view: _TrafficView) -> None:
    active_users = sum(1 for user in view.state.users if access_status(user)[0])
    limited_users = sum(
        user.traffic_limit_gb > 0 for user in view.state.users
    )
    period_label = _PERIOD_LABELS.get(view.period, view.period)
    if view.period != "all":
        if view.history_started_at:
            period_label = f"{period_label} {DIM}(данные с {view.history_started_at}){NC}"
        elif view.total_traffic == 0:
            period_label = f"{period_label} {DIM}(история начнёт копиться с новых подключений){NC}"
    panel("📊 Сводка трафика", [
        kv("Период:", period_label),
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
    specific_reasons = [
        (name, reason)
        for name in view.names
        if name in view.enabled_names
        and (reason := view.source_reasons.get(name, ""))
        and reason not in {"Clash API выкл.", "демон не активен"}
    ]
    if view.clash_warning or specific_reasons:
        print(f"  {DIM}{'─' * TABLE_WIDTH}{NC}")
        if view.clash_warning:
            print(f"  {YELLOW}⚠ {view.clash_warning}{NC}")
        for name, reason in specific_reasons:
            label = protocol_label(name, view.labels.get(name, ""))
            print(f"  {YELLOW}⚠ {label}: {reason}{NC}")
    print()


def _user_used(user, user_totals: dict[str, int] | None) -> int:
    if user_totals is not None:
        return _as_int(user_totals.get(user.email, 0))
    return _as_int(user.traffic_used_bytes)


def _sorted_users(
    state: AppState,
    sort_by: str,
    show_zero_users: bool,
    *,
    user_totals: dict[str, int] | None = None,
) -> list:
    users = list(state.users)
    if not show_zero_users:
        users = [user for user in users if _user_used(user, user_totals) > 0]
    if sort_by == "traffic":
        users.sort(key=lambda user: _user_used(user, user_totals), reverse=True)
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
    *,
    user_totals: dict[str, int] | None = None,
) -> None:
    users = _sorted_users(state, sort_by, show_zero_users, user_totals=user_totals)
    total_users_traffic = sum(_user_used(user, user_totals) for user in state.users)
    print(f"  {BOLD}По пользователям{NC}")
    print(
        f"  {BOLD}{'#':<3} {'Пользователь':<18} {'Трафик':>11} "
        f"{'Доля':>6} {'Лимит':>10} {'Статус':<9} {'Срок':<10}{NC}",
    )
    print(f"  {DIM}{'─' * 77}{NC}")
    for index, user in enumerate(users, 1):
        used = _user_used(user, user_totals)
        share = f"{used / total_users_traffic * 100:.1f}%" if total_users_traffic > 0 else "—"
        status_text, status_color = _user_status_badge(user)
        status_cell = _cell(f"{status_color}{status_text}{NC}", 9)
        expiry_cell = _cell(_expiry_text(user), 10)
        limit_bytes = _as_int(user.traffic_limit_gb * 1073741824)
        limit = f"{user.traffic_limit_gb:.1f} GiB" if limit_bytes else "∞"
        email = (
            user.email if len(user.email) <= 18
            else user.email[:15] + "..."
        )
        print(
            f"  {index:<3d} {BOLD}{email:<18}{NC} "
            f"{_bytes_auto(used):>11} {share:>6} {limit:>10} "
            f"{status_cell} {expiry_cell}",
        )
    if not users:
        print(f"  {DIM}Нет пользователей с ненулевым трафиком.{NC}")
    print(f"  {DIM}{'─' * 77}{NC}")
    print(f"  {DIM}Показано: {len(users)}/{len(state.users)}{NC}")
    print()


def _traffic_choice(
    state: AppState,
    period: str,
    sort_by: str,
    show_zero_users: bool,
    app: ApplicationService,
    *,
    user_totals: dict[str, int] | None = None,
) -> tuple[str, str, bool, bool]:
    has_zero_users = any(_user_used(user, user_totals) == 0 for user in state.users)
    options: list[tuple[str, str, str]] = [
        ("P", f"📅 Период: {_PERIOD_LABELS.get(period, period)}", ""),
        ("S", f"↕️  Сортировка: {_SORT_LABELS.get(sort_by, sort_by)}", ""),
    ]
    if has_zero_users or not show_zero_users:
        options.append((
            "Z",
            "Показать всех пользователей" if not show_zero_users else "Скрыть пользователей без трафика",
            "",
        ))
    options.extend([
        ("D", "🔍 Статистика пользователя", ""),
        ("R", "♻️  Сбросить общую статистику", "Не меняет квоты пользователей"),
        ("0", "↩ Назад", ""),
    ])
    choice = menu(options, "УПРАВЛЕНИЕ")
    upper = choice.upper()
    if upper == "P":
        idx = _PERIOD_ORDER.index(period) if period in _PERIOD_ORDER else 0
        period = _PERIOD_ORDER[(idx + 1) % len(_PERIOD_ORDER)]
    elif upper == "S":
        idx = _SORT_ORDER.index(sort_by) if sort_by in _SORT_ORDER else 0
        sort_by = _SORT_ORDER[(idx + 1) % len(_SORT_ORDER)]
    elif upper == "Z" and (has_zero_users or not show_zero_users):
        show_zero_users = not show_zero_users
    elif upper == "D":
        user = _select_user(
            state,
            "Выберите пользователя для просмотра деталей",
            app,
        )
        if user:
            _show_user_detail(state, user, app)
    elif upper == "R":
        if confirm(
            "Сбросить общую статистику трафика? Квоты пользователей сохранятся.",
            default=False,
        ):
            app.traffic.reset_global_report_state()
            success("Общая статистика трафика обнулена.")
            prompt("Нажмите Enter")
    return period, sort_by, show_zero_users, choice == "0"


def _show_traffic_combined(
    state: AppState,
    app: ApplicationService | None = None,
):
    app = _application(app)
    period = "all"
    sort_by = "traffic"
    show_zero_users = True
    while True:
        clear()
        title("📊 Потребление трафика")
        print()
        view = _load_traffic_view(app, period=period)
        state = view.state
        _render_traffic_summary(view)
        _render_protocol_traffic(view)
        _render_user_traffic(
            state,
            sort_by,
            show_zero_users,
            user_totals=view.user_totals,
        )
        period, sort_by, show_zero_users, should_exit = _traffic_choice(
            state,
            period,
            sort_by,
            show_zero_users,
            app,
            user_totals=view.user_totals,
        )
        if should_exit:
            break
