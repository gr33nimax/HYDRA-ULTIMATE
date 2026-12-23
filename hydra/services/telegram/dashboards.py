"""Telegram home/server dashboard renderers and facade exports."""

from __future__ import annotations

import html
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from hydra.services.application import ApplicationService
from hydra.services.telegram import guards
from hydra.services.telegram.guards import (
    COUNTER_ROWS,
    PagedView,
    _antidpi_headline,
    _collect_fail2ban_jails,
    _format_period,
    _format_security_timestamp,
    _network_label,
    _parse_fail2ban_ban_lines,
    _parse_fail2ban_jail,
    address_card_ban_state,
    antidpi_bans_view,
    antidpi_logs_text,
    antidpi_wl_view,
    fail2ban_jail_view,
    fail2ban_jails_view,
    fail2ban_logs_text,
    fail2ban_wl_view,
    get_antidpi_dashboard_text,
    get_antidpi_status_text,
    get_honeypot_status_text,
    get_ipban_dashboard_text,
    honeypot_bans_view,
    honeypot_logs_text,
    honeypot_wl_view,
    ipban_bans_view,
    security_hub_text,
)
from hydra.services.telegram.users import (
    find_user_by_key,
    user_card_text,
    user_key,
    user_links_text,
    users_view,
)
from hydra.utils.format_ru import format_bytes


def _lookup_security_intel(addresses: list[str]) -> dict[str, dict[str, str]]:
    from hydra.services.security_intel import lookup_ip

    unique = list(dict.fromkeys(addresses))[:5]
    if not unique:
        return {}
    with ThreadPoolExecutor(max_workers=len(unique)) as executor:
        return dict(zip(unique, executor.map(lookup_ip, unique)))


def _recent_fail2ban_bans(
    app: ApplicationService,
    limit: int = 5,
) -> list[dict[str, str]]:
    """Parse plugin-owned Fail2ban log records through a read projection."""
    try:
        lines = app.plugin_query("fail2ban", "recent_logs", limit=5000)
        if not isinstance(lines, list):
            return []
        return _parse_fail2ban_ban_lines([str(line) for line in lines], limit)
    except Exception:
        return []


def _collect_host_metrics(app: ApplicationService) -> dict[str, Any]:
    state = None
    overview = None
    hostname = "N/A"
    server_ip = "N/A"
    try:
        state = app.admin.load_state()
        overview = app.admin.system_overview(state)
        hostname = html.escape(overview.hostname or "N/A")
        server_ip = html.escape(
            getattr(state.network, "server_ip", "") or overview.public_ip or "N/A",
        )
    except Exception:
        pass

    load_str = "—"
    ram_str = "—"
    ram_pct_str = "—"
    ram_pct_val: float | None = None
    disk_str = "—"
    disk_pct_str = "—"
    disk_pct_val: float | None = None
    uptime_str = "—"
    if overview is not None:
        if getattr(overview, "load_averages", None):
            load_str = ", ".join(f"{value:.2f}" for value in overview.load_averages)
        if getattr(overview, "memory_total", 0) > 0:
            ram_pct_val = float(
                overview.memory_percent
                if overview.memory_percent is not None
                else overview.memory_used / overview.memory_total * 100,
            )
            ram_pct_str = f"{ram_pct_val:.0f}%"
            ram_str = (
                f"{overview.memory_used / 1024**3:.1f} / "
                f"{overview.memory_total / 1024**3:.1f} ГБ ({ram_pct_str})"
            )
        if getattr(overview, "disk_total", 0) > 0:
            disk_pct_val = float(
                overview.disk_percent
                if overview.disk_percent is not None
                else overview.disk_used / overview.disk_total * 100,
            )
            disk_pct_str = f"{disk_pct_val:.0f}%"
            disk_str = (
                f"{overview.disk_used / 1024**3:.1f} / "
                f"{overview.disk_total / 1024**3:.1f} ГБ ({disk_pct_str})"
            )
        if getattr(overview, "uptime_seconds", None) is not None:
            seconds = max(0, int(overview.uptime_seconds))
            days = seconds // 86400
            hours = seconds % 86400 // 3600
            minutes = seconds % 3600 // 60
            uptime_str = f"{days}д {hours}ч" if days else f"{hours}ч {minutes}м"

    attention: list[str] = []
    running = 0
    total = 0
    try:
        statuses = app.protocols.statuses()
        total = len(statuses)
        running = sum(1 for item in statuses.values() if item.get("running"))
        attention = [
            html.escape(str(name))
            for name, item in statuses.items()
            if item.get("installed") and not item.get("running")
        ]
        services_line = f"{running}/{total} работают"
    except Exception as exc:
        services_line = f"ошибка ({html.escape(str(exc))})"

    return {
        "state": state,
        "hostname": hostname,
        "server_ip": server_ip,
        "load_str": load_str,
        "ram_str": ram_str,
        "ram_pct": ram_pct_str,
        "ram_pct_val": ram_pct_val,
        "disk_str": disk_str,
        "disk_pct": disk_pct_str,
        "disk_pct_val": disk_pct_val,
        "uptime_str": uptime_str,
        "services_line": services_line,
        "attention": attention,
    }


def _dot(app: ApplicationService, plugin: str) -> str:
    try:
        return "🟢" if app.protocols.status(plugin).running else "🔴"
    except Exception:
        return "⚪"


def get_home_summary_text(app: ApplicationService) -> str:
    """Render concise graphical summary on Home without duplicating Server details."""
    from hydra.services.telegram import navigation

    metrics = _collect_host_metrics(app)
    state = metrics["state"]
    all_users = list(getattr(state, "users", []) or [])
    active_users = 0
    total_traffic = 0
    for user in all_users:
        total_traffic += max(0, int(getattr(user, "traffic_used_bytes", 0) or 0))
        users_svc = getattr(app, "users", None)
        if users_svc is not None and hasattr(users_svc, "access_status"):
            try:
                ok, _ = users_svc.access_status(user)
                if ok:
                    active_users += 1
                continue
            except Exception:
                pass
        if not getattr(user, "blocked", False):
            active_users += 1

    ram_val = metrics["ram_pct_val"]
    disk_val = metrics["disk_pct_val"]
    ram_part = (
        f"<code>{navigation.progress_bar(ram_val)}</code> {metrics['ram_pct']}"
        if ram_val is not None
        else metrics["ram_pct"]
    )
    disk_part = (
        f"<code>{navigation.progress_bar(disk_val)}</code> {metrics['disk_pct']}"
        if disk_val is not None
        else metrics["disk_pct"]
    )

    shield = (
        f"{_dot(app, 'antidpi')} AntiDPI · "
        f"{_dot(app, 'fail2ban')} Fail2ban · "
        f"{_dot(app, 'honeypot')} Honeypot · "
        f"{_dot(app, 'ipban')} IPBan"
    )
    host_card = navigation.card(
        [
            f"🌐 <code>{metrics['server_ip']}</code> · ⏱ {metrics['uptime_str']}",
            f"📈 Load: {metrics['load_str']}",
            f"🧠 RAM: {ram_part} · 💾 Диск: {disk_part}",
        ],
    )
    summary_card = navigation.card(
        [
            f"👥 <b>Пользователи:</b> {active_users} / {len(all_users)} · {format_bytes(total_traffic)}",
            f"🛡️ <b>Защита:</b> {shield}",
        ],
    )
    return "\n".join(
        [
            f"🐉 <b>HYDRA</b> · <code>{metrics['hostname']}</code>",
            "",
            host_card,
            "",
            summary_card,
        ],
    )


def get_system_info_text(app: ApplicationService) -> str:
    """Render full Server resources, sing-box state, and service details."""
    from hydra.services.telegram import navigation

    metrics = _collect_host_metrics(app)
    singbox_line = ""
    if hasattr(app.admin, "singbox_diagnostics"):
        try:
            sb = app.admin.singbox_diagnostics()
            if getattr(sb, "installed", False):
                label = "🟢 работает" if getattr(sb, "running", False) else "🔴 остановлен"
                version = f" ({html.escape(str(sb.version))})" if getattr(sb, "version", "") else ""
                singbox_line = f"📦 <b>Sing-Box:</b> {label}{version}"
        except Exception:
            pass

    ram_val = metrics["ram_pct_val"]
    disk_val = metrics["disk_pct_val"]
    ram_line = (
        f"🧠 <b>RAM:</b> <code>{navigation.progress_bar(ram_val)}</code> {metrics['ram_str']}"
        if ram_val is not None
        else f"🧠 <b>RAM:</b> {metrics['ram_str']}"
    )
    disk_line = (
        f"💾 <b>Диск:</b> <code>{navigation.progress_bar(disk_val)}</code> {metrics['disk_str']}"
        if disk_val is not None
        else f"💾 <b>Диск:</b> {metrics['disk_str']}"
    )

    host_card = navigation.card(
        [
            f"🌐 <b>IP:</b> <code>{metrics['server_ip']}</code>",
            f"⏱ <b>Аптайм:</b> {metrics['uptime_str']}",
            f"📈 <b>Load:</b> {metrics['load_str']}",
            ram_line,
            disk_line,
        ],
    )
    service_lines = [f"⚙️ <b>Сервисы:</b> {metrics['services_line']}"]
    if singbox_line:
        service_lines.append(singbox_line)
    if metrics["attention"]:
        service_lines.append(
            f"⚠️ <b>Остановлены:</b> <code>{', '.join(metrics['attention'][:6])}</code>",
        )
    return "\n".join(
        [
            f"🖥️ <b>Сервер</b> · <code>{metrics['hostname']}</code>",
            "",
            host_card,
            "",
            navigation.card(service_lines),
        ],
    )


def get_fail2ban_dashboard_text(app: ApplicationService) -> str:
    return guards.get_fail2ban_dashboard_text(
        app,
        lookup_intel=_lookup_security_intel,
        recent_bans_fn=_recent_fail2ban_bans,
    )


def fail2ban_bans_view(app: ApplicationService, page: int = 1) -> PagedView:
    return guards.fail2ban_bans_view(
        app,
        page,
        lookup_intel=_lookup_security_intel,
    )


def all_bans_view(app: ApplicationService, page: int = 1) -> PagedView:
    return guards.all_bans_view(
        app,
        page,
        lookup_intel=_lookup_security_intel,
    )


def address_card_text(
    app: ApplicationService,
    address: str,
    *,
    lookup_intel=None,
) -> str:
    return guards.address_card_text(
        app,
        address,
        lookup_intel=lookup_intel or _lookup_security_intel,
    )


__all__ = [
    "COUNTER_ROWS",
    "PagedView",
    "_antidpi_headline",
    "_collect_fail2ban_jails",
    "_format_period",
    "_format_security_timestamp",
    "_lookup_security_intel",
    "_network_label",
    "_parse_fail2ban_ban_lines",
    "_parse_fail2ban_jail",
    "_recent_fail2ban_bans",
    "address_card_ban_state",
    "address_card_text",
    "all_bans_view",
    "antidpi_bans_view",
    "antidpi_logs_text",
    "antidpi_wl_view",
    "fail2ban_bans_view",
    "fail2ban_jail_view",
    "fail2ban_jails_view",
    "fail2ban_logs_text",
    "fail2ban_wl_view",
    "find_user_by_key",
    "get_antidpi_dashboard_text",
    "get_antidpi_status_text",
    "get_fail2ban_dashboard_text",
    "get_home_summary_text",
    "get_honeypot_status_text",
    "get_ipban_dashboard_text",
    "get_system_info_text",
    "honeypot_bans_view",
    "honeypot_logs_text",
    "honeypot_wl_view",
    "ipban_bans_view",
    "security_hub_text",
    "user_card_text",
    "user_key",
    "user_links_text",
    "users_view",
]
