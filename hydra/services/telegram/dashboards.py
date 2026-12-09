"""Telegram security and system dashboard renderers and paged views."""
from __future__ import annotations

import html
import ipaddress
import re
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from hydra.contracts.coercion import as_int as _as_int, positive_int as _positive_int
from hydra.services.application import ApplicationService
from hydra.services.subscriptions.metadata import (
    get_subscription_url,
    get_subscription_urls,
)
from hydra.services.telegram import navigation
from hydra.utils.format_ru import (
    format_age,
    format_bytes,
    format_count,
    plural,
    progress_bar,
)

COUNTER_ROWS = 3


def _mapping_projection(value: object) -> dict[str, Any]:
    """Copy one plugin-owned mapping before rendering it."""
    return dict(value) if isinstance(value, Mapping) else {}


def _is_false(value: object) -> bool:
    """Return True only for the JSON boolean ``false``."""
    return isinstance(value, bool) and not value


def _is_not_false(value: object) -> bool:
    """Return False only for the JSON boolean ``false``."""
    return not (isinstance(value, bool) and not value)


def _format_period(seconds: object) -> str:
    try:
        value = max(0, int(float(seconds)))
    except (TypeError, ValueError):
        return "—"
    if value < 60:
        return f"{value}с"
    if value < 3600:
        return f"{value // 60}м"
    if value < 86400:
        return f"{value // 3600}ч"
    return f"{value // 86400}д"


def _format_security_timestamp(value: object) -> str:
    raw = str(value or "").strip().replace("T", " ")
    match = re.match(
        r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})",
        raw,
    )
    if match:
        year, month, day, hour, minute = match.groups()
        return f"{day}.{month}.{year} {hour}:{minute}"
    return raw[:16] or "—"


def _parse_fail2ban_ban_lines(
    lines: list[str],
    limit: int = 5,
) -> list[dict[str, str]]:
    pattern = re.compile(
        r"^(?P<when>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}).*?"
        r"NOTICE\s+\[(?P<jail>[^]]+)]\s+Ban\s+(?P<ip>\S+)",
    )
    result = []
    seen = set()
    for line in reversed(lines):
        match = pattern.search(str(line))
        if not match:
            continue
        try:
            address = ipaddress.ip_address(
                match.group("ip").strip("[]"),
            ).compressed
        except ValueError:
            continue
        if address in seen:
            continue
        seen.add(address)
        result.append(
            {
                "ip": address,
                "jail": match.group("jail"),
                "when": match.group("when"),
            },
        )
        if len(result) >= max(0, int(limit)):
            break
    return result


def _lookup_security_intel(
    addresses: list[str],
) -> dict[str, dict[str, str]]:
    from hydra.services.security_intel import lookup_ip

    unique = list(dict.fromkeys(addresses))[:5]
    if not unique:
        return {}
    with ThreadPoolExecutor(max_workers=len(unique)) as executor:
        return dict(zip(unique, executor.map(lookup_ip, unique)))


def _network_label(intel: dict[str, str]) -> str:
    return " ".join(
        value
        for value in (
            str(intel.get("asn", "")),
            str(intel.get("owner", "")),
        )
        if value and value != "N/A"
    ).strip()


# --- system dashboard ------------------------------------------------------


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
    disk_str = "—"
    uptime_str = "—"
    if overview is not None:
        if getattr(overview, "load_averages", None):
            load_str = ", ".join(f"{value:.2f}" for value in overview.load_averages)
        if getattr(overview, "memory_total", 0) > 0:
            ram_percent = (
                overview.memory_percent
                if overview.memory_percent is not None
                else overview.memory_used / overview.memory_total * 100
            )
            ram_str = (
                f"{overview.memory_used / 1024**3:.1f} / "
                f"{overview.memory_total / 1024**3:.1f} GB ({ram_percent:.0f}%)"
            )
        if getattr(overview, "disk_total", 0) > 0:
            disk_percent = (
                overview.disk_percent
                if overview.disk_percent is not None
                else overview.disk_used / overview.disk_total * 100
            )
            disk_str = (
                f"{overview.disk_used / 1024**3:.1f} / "
                f"{overview.disk_total / 1024**3:.1f} GB ({disk_percent:.0f}%)"
            )
        if getattr(overview, "uptime_seconds", None) is not None:
            seconds = max(0, int(overview.uptime_seconds))
            days = seconds // 86400
            hours = seconds % 86400 // 3600
            minutes = seconds % 3600 // 60
            uptime_str = f"{days}д {hours}ч {minutes}м" if days else f"{hours}ч {minutes}м"

    attention: list[str] = []
    running = 0
    total = 0
    try:
        statuses = app.protocols.statuses()
        total = len(statuses)
        running = sum(1 for status in statuses.values() if status.get("running"))
        attention = [
            html.escape(str(name))
            for name, status in statuses.items()
            if status.get("installed") and not status.get("running")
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
        "disk_str": disk_str,
        "uptime_str": uptime_str,
        "services_line": services_line,
        "attention": attention,
    }


def _status_dot(app: ApplicationService, plugin: str) -> str:
    try:
        st = app.protocols.status(plugin)
    except Exception:
        return "⚪"
    if st.running:
        return "🟢"
    return "⏸" if st.installed else "🔴"


def get_home_summary_text(app: ApplicationService) -> str:
    """Render the live server and panel overview on /start and Home."""
    metrics = _collect_host_metrics(app)
    state = metrics["state"]
    users = list(getattr(state, "users", []) or [])
    active_users = 0
    total_traffic = 0
    for user in users:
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

    antidpi = _snapshot(app, "antidpi") or {}
    honeypot = _snapshot(app, "honeypot") or {}
    total_bans = len(_rows(antidpi, "ban_rows")) + len(_mapping_projection(honeypot.get("banned")))

    services_line = metrics["services_line"]
    if metrics["attention"]:
        services_line += f" · ⚠️ {', '.join(metrics['attention'][:3])}"

    shield_line = (
        f"AntiDPI {_status_dot(app, 'antidpi')} · "
        f"Fail2ban {_status_dot(app, 'fail2ban')} · "
        f"Honeypot {_status_dot(app, 'honeypot')}"
    )
    return "\n".join(
        [
            f"<b>🛡 HYDRA</b> · <code>{metrics['hostname']}</code>",
            f"<code>{metrics['server_ip']}</code> · аптайм <code>{metrics['uptime_str']}</code>",
            "",
            "<blockquote><b>Ресурсы</b>\n"
            f"Load: <code>{metrics['load_str']}</code>\n"
            f"RAM: <code>{metrics['ram_str']}</code>\n"
            f"Диск: <code>{metrics['disk_str']}</code></blockquote>",
            "",
            "<blockquote><b>Панель</b>\n"
            f"Сервисы: <b>{services_line}</b>\n"
            f"Пользователи: <b>{active_users}/{len(users)}</b> активных · <code>{format_bytes(total_traffic)}</code>\n"
            f"Защита: {shield_line} · банов: <b>{total_bans}</b></blockquote>",
            "",
            "<i>Выберите раздел или отправьте IP-адрес для проверки.</i>",
        ]
    )


def get_system_info_text(app: ApplicationService) -> str:
    """Collect system resources and registered plugin statuses."""
    metrics = _collect_host_metrics(app)
    singbox_line = ""
    if hasattr(app.admin, "singbox_diagnostics"):
        try:
            sb = app.admin.singbox_diagnostics()
            if getattr(sb, "installed", False):
                state_label = "🟢 работает" if getattr(sb, "running", False) else "🔴 остановлен"
                version = f" ({html.escape(str(sb.version))})" if getattr(sb, "version", "") else ""
                singbox_line = f"\nSing-Box: {state_label}{version}"
        except Exception:
            pass

    attention = metrics["attention"]
    attention_line = (
        "\n⚠️ Остановлены: " + ", ".join(attention[:6])
        if attention
        else ""
    )
    return "\n".join(
        [
            "<b>🖥 Система</b>",
            "",
            "<blockquote><b>Сервер и ресурсы</b>\n"
            f"Сервер: <code>{metrics['hostname']}</code> (<code>{metrics['server_ip']}</code>)\n"
            f"Аптайм: <code>{metrics['uptime_str']}</code>\n"
            f"Load: <code>{metrics['load_str']}</code>\n"
            f"RAM: <code>{metrics['ram_str']}</code>\n"
            f"Диск: <code>{metrics['disk_str']}</code></blockquote>",
            "",
            "<blockquote><b>Сервисы</b>\n"
            f"Плагины: <b>{metrics['services_line']}</b>"
            f"{singbox_line}{attention_line}</blockquote>",
        ]
    )


# --- antidpi dashboard -----------------------------------------------------


def _antidpi_snapshot(app: ApplicationService) -> dict:
    try:
        return _mapping_projection(
            app.plugin_query("antidpi", "management_snapshot"),
        )
    except Exception:
        return {}


def _rows(data: dict | None, key: str, limit: int | None = None) -> list[dict]:
    values = data.get(key, []) if isinstance(data, dict) else []
    if not isinstance(values, list):
        return []
    rows = [item for item in values if isinstance(item, dict)]
    return rows if limit is None else rows[:limit]


def _text(row: dict, key: str, default: str = "—") -> str:
    return html.escape(str(row.get(key, default) or default))


def _antidpi_service_label(app: ApplicationService) -> str:
    status = app.protocols.status("antidpi")
    if status.running:
        return "🟢 работает"
    return "⏸ установлен, остановлен" if status.installed else "🔴 не установлен"


def _antidpi_headline(app: ApplicationService, data: dict) -> list[str]:
    now = data.get("now", 0)
    bans = _rows(data, "ban_rows")
    lines = [
        _antidpi_service_label(app),
        f"Активных банов: <b>{len(bans)}</b> блокировок",
        (
            f"Событий: <code>{format_count(data.get('events'))}</code> · "
            f"последнее: {html.escape(format_age(data.get('last_event_at'), now=now))}"
        ),
    ]
    if data.get("degraded"):
        lines.append(
            "⚠️ <b>State повреждён:</b> автоматические блокировки приостановлены",
        )
    reconciliation = _mapping_projection(data.get("reconciliation"))
    if _is_false(reconciliation.get("ok")):
        failed = ", ".join(str(value) for value in reconciliation.get("failed", []))
        lines.append(
            "⚠️ <b>Firewall:</b> не синхронизирован · " + html.escape(failed or "ошибка"),
        )
    failures = _mapping_projection(data.get("ban_failures"))
    count = _as_int(failures.get("count", 0))
    try:
        last_at = float(failures.get("last_at", 0) or 0)
        recent = last_at > 0 and float(now) - last_at <= 86400
    except (TypeError, ValueError):
        recent = False
    if count and recent:
        lines.append(
            f"⚠️ Firewall: {count} ошибок · {html.escape(format_age(failures.get('last_at'), now=now))}",
        )
    return lines


def _counter_lines(data: dict, key: str) -> list[str]:
    rows = _rows(_mapping_projection(data.get("counters")), key, COUNTER_ROWS)
    if not rows:
        return ["<i>нет данных</i>"]
    return [f"• {_text(row, 'label')} — {_as_int(row.get('count', 0))}" for row in rows]


def get_antidpi_dashboard_text(app: ApplicationService) -> str:
    """Render the compact AntiDPI dashboard."""
    data = _antidpi_snapshot(app)
    whitelist = data.get("whitelist", [])
    whitelist = whitelist if isinstance(whitelist, list) else []
    body = "\n".join(
        [
            *_antidpi_headline(app, data),
            f"Белый список: <b>{len(whitelist)}</b>",
        ]
    )
    return f"<b>🛡 AntiDPI</b>\n\n<blockquote>{body}</blockquote>"


def get_antidpi_status_text(app: ApplicationService) -> str:
    """Render the detailed AntiDPI status view."""
    data = _antidpi_snapshot(app)
    whitelist = data.get("whitelist", [])
    whitelist = whitelist if isinstance(whitelist, list) else []
    summary = "\n".join(
        [
            *_antidpi_headline(app, data),
            f"Белый список: <b>{len(whitelist)}</b>",
        ],
    )
    blocks = [
        "<b>🛡 AntiDPI · подробно</b>",
        f"<blockquote>{summary}</blockquote>",
        "<blockquote><b>Сигналы</b>\n" + "\n".join(_counter_lines(data, "signals")) + "</blockquote>",
        "<blockquote><b>Источники</b>\n" + "\n".join(_counter_lines(data, "sources")) + "</blockquote>",
    ]
    return "\n\n".join(blocks)


# --- honeypot dashboard ----------------------------------------------------


def get_honeypot_status_text(app: ApplicationService) -> str:
    """Render the compact Honeypot dashboard."""
    status = app.protocols.status("honeypot")
    try:
        data = _mapping_projection(
            app.plugin_query("honeypot", "management_snapshot"),
        )
    except Exception:
        data = {}
    banned = (
        data.get("banned", {})
        if isinstance(data.get("banned"), dict)
        else {}
    )
    whitelist = data.get("whitelist", [])
    whitelist_count = len(whitelist) if isinstance(whitelist, list) else 0
    port = int(data.get("port", status.port or 0))
    service = "🟢 работает" if status.running else ("⏸ остановлен" if status.installed else "🔴 не установлен")
    return (
        "<b>🍯 Honeypot</b>\n\n"
        f"<blockquote>{service} · ловушка <code>{port}/TCP</code>\n"
        f"Активных банов: <b>{len(banned)}</b> блокировок\n"
        f"Белый список: <b>{whitelist_count}</b></blockquote>"
    )


# --- fail2ban dashboard ----------------------------------------------------


def _parse_fail2ban_jail(detail: str) -> dict:
    result = {
        "currently_failed": 0,
        "total_failed": 0,
        "currently_banned": 0,
        "total_banned": 0,
        "ips": [],
    }
    mapping = {
        "Currently failed": "currently_failed",
        "Total failed": "total_failed",
        "Currently banned": "currently_banned",
        "Total banned": "total_banned",
    }
    for line in str(detail).splitlines():
        clean = line.strip().lstrip("|-` ")
        for label, key in mapping.items():
            if label in clean:
                match = re.search(r":\s*(\d+)", clean)
                if match:
                    result[key] = int(match.group(1))
        if "Banned IP list" in clean and ":" in clean:
            result["ips"] = clean.split(":", 1)[1].strip().split()
    return result


def _recent_fail2ban_bans(
    app: ApplicationService,
    limit: int = 5,
) -> list[dict[str, str]]:
    """Parse plugin-owned Fail2ban log records through a read projection."""
    try:
        lines = app.plugin_query(
            "fail2ban",
            "recent_logs",
            limit=5000,
        )
        if not isinstance(lines, list):
            return []
        return _parse_fail2ban_ban_lines(
            [str(line) for line in lines],
            limit,
        )
    except Exception:
        return []


def _collect_fail2ban_jails(app: ApplicationService) -> tuple[list[dict[str, Any]], int, bool]:
    """Query fail2ban-client safely and return (jail_infos, total_banned, available)."""
    try:
        overall = app.admin.run_command(
            ["fail2ban-client", "status"],
            timeout=10,
            text=True,
        )
        match = re.search(r"Jail list:\s*(.*)", str(overall.stdout or ""))
        jails = (
            [item.strip() for item in match.group(1).split(",") if item.strip()]
            if match
            else []
        )
    except Exception:
        return [], 0, False

    infos: list[dict[str, Any]] = []
    total_current = 0
    for jail in jails:
        try:
            detail = app.admin.run_command(
                ["fail2ban-client", "status", jail],
                timeout=10,
                text=True,
            )
            parsed = _parse_fail2ban_jail(str(detail.stdout or ""))
        except Exception:
            parsed = _parse_fail2ban_jail("")
        total_current += parsed["currently_banned"]
        infos.append({"jail": jail, **parsed})
    return infos, total_current, overall.returncode == 0 or bool(jails)


def get_fail2ban_dashboard_text(app: ApplicationService) -> str:
    """Render the compact Fail2ban dashboard."""
    status = app.protocols.status("fail2ban")
    if not status.running:
        label = "⏸ остановлен" if status.installed else "🔴 не установлен"
        return f"<b>🚫 Fail2ban</b>\n\n{label}"

    jail_infos, total_current, _ = _collect_fail2ban_jails(app)
    try:
        options = _mapping_projection(
            app.plugin_query(
                "fail2ban",
                "jail_options",
                state=app.admin.load_state(),
            ),
        )
    except Exception:
        options = {}

    jail_rows = []
    for info in jail_infos:
        jail = info["jail"]
        current = info["currently_banned"]
        config = options.get(jail, {})
        jail_rows.append(
            f"• <code>{html.escape(jail)}</code> · {current} IP · "
            f"{html.escape(str(config.get('maxretry', '—')))}/"
            f"{_format_period(config.get('findtime'))} "
            f"→ {_format_period(config.get('bantime'))}",
        )

    recent = _recent_fail2ban_bans(app, 3)
    intel = _lookup_security_intel([item["ip"] for item in recent])
    recent_rows = []
    for item in recent:
        details = intel.get(item["ip"], {})
        flag = html.escape(str(details.get("flag", "🌐")))
        jail = item["jail"]
        duration = _format_period(
            options.get(jail, {}).get("bantime"),
        )
        recent_rows.append(
            f"• {flag} <code>{html.escape(item['ip'])}</code> · "
            f"<code>{html.escape(jail)}</code> · {duration} · "
            f"{html.escape(_format_security_timestamp(item['when']))}",
        )

    return (
        "<b>🚫 Fail2ban</b>\n\n"
        f"🟢 работает · <b>{total_current}</b> активных банов · изоляторов: <b>{len(jail_infos)}</b>\n\n"
        "<blockquote><b>Политики</b>\n"
        + ("\n".join(jail_rows) if jail_rows else "<i>Активных jail нет</i>")
        + "</blockquote>\n\n<blockquote><b>Последние блокировки</b>\n"
        + (
            "\n".join(recent_rows)
            if recent_rows
            else "<i>Событий Ban в журнале нет</i>"
        )
        + "</blockquote>"
    )


# --- paged lists and address card -----------------------------------------


@dataclass(frozen=True)
class PagedView:
    """One rendered page plus the addresses its rows can open."""

    text: str
    addresses: tuple[str, ...] = ()
    page: int = 1
    pages: int = 1
    empty: bool = False
    extra: dict = field(default_factory=dict)


def _snapshot(app: ApplicationService, plugin: str) -> dict | None:
    """Return the projection, or ``None`` when the source is unavailable."""
    try:
        return _mapping_projection(
            app.plugin_query(plugin, "management_snapshot"),
        )
    except Exception:
        return None


def _unavailable(name: str, total: int, noun: tuple[str, str, str]) -> PagedView:
    return PagedView(
        text=_header(name, total, noun) + "\n\n<i>⚠️ Нет данных: источник недоступен</i>",
        empty=True,
    )


def _header(name: str, total: int, noun: tuple[str, str, str]) -> str:
    return f"<b>{html.escape(navigation.breadcrumb(name))}</b>\nВсего: {plural(total, noun)}"


def antidpi_bans_view(app: ApplicationService, page: int = 1) -> PagedView:
    """Render every active AntiDPI ban, one page at a time."""
    data = _snapshot(app, "antidpi")
    if data is None:
        return _unavailable(
            "antidpi_bans",
            0,
            ("блокировка", "блокировки", "блокировок"),
        )
    bans = _rows(data, "ban_rows")
    rows, current, pages = navigation.page_slice(bans, page)
    if not bans:
        return PagedView(
            text=_header("antidpi_bans", 0, ("блокировка", "блокировки", "блокировок"))
            + "\n\n<i>Активных блокировок нет</i>",
            empty=True,
        )
    lines = [
        f"{str(row.get('icon', '🔴'))} "
        f"<code>{html.escape(str(row.get('ip', '—')))}</code> · "
        f"<b>{html.escape(str(row.get('protocol', '—')))}</b> · "
        f"{html.escape(str(row.get('remaining_label', '—')))}\n"
        f"  {html.escape(str(row.get('reason', '—')))}\n"
        f"  {html.escape(str(row.get('source', '—')))} · "
        f"нарушение #{_positive_int(row.get('offense'), default=1)}"
        for row in rows
    ]
    return PagedView(
        text=_header(
            "antidpi_bans",
            len(bans),
            ("блокировка", "блокировки", "блокировок"),
        )
        + "\n\n"
        + "\n\n".join(lines),
        addresses=tuple(str(row.get("ip", "")) for row in rows),
        page=current,
        pages=pages,
    )


def honeypot_bans_view(app: ApplicationService, page: int = 1) -> PagedView:
    """Render every address the honeypot trap has caught."""
    data = _snapshot(app, "honeypot")
    if data is None:
        return _unavailable(
            "honeypot_bans",
            0,
            ("адрес", "адреса", "адресов"),
        )
    banned = _mapping_projection(data.get("banned"))
    ordered = sorted(
        banned.items(),
        key=lambda item: str((item[1] or {}).get("banned_at", "")),
        reverse=True,
    )
    rows, current, pages = navigation.page_slice(ordered, page)
    header = _header("honeypot_bans", len(ordered), ("адрес", "адреса", "адресов"))
    if not ordered:
        return PagedView(
            text=header + "\n\n<i>Ловушка ещё никого не поймала</i>",
            empty=True,
        )
    lines = [
        f"🍯 <code>{html.escape(str(address))}</code> · "
        f"{html.escape(str((metadata or {}).get('banned_at', '—'))[:19])} · "
        f"{html.escape(str((metadata or {}).get('backend', 'firewall')))}"
        for address, metadata in rows
    ]
    return PagedView(
        text=header + "\n\n" + "\n".join(lines),
        addresses=tuple(str(address) for address, _metadata in rows),
        page=current,
        pages=pages,
    )


def _ban_record(data: dict | None, address: str) -> dict:
    for row in _rows(data, "ban_rows"):
        if str(row.get("ip", "")) == address:
            return row
    return {}


def _address_details(app: ApplicationService, address: str) -> dict | None:
    """Fetch the exact record for one address, tolerating old deployments."""
    try:
        details = app.plugin_query(
            "antidpi",
            "address_details",
            address=address,
        )
    except Exception:
        details = None
    if isinstance(details, dict) and details.get("degraded"):
        return None
    if isinstance(details, dict) and _is_not_false(details.get("valid")):
        if "ban_rows" in details:
            ban = next(
                (row for row in _rows(details, "ban_rows") if str(row.get("ip", "")) == address),
                {},
            )
            return {"ban": ban or None}
        if "tracked" in details:
            return details
    snapshot = _snapshot(app, "antidpi")
    if snapshot is None or snapshot.get("degraded"):
        return None
    return {"ban": _ban_record(snapshot, address) or None}


def address_card_ban_state(app: ApplicationService, address: str) -> tuple[bool, bool]:
    """Return ``(antidpi_banned, any_banned)`` for contextual card buttons."""
    try:
        parsed = ipaddress.ip_address(str(address).strip("[]")).compressed
    except ValueError:
        return False, False
    details = _address_details(app, parsed)
    antidpi_banned = isinstance(details, dict) and isinstance(details.get("ban"), dict)
    honeypot_data = _snapshot(app, "honeypot") or {}
    honeypot_banned = isinstance(_mapping_projection(honeypot_data.get("banned")).get(parsed), dict)
    return antidpi_banned, bool(antidpi_banned or honeypot_banned)


def address_card_text(
    app: ApplicationService,
    address: str,
    *,
    lookup_intel=None,
) -> str:
    """Render everything the panel knows about one address."""
    try:
        parsed = ipaddress.ip_address(str(address).strip("[]")).compressed
    except ValueError:
        return "<b>Адрес</b>\n\n<i>Это не похоже на IP-адрес. Пришлите IPv4 или IPv6.</i>"
    intel = lookup_intel([parsed]).get(parsed, {}) if lookup_intel else {}
    lines = [
        f"<b>🔎 {html.escape(parsed)}</b>",
        _intel_line(intel),
        _antidpi_line(app, parsed),
        _honeypot_line(app, parsed),
    ]
    return "\n\n".join(line for line in lines if line)


def _intel_line(intel: dict) -> str:
    if not intel:
        return ""
    owner = _network_label(intel)
    flag = html.escape(str(intel.get("flag", "🌐")))
    country = html.escape(str(intel.get("country", "") or ""))
    parts = [value for value in (f"{flag} {country}".strip(), owner) if value]
    return " · ".join(html.escape(part) if part is owner else part for part in parts)


def _antidpi_line(app: ApplicationService, address: str) -> str:
    details = _address_details(app, address)
    if details is None:
        return "<b>AntiDPI:</b> ⚠️ нет данных (источник недоступен)"
    ban = details.get("ban")
    if isinstance(ban, dict):
        return (
            "<b>AntiDPI:</b> 🔴 заблокирован\n"
            f"Осталось: {html.escape(str(ban.get('remaining_label', '—')))} · "
            f"{html.escape(str(ban.get('protocol', '—')))} · "
            f"нарушение #{_positive_int(ban.get('offense'), default=1)}\n"
            f"Причина: {html.escape(str(ban.get('reason', '—')))}"
        )
    return "<b>AntiDPI:</b> ✅ улик нет"


def _honeypot_line(app: ApplicationService, address: str) -> str:
    data = _snapshot(app, "honeypot")
    if data is None:
        return "<b>Honeypot:</b> ⚠️ нет данных (источник недоступен)"
    banned = _mapping_projection(data.get("banned"))
    record = banned.get(address)
    if not isinstance(record, dict):
        return "<b>Honeypot:</b> ✅ не срабатывал"
    when = _format_security_timestamp(record.get("banned_at", "—"))
    return (
        "<b>Honeypot:</b> 🔴 пойман\n"
        f"Время: {html.escape(when)} · "
        f"{html.escape(str(record.get('backend', 'firewall')))}"
    )


def fail2ban_bans_view(app: ApplicationService, page: int = 1) -> PagedView:
    """Render every currently banned Fail2ban IP, one page at a time."""
    status = app.protocols.status("fail2ban")
    if not status.running:
        return PagedView(
            text=_header("fail2ban_bans", 0, ("адрес", "адреса", "адресов"))
            + "\n\n<i>Fail2ban остановлен</i>",
            empty=True,
        )
    jail_infos, _, available = _collect_fail2ban_jails(app)
    if not available:
        return _unavailable("fail2ban_bans", 0, ("адрес", "адреса", "адресов"))
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []
    for info in jail_infos:
        jail = str(info.get("jail", ""))
        for raw_ip in info.get("ips", []):
            ip = str(raw_ip).strip()
            if ip and ip not in seen:
                seen.add(ip)
                entries.append((ip, jail))
    rows, current, pages = navigation.page_slice(entries, page)
    header = _header("fail2ban_bans", len(entries), ("адрес", "адреса", "адресов"))
    if not entries:
        return PagedView(
            text=header + "\n\n<i>Активных блокировок нет</i>",
            empty=True,
        )
    intel = _lookup_security_intel([ip for ip, _ in rows])
    lines = [
        f"{html.escape(str(intel.get(ip, {}).get('flag', '🌐')))} "
        f"<code>{html.escape(ip)}</code> · <code>{html.escape(jail)}</code>"
        for ip, jail in rows
    ]
    return PagedView(
        text=header + "\n\n" + "\n".join(lines),
        addresses=tuple(ip for ip, _ in rows),
        page=current,
        pages=pages,
    )


# --- users dashboard -------------------------------------------------------


def user_key(user: object) -> str:
    """Return a compact stable identifier for callback payloads."""
    raw = str(getattr(user, "uuid", "") or "").strip()
    if raw:
        return raw[:48]
    return str(getattr(user, "email", "") or "").strip()[:48]


def _resolve_users(app: ApplicationService) -> list[Any]:
    state = app.admin.load_state()
    users_svc = getattr(app, "users", None)
    if users_svc is not None and hasattr(users_svc, "list"):
        items = list(users_svc.list(state))
    else:
        items = list(getattr(state, "users", []) or [])
    return sorted(items, key=lambda u: str(getattr(u, "email", "")).lower())


def find_user_by_key(app: ApplicationService, key: str) -> tuple[Any, Any]:
    """Load state and look up a user by UUID or fallback key."""
    state = app.admin.load_state()
    target = str(key or "").strip()
    for user in getattr(state, "users", []) or []:
        if target and (
            str(getattr(user, "uuid", "") or "").strip()[:48] == target
            or str(getattr(user, "email", "") or "").strip()[:48] == target
        ):
            return state, user
    return state, None


def _user_access(app: ApplicationService, user: Any) -> tuple[bool, str]:
    users_svc = getattr(app, "users", None)
    if users_svc is not None and hasattr(users_svc, "access_status"):
        try:
            return users_svc.access_status(user)
        except Exception:
            pass
    if getattr(user, "blocked", False):
        return False, "заблокирован"
    return True, "активен"


def _format_expiry(value: object) -> str:
    raw = str(value or "").strip()
    if not raw:
        return "бессрочно"
    match = re.match(r"(\d{4})-(\d{2})-(\d{2})", raw)
    if match:
        return f"{match.group(3)}.{match.group(2)}.{match.group(1)}"
    return raw[:16]


def _safe_subscription_url(user: Any, state: Any) -> str:
    network = getattr(state, "network", None)
    has_host = bool(
        getattr(network, "sub_domain", "")
        or getattr(network, "domain", "")
        or getattr(network, "server_ip", ""),
    )
    if not has_host:
        return ""
    try:
        return get_subscription_url(user, state)
    except Exception:
        return ""


def users_view(app: ApplicationService, page: int = 1) -> PagedView:
    """Render one page of HYDRA users."""
    try:
        users = _resolve_users(app)
    except Exception:
        return _unavailable("users", 0, ("пользователь", "пользователя", "пользователей"))
    active_count = sum(1 for u in users if _user_access(app, u)[0])
    rows, current, pages = navigation.page_slice(users, page)
    header = (
        f"<b>{html.escape(navigation.breadcrumb('users'))}</b>\n"
        f"Всего: <b>{len(users)}</b> · активных: <b>{active_count}</b>"
    )
    if not users:
        return PagedView(
            text=header + "\n\n<i>Пользователей пока нет</i>",
            empty=True,
            extra={"users": []},
        )
    lines = []
    meta = []
    for user in rows:
        ok, reason = _user_access(app, user)
        icon = "🟢" if ok else "🔴"
        used = format_bytes(max(0, int(getattr(user, "traffic_used_bytes", 0) or 0)))
        limit_gb = float(getattr(user, "traffic_limit_gb", 0) or 0)
        traffic = f"{used} / {limit_gb:g} GB" if limit_gb > 0 else used
        expiry = _format_expiry(getattr(user, "expiry_date", ""))
        email = str(getattr(user, "email", "—"))
        status_note = "" if ok else f" · {html.escape(reason)}"
        lines.append(
            f"{icon} <b>{html.escape(email)}</b>{status_note}\n"
            f"   <code>{traffic}</code> · {html.escape(expiry)}",
        )
        meta.append((user_key(user), email, ok))
    return PagedView(
        text=header + "\n\n" + "\n\n".join(lines),
        page=current,
        pages=pages,
        extra={"users": meta},
    )


def user_card_text(app: ApplicationService, key: str) -> str:
    """Render one user's status, traffic, expiry, and subscription URL."""
    state, user = find_user_by_key(app, key)
    if user is None:
        return "<b>👤 Пользователь не найден</b>\n\n<i>Возможно, он был удалён.</i>"
    ok, reason = _user_access(app, user)
    icon = "🟢" if ok else "🔴"
    used_bytes = max(0, int(getattr(user, "traffic_used_bytes", 0) or 0))
    limit_gb = float(getattr(user, "traffic_limit_gb", 0) or 0)
    if limit_gb > 0:
        limit_bytes = int(limit_gb * 1024**3)
        pct = min(100, int(round(used_bytes / limit_bytes * 100))) if limit_bytes > 0 else 0
        bar = progress_bar(used_bytes, maximum=limit_bytes, width=10)
        traffic_line = (
            f"Трафик: <code>{format_bytes(used_bytes)}</code> / {limit_gb:g} GB\n"
            f"<code>[{bar}]</code> {pct}%"
        )
    else:
        traffic_line = f"Трафик: <code>{format_bytes(used_bytes)}</code> (безлимит)"

    devices = getattr(user, "devices", {}) or {}
    dev_limit = int(getattr(user, "device_limit", 0) or 0)
    dev_str = f"{len(devices)} / {dev_limit}" if dev_limit > 0 else f"{len(devices)} (безлимит)"
    disabled = list(getattr(user, "disabled_protocols", []) or [])
    disabled_line = (
        f"\nОтключены: <code>{html.escape(', '.join(disabled))}</code>"
        if disabled
        else ""
    )
    sub_url = _safe_subscription_url(user, state)
    sub_block = (
        f"<blockquote><b>Подписка</b>\n<code>{html.escape(sub_url)}</code></blockquote>"
        if sub_url
        else "<blockquote><b>Подписка</b>\n<i>Домен или IP сервера не настроены</i></blockquote>"
    )
    return "\n".join(
        [
            f"<b>👤 {html.escape(str(user.email))}</b>",
            f"Статус: {icon} <b>{html.escape(reason)}</b>",
            "",
            "<blockquote><b>Параметры</b>\n"
            f"{traffic_line}\n"
            f"Срок: <code>{html.escape(_format_expiry(getattr(user, 'expiry_date', '')))}</code>\n"
            f"Устройства: <code>{html.escape(dev_str)}</code>"
            f"{disabled_line}</blockquote>",
            "",
            sub_block,
        ]
    )


def user_links_text(app: ApplicationService, key: str) -> str:
    """Render all client subscription URLs for one user."""
    state, user = find_user_by_key(app, key)
    if user is None:
        return "<b>🔗 Ссылки</b>\n\n<i>Пользователь не найден.</i>"
    network = getattr(state, "network", None)
    has_host = bool(
        getattr(network, "sub_domain", "")
        or getattr(network, "domain", "")
        or getattr(network, "server_ip", ""),
    )
    if not has_host:
        return (
            f"<b>🔗 Ссылки · {html.escape(str(user.email))}</b>\n\n"
            "<i>Домен или IP сервера не настроены.</i>"
        )
    urls = get_subscription_urls(user, state)
    labels = [
        ("Универсальная", "auto"),
        ("Happ", "happ"),
        ("FlClash", "flclash"),
        ("NekoBox", "nekobox"),
        ("sing-box", "singbox"),
        ("Shadowrocket", "shadowrocket"),
    ]
    rows = [
        f"<b>{name}:</b>\n<code>{html.escape(urls[slug])}</code>"
        for name, slug in labels
        if urls.get(slug)
    ]
    return f"<b>🔗 Ссылки · {html.escape(str(user.email))}</b>\n\n" + "\n\n".join(rows)


__all__ = [
    "PagedView",
    "_format_period",
    "_format_security_timestamp",
    "_lookup_security_intel",
    "_network_label",
    "_parse_fail2ban_ban_lines",
    "_parse_fail2ban_jail",
    "_recent_fail2ban_bans",
    "address_card_ban_state",
    "address_card_text",
    "antidpi_bans_view",
    "fail2ban_bans_view",
    "find_user_by_key",
    "get_antidpi_dashboard_text",
    "get_antidpi_status_text",
    "get_fail2ban_dashboard_text",
    "get_home_summary_text",
    "get_honeypot_status_text",
    "get_system_info_text",
    "honeypot_bans_view",
    "user_card_text",
    "user_key",
    "user_links_text",
    "users_view",
]
