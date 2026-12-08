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
from hydra.services.telegram import navigation
from hydra.utils.format_ru import format_age, format_count, plural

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


def get_system_info_text(app: ApplicationService) -> str:
    """Collect system resources and registered plugin statuses."""
    hostname = "N/A"
    try:
        state = app.admin.load_state()
        overview = app.admin.system_overview(state)
        hostname = html.escape(overview.hostname or "N/A")
        server_ip = html.escape(
            state.network.server_ip or overview.public_ip or "N/A",
        )
    except Exception:
        overview = None
        server_ip = "N/A"

    load_str = "N/A"
    ram_str = "N/A"
    disk_str = "N/A"
    uptime_str = "N/A"
    if overview is not None:
        if overview.load_averages:
            load_str = ", ".join(
                f"{value:.2f}" for value in overview.load_averages
            )
        if overview.memory_total > 0:
            ram_percent = (
                overview.memory_percent
                if overview.memory_percent is not None
                else overview.memory_used / overview.memory_total * 100
            )
            ram_str = (
                f"{overview.memory_used / 1024**3:.2f} GB / "
                f"{overview.memory_total / 1024**3:.2f} GB "
                f"({ram_percent:.0f}%)"
            )
        if overview.disk_total > 0:
            disk_percent = (
                overview.disk_percent
                if overview.disk_percent is not None
                else overview.disk_used / overview.disk_total * 100
            )
            disk_str = (
                f"{overview.disk_used / 1024**3:.1f} GB / "
                f"{overview.disk_total / 1024**3:.1f} GB "
                f"({disk_percent:.0f}%)"
            )
        if overview.uptime_seconds is not None:
            seconds = max(0, int(overview.uptime_seconds))
            days = seconds // 86400
            hours = seconds % 86400 // 3600
            minutes = seconds % 3600 // 60
            uptime_str = f"{days}d {hours}h {minutes}m"

    attention: list[str] = []
    try:
        statuses = app.protocols.statuses()
        running = sum(1 for status in statuses.values() if status.get("running"))
        attention = [
            html.escape(str(name))
            for name, status in statuses.items()
            if status.get("installed") and not status.get("running")
        ]
        services_line = f"{running}/{len(statuses)} работают"
    except Exception as exc:
        services_line = f"ошибка: {html.escape(str(exc))}"

    lines = [
        "<b>🖥 Система</b>",
        "",
        f"<b>Сервер:</b> <code>{hostname}</code> ({server_ip})\n"
        f"<b>Аптайм:</b> <code>{uptime_str}</code>\n"
        f"<b>Load:</b> <code>{load_str}</code>\n"
        f"<b>RAM:</b> <code>{ram_str}</code>\n"
        f"<b>Диск:</b> <code>{disk_str}</code>\n"
        f"<b>Сервисы:</b> {services_line}",
    ]
    if attention:
        lines.append("⚠️ " + ", ".join(attention[:5]))
    return "\n".join(lines)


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
    return "⚠️ установлен, остановлен" if status.installed else "🔴 не установлен"


def _antidpi_headline(app: ApplicationService, data: dict) -> list[str]:
    now = data.get("now", 0)
    bans = _rows(data, "ban_rows")
    lines = [
        _antidpi_service_label(app),
        f"<b>{len(bans)}</b> блокировок",
        f"{format_count(data.get('events'))} событий · {html.escape(format_age(data.get('last_event_at'), now=now))}",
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
    return "<b>🛡 AntiDPI</b>\n\n" + "\n".join(_antidpi_headline(app, data))


def get_antidpi_status_text(app: ApplicationService) -> str:
    """Render the detailed AntiDPI status view."""
    data = _antidpi_snapshot(app)
    whitelist = data.get("whitelist", [])
    whitelist = whitelist if isinstance(whitelist, list) else []
    blocks = [
        "<b>🛡 AntiDPI · подробно</b>",
        "\n".join(
            [
                *_antidpi_headline(app, data),
                f"whitelist {len(whitelist)}",
            ],
        ),
        "<b>Сигналы</b>\n" + "\n".join(_counter_lines(data, "signals")),
        "<b>Источники</b>\n" + "\n".join(_counter_lines(data, "sources")),
    ]
    return "\n\n".join(blocks)


# --- honeypot dashboard ----------------------------------------------------


def get_honeypot_status_text(app: ApplicationService) -> str:
    """Render the compact Honeypot dashboard."""
    status = app.protocols.status("honeypot")
    data = _mapping_projection(
        app.plugin_query("honeypot", "management_snapshot"),
    )
    banned = (
        data.get("banned", {})
        if isinstance(data.get("banned"), dict)
        else {}
    )
    port = int(data.get("port", status.port or 0))
    service = "🟢 работает" if status.running else "🔴 остановлен"
    return (
        "<b>🍯 Honeypot</b>\n\n"
        f"{service} · <code>{port}/TCP</code>\n"
        f"<b>{len(banned)}</b> блокировок · "
        f"whitelist {len(data.get('whitelist', []))}"
    )


# --- fail2ban dashboard ----------------------------------------------------


def get_fail2ban_status_text(app: ApplicationService) -> str:
    """Render the detailed Fail2ban status view."""
    status = app.protocols.status("fail2ban")
    running_icon = (
        "🟢 Активен"
        if status.running
        else ("⚠️ Установлен" if status.installed else "🔴 Отключен")
    )

    jails_info = []
    total_banned = status.info.get("banned_ips", 0)
    if status.running:
        try:
            overall = app.admin.run_command(
                ["fail2ban-client", "status"],
                timeout=10,
                text=True,
            )
            match = re.search(
                r"Jail list:\s*(.*)",
                str(overall.stdout or ""),
            )
            if match:
                for jail in (
                    item.strip()
                    for item in match.group(1).split(",")
                ):
                    if not jail:
                        continue
                    detail = app.admin.run_command(
                        ["fail2ban-client", "status", jail],
                        timeout=10,
                        text=True,
                    )
                    current = re.search(
                        r"Currently banned:\s*(\d+)",
                        str(detail.stdout or ""),
                    )
                    count = current.group(1) if current else "0"
                    jails_info.append(
                        f"• <b>{html.escape(jail)}</b>: "
                        f"<code>{count} banned</code>",
                    )
        except Exception:
            pass

    jails_block = (
        "\n".join(jails_info)
        if jails_info
        else "<i>Нет активных джейлов</i>"
    )
    return (
        "<b>🚫 Fail2ban Status</b>\n\n"
        f"<b>Статус:</b> {running_icon}\n"
        f"<b>Всего заблокировано IP:</b> {total_banned}\n\n"
        f"<b>Джейлы:</b>\n{jails_block}"
    )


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


def get_fail2ban_dashboard_text(app: ApplicationService) -> str:
    """Render the compact Fail2ban dashboard."""
    status = app.protocols.status("fail2ban")
    if not status.running:
        return "<b>🚫 Fail2ban</b>\n\n🔴 остановлен"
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
    options = _mapping_projection(
        app.plugin_query(
            "fail2ban",
            "jail_options",
            state=app.admin.load_state(),
        ),
    )
    jail_rows = []
    total_current = 0
    for jail in jails:
        detail = app.admin.run_command(
            ["fail2ban-client", "status", jail],
            timeout=10,
            text=True,
        )
        info = _parse_fail2ban_jail(str(detail.stdout or ""))
        current = info["currently_banned"]
        total_current += current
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
        f"🟢 работает · <b>{total_current}</b> активных банов\n"
        f"<b>Jail:</b> {len(jails)}\n\n"
        "<b>Политики:</b>\n"
        + ("\n".join(jail_rows) if jail_rows else "<i>Активных jail нет</i>")
        + "\n\n<b>Последние блокировки:</b>\n"
        + (
            "\n".join(recent_rows)
            if recent_rows
            else "<i>Событий Ban в журнале нет</i>"
        )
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
            "<b>AntiScan:</b> 🔴 заблокирован\n"
            f"Осталось: {html.escape(str(ban.get('remaining_label', '—')))} · "
            f"{html.escape(str(ban.get('protocol', '—')))} · "
            f"нарушение #{_positive_int(ban.get('offense'), default=1)}\n"
            f"Причина: {html.escape(str(ban.get('reason', '—')))}"
        )
    return "<b>AntiScan:</b> ✅ улик нет"


def _honeypot_line(app: ApplicationService, address: str) -> str:
    data = _snapshot(app, "honeypot")
    if data is None:
        return "<b>Honeypot:</b> ⚠️ нет данных (источник недоступен)"
    banned = _mapping_projection(data.get("banned"))
    record = banned.get(address)
    if not isinstance(record, dict):
        return "<b>Honeypot:</b> ✅ не срабатывал"
    when = str(record.get("banned_at", "—"))[:19].replace("T", " ")
    return (
        "<b>Honeypot:</b> 🔴 пойман\n"
        f"Время: {html.escape(when)} · "
        f"{html.escape(str(record.get('backend', 'firewall')))}"
    )


__all__ = [
    "PagedView",
    "_format_period",
    "_format_security_timestamp",
    "_lookup_security_intel",
    "_network_label",
    "_parse_fail2ban_ban_lines",
    "_parse_fail2ban_jail",
    "_recent_fail2ban_bans",
    "address_card_text",
    "antidpi_bans_view",
    "get_antidpi_dashboard_text",
    "get_antidpi_status_text",
    "get_fail2ban_dashboard_text",
    "get_fail2ban_status_text",
    "get_honeypot_status_text",
    "get_system_info_text",
    "honeypot_bans_view",
]
