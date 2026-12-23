"""Telegram unified security hub and guard module views/keyboards."""

from __future__ import annotations

import html
import ipaddress
import re
from collections.abc import Callable, Mapping
from typing import Any

from hydra.contracts.coercion import as_int as _as_int
from hydra.services.application import ApplicationService
from hydra.services.telegram import navigation
from hydra.services.telegram.navigation import (
    PagedView,
    navigation_rows,
    two_column_buttons,
)
from hydra.services.telegram.sdk import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
)
from hydra.utils.format_ru import format_age, format_count

COUNTER_ROWS = 3
_SYSTEM_LOOPBACKS = frozenset({"127.0.0.1/8", "127.0.0.0/8", "127.0.0.1/32", "::1", "::1/128"})

LookupIntel = Callable[[list[str]], dict[str, dict[str, str]]]
RecentBansFn = Callable[[ApplicationService, int], list[dict[str, str]]]


def _btn(text: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text, callback_data=data)


def _mapping(value: object) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _rows(data: dict | None, key: str, limit: int | None = None) -> list[dict]:
    values = data.get(key, []) if isinstance(data, dict) else []
    if not isinstance(values, list):
        return []
    items = [item for item in values if isinstance(item, dict)]
    return items if limit is None else items[:limit]


def _is_false(value: object) -> bool:
    return isinstance(value, bool) and not value


def _is_not_false(value: object) -> bool:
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
    match = re.match(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})", raw)
    if match:
        year, month, day, hour, minute = match.groups()
        return f"{day}.{month}.{year} {hour}:{minute}"
    return raw[:16] or "—"


def _network_label(intel: dict[str, str]) -> str:
    return " ".join(
        v for v in (str(intel.get("asn", "")), str(intel.get("owner", ""))) if v and v != "N/A"
    ).strip()


def _status_text(st: Any) -> str:
    if getattr(st, "running", False):
        return "🟢 работает"
    return "🔴 остановлен" if getattr(st, "installed", False) else "🔴 не установлен"


def _back_keyboard(*, refresh: str = "home", extra: list | None = None) -> InlineKeyboardMarkup:
    rows = list(extra or [])
    rows.extend(navigation_rows(refresh))
    return InlineKeyboardMarkup(rows)


def _snapshot(app: ApplicationService, plugin: str) -> dict | None:
    try:
        return _mapping(app.plugin_query(plugin, "management_snapshot"))
    except Exception:
        return None


def _ipban_entries(app: ApplicationService) -> list[dict[str, Any]]:
    try:
        raw = app.plugin_query("ipban", "list_banned")
    except Exception:
        return []
    if not isinstance(raw, list):
        return []
    return [entry for entry in raw if isinstance(entry, dict) and entry.get("display")]


def _parse_fail2ban_jail(detail: str) -> dict:
    result: dict[str, Any] = {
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


def _parse_fail2ban_ban_lines(lines: list[str], limit: int = 5) -> list[dict[str, str]]:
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
            address = ipaddress.ip_address(match.group("ip").strip("[]")).compressed
        except ValueError:
            continue
        if address in seen:
            continue
        seen.add(address)
        result.append({"ip": address, "jail": match.group("jail"), "when": match.group("when")})
        if len(result) >= max(0, int(limit)):
            break
    return result


def _collect_fail2ban_jails(app: ApplicationService) -> tuple[list[dict[str, Any]], int, bool]:
    try:
        overall = app.admin.run_command(["fail2ban-client", "status"], timeout=10, text=True)
        match = re.search(r"Jail list:\s*(.*)", str(overall.stdout or ""))
        jails = [item.strip() for item in match.group(1).split(",") if item.strip()] if match else []
    except Exception:
        return [], 0, False

    infos: list[dict[str, Any]] = []
    total_current = 0
    for jail in jails:
        try:
            detail = app.admin.run_command(["fail2ban-client", "status", jail], timeout=10, text=True)
            parsed = _parse_fail2ban_jail(str(detail.stdout or ""))
        except Exception:
            parsed = _parse_fail2ban_jail("")
        total_current += int(parsed["currently_banned"])
        infos.append({"jail": jail, **parsed})
    return infos, total_current, overall.returncode == 0 or bool(jails)


def _fail2ban_jail_options(app: ApplicationService) -> dict[str, dict[str, Any]]:
    try:
        raw = app.plugin_query("fail2ban", "jail_options", state=app.admin.load_state())
    except Exception:
        return {}
    if not isinstance(raw, Mapping):
        return {}
    return {str(jail): dict(cfg) for jail, cfg in raw.items() if isinstance(cfg, Mapping)}


def _fail2ban_custom_whitelist(app: ApplicationService) -> list[str]:
    try:
        state = app.admin.load_state()
        proto = (getattr(state, "protocols", {}) or {}).get("fail2ban")
        cfg = getattr(proto, "config", {}) or {}
        values = cfg.get("whitelist", []) if isinstance(cfg, dict) else []
        return [str(item) for item in values if str(item).strip()]
    except Exception:
        return []


def _is_single_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


# --- security hub & all bans ----------------------------------------------


def security_hub_text(app: ApplicationService) -> str:
    """Render unified summary of all 4 guard modules."""
    ad_st = app.protocols.status("antidpi")
    f2_st = app.protocols.status("fail2ban")
    hp_st = app.protocols.status("honeypot")
    ib_st = app.protocols.status("ipban")

    ad_data = _snapshot(app, "antidpi") or {}
    ad_bans = len(_rows(ad_data, "ban_rows"))
    ad_wl = len(ad_data.get("whitelist", [])) if isinstance(ad_data.get("whitelist"), list) else 0
    f2_jails, f2_bans, _ = _collect_fail2ban_jails(app) if f2_st.running else ([], 0, False)
    hp_data = _snapshot(app, "honeypot") or {}
    hp_bans = len(_mapping(hp_data.get("banned")))
    hp_port = int(hp_data.get("port", getattr(hp_st, "port", 0) or 0))
    ib_entries = _ipban_entries(app)
    ib_count = len(ib_entries) if ib_entries else int((getattr(ib_st, "info", {}) or {}).get("entries", 0))

    blocks = [
        f"⚡ <b>AntiDPI</b> · {_status_text(ad_st)}\n└ банов: <b>{ad_bans}</b> · whitelist: <b>{ad_wl}</b>",
        f"🧱 <b>Fail2ban</b> · {_status_text(f2_st)}\n└ банов: <b>{f2_bans}</b> · джейлов: <b>{len(f2_jails)}</b>",
        f"🍯 <b>Honeypot</b> · {_status_text(hp_st)}\n└ банов: <b>{hp_bans}</b> · порт: <code>{hp_port}/TCP</code>",
        f"🚫 <b>IPBan</b> · {_status_text(ib_st)}\n└ записей: <b>{ib_count}</b>",
    ]
    return "🛡️ <b>Защита</b>\n\n<blockquote>" + "\n\n".join(blocks) + "</blockquote>"


def security_hub_keyboard(app: ApplicationService) -> InlineKeyboardMarkup:
    ad_bans = len(_rows(_snapshot(app, "antidpi") or {}, "ban_rows"))
    hp_bans = len(_mapping((_snapshot(app, "honeypot") or {}).get("banned")))
    f2_bans = _collect_fail2ban_jails(app)[1] if app.protocols.status("fail2ban").running else 0
    total_bans = ad_bans + hp_bans + f2_bans + len(_ipban_entries(app))
    return _back_keyboard(
        refresh="security",
        extra=[
            [_btn("⚡ AntiDPI", navigation.view_callback("antidpi")), _btn("🧱 Fail2ban", navigation.view_callback("fail2ban"))],
            [_btn("🍯 Honeypot", navigation.view_callback("honeypot")), _btn("🚫 IPBan", navigation.view_callback("ipban"))],
            [_btn(f"📋 Все баны ({total_bans})", navigation.view_callback("security_bans")), _btn("🔎 Проверить IP", navigation.guard_callback("sc", "check"))],
        ],
    )


def all_bans_view(
    app: ApplicationService,
    page: int = 1,
    *,
    lookup_intel: LookupIntel | None = None,
) -> PagedView:
    """Aggregate active bans across all 4 guard modules."""
    entries: list[dict[str, str]] = []
    for row in _rows(_snapshot(app, "antidpi") or {}, "ban_rows"):
        ip = str(row.get("ip", "")).strip()
        if ip:
            entries.append({"target": ip, "source": "AntiDPI", "detail": str(row.get("remaining_label") or row.get("protocol") or "—"), "kind": "ip"})
    if app.protocols.status("fail2ban").running:
        for info in _collect_fail2ban_jails(app)[0]:
            jail = str(info.get("jail", ""))
            for raw_ip in info.get("ips", []):
                ip = str(raw_ip).strip()
                if ip:
                    entries.append({"target": ip, "source": "Fail2ban", "detail": jail or "—", "kind": "ip"})
    for addr, meta in sorted(_mapping((_snapshot(app, "honeypot") or {}).get("banned")).items(), key=lambda x: str((x[1] or {}).get("banned_at", "")), reverse=True):
        entries.append({"target": str(addr), "source": "Honeypot", "detail": _format_security_timestamp((meta or {}).get("banned_at", "")), "kind": "ip"})
    for row in _ipban_entries(app):
        display = str(row.get("display", "")).strip()
        entries.append({"target": display, "source": "IPBan", "detail": str(row.get("comment") or row.get("kind") or "—"), "kind": "ip" if _is_single_ip(display) else "ipban"})

    rows, current, pages = navigation.page_slice(entries, page)
    header = f"{navigation.heading('security_bans')} · {len(entries)}"
    if not entries:
        return PagedView(text=f"{header}\n\n<i>Пусто</i>", empty=True, extra={"entries": []})

    ip_targets = [row["target"] for row in rows if row["kind"] == "ip"]
    intel = lookup_intel(ip_targets) if (lookup_intel and ip_targets) else {}
    src_icons = {"AntiDPI": "⚡", "Fail2ban": "🧱", "Honeypot": "🍯", "IPBan": "🚫"}
    lines = []
    for r in rows:
        flag = str(intel.get(r["target"], {}).get("flag", "") or "").strip() if r["kind"] == "ip" else ""
        prefix = html.escape(flag) if flag else src_icons.get(r["source"], "•")
        lines.append(
            f"{prefix} <code>{html.escape(r['target'])}</code> · {html.escape(r['source'])} · {html.escape(r['detail'])}",
        )
    return PagedView(text=f"{header}\n\n{navigation.card(lines)}", addresses=tuple(ip_targets), page=current, pages=pages, extra={"entries": rows})


def all_bans_keyboard(view: PagedView) -> InlineKeyboardMarkup:
    buttons = [
        _btn(
            f"🔎 {row.get('target', '')}"[:32] if row.get("kind") == "ip" else f"🚫 {row.get('target', '')}"[:32],
            navigation.address_callback(row.get("target", ""), "security_bans")
            if row.get("kind") == "ip"
            else navigation.view_callback("ipban_bans"),
        )
        for row in view.extra.get("entries", [])
    ]
    rows = two_column_buttons(buttons)
    rows.extend(navigation_rows("security_bans", page=view.page, pages=view.pages))
    return InlineKeyboardMarkup(rows)


# --- antidpi ---------------------------------------------------------------


def _antidpi_headline(app: ApplicationService, data: dict) -> list[str]:
    del app
    now = data.get("now", 0)
    bans = _rows(data, "ban_rows")
    wl = data.get("whitelist", [])
    lines = [
        f"🚫 Баны: <b>{len(bans)}</b> · ✅ Whitelist: <b>{len(wl) if isinstance(wl, list) else 0}</b>",
        f"📡 Событий: {format_count(data.get('events'))} · {html.escape(format_age(data.get('last_event_at'), now=now))}",
    ]
    if data.get("degraded"):
        lines.append("⚠️ State повреждён")
    reconciliation = _mapping(data.get("reconciliation"))
    if _is_false(reconciliation.get("ok")):
        failed = ", ".join(str(v) for v in reconciliation.get("failed", []))
        lines.append("⚠️ Firewall: " + html.escape(failed or "ошибка"))
    failures = _mapping(data.get("ban_failures"))
    count = _as_int(failures.get("count", 0))
    try:
        last_at = float(failures.get("last_at", 0) or 0)
        recent = last_at > 0 and float(now) - last_at <= 86400
    except (TypeError, ValueError):
        recent = False
    if count and recent:
        lines.append(f"⚠️ Firewall: {count} ошибок · {html.escape(format_age(failures.get('last_at'), now=now))}")
    return lines


def _counter_lines(data: dict, key: str) -> list[str]:
    rows = _rows(_mapping(data.get("counters")), key, COUNTER_ROWS)
    return [f"• {html.escape(str(r.get('label') or '—'))} — {_as_int(r.get('count', 0))}" for r in rows] or ["<i>Нет данных</i>"]


def get_antidpi_dashboard_text(app: ApplicationService) -> str:
    st = app.protocols.status("antidpi")
    headline = _antidpi_headline(app, _snapshot(app, "antidpi") or {})
    return f"⚡ <b>AntiDPI</b> · {_status_text(st)}\n\n{navigation.card(headline)}"


def get_antidpi_status_text(app: ApplicationService) -> str:
    st = app.protocols.status("antidpi")
    data = _snapshot(app, "antidpi") or {}
    return "\n".join(
        [
            f"⚡ <b>AntiDPI › Статистика</b> · {_status_text(st)}",
            "",
            navigation.card(_antidpi_headline(app, data)),
            "",
            "📊 <b>Сигналы</b>",
            navigation.card(_counter_lines(data, "signals")),
            "",
            "🧭 <b>Источники</b>",
            navigation.card(_counter_lines(data, "sources")),
        ],
    )


def antidpi_bans_view(app: ApplicationService, page: int = 1) -> PagedView:
    data = _snapshot(app, "antidpi")
    header = navigation.heading("antidpi_bans")
    if data is None:
        return PagedView(text=f"{header} · 0\n\n<i>Нет данных</i>", empty=True)
    bans = _rows(data, "ban_rows")
    rows, current, pages = navigation.page_slice(bans, page)
    header = f"{header} · {len(bans)}"
    if not bans:
        return PagedView(text=f"{header}\n\n<i>Пусто</i>", empty=True)
    lines = [
        f"🔴 <code>{html.escape(str(r.get('ip', '—')))}</code>"
        + (f" · {html.escape(str(r.get('protocol')))}" if r.get("protocol") else "")
        + f" · {html.escape(str(r.get('remaining_label') or '—'))} "
        f"({html.escape(str(r.get('reason') or '—'))})"
        for r in rows
    ]
    return PagedView(text=f"{header}\n\n{navigation.card(lines)}", addresses=tuple(str(r.get("ip", "")) for r in rows), page=current, pages=pages)


def _antidpi_keyboard(app: ApplicationService) -> InlineKeyboardMarkup:
    st = app.protocols.status("antidpi")
    data = _snapshot(app, "antidpi") or {}
    bans = len(_rows(data, "ban_rows"))
    wl = len(data.get("whitelist", []) or [])
    return _back_keyboard(
        refresh="antidpi",
        extra=[
            [_btn("⏹️ Остановить" if st.running else "▶️ Запустить", "ask:antidpi_toggle"), _btn("🔄 Синхронизировать", navigation.guard_callback("ad", "sync"))],
            [_btn(f"🚫 Баны ({bans})", navigation.view_callback("antidpi_bans")), _btn("🔨 Забанить IP", navigation.guard_callback("ad", "ban"))],
            [_btn(f"✅ Whitelist ({wl})", navigation.view_callback("antidpi_wl")), _btn("📊 Статистика", navigation.view_callback("antidpi_details"))],
            [_btn("📜 Лог", navigation.view_callback("antidpi_logs"))],
        ],
    )


def antidpi_list_keyboard(
    app: ApplicationService,
    *,
    screen: str,
    page: int,
    pages: int,
    addresses: list[str],
) -> InlineKeyboardMarkup:
    del app
    rows = two_column_buttons([_btn(addr[:32], navigation.address_callback(addr, screen)) for addr in addresses])
    rows.extend(navigation_rows(screen, page=page, pages=pages))
    return InlineKeyboardMarkup(rows)


def _whitelist_view(screen_name: str, values: list[str], *, mod_code: str, page: int = 1) -> PagedView:
    sys_items = [item for item in values if item in _SYSTEM_LOOPBACKS]
    custom = [item for item in values if item not in _SYSTEM_LOOPBACKS]
    rows, current, pages = navigation.page_slice(custom, page)
    lines = [f"{navigation.heading(screen_name)} · {len(custom)}"]
    if sys_items:
        lines.extend(["", navigation.card([f"🔒 Системные: <code>{html.escape(', '.join(sys_items))}</code>"])])
    if not custom:
        lines.extend(["", "<i>Пусто</i>"])
    return PagedView(text="\n".join(lines), page=current, pages=pages, empty=not custom, extra={"items": rows, "mod": mod_code, "screen": screen_name})


def whitelist_keyboard(view: PagedView) -> InlineKeyboardMarkup:
    mod = str(view.extra.get("mod", "ad"))
    screen_name = str(view.extra.get("screen", "antidpi_wl"))
    buttons = [_btn(f"🗑️ {net}"[:32], navigation.guard_callback(mod, "wr", navigation.item_token(net))) for net in view.extra.get("items", [])]
    rows: list[list[InlineKeyboardButton]] = [[_btn("➕ Добавить", navigation.guard_callback(mod, "wa"))], *two_column_buttons(buttons)]
    rows.extend(navigation_rows(screen_name, page=view.page, pages=view.pages))
    return InlineKeyboardMarkup(rows)


def antidpi_wl_view(app: ApplicationService, page: int = 1) -> PagedView:
    values = [str(item) for item in (_snapshot(app, "antidpi") or {}).get("whitelist", []) or [] if str(item).strip()]
    return _whitelist_view("antidpi_wl", values, mod_code="ad", page=page)


def antidpi_logs_text(app: ApplicationService) -> str:
    return _logs_text(app, "antidpi", "antidpi_logs", limit=25)


# --- fail2ban --------------------------------------------------------------


def get_fail2ban_dashboard_text(
    app: ApplicationService,
    *,
    lookup_intel: LookupIntel | None = None,
    recent_bans_fn: RecentBansFn | None = None,
) -> str:
    st = app.protocols.status("fail2ban")
    if not st.running:
        return f"🧱 <b>Fail2ban</b> · {_status_text(st)}"
    jails, total_current, _ = _collect_fail2ban_jails(app)
    options = _fail2ban_jail_options(app)
    wl_count = len(_fail2ban_custom_whitelist(app))
    jail_rows = [
        f"• <code>{html.escape(info['jail'])}</code> — банов {info['currently_banned']} · "
        f"{html.escape(str(options.get(info['jail'], {}).get('maxretry', '—')))}/"
        f"{_format_period(options.get(info['jail'], {}).get('findtime'))} → "
        f"{_format_period(options.get(info['jail'], {}).get('bantime'))}"
        for info in jails
    ]
    recent = recent_bans_fn(app, 3) if recent_bans_fn else []
    intel = lookup_intel([item["ip"] for item in recent]) if (lookup_intel and recent) else {}
    recent_rows = [
        f"• {html.escape(str(intel.get(item['ip'], {}).get('flag', '🌐')))} "
        f"<code>{html.escape(item['ip'])}</code> · <code>{html.escape(item['jail'])}</code> · "
        f"{_format_period(options.get(item['jail'], {}).get('bantime'))} · "
        f"{html.escape(_format_security_timestamp(item['when']))}"
        for item in recent
    ]
    parts = [
        f"🧱 <b>Fail2ban</b> · {_status_text(st)}",
        "",
        navigation.card(
            [
                f"🚫 Баны: <b>{total_current}</b> · 🧱 Джейлы: <b>{len(jails)}</b> · ✅ Whitelist: <b>{wl_count}</b>",
            ],
        ),
    ]
    if jail_rows:
        parts.extend(["", "⚙️ <b>Политики</b>", navigation.card(jail_rows)])
    if recent_rows:
        parts.extend(["", "🕒 <b>Последние баны</b>", navigation.card(recent_rows)])
    return "\n".join(parts)


def fail2ban_bans_view(app: ApplicationService, page: int = 1, *, lookup_intel: LookupIntel | None = None) -> PagedView:
    header = navigation.heading("fail2ban_bans")
    if not app.protocols.status("fail2ban").running:
        return PagedView(text=f"{header} · 0\n\n<i>Служба остановлена</i>", empty=True)
    jail_infos, _, available = _collect_fail2ban_jails(app)
    if not available:
        return PagedView(text=f"{header} · 0\n\n<i>Нет данных</i>", empty=True)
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
    header = f"{header} · {len(entries)}"
    if not entries:
        return PagedView(text=f"{header}\n\n<i>Пусто</i>", empty=True)
    intel = lookup_intel([ip for ip, _ in rows]) if lookup_intel else {}
    lines = [
        f"{html.escape(str(intel.get(ip, {}).get('flag', '🌐')))} <code>{html.escape(ip)}</code> · <code>{html.escape(jail)}</code>"
        for ip, jail in rows
    ]
    return PagedView(text=f"{header}\n\n{navigation.card(lines)}", addresses=tuple(ip for ip, _ in rows), page=current, pages=pages)


def _fail2ban_keyboard(app: ApplicationService) -> InlineKeyboardMarkup:
    running = app.protocols.status("fail2ban").running
    bans = _collect_fail2ban_jails(app)[1] if running else 0
    wl = len(_fail2ban_custom_whitelist(app))
    return _back_keyboard(
        refresh="fail2ban",
        extra=[
            [_btn("⏹️ Остановить" if running else "▶️ Запустить", "ask:fail2ban_toggle"), _btn("⚙️ Применить конфиг", navigation.guard_callback("f2", "app"))],
            [_btn(f"🚫 Баны ({bans})", navigation.view_callback("fail2ban_bans")), _btn("🔨 Забанить IP", navigation.guard_callback("f2", "ban"))],
            [_btn("🧱 Джейлы", navigation.view_callback("fail2ban_jails")), _btn(f"✅ Whitelist ({wl})", navigation.view_callback("fail2ban_wl"))],
            [_btn("📜 Лог", navigation.view_callback("fail2ban_logs")), _btn("🧹 Очистить лог", navigation.guard_callback("f2", "ask_clr"))],
        ],
    )


def fail2ban_jails_view(app: ApplicationService) -> tuple[str, InlineKeyboardMarkup]:
    options = _fail2ban_jail_options(app)
    header = navigation.heading("fail2ban_jails")
    buttons = []
    if not options:
        text = f"{header}\n\n<i>Пусто</i>"
    else:
        jail_lines = []
        for jail, cfg in sorted(options.items()):
            enabled = str(cfg.get("enabled", "true")).lower() == "true"
            jail_lines.append(
                f"• <code>{html.escape(jail)}</code> — "
                f"{html.escape(str(cfg.get('maxretry', '—')))}/{_format_period(cfg.get('findtime'))} → {_format_period(cfg.get('bantime'))}",
            )
            buttons.append(_btn(f"{'✅' if enabled else '❌'} {jail}"[:30], navigation.guard_callback("f2", "j", jail)))
        text = f"{header}\n\n{navigation.card(jail_lines)}"
    rows = two_column_buttons(buttons)
    if options:
        rows.append([_btn("🔄 Сбросить настройки", navigation.guard_callback("f2", "ask_rst"))])
    rows.extend(navigation_rows("fail2ban_jails"))
    return text, InlineKeyboardMarkup(rows)


def fail2ban_jail_view(app: ApplicationService, jail: str) -> tuple[str, InlineKeyboardMarkup]:
    cfg = _fail2ban_jail_options(app).get(jail)
    if cfg is None:
        return "🧱 <b>Джейл</b>\n\n<i>Не найден</i>", _back_keyboard(refresh="fail2ban_jails")
    enabled = str(cfg.get("enabled", "true")).lower() == "true"
    card = navigation.card(
        [
            f"🔁 Попытки (maxretry): {html.escape(str(cfg.get('maxretry', '—')))}",
            f"⏱ Окно (findtime): {_format_period(cfg.get('findtime'))} ({cfg.get('findtime', '—')}с)",
            f"⏳ Бан (bantime): {_format_period(cfg.get('bantime'))} ({cfg.get('bantime', '—')}с)",
        ],
    )
    text = f"🧱 <b>Fail2ban › {html.escape(jail)}</b> · {'🟢 вкл' if enabled else '🔴 выкл'}\n\n{card}"
    markup = InlineKeyboardMarkup(
        [
            [_btn("⏹️ Выключить" if enabled else "▶️ Включить", navigation.guard_callback("f2", "jt", jail)), _btn("⚙️ Параметры", navigation.guard_callback("f2", "jo", jail))],
            [_btn("⬅️ Джейлы", navigation.view_callback("fail2ban_jails")), _btn("🏠 Меню", navigation.view_callback(navigation.HOME.name))],
        ],
    )
    return text, markup


def fail2ban_wl_view(app: ApplicationService, page: int = 1) -> PagedView:
    return _whitelist_view("fail2ban_wl", _fail2ban_custom_whitelist(app), mod_code="f2", page=page)


def fail2ban_logs_text(app: ApplicationService) -> str:
    return _logs_text(app, "fail2ban", "fail2ban_logs", limit=25)


# --- honeypot --------------------------------------------------------------


def get_honeypot_status_text(app: ApplicationService) -> str:
    st = app.protocols.status("honeypot")
    data = _snapshot(app, "honeypot") or {}
    banned = _mapping(data.get("banned"))
    wl = data.get("whitelist", [])
    wl_custom = [str(x) for x in wl if str(x) not in _SYSTEM_LOOPBACKS] if isinstance(wl, list) else []
    port = int(data.get("port", getattr(st, "port", 0) or 0))
    card = navigation.card(
        [
            f"🔌 Порт: <code>{port}/TCP</code>",
            f"🚫 Баны: <b>{len(banned)}</b> · ✅ Whitelist: <b>{len(wl_custom)}</b>",
        ],
    )
    return f"🍯 <b>Honeypot</b> · {_status_text(st)}\n\n{card}"


def honeypot_bans_view(app: ApplicationService, page: int = 1) -> PagedView:
    header = navigation.heading("honeypot_bans")
    data = _snapshot(app, "honeypot")
    if data is None:
        return PagedView(text=f"{header} · 0\n\n<i>Нет данных</i>", empty=True)
    ordered = sorted(_mapping(data.get("banned")).items(), key=lambda x: str((x[1] or {}).get("banned_at", "")), reverse=True)
    rows, current, pages = navigation.page_slice(ordered, page)
    header = f"{header} · {len(ordered)}"
    if not ordered:
        return PagedView(text=f"{header}\n\n<i>Пусто</i>", empty=True)
    lines = [
        f"🔴 <code>{html.escape(str(addr))}</code> · {html.escape(_format_security_timestamp((meta or {}).get('banned_at', '')))}"
        for addr, meta in rows
    ]
    return PagedView(text=f"{header}\n\n{navigation.card(lines)}", addresses=tuple(str(addr) for addr, _ in rows), page=current, pages=pages)


def _honeypot_keyboard(app: ApplicationService) -> InlineKeyboardMarkup:
    st = app.protocols.status("honeypot")
    data = _snapshot(app, "honeypot") or {}
    bans = len(_mapping(data.get("banned")))
    wl = data.get("whitelist", [])
    wl_count = len([x for x in wl if str(x) not in _SYSTEM_LOOPBACKS]) if isinstance(wl, list) else 0
    return _back_keyboard(
        refresh="honeypot",
        extra=[
            [_btn("⏹️ Остановить" if st.running else "▶️ Запустить", "ask:honeypot_toggle"), _btn("🔌 Сменить порт", navigation.guard_callback("hp", "port"))],
            [_btn(f"🚫 Баны ({bans})", navigation.view_callback("honeypot_bans")), _btn(f"✅ Whitelist ({wl_count})", navigation.view_callback("honeypot_wl"))],
            [_btn("📜 Лог", navigation.view_callback("honeypot_logs"))],
        ],
    )


def honeypot_wl_view(app: ApplicationService, page: int = 1) -> PagedView:
    values = [str(item) for item in (_snapshot(app, "honeypot") or {}).get("whitelist", []) or [] if str(item).strip()]
    return _whitelist_view("honeypot_wl", values, mod_code="hp", page=page)


def honeypot_logs_text(app: ApplicationService) -> str:
    return _logs_text(app, "honeypot", "honeypot_logs", limit=25)


# --- ipban -----------------------------------------------------------------


def get_ipban_dashboard_text(app: ApplicationService) -> str:
    st = app.protocols.status("ipban")
    info = getattr(st, "info", {}) or {}
    entries = _ipban_entries(app)
    count = len(entries) if entries else int(info.get("entries", 0) or 0)
    card = navigation.card(
        [
            f"📋 Записей: <b>{count}</b>",
            f"🌐 CIDR: {int(info.get('cidrs_v4', 0) or 0)} IPv4 / {int(info.get('cidrs_v6', 0) or 0)} IPv6",
        ],
    )
    return f"🚫 <b>IPBan</b> · {_status_text(st)}\n\n{card}"


def ipban_bans_view(app: ApplicationService, page: int = 1) -> PagedView:
    entries = _ipban_entries(app)
    rows, current, pages = navigation.page_slice(entries, page)
    header = f"{navigation.heading('ipban_bans')} · {len(entries)}"
    if not entries:
        return PagedView(text=f"{header}\n\n<i>Пусто</i>", empty=True, extra={"items": []})
    lines = [
        f"• <code>{html.escape(str(e.get('display', '')))}</code> — {html.escape(str(e.get('kind') or '—'))}"
        + (f" · {html.escape(str(e.get('comment')).strip())}" if str(e.get("comment") or "").strip() else "")
        for e in rows
    ]
    return PagedView(text=f"{header}\n\n{navigation.card(lines)}", page=current, pages=pages, extra={"items": rows})


def ipban_bans_keyboard(view: PagedView) -> InlineKeyboardMarkup:
    buttons = [_btn(f"🗑️ {row.get('display', '')}"[:32], navigation.guard_callback("ib", "rm", navigation.item_token(row.get("display", "")))) for row in view.extra.get("items", [])]
    rows = two_column_buttons(buttons)
    rows.extend(navigation_rows("ipban_bans", page=view.page, pages=view.pages))
    return InlineKeyboardMarkup(rows)


def ipban_keyboard(app: ApplicationService) -> InlineKeyboardMarkup:
    st = app.protocols.status("ipban")
    return _back_keyboard(
        refresh="ipban",
        extra=[
            [_btn("⏹️ Остановить" if st.running else "▶️ Запустить", "ask:ipban_toggle"), _btn("♻️ Восстановить", navigation.guard_callback("ib", "rst"))],
            [_btn(f"🚫 Баны ({len(_ipban_entries(app))})", navigation.view_callback("ipban_bans")), _btn("➕ Добавить бан", navigation.guard_callback("ib", "add"))],
            [_btn("🧹 Сбросить всё", navigation.guard_callback("ib", "ask_clr"))],
        ],
    )


# --- logs & address card ---------------------------------------------------


def _logs_text(app: ApplicationService, plugin: str, screen_name: str, *, limit: int = 25) -> str:
    header = navigation.heading(screen_name)
    try:
        raw = app.plugin_query(plugin, "recent_logs", limit=limit)
    except Exception:
        return f"{header}\n\n<i>Нет данных</i>"
    lines = [str(line).strip() for line in (raw if isinstance(raw, list) else []) if str(line).strip()]
    if not lines:
        return f"{header}\n\n<i>Пусто</i>"
    body = "\n".join(lines[-limit:])[-3500:]
    return f"{header}\n\n<pre>{html.escape(body)}</pre>"


def _address_details(app: ApplicationService, address: str) -> dict | None:
    try:
        details = app.plugin_query("antidpi", "address_details", address=address)
    except Exception:
        details = None
    if isinstance(details, dict) and details.get("degraded"):
        return None
    if isinstance(details, dict) and _is_not_false(details.get("valid")):
        if "ban_rows" in details:
            ban = next((r for r in _rows(details, "ban_rows") if str(r.get("ip", "")) == address), {})
            return {"ban": ban or None}
        if "tracked" in details:
            return details
    snapshot = _snapshot(app, "antidpi")
    if snapshot is None or snapshot.get("degraded"):
        return None
    ban = next((r for r in _rows(snapshot, "ban_rows") if str(r.get("ip", "")) == address), {})
    return {"ban": ban or None}


def _ipban_match(app: ApplicationService, address: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(address)
    except ValueError:
        return ""
    for row in _ipban_entries(app):
        display = str(row.get("display", ""))
        if display == address:
            return display
        for cidr in row.get("cidrs", []) or []:
            try:
                net = ipaddress.ip_network(str(cidr), strict=False)
                if ip_obj.version == net.version and ip_obj in net:
                    return display
            except ValueError:
                continue
    return ""


def _fail2ban_match(app: ApplicationService, address: str) -> list[str]:
    try:
        if not app.protocols.status("fail2ban").running:
            return []
    except Exception:
        return []
    jails, _, available = _collect_fail2ban_jails(app)
    return [str(info["jail"]) for info in jails if address in (info.get("ips") or [])] if available else []


def address_card_ban_state(app: ApplicationService, address: str) -> tuple[bool, bool]:
    try:
        parsed = ipaddress.ip_address(str(address).strip("[]")).compressed
    except ValueError:
        return False, False
    details = _address_details(app, parsed)
    ad = isinstance(details, dict) and isinstance(details.get("ban"), dict)
    hp = isinstance(_mapping((_snapshot(app, "honeypot") or {}).get("banned")).get(parsed), dict)
    return ad, bool(ad or hp or _fail2ban_match(app, parsed) or _ipban_match(app, parsed))


def address_card_text(app: ApplicationService, address: str, *, lookup_intel: LookupIntel | None = None) -> str:
    try:
        parsed = ipaddress.ip_address(str(address).strip("[]")).compressed
    except ValueError:
        return "🔎 <b>Адрес</b>\n\n<i>Некорректный IP</i>"
    intel = lookup_intel([parsed]).get(parsed, {}) if lookup_intel else {}
    lines = [f"🔎 <b>{html.escape(parsed)}</b>"]
    if intel:
        owner = _network_label(intel)
        country = str(intel.get("country", "") or "").strip()
        flag = str(intel.get("flag", "") or "").strip()
        geo = f"{html.escape(flag)} {html.escape(country)}".strip() if country else ""
        parts = [p for p in (geo, html.escape(owner) if owner else "") if p]
        if parts:
            lines.append(" · ".join(parts))

    details = _address_details(app, parsed)
    if details is None:
        ad_line = "AntiDPI: нет данных"
    elif isinstance(details.get("ban"), dict):
        ban = details["ban"]
        meta = [
            html.escape(str(v))
            for v in (ban.get("remaining_label"), ban.get("protocol"), ban.get("reason"))
            if str(v or "").strip()
        ]
        ad_line = f"AntiDPI: 🔴 бан ({' · '.join(meta)})" if meta else "AntiDPI: 🔴 бан"
    else:
        ad_line = "AntiDPI: ⚪ нет"

    jails = _fail2ban_match(app, parsed)
    f2_line = f"Fail2ban: 🔴 бан (<code>{html.escape(', '.join(jails))}</code>)" if jails else "Fail2ban: ⚪ нет"

    hp_data = _snapshot(app, "honeypot")
    if hp_data is None:
        hp_line = "Honeypot: нет данных"
    elif isinstance(_mapping(hp_data.get("banned")).get(parsed), dict):
        rec = _mapping(hp_data.get("banned"))[parsed]
        hp_line = f"Honeypot: 🔴 бан ({html.escape(_format_security_timestamp(rec.get('banned_at', '—')))})"
    else:
        hp_line = "Honeypot: ⚪ нет"

    ib_match = _ipban_match(app, parsed)
    ib_line = f"IPBan: 🔴 бан (<code>{html.escape(ib_match)}</code>)" if ib_match else "IPBan: ⚪ нет"
    lines.extend(
        [
            "",
            navigation.card(
                [
                    f"⚡ {ad_line}",
                    f"🧱 {f2_line}",
                    f"🍯 {hp_line}",
                    f"🚫 {ib_line}",
                ],
            ),
        ],
    )
    return "\n".join(lines)


def address_keyboard(
    address: str,
    *,
    origin: str = "antidpi",
    antidpi_banned: bool = False,
    any_banned: bool = False,
) -> InlineKeyboardMarkup:
    safe = str(address).strip()
    parent = navigation.screen(origin)
    action_row = []
    if not antidpi_banned:
        action_row.append(_btn("🔨 Забанить AntiDPI", f"antidpi-ban:{safe}"))
    if antidpi_banned or any_banned:
        action_row.append(_btn("🔓 Разбанить везде", f"ask-unban:{safe}"))
    rows: list[list[InlineKeyboardButton]] = []
    if action_row:
        rows.append(action_row)
    rows.append([_btn("✅ В Whitelist", navigation.guard_callback("sc", "wl", safe))])
    nav_row = [_btn("🔄 Обновить", navigation.address_callback(safe, origin)), _btn(f"⬅️ {parent.title}", navigation.view_callback(parent.name))]
    if parent.name != navigation.HOME.name:
        nav_row.append(_btn("🏠 Меню", navigation.view_callback(navigation.HOME.name)))
    rows.append(nav_row)
    return InlineKeyboardMarkup(rows)


__all__ = [
    "COUNTER_ROWS",
    "address_card_ban_state",
    "address_card_text",
    "address_keyboard",
    "all_bans_keyboard",
    "all_bans_view",
    "antidpi_bans_view",
    "antidpi_list_keyboard",
    "antidpi_logs_text",
    "antidpi_wl_view",
    "fail2ban_bans_view",
    "fail2ban_jail_view",
    "fail2ban_jails_view",
    "fail2ban_logs_text",
    "fail2ban_wl_view",
    "get_antidpi_dashboard_text",
    "get_antidpi_status_text",
    "get_fail2ban_dashboard_text",
    "get_honeypot_status_text",
    "get_ipban_dashboard_text",
    "honeypot_bans_view",
    "honeypot_logs_text",
    "honeypot_wl_view",
    "ipban_bans_keyboard",
    "ipban_bans_view",
    "ipban_keyboard",
    "security_hub_keyboard",
    "security_hub_text",
    "whitelist_keyboard",
]
