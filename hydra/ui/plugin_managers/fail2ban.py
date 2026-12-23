"""hydra/ui/plugin_managers/fail2ban.py — TUI-консоль управления Fail2ban."""
from __future__ import annotations

import ipaddress
import json
import re

from hydra.core.state_models import AppState, get_protocol
from hydra.services.application import ApplicationService
from hydra.ui.tui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    NC,
    RED,
    YELLOW,
    clear,
    confirm,
    error,
    info,
    menu,
    panel,
    prompt,
    success,
    warn,
)

_F2B_LOG = "/var/log/fail2ban.log"
_PROTOCOL_JAILS: list[str] = []
_SYSTEM_JAILS = ["hydra-sshd", "hydra-recidive"]

_BAN_LINE_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}),\d+\s+"
    r"fail2ban\.actions\s+\[\d+\]:\s+NOTICE\s+\[(?P<jail>[^\]]+)\]\s+Ban\s+(?P<ip>\S+)",
)


def _effective_whitelist(state: AppState) -> list[str]:
    """Return every manual, automatic, and persisted ``ignoreip`` entry."""
    from hydra.plugins.fail2ban.plugin import Fail2banPlugin

    return Fail2banPlugin.effective_whitelist(state)


# ── Низкоуровневые обёртки над fail2ban-client / systemd ──────────────────────
def _f2b_active(app: ApplicationService) -> bool:
    return app.admin.unit_active("fail2ban")


def _f2b_client(
    app: ApplicationService,
    *args: str,
    timeout: int = 15,
):
    try:
        return app.admin.run_command(
            ["fail2ban-client", *args],
            timeout=timeout,
            text=True,
        )
    except Exception:
        return None


def _f2b_list_jails(app: ApplicationService) -> list[str]:
    r = _f2b_client(app, "status")
    if r is None or r.returncode != 0:
        return []
    m = re.search(r"Jail list:\s*(.*)", r.stdout)
    if not m:
        return []
    return [j.strip() for j in m.group(1).split(",") if j.strip()]


def _extract_int(line: str) -> int:
    m = re.search(r":\s*(\d+)", line)
    return int(m.group(1)) if m else 0


def _f2b_jail_info(
    app: ApplicationService,
    jail: str,
) -> dict:
    info_dict = {
        "currently_failed": 0,
        "total_failed": 0,
        "currently_banned": 0,
        "total_banned": 0,
        "banned_ips": [],
    }
    r = _f2b_client(app, "status", jail)
    if r is None or r.returncode != 0:
        return info_dict
    for line in r.stdout.splitlines():
        s = line.strip()
        if "Currently failed" in s:
            info_dict["currently_failed"] = _extract_int(s)
        elif "Total failed" in s:
            info_dict["total_failed"] = _extract_int(s)
        elif "Currently banned" in s:
            info_dict["currently_banned"] = _extract_int(s)
        elif "Total banned" in s:
            info_dict["total_banned"] = _extract_int(s)
        elif "Banned IP list" in s and ":" in s:
            after = s.split(":", 1)[1].strip()
            info_dict["banned_ips"] = after.split() if after else []
    return info_dict


# ── История банов за сутки (накопительно, read-only) ─────────────────────────
def _f2b_log_lines(app: ApplicationService) -> list[str]:
    return list(app.plugin_query("fail2ban", "recent_logs", limit=10_000))


def _f2b_today_ban_history(app: ApplicationService) -> list[dict]:
    today = app.monitoring.local_time("%Y-%m-%d")
    stats: dict = {}
    for line in _f2b_log_lines(app):
        m = _BAN_LINE_RE.match(line)
        if not m or m.group("date") != today:
            continue
        key = (m.group("ip"), m.group("jail"))
        ts = m.group("time")
        e = stats.get(key)
        if e is None:
            stats[key] = {
                "ip": m.group("ip"),
                "jail": m.group("jail"),
                "first_seen": ts,
                "last_seen": ts,
                "count": 1,
            }
        else:
            e["last_seen"] = ts
            e["count"] += 1
    return sorted(stats.values(), key=lambda x: x["last_seen"], reverse=True)


def _f2b_clear_log(app: ApplicationService) -> tuple[bool, str]:
    return app.plugin_action("fail2ban", "clear_logs")


def _f2b_ban_many(
    app: ApplicationService,
    jail: str,
    ips: list[str],
) -> int:
    if not ips:
        return 0
    before = set(_f2b_jail_info(app, jail)["banned_ips"])
    for i in range(0, len(ips), 50):
        batch = ips[i : i + 50]
        _f2b_client(app, "set", jail, "banip", *batch)
    after = set(_f2b_jail_info(app, jail)["banned_ips"])
    return len(after - before)


def _f2b_unban(app: ApplicationService, ip: str) -> bool:
    r = _f2b_client(app, "unban", ip)
    return r is not None and r.returncode == 0


def _f2b_unban_many(
    app: ApplicationService,
    ips: list[str],
) -> tuple[int, int]:
    ok = fail = 0
    for ip in ips:
        if _f2b_unban(app, ip):
            ok += 1
        else:
            fail += 1
    return ok, fail


# ── Разбор пользовательского ввода (IP / CIDR / диапазон / ASN) ─────────────
def _parse_range(raw: str) -> list[str]:
    parts = raw.split("-", 1)
    if len(parts) != 2:
        raise ValueError(f"Неверный диапазон: {raw!r}")
    start = ipaddress.IPv4Address(parts[0].strip())
    end = ipaddress.IPv4Address(parts[1].strip())
    if start > end:
        start, end = end, start
    return [str(n) for n in ipaddress.summarize_address_range(start, end)]


def _asn_normalize(raw: str) -> str:
    raw = raw.strip().upper()
    return raw if raw.startswith("AS") else f"AS{raw}"


def _fetch_asn_prefixes(
    asn: str,
    app: ApplicationService,
) -> list[str]:
    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
    for attempt in range(1, 4):
        try:
            response = app.diagnostics.request(
                url,
                headers={
                    "User-Agent": "hydra/2.0",
                    "Accept": "application/json",
                },
                timeout=30,
            )
            if response.error_kind:
                raise RuntimeError(
                    response.error_detail or response.error_kind,
                )
            raw = response.text()
            break
        except Exception as exc:
            if attempt == 3:
                raise RuntimeError(f"RIPE Stat недоступен: {exc}")
            app.monitoring.sleep(2 ** attempt)

    try:
        data = json.loads(raw)
    except Exception as exc:
        raise RuntimeError(f"Неверный JSON от RIPE Stat: {exc}")

    prefixes = data.get("data", {}).get("prefixes", [])
    result = []
    for item in prefixes:
        p = item.get("prefix", "")
        try:
            net = ipaddress.ip_network(p, strict=False)
            result.append(str(net))
        except ValueError:
            continue

    if not result:
        raise RuntimeError(f"0 префиксов для {asn}")
    return result


def _resolve_to_cidrs(
    raw: str,
    app: ApplicationService,
) -> tuple[str, str, list[str]]:
    raw = raw.strip()
    up = raw.upper()
    if up.startswith("AS") or (raw.isdigit() and len(raw) <= 10):
        asn = _asn_normalize(raw)
        cidrs = _fetch_asn_prefixes(asn, app)
        return asn, "asn", cidrs

    if "/" in raw:
        net = ipaddress.ip_network(raw, strict=False)
        return str(net), "cidr", [str(net)]

    if "-" in raw and ":" not in raw:
        cidrs = _parse_range(raw)
        return raw, "range", cidrs

    net = ipaddress.ip_address(raw)
    bits = 32 if net.version == 4 else 128
    return str(net), "ip", [f"{net}/{bits}"]


def _resolve_ban_targets(
    raw: str,
    app: ApplicationService,
) -> list[tuple[str, str, list[str]]]:
    tokens = [t.strip() for t in raw.replace(",", " ").split() if t.strip()]
    results = []
    for token in tokens:
        try:
            display, kind, cidrs = _resolve_to_cidrs(token, app)
            results.append((display, kind, cidrs))
        except Exception as exc:
            warn(f"Ошибка разбора '{token}': {exc}")
    return results


# ── Управление забаненными IP и историей ──────────────────────────────────────
def _manage_banned_ips(
    jail_names: list[str],
    app: ApplicationService,
) -> None:
    clear()
    rows = [
        (address, jail)
        for jail in jail_names
        for address in _f2b_jail_info(app, jail)["banned_ips"]
    ]
    if rows:
        lines = [
            f"  {BOLD}{'#':<4}{'IP':<24}Джейл{NC}",
            "  " + "─" * 40,
        ]
        lines.extend(
            f"  {CYAN}{index:<4}{NC}{RED}{address:<24}{NC}"
            f"{DIM}{jail}{NC}"
            for index, (address, jail) in enumerate(rows, 1)
        )
        lines.extend([
            "",
            f"  {DIM}Введите номер(а), IP, CIDR или ASN для разбана{NC}",
        ])
    else:
        lines = [f"  {DIM}Забаненных IP нет{NC}"]
    panel(f"🚫 ЗАБАНЕННЫЕ IP ({len(rows)} шт.)", lines)

    raw = prompt(
        "Разбанить (Enter — отмена)"
        if rows
        else "Нажмите Enter для продолжения",
    ).strip()
    if not rows or not raw:
        return
    targets: list[str] = []
    for token in raw.replace(",", " ").split():
        if token.isdigit() and 1 <= int(token) <= len(rows):
            targets.append(rows[int(token) - 1][0])
            continue
        for _display, _kind, cidrs in _resolve_ban_targets(token, app):
            targets.extend(cidrs)
    if not targets:
        error("Не удалось распознать цели для разбана.")
    else:
        unbanned, missing = _f2b_unban_many(app, targets)
        if unbanned:
            success(f"Разбанено адресов: {unbanned}")
        if missing:
            warn(f"Не забанено / не найдено: {missing}")
    prompt("Нажмите Enter для продолжения")


def _choose_jail(
    jail_names: list[str],
    title_text: str,
) -> str | None:
    options = [
        (str(index), jail, "")
        for index, jail in enumerate(jail_names, 1)
    ]
    options.append(("0", "Отмена", ""))
    choice = menu(options, title_text)
    if not choice.isdigit():
        return None
    index = int(choice) - 1
    return jail_names[index] if 0 <= index < len(jail_names) else None


def _manual_ban(
    jail_names: list[str],
    app: ApplicationService,
) -> None:
    clear()
    if not jail_names:
        error("Нет доступных активных джейлов.")
        prompt("Нажмите Enter...")
        return
    jail = _choose_jail(jail_names, "ВЫБЕРИТЕ ДЖЕЙЛ ДЛЯ БАНА")
    if jail is None:
        return

    clear()
    panel(f"БАН В ДЖЕЙЛЕ {jail}", [
        "  Можно ввести несколько целей через пробел или запятую:",
        "",
        f"    {CYAN}1.2.3.4{NC}              — одиночный IP",
        f"    {CYAN}10.0.0.0/24{NC}          — подсеть (CIDR)",
        f"    {CYAN}10.0.0.1-10.0.0.255{NC}  — диапазон IPv4",
        f"    {CYAN}AS12345{NC}              — автономная система (ASN)",
        "",
        f"  {DIM}Пример: 1.2.3.4, AS1234{NC}",
    ])
    raw = prompt("Цели для бана").strip()
    if not raw:
        return
    targets = _resolve_ban_targets(raw, app)
    if not targets:
        error("Не удалось разобрать ни одной цели.")
        prompt("Нажмите Enter...")
        return

    cidrs: list[str] = []
    for display, kind, resolved in targets:
        cidrs.extend(resolved)
        info(f"Разрешено {display} ({kind}): {len(resolved)} CIDR")
    info(f"Применяю бан в джейле {jail} ({len(cidrs)} CIDR)...")
    newly_banned = _f2b_ban_many(app, jail, cidrs)
    if newly_banned:
        success(
            f"Успешно забанено новых записей: {newly_banned} в {jail}",
        )
    else:
        warn(
            "Новых записей не добавлено "
            "(возможно, они уже в бане или служба остановлена)",
        )
    prompt("Нажмите Enter для продолжения")


def _show_history(app: ApplicationService) -> None:
    clear()
    history = _f2b_today_ban_history(app)
    lines = [
        f"  {DIM}Накопительный список за текущие сутки "
        f"(сбрасывается в полночь).{NC}",
        f"  {DIM}Показывает факт бана, даже если bantime уже истек "
        f"и IP разбанен.{NC}",
        "  " + "─" * 68,
        f"  {BOLD}{'#':<4}{'IP':<22}{'Джейл':<15}"
        f"{'Раз':<5}{'Впервые':<10}Последний{NC}",
        "  " + "─" * 68,
    ]
    if not history:
        lines.append(
            f"  {DIM}За сегодня событий бана не зафиксировано.{NC}",
        )
    else:
        lines.extend(
            f"  {CYAN}{index:<4}{NC}{RED}{entry['ip']:<22}{NC}"
            f"{DIM}{entry['jail']:<15}{NC}{entry['count']:<5}"
            f"{DIM}{entry['first_seen']:<10}{NC}{entry['last_seen']}"
            for index, entry in enumerate(history, 1)
        )
    panel(
        f"📊 ИСТОРИЯ БАНОВ ЗА СЕГОДНЯ ({len(history)} шт.)",
        lines,
    )
    prompt("Нажмите Enter для продолжения")


# ── Настройка джейлов ────────────────────────────────────────────────────────
def _jail_configuration(
    state: AppState,
    app: ApplicationService,
) -> dict[str, dict[str, object]]:
    return app.plugin_query(
        "fail2ban",
        "jail_options",
        state=state,
    )


def _jail_options(
    configuration: dict[str, dict[str, object]],
    *,
    show_state: bool,
) -> tuple[list[tuple[str, str, str]], list[str]]:
    all_jails = _PROTOCOL_JAILS + _SYSTEM_JAILS
    options: list[tuple[str, str, str]] = []
    index = 1
    groups = (
        (_PROTOCOL_JAILS, CYAN, "Протокол"),
        (_SYSTEM_JAILS, YELLOW, "Система"),
    )
    for group_index, (group, color, label) in enumerate(groups):
        for jail in group:
            suffix = ""
            if show_state:
                enabled = (
                    str(
                        configuration.get(jail, {}).get(
                            "enabled",
                            "false",
                        ),
                    ).lower()
                    == "true"
                )
                state_text = f"{GREEN}вкл{NC}" if enabled else f"{DIM}выкл{NC}"
                suffix = f" [{state_text}]"
            options.append(
                (
                    str(index),
                    f"{color}[{label}]{NC} {jail}{suffix}",
                    "",
                ),
            )
            index += 1
        if group_index == 0:
            options.append(("-", "", ""))
    options.append(("0", "Отмена", ""))
    return options, all_jails


def _select_jail(
    state: AppState,
    app: ApplicationService,
    *,
    show_state: bool,
    title_text: str,
) -> tuple[str | None, dict[str, dict[str, object]]]:
    configuration = _jail_configuration(state, app)
    options, all_jails = _jail_options(
        configuration,
        show_state=show_state,
    )
    choice = menu(options, title_text)
    if not choice.isdigit():
        return None, configuration
    index = int(choice) - 1
    if not 0 <= index < len(all_jails):
        return None, configuration
    return all_jails[index], configuration


def _configure_jail(
    state: AppState,
    app: ApplicationService,
) -> None:
    clear()
    jail, configuration = _select_jail(
        state,
        app,
        show_state=False,
        title_text="ВЫБЕРИТЕ ДЖЕЙЛ ДЛЯ НАСТРОЙКИ",
    )
    if jail is None:
        return
    current = configuration.get(jail, {})
    current_bantime = str(current.get("bantime", "3600"))
    current_findtime = str(current.get("findtime", "600"))
    current_maxretry = str(current.get("maxretry", "5"))

    clear()
    panel(f"⚙️ НАСТРОЙКА ДЖЕЙЛА {jail}", [
        "  Текущие параметры:",
        f"    bantime (время бана):     {current_bantime} сек",
        f"    findtime (окно поиска):   {current_findtime} сек",
        f"    maxretry (кол-во попыток): {current_maxretry}",
    ])
    bantime = prompt("bantime, сек", default=current_bantime).strip()
    findtime = prompt("findtime, сек", default=current_findtime).strip()
    maxretry = prompt("maxretry", default=current_maxretry).strip()
    values = (bantime, findtime, maxretry)
    if not all(value.isdigit() for value in values) or min(
        map(int, values),
    ) < 1:
        error("Параметры должны быть положительными целыми числами!")
        prompt("Нажмите Enter...")
        return

    changed = app.plugin_command(
        state,
        "fail2ban",
        "set_jail_options",
        jail=jail,
        bantime=bantime,
        findtime=findtime,
        maxretry=maxretry,
    )
    info("Сохраняю настройки...")
    if changed:
        success(
            f"Настройки применены: bantime={bantime}, "
            f"findtime={findtime}, maxretry={maxretry}",
        )
    else:
        error(
            "Настройки не применены: "
            "конфигурация Fail2ban не прошла проверку",
        )
    prompt("Нажмите Enter для продолжения")


def _toggle_jail(
    state: AppState,
    app: ApplicationService,
) -> None:
    clear()
    jail, configuration = _select_jail(
        state,
        app,
        show_state=True,
        title_text="ВКЛЮЧИТЬ / ВЫКЛЮЧИТЬ ДЖЕЙЛ",
    )
    if jail is None:
        return
    enabled = (
        str(configuration.get(jail, {}).get("enabled", "false")).lower()
        == "true"
    )
    changed = app.plugin_command(
        state,
        "fail2ban",
        "set_jail_enabled",
        jail=jail,
        enabled=not enabled,
    )
    info(f"Переключаю статус {jail}...")
    if changed:
        success(
            f"Джейл {jail} успешно "
            f"{'выключен' if enabled else 'включен'}!",
        )
    else:
        error(
            "Статус не изменён: "
            "конфигурация Fail2ban не прошла проверку",
        )
    prompt("Нажмите Enter для продолжения")


def _reset_jails(
    state: AppState,
    app: ApplicationService,
) -> None:
    warn("СБРОС КОНФИГУРАЦИИ ДЖЕЙЛОВ!")
    warn(
        "Локальные изменения лимитов и параметров джейлов будут удалены.",
    )
    if not confirm("Продолжить?", default=False):
        info("Отменено.")
        prompt("Нажмите Enter для продолжения")
        return
    info("Восстанавливаю конфигурации...")
    was_active = _f2b_active(app)
    if app.plugin_command(state, "fail2ban", "reset_jails"):
        if was_active:
            success("Базовая конфигурация восстановлена и применена!")
        else:
            success(
                "Базовая конфигурация восстановлена. "
                "Служба оставлена остановленной.",
            )
    else:
        detail = app.apply_error()
        error(
            "Не удалось восстановить конфигурацию; "
            "предыдущие настройки сохранены.",
        )
        if detail:
            error(f"Причина: {detail}")
    prompt("Нажмите Enter для продолжения")


# ── Управление whitelist ─────────────────────────────────────────────────────
def _add_whitelist(
    state: AppState,
    app: ApplicationService,
    whitelist: list[str],
) -> None:
    network = prompt(
        "Введите IP или подсеть "
        "(например, 192.168.1.100 или 10.0.0.0/24)",
    ).strip()
    if not network:
        warn("Ввод пуст.")
        prompt("Нажмите Enter для продолжения")
        return
    try:
        if "/" in network:
            ipaddress.ip_network(network, strict=False)
        else:
            ipaddress.ip_address(network)
    except ValueError:
        error("Некорректный формат IP-адреса или подсети!")
        prompt("Нажмите Enter для продолжения")
        return
    if network in whitelist:
        warn("Этот IP/подсеть уже есть в списке.")
    else:
        info("Применяю конфигурацию whitelist...")
        if app.plugin_command(
            state,
            "fail2ban",
            "add_whitelist",
            network=network,
        ):
            success(f"Добавлен в whitelist и применен: {network}")
        else:
            warn(
                f"Добавлен в whitelist: {network}, "
                "но Fail2ban не смог применить конфигурацию автоматически",
            )
    prompt("Нажмите Enter для продолжения")


def _remove_whitelist(
    state: AppState,
    app: ApplicationService,
    whitelist: list[str],
) -> None:
    if not whitelist:
        error("Список пуст, нечего удалять.")
        prompt("Нажмите Enter...")
        return
    options = [
        (str(index), network, "")
        for index, network in enumerate(whitelist, 1)
    ]
    options.append(("0", "Отмена", ""))
    choice = menu(options, "УДАЛЕНИЕ ИЗ WHITELIST")
    if not choice.isdigit():
        return
    index = int(choice) - 1
    if not 0 <= index < len(whitelist):
        return
    network = whitelist[index]
    info("Применяю конфигурацию whitelist...")
    if app.plugin_command(
        state,
        "fail2ban",
        "remove_whitelist",
        network=network,
    ):
        success(f"Удален из whitelist и применен: {network}")
    else:
        warn(
            f"Удален из whitelist: {network}, "
            "но Fail2ban не смог применить конфигурацию автоматически",
        )
    prompt("Нажмите Enter для продолжения")


def _manage_whitelist(
    state: AppState,
    app: ApplicationService,
) -> None:
    while True:
        clear()
        whitelist = get_protocol(
            state,
            "fail2ban",
        ).config.setdefault("whitelist", [])
        effective_whitelist = _effective_whitelist(state)
        lines = [
            f"  {CYAN}{index:>2}.{NC} {network} {DIM}(ручной){NC}"
            for index, network in enumerate(whitelist, 1)
        ]
        lines.extend(
            f"      {network} {DIM}"
            f"(автоматический / из ignoreip){NC}"
            for network in effective_whitelist
            if network not in whitelist
        )
        panel(
            "Фактический Fail2ban ignoreip",
            lines if lines else ["  Список пуст"],
        )
        choice = menu([
            (
                "1",
                "➕ Добавить IP/подсеть",
                "Внести адрес в список исключений",
            ),
            (
                "2",
                "➖ Удалить IP/подсеть",
                "Исключить адрес из списка исключений",
            ),
            ("0", "↩ Назад", ""),
        ], "WHITELIST FAIL2BAN")
        if choice == "0":
            return
        if choice == "1":
            _add_whitelist(state, app, whitelist)
        elif choice == "2":
            _remove_whitelist(state, app, whitelist)


# ── Интерактивное TUI меню ───────────────────────────────────────────────────
def _runtime(
    app: ApplicationService,
) -> tuple[bool, bool, list[str], int]:
    status = app.protocols.status("fail2ban")
    live_jails = _f2b_list_jails(app) if status.running else []
    configured = _PROTOCOL_JAILS + _SYSTEM_JAILS
    jail_names = live_jails if live_jails else configured
    total_banned = sum(
        _f2b_jail_info(app, jail)["currently_banned"]
        for jail in live_jails
    )
    return status.installed, status.running, jail_names, total_banned


def _status_lines(
    installed: bool,
    active: bool,
    jail_names: list[str],
    total_banned: int,
) -> list[str]:
    if not installed:
        return [f"  Статус:      {RED}не установлен{NC}"]
    lines = [
        f"  Статус:      "
        f"{(GREEN + '● активен') if active else (DIM + '○ остановлен')}{NC}",
    ]
    protocols = [
        jail.replace("hydra-", "")
        for jail in jail_names
        if jail in _PROTOCOL_JAILS
    ]
    systems = [
        jail.replace("hydra-", "")
        for jail in jail_names
        if jail not in _PROTOCOL_JAILS
    ]
    if protocols:
        lines.append(
            f"  Протоколы:   {CYAN}{len(protocols)}{NC} "
            f"({', '.join(protocols)})",
        )
    if systems:
        lines.append(
            f"  Система:     {YELLOW}{len(systems)}{NC} "
            f"({', '.join(systems)})",
        )
    lines.append(
        f"  Забанено:    {(RED if total_banned else DIM)}"
        f"{total_banned}{NC} IP (сейчас)",
    )
    return lines


def _options(
    state: AppState,
    installed: bool,
    active: bool,
    total_banned: int,
) -> list[tuple[str, str, str]]:
    if not installed:
        options = [
            (
                "1",
                "📥 Установить и настроить Fail2ban",
                "Установить пакет и создать базовые джейлы",
            ),
        ]
    else:
        whitelist = _effective_whitelist(state)
        options = [
            (
                "1",
                f"{'⏸️  Остановить' if active else '▶️  Запустить'} Fail2ban",
                "Переключить статус службы",
            ),
            (
                "2",
                "🔁 Перезапустить / применить конфигурацию",
                "Выполнить reload / restart",
            ),
            (
                "3",
                f"🚫 Забаненные IP ({total_banned} шт.)",
                "Просмотр заблокированных IP по джейлам и разбан",
            ),
            (
                "4",
                "➕ Забанить вручную (IP/диапазон/ASN)",
                "Добавить адреса в черный список",
            ),
            (
                "5",
                "⚙️  Настройка джейла (bantime/findtime/maxretry)",
                "Изменить тайминги и попытки",
            ),
            (
                "6",
                "🔌 Включить/выключить джейл",
                "Активация отдельных джейлов",
            ),
            (
                "7",
                "📋 Лог Fail2ban (последние 30 строк)",
                "Просмотр лог-файла в реальном времени",
            ),
            (
                "8",
                "🛠️  Восстановить базовую конфигурацию",
                "Сбросить локальные изменения джейлов",
            ),
            (
                "9",
                "📊 История банов за сутки",
                "Просмотр накопленной статистики",
            ),
            (
                "W",
                f"⚪ Управление whitelist {DIM}({len(whitelist)} IP){NC}",
                "Фактический ignoreip: ручные и автоматические адреса",
            ),
            ("-", "", ""),
            ("X", "🧹 Очистить лог Fail2ban", ""),
        ]
    options.append(("0", "↩ Назад", ""))
    return options


def _install(state: AppState, app: ApplicationService) -> None:
    info("Устанавливаю и настраиваю Fail2ban...")
    if (
        app.protocols.install(state, "fail2ban")
        and app.protocols.enable(state, "fail2ban")
    ):
        success("Fail2ban успешно установлен и запущен!")
    else:
        error("Не удалось выполнить установку Fail2ban.")
    prompt("Нажмите Enter для продолжения")


def _toggle(
    state: AppState,
    app: ApplicationService,
    active: bool,
) -> None:
    info("Останавливаю Fail2ban..." if active else "Запускаю Fail2ban...")
    try:
        if active:
            app.protocols.disable(state, "fail2ban")
        else:
            app.protocols.enable(state, "fail2ban")
    except RuntimeError:
        pass
    app.monitoring.sleep(1 if active else 2)
    running = _f2b_active(app)
    if active and not running:
        success("Служба остановлена.")
    elif not active and running:
        success("Служба запущена.")
    else:
        error(
            "Не удалось остановить службу."
            if active
            else "Служба не запустилась.",
        )
    prompt("Нажмите Enter для продолжения")


def _apply(state: AppState, app: ApplicationService) -> None:
    info("Пересобираю и применяю конфигурацию...")
    if app.protocols.apply_runtime(state, "fail2ban"):
        success("Конфигурация успешно применена!")
    else:
        error(
            "Не удалось применить конфигурацию Fail2ban. "
            "Проверьте: journalctl -u fail2ban",
        )
    prompt("Нажмите Enter для продолжения")


def _show_log(app: ApplicationService) -> None:
    clear()
    lines = _f2b_log_lines(app)[-30:]
    print()
    print(f"  {BOLD}{CYAN}📋 ЛОГ FAIL2BAN (последние 30 строк){NC}")
    print(f"  {CYAN}" + "═" * 70 + f"{NC}")
    if not lines:
        print(f"  {DIM}Лог пуст{NC}")
    else:
        for line in lines:
            color = (
                RED
                if " Ban " in line
                else YELLOW if " Unban " in line else DIM
            )
            print(f"  {color}{line}{NC}")
    print(f"  {CYAN}" + "═" * 70 + f"{NC}")
    print()
    prompt("Нажмите Enter для продолжения")


def _clear_log(app: ApplicationService) -> None:
    warn("ОЧИСТКА ЛОГА FAIL2BAN")
    warn(f"Будут очищены файлы {_F2B_LOG} и .1.")
    warn("Текущие баны и работа Fail2ban не пострадают.")
    if confirm("Продолжить?", default=False):
        ok, message = _f2b_clear_log(app)
        if ok:
            success(message)
        else:
            error(f"Не удалось очистить: {message}")
    else:
        info("Отменено.")
    prompt("Нажмите Enter для продолжения")


def _dispatch(
    choice: str,
    state: AppState,
    app: ApplicationService,
    active: bool,
    jail_names: list[str],
) -> None:
    actions = {
        "1": lambda: _toggle(state, app, active),
        "2": lambda: _apply(state, app),
        "3": lambda: _manage_banned_ips(jail_names, app),
        "4": lambda: _manual_ban(jail_names, app),
        "5": lambda: _configure_jail(state, app),
        "6": lambda: _toggle_jail(state, app),
        "7": lambda: _show_log(app),
        "8": lambda: _reset_jails(state, app),
        "9": lambda: _show_history(app),
        "W": lambda: _manage_whitelist(state, app),
        "X": lambda: _clear_log(app),
    }
    action = actions.get(choice.upper())
    if action is not None:
        action()


def menu_fail2ban(
    state: AppState,
    app: ApplicationService,
) -> None:
    """Интерактивное меню управления Fail2ban."""
    while True:
        clear()
        installed, active, jail_names, total_banned = _runtime(app)
        panel(
            "🛡️ FAIL2BAN — ЗАЩИТА ОТ ПЕРЕБОРА",
            _status_lines(installed, active, jail_names, total_banned),
        )
        choice = menu(
            _options(state, installed, active, total_banned),
            "УПРАВЛЕНИЕ FAIL2BAN",
        )
        if choice == "0":
            return
        if not installed:
            if choice == "1":
                _install(state, app)
            continue
        _dispatch(choice, state, app, active, jail_names)
