"""WARP routing rules, external sources, local lists, and shared helpers."""

from __future__ import annotations

import copy
import ipaddress
import json
import re

from hydra.core.state_models import AppState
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


def _menu_number(value: str) -> int | None:
    """Parse a typed menu number, tolerating anything the operator types."""
    try:
        return int(value)
    except ValueError:
        return None


def _warp_catalog(
    app: ApplicationService,
    *,
    list_targets: dict,
    local_lists: dict,
) -> list[dict]:
    """Return the catalogue grouped into menu categories with their targets."""
    return app.plugin_query(
        "warp",
        "routing_catalog",
        list_targets=list_targets,
        local_lists=local_lists,
    )


def _warp_observation(app: ApplicationService) -> dict[str, object]:
    return app.plugin_query("warp", "manager_observation")


def _external_sources(app: ApplicationService) -> dict[str, dict[str, str]]:
    return app.plugin_query("warp", "external_sources")


def _get_last_install_error(app: ApplicationService) -> str:
    result = app.logs.read("file", "/var/log/hydra/install.log", 200)
    for line in reversed(result.lines):
        upper = line.upper()
        if "[ERROR]" in upper or "CONFIG INVALID" in upper or "FAILED" in upper:
            return line
    return ""


def _show_diagnostic_info(app: ApplicationService) -> None:
    print(f"\n  {YELLOW}═══════════════ ДИАГНОСТИКА ОШИБКИ ═══════════════{NC}")

    install_err = _get_last_install_error(app)
    if install_err:
        warn("Последняя ошибка из /var/log/hydra/install.log:")
        print(f"  {RED}{install_err}{NC}")

    debug_path = "/var/log/hydra/warp_debug_config.json"
    if app.diagnostics.path_exists(debug_path):
        warn("Секции outbounds и route из сгенерированного конфига:")
        try:
            cfg = app.diagnostics.read_json_file(debug_path)
            print(f"  {BOLD}outbounds:{NC}")
            print(f"  {DIM}{json.dumps(cfg.get('outbounds', []), indent=2)}{NC}")
            print(f"  {BOLD}route:{NC}")
            print(f"  {DIM}{json.dumps(cfg.get('route', {}), indent=2)}{NC}")
        except Exception as e:
            print(f"  Ошибка чтения конфига: {e}")

    r = app.admin.run_command(
        ["systemctl", "status", "sing-box"],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        warn("Служба sing-box неактивна или сообщает об ошибке.")

    journal = app.logs.read("journal", "sing-box", 10)
    if journal.lines:
        warn("Последние 10 строк логов sing-box из journalctl:")
        for line in journal.lines:
            print(f"  {DIM}{line}{NC}")

    print(f"  {YELLOW}══════════════════════════════════════════════════{NC}\n")


def _restore_route_targets(
    list_targets: dict,
    previous: dict[str, str | None],
) -> None:
    for key, value in previous.items():
        if value is None:
            list_targets.pop(key, None)
        else:
            list_targets[key] = value


def _commit_route_targets(
    state: AppState,
    ps,
    keys: list[str],
    target: str,
    app: ApplicationService,
) -> tuple[bool, str]:
    """Persist and apply one mapping per key, restoring all if it is rejected."""
    list_targets = ps.config.setdefault("list_targets", {})
    previous = {key: list_targets.get(key) for key in keys}
    for key in keys:
        list_targets[key] = target
    app.admin.save_state(state)

    if any(key.startswith("ext:") for key in keys) and target != "none":
        ok, message = app.plugin_action(
            "warp",
            "update_external_rules",
            state=state,
        )
        if not ok:
            _restore_route_targets(list_targets, previous)
            app.admin.save_state(state)
            return False, message

    if ps.enabled and not app.apply(state):
        apply_error = app.apply_error() or "неизвестная ошибка применения"
        _restore_route_targets(list_targets, previous)
        state.protocols["warp"] = ps
        app.admin.save_state(state)
        return False, f"Sing-Box отклонил маршрут; изменение отменено: {apply_error}"

    return True, ""


def _commit_route_target(
    state: AppState,
    ps,
    key: str,
    target: str,
    app: ApplicationService,
) -> tuple[bool, str]:
    """Persist and apply a single mapping, restoring it if it is rejected."""
    return _commit_route_targets(state, ps, [key], target, app)


def _valid_domain(value: str) -> bool:
    return bool(
        re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            value,
        ),
    )


def _valid_ip_or_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True


_SOURCE_PAGE_SIZE = 20


def _list_targets(ps) -> dict:
    targets = ps.config.get("list_targets")
    if not isinstance(targets, dict):
        targets = {}
        ps.config["list_targets"] = targets
    return targets


def _local_lists(ps) -> dict:
    lists = ps.config.get("local_lists")
    if not isinstance(lists, dict):
        lists = {}
        ps.config["local_lists"] = lists
    return lists


def _destinations(app: ApplicationService) -> list[str]:
    observation = _warp_observation(app)
    destinations = ["direct", "warp"]
    for name in sorted(
        str(row["name"]) for row in observation.get("profiles", []) if isinstance(row, dict) and row.get("name")
    ):
        destinations.append(f"warp_{name}")
    return destinations


def _choose_target(destinations: list[str], title: str) -> str | None:
    """Return the chosen destination, or None to cancel."""
    options = [
        (str(index), destination, f"Направить на {destination}")
        for index, destination in enumerate(destinations, start=1)
    ]
    options.append(("0", "Отмена", ""))
    index = _menu_number(menu(options, title))
    if index is None:
        return None
    if 1 <= index <= len(destinations):
        return destinations[index - 1]
    return None


def _apply_target(
    state: AppState,
    ps,
    app: ApplicationService,
    keys: list[str],
    target: str,
    label: str,
) -> None:
    """Commit one destination for every key and report what happened."""
    if target != "none" and any(key.startswith("ext:") for key in keys):
        info("Скачиваю списки правил...")
    if ps.enabled:
        info("Применяю конфигурацию в Sing-Box...")
    ok, message = _commit_route_targets(state, ps, keys, target, app)
    if ok:
        success(
            f"{label}: маршрут снят." if target == "none" else f"{label} направлен на {target}!",
        )
    else:
        error(message)
        if ps.enabled:
            _show_diagnostic_info(app)


def _counts(category: dict) -> tuple[int, int]:
    """Sources carrying a route in this category, and how many it has."""
    total = category.get("total")
    routed = category.get("routed")
    return (
        routed if isinstance(routed, int) else 0,
        total if isinstance(total, int) else len(category.get("source_keys") or ()),
    )


def _target_label(target: str, routed: int = 1, total: int = 1) -> str:
    """Render one destination, naming the sources it actually covers."""
    if routed == 0 or target == "none":
        return f"{RED}выключено{NC}"
    if target == "mixed":
        body = f"{YELLOW}разные направления{NC}"
    else:
        body = f"{GREEN if target != 'direct' else YELLOW}{target}{NC}"
    if routed < total:
        return f"{body} {DIM}({routed} из {total}){NC}"
    return body


def _category_lines(categories: list[dict]) -> list[str]:
    enabled = sum(1 for category in categories if category.get("routed"))
    return [
        f"  {BOLD}Каталог Geo-Aggregator:{NC} {len(categories)} категорий, включено {enabled}.",
        "  " + "─" * 60,
        "  Категория направляется целиком; внутри — конкретные сервисы",
        "  (youtube, google, telegram), и каждый можно направить отдельно.",
        f"  {DIM}DIRECT — выход с VPS; WARP — выход через Cloudflare.{NC}",
    ]


def _category_row(category: dict) -> str:
    """One menu row: what the category is, where it goes, where it usually goes."""
    target = _target_label(str(category["target"]), *_counts(category))
    direction = str(category.get("direction") or "")
    row = f"{category['label']} — {target}"
    return f"{row} {DIM}· {direction.upper()}{NC}" if direction else row


def _menu_category_sources(
    state: AppState,
    ps,
    app: ApplicationService,
    category: dict,
) -> None:
    keys = [str(key) for key in category["source_keys"]]
    while True:
        clear()
        _list_targets(ps)
        note = str(category.get("note") or "")
        panel(
            f"🔗 {str(category['label']).upper()}",
            [
                f"  {category['description']}",
                f"  Сервисов в категории: {len(keys)}",
                f"  Сейчас: {_target_label(str(category['target']), *_counts(category))}",
                "  " + "─" * 55,
                *([f"  {note}", "  " + "─" * 55] if note else []),
                "  Категория направляется целиком, но отдельный сервис",
                "  можно переопределить внутри неё.",
            ],
            wrap=True,
        )
        options = [
            (
                "1",
                "🎯 Направить всю категорию",
                "Один маршрут для всех списков категории",
            ),
            (
                "2",
                f"📋 Сервисы внутри ({len(keys)})",
                "Поиск по названию и отдельный маршрут каждому сервису",
            ),
            ("0", "↩ Назад", ""),
        ]
        choice = menu(options, str(category["label"]))
        if choice == "0":
            return
        if choice == "1":
            title = f"МАРШРУТ ДЛЯ {str(category['label']).upper()}"
            target = _choose_target(_destinations(app), title)
            if target is not None:
                _apply_target(
                    state,
                    ps,
                    app,
                    keys,
                    target,
                    str(category["label"]),
                )
                prompt("Нажмите Enter для продолжения")
        elif choice == "2":
            _menu_category_source_list(state, ps, app, category)


def _filter_sources(sources: list[tuple[str, str]], query: str) -> list[tuple[str, str]]:
    """Sources whose name or key contains the query, in catalogue order."""
    needle = query.strip().lower()
    if not needle:
        return sources
    return [item for item in sources if needle in str(item[1]).lower() or needle in str(item[0]).lower()]


def _menu_category_source_list(
    state: AppState,
    ps,
    app: ApplicationService,
    category: dict,
) -> None:
    all_sources = list(zip(category["source_keys"], category["sources"]))
    query = ""
    page = 0
    while True:
        clear()
        list_targets = _list_targets(ps)
        sources = _filter_sources(all_sources, query)
        total_pages = max(
            1,
            (len(sources) + _SOURCE_PAGE_SIZE - 1) // _SOURCE_PAGE_SIZE,
        )
        page = min(page, total_pages - 1)
        start = page * _SOURCE_PAGE_SIZE
        chunk = sources[start : start + _SOURCE_PAGE_SIZE]
        found = (
            f"Поиск «{query}»: найдено {len(sources)} из {len(all_sources)}"
            if query
            else f"Всего сервисов: {len(sources)}"
        )
        lines = [
            f"  {found}",
            f"  Страница {page + 1} из {total_pages} (показано {start + 1}-{start + len(chunk)})",
            "  " + "─" * 55,
        ]
        if not chunk:
            lines.append(f"  {DIM}Ничего не найдено.{NC}")
        for offset, (key, name) in enumerate(chunk, start=start + 1):
            target = str(list_targets.get(key) or "none")
            lines.append(
                f"  {offset:>3}. {CYAN}{str(name):<30}{NC} {_target_label(target)}",
            )
        lines.extend(
            [
                "  " + "─" * 55,
                "  Ввод: номер — задать маршрут, текст — поиск (например youtube),",
                "  [n]/[p] — страницы, [-] — сбросить поиск, [0] — назад",
            ]
        )
        panel(f"🔗 {str(category['label']).upper()} · СЕРВИСЫ", lines, wrap=True)

        raw = prompt("Выбор").strip()
        if raw == "0":
            return
        if raw.lower() == "n":
            page = min(page + 1, total_pages - 1)
            continue
        if raw.lower() == "p":
            page = max(page - 1, 0)
            continue
        if raw == "-":
            query = ""
            page = 0
            continue
        index = _menu_number(raw)
        if index is not None:
            if not start + 1 <= index <= start + len(chunk):
                continue
            key, name = sources[index - 1]
            target = _choose_target(
                _destinations(app),
                f"МАРШРУТ ДЛЯ {str(name).upper()}",
            )
            if target is None:
                continue
            _apply_target(state, ps, app, [key], target, str(name))
            prompt("Нажмите Enter для продолжения")
            continue
        query = raw
        page = 0


def _menu_external_sources_toggle(
    state: AppState,
    ps,
    app: ApplicationService,
) -> None:
    while True:
        clear()
        categories = _warp_catalog(
            app,
            list_targets=_list_targets(ps),
            local_lists=_local_lists(ps),
        )
        if not categories:
            warn("Каталог списков пуст — источник недоступен.")
            prompt("Нажмите Enter для продолжения")
            return
        panel("🔗 СПИСКИ ПРАВИЛ (Geo-Aggregator)", _category_lines(categories))
        options = [
            (
                str(index),
                _category_row(category),
                str(category["description"]),
            )
            for index, category in enumerate(categories, start=1)
        ]
        options.append(("0", "↩ Назад", ""))
        choice = menu(options, "КАТЕГОРИИ СПИСКОВ")
        if choice == "0":
            return
        index = _menu_number(choice)
        if index is None or not 1 <= index <= len(categories):
            continue
        _menu_category_sources(state, ps, app, categories[index - 1])


# ── Вспомогательное меню: Настройка маршрутизации списков ──
def _menu_routing_rules(
    state: AppState,
    ps,
    destinations: list[str],
    app: ApplicationService,
) -> None:
    while True:
        clear()
        list_targets = _list_targets(ps)
        local_lists = _local_lists(ps)
        external_sources = _external_sources(app)

        status_lines = [f"  {BOLD}Текущее сопоставление списков и точек выхода:{NC}", "  " + "─" * 60]

        active_rules = []

        # 1. Локальные списки
        for name in local_lists:
            key = f"local:{name}"
            target = str(list_targets.get(key) or "none")
            active_rules.append((key, name + " (локал.)", target))

        # 2. Внешние списки: только включённые, иначе каталог не помещается
        for name, item in external_sources.items():
            key = f"ext:{name}"
            target = str(list_targets.get(key) or "none")
            if target == "none":
                continue
            active_rules.append((key, item["name"] + " (внешн.)", target))

        for idx, (key, display_name, target) in enumerate(active_rules, 1):
            target_color = GREEN if target != "none" and target != "direct" else (YELLOW if target == "direct" else DIM)
            status_lines.append(f"  {idx:<3} {display_name:<25} → {target_color}{target}{NC}")

        panel("🔀 МАРШРУТИЗАЦИЯ СПИСКОВ ПРАВИЛ", status_lines)

        opts = []
        for idx, (key, display_name, target) in enumerate(active_rules, 1):
            opts.append((str(idx), display_name, f"Изменить направление (сейчас: {target})"))
        opts.append(("0", "↩ Назад", ""))

        choice = menu(opts, "ВЫБЕРИТЕ МАРШРУТ ДЛЯ ИЗМЕНЕНИЯ")
        if choice == "0":
            break

        index = _menu_number(choice)
        if index is None or not 1 <= index <= len(active_rules):
            continue
        key, display_name, _current = active_rules[index - 1]
        target = _choose_target(
            destinations,
            f"НАПРАВЛЕНИЕ ДЛЯ {display_name.upper()}",
        )
        if target is None:
            continue

        if key.startswith("ext:") and target != "none":
            info("Скачиваю список правил...")
        if ps.enabled:
            info("Применяю конфигурацию в Sing-Box...")
        ok, msg = _commit_route_target(
            state,
            ps,
            key,
            target,
            app,
        )
        if ok:
            success(
                f"Маршрут для {display_name} отключен."
                if target == "none"
                else f"Маршрут для {display_name} изменен на {target} и применён!",
            )
        else:
            error(msg)
            if ps.enabled:
                _show_diagnostic_info(app)
        prompt("Нажмите Enter для продолжения")


def _menu_rules_lists(
    state: AppState,
    ps,
    app: ApplicationService,
) -> None:
    while True:
        clear()
        local_lists = ps.config.setdefault("local_lists", {})
        list_targets = ps.config.setdefault("list_targets", {})
        external_sources = _external_sources(app)

        status_lines = [
            f"  {BOLD}Пользовательские локальные списки:{NC}",
        ]

        if not local_lists:
            status_lines.append(f"  {DIM}Нет созданных локальных списков.{NC}")
        else:
            for idx, (name, val) in enumerate(local_lists.items(), 1):
                domains_cnt = len(val.get("domains", []))
                ips_cnt = len(val.get("ips", []))
                target = list_targets.get(f"local:{name}", "none")
                status_lines.append(f"  {idx}. {BOLD}{name:<15}{NC} ({domains_cnt} доменов, {ips_cnt} IP) [→ {target}]")

        status_lines.append("")
        status_lines.append("  " + "─" * 50)
        status_lines.append(f"  {BOLD}Включённые источники правил (Geo-Aggregator):{NC}")

        active_sources = [
            (key, val)
            for key, val in external_sources.items()
            if str(list_targets.get(f"ext:{key}") or "none") != "none"
        ]
        if not active_sources:
            status_lines.append(f"  {DIM}Ни один источник не включён.{NC}")
        for key, val in active_sources:
            target = list_targets.get(f"ext:{key}", "none")
            status_lines.append(f"  • {BOLD}{val['name']:<14}{NC} — {GREEN}Активен [→ {target}]{NC}")

        panel("📋 УПРАВЛЕНИЕ СПИСКАМИ ПРАВИЛ", status_lines)

        options = [
            ("1", "➕ Создать локальный список", "Создать новую группу доменов/IP"),
            ("2", "📝 Редактировать локальный список", "Добавить/удалить домены и IP в локальном списке"),
            ("3", "🗑️  Удалить локальный список", "Удалить пользовательскую группу"),
            ("4", "🔗 Настройка внешних источников", "Категории списков: реестр РКН, AI, медиа, RU-сервисы"),
            ("0", "↩ Назад", ""),
        ]

        choice = menu(options, "СПИСКИ ПРАВИЛ")
        if choice == "0":
            break

        elif choice == "1":
            name = prompt("Введите имя нового списка (латиница, цифры, дефис)").strip().lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
                error("Некорректное имя списка. Разрешены латинские буквы, цифры и дефис.")
                prompt("Нажмите Enter")
                continue
            if name in local_lists:
                error("Список с таким именем уже существует.")
                prompt("Нажмите Enter")
                continue

            local_lists[name] = {"domains": [], "ips": []}
            list_targets[f"local:{name}"] = "none"
            app.admin.save_state(state)
            success(f"Локальный список '{name}' успешно создан!")
            prompt("Нажмите Enter")

        elif choice == "2":
            if not local_lists:
                error("Нет доступных списков.")
                prompt("Нажмите Enter")
                continue

            opts_l = []
            for i, name in enumerate(local_lists.keys(), 1):
                opts_l.append((str(i), name, f"Редактировать список {name}"))
            opts_l.append(("0", "Назад", ""))

            l_choice = menu(opts_l, "ВЫБЕРИТЕ СПИСОК")
            idx = _menu_number(l_choice)
            if idx is None:
                continue

            idx -= 1
            keys = list(local_lists.keys())
            if 0 <= idx < len(keys):
                _menu_manage_local_list_items(state, ps, keys[idx], app)

        elif choice == "3":
            if not local_lists:
                error("Нет доступных списков.")
                prompt("Нажмите Enter")
                continue

            opts_l = []
            for i, name in enumerate(local_lists.keys(), 1):
                opts_l.append((str(i), name, f"УДАЛИТЬ список {name}"))
            opts_l.append(("0", "Назад", ""))

            l_choice = menu(opts_l, "ВЫБЕРИТЕ СПИСОК ДЛЯ УДАЛЕНИЯ")
            idx = _menu_number(l_choice)
            if idx is None:
                continue

            idx -= 1
            keys = list(local_lists.keys())
            if 0 <= idx < len(keys):
                name = keys[idx]
                if name == "default":
                    error("Список 'default' является системным и его нельзя удалить.")
                    prompt("Нажмите Enter")
                    continue
                if confirm(f"Вы уверены, что хотите удалить список '{name}'?", default=False):
                    previous = copy.deepcopy(local_lists[name])
                    target = list_targets.pop(f"local:{name}", None)
                    del local_lists[name]
                    app.admin.save_state(state)
                    if ps.enabled and not app.apply(state):
                        local_lists[name] = previous
                        if target is not None:
                            list_targets[f"local:{name}"] = target
                        state.protocols["warp"] = ps
                        app.admin.save_state(state)
                        error("Не удалось применить конфигурацию; список восстановлен.")
                    else:
                        success(f"Список '{name}' успешно удален.")
                prompt("Нажмите Enter")

        elif choice == "4":
            _menu_external_sources_toggle(state, ps, app)


def _save_local_change(state: AppState, ps, app: ApplicationService, route: dict, before: dict) -> bool:
    app.admin.save_state(state)
    if not ps.enabled or app.apply(state):
        return True
    route.clear()
    route.update(before)
    state.protocols["warp"] = ps
    app.admin.save_state(state)
    error("Не удалось применить маршрут; изменение списка отменено.")
    return False


# ── Вспомогательное меню: Редактирование локального списка ──
def _menu_manage_local_list_items(
    state: AppState,
    ps,
    list_name: str,
    app: ApplicationService,
) -> None:
    local_lists = ps.config.setdefault("local_lists", {})
    route = local_lists.setdefault(list_name, {"domains": [], "ips": []})

    while True:
        clear()
        domains = route.setdefault("domains", [])
        ips = route.setdefault("ips", [])
        before = copy.deepcopy(route)

        status_lines = [
            f"  Локальный список: {GREEN}{list_name}{NC}",
            "  " + "─" * 50,
            f"  Доменов:     {CYAN}{len(domains)}{NC}",
            f"  IP/подсетей:  {CYAN}{len(ips)}{NC}",
        ]
        panel(f"📝 РЕДАКТИРОВАНИЕ СПИСКА: {list_name.upper()}", status_lines)

        options = [
            ("1", "➕ Добавить домен(ы)", "Добавить домены в эту группу"),
            ("2", "🗑️  Удалить домен(ы)", "Показать список и удалить домены"),
            ("3", "➕ Добавить IP/подсеть(и)", "Добавить IP или CIDR подсети"),
            ("4", "🗑️  Удалить IP/подсеть(и)", "Показать список и удалить IP/CIDR"),
            ("0", "↩ Назад", ""),
        ]

        choice = menu(options, f"СПИСОК {list_name.upper()}")
        if choice == "0":
            break

        elif choice == "1":
            raw = prompt("Введите домен(ы) (через пробел или запятую)").strip()
            if not raw:
                continue

            tokens = [t.strip().lower() for t in raw.replace(",", " ").split() if t.strip()]
            added = 0
            for t in tokens:
                if not _valid_domain(t):
                    warn(f"Некорректный формат домена: '{t}' (пропущено)")
                    continue
                if t not in domains:
                    domains.append(t)
                    added += 1

            if added:
                route["domains"] = domains
                if _save_local_change(state, ps, app, route, before):
                    success(f"Добавлено доменов: {added}")
            else:
                warn("Новых доменов не добавлено.")
            prompt("Нажмите Enter для продолжения")

        elif choice == "2":
            if not domains:
                error("Список доменов пуст.")
                prompt("Нажмите Enter")
                continue

            clear()
            lines = [f"  {idx}. {d}" for idx, d in enumerate(domains, 1)]
            panel(f"СПИСОК ДОМЕНОВ ({list_name})", lines)

            raw = prompt("Введите домен или его порядковый номер для удаления").strip()
            if not raw:
                continue

            tokens = [t.strip().lower() for t in raw.replace(",", " ").split() if t.strip()]
            removed = 0
            for t in tokens:
                index = _menu_number(t)
                if index is not None:
                    idx = index - 1
                    if 0 <= idx < len(domains):
                        domains.remove(domains[idx])
                        removed += 1
                elif t in domains:
                    domains.remove(t)
                    removed += 1

            if removed:
                route["domains"] = domains
                if _save_local_change(state, ps, app, route, before):
                    success(f"Удалено доменов: {removed}")
            else:
                error("Ничего не удалено.")
            prompt("Нажмите Enter для продолжения")

        elif choice == "3":
            raw = prompt("Введите IP/подсеть(и) (через пробел или запятую)").strip()
            if not raw:
                continue

            tokens = [t.strip().lower() for t in raw.replace(",", " ").split() if t.strip()]
            added = 0
            for t in tokens:
                if not _valid_ip_or_cidr(t):
                    warn(f"Некорректный IP или CIDR: '{t}' (пропущено)")
                    continue
                if t not in ips:
                    ips.append(t)
                    added += 1

            if added:
                route["ips"] = ips
                if _save_local_change(state, ps, app, route, before):
                    success(f"Добавлено IP/подсетей: {added}")
            else:
                warn("Новых записей не добавлено.")
            prompt("Нажмите Enter для продолжения")

        elif choice == "4":
            if not ips:
                error("Список IP пуст.")
                prompt("Нажмите Enter")
                continue

            clear()
            lines = [f"  {idx}. {ip}" for idx, ip in enumerate(ips, 1)]
            panel(f"СПИСОК IP/ПОДСЕТЕЙ ({list_name})", lines)

            raw = prompt("Введите IP/CIDR или порядковый номер для удаления").strip()
            if not raw:
                continue

            tokens = [t.strip().lower() for t in raw.replace(",", " ").split() if t.strip()]
            removed = 0
            for t in tokens:
                index = _menu_number(t)
                if index is not None:
                    idx = index - 1
                    if 0 <= idx < len(ips):
                        ips.remove(ips[idx])
                        removed += 1
                elif t in ips:
                    ips.remove(t)
                    removed += 1

            if removed:
                route["ips"] = ips
                if _save_local_change(state, ps, app, route, before):
                    success(f"Удалено записей: {removed}")
            else:
                error("Ничего не удалено.")
            prompt("Нажмите Enter для продолжения")
