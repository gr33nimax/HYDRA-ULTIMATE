"""Telegram admin user views, keyboards, and ApplicationService mutations."""

from __future__ import annotations

import html
import math
import re
import uuid as _uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from hydra.core.state_models import (
    AppState,
    User,
    supports_personal_protocol_access,
)
from hydra.services.application import ApplicationService
from hydra.services.subscriptions.devices import device_title, user_hwid_devices
from hydra.services.subscriptions.metadata import (
    get_subscription_url,
    get_subscription_urls,
)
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
from hydra.utils.format_ru import format_bytes


def user_key(user: object) -> str:
    """Return a compact identifier that fits Telegram's 64-byte callback limit."""
    raw = str(getattr(user, "uuid", "") or "").strip()
    if raw:
        return raw[:16]
    return str(getattr(user, "email", "") or "").strip()[:20]


def _resolve_users(app: ApplicationService) -> list[Any]:
    state = app.admin.load_state()
    users_svc = getattr(app, "users", None)
    if users_svc is not None and hasattr(users_svc, "list"):
        items = list(users_svc.list(state))
    else:
        items = list(getattr(state, "users", []) or [])
    return sorted(items, key=lambda item: str(getattr(item, "email", "")).lower())


def find_user_by_key(app: ApplicationService, key: str) -> tuple[Any, Any]:
    """Load state and look up a user by exact/prefix UUID or email."""
    state = app.admin.load_state()
    target = str(key or "").strip()
    target_lower = target.casefold()
    for user in getattr(state, "users", []) or []:
        uid = str(getattr(user, "uuid", "") or "").strip()
        email = str(getattr(user, "email", "") or "").strip()
        if not target:
            continue
        if uid == target or (uid and len(target) >= 6 and uid.startswith(target)):
            return state, user
        if email.casefold() == target_lower or email[:20].casefold() == target_lower:
            return state, user
    return state, None


def find_users_by_query(app: ApplicationService, query: str) -> list[Any]:
    """Return sorted users matching an email or UUID substring."""
    needle = str(query or "").strip().casefold()
    users = _resolve_users(app)
    if not needle:
        return users
    return [
        user
        for user in users
        if needle in str(getattr(user, "email", "")).casefold()
        or needle in str(getattr(user, "uuid", "")).casefold()
    ]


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


def _personal_transports(app: ApplicationService, state: AppState) -> list[tuple[str, str]]:
    """Return [(name, display_name)] for enabled personal transports."""
    result: list[tuple[str, str]] = []
    inventory_fn = getattr(getattr(app, "protocols", None), "inventory", None)
    if callable(inventory_fn):
        try:
            rows = inventory_fn(state, category="transport")
            if isinstance(rows, list):
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    name = str(row.get("name", "") or "")
                    status = row.get("status", {})
                    enabled = bool(
                        isinstance(status, dict) and status.get("enabled"),
                    )
                    if not enabled:
                        proto = (getattr(state, "protocols", {}) or {}).get(name)
                        enabled = bool(getattr(proto, "enabled", False))
                    if name and enabled and supports_personal_protocol_access(name):
                        label = str(row.get("display_name") or name)
                        result.append((name, label))
                if result:
                    return sorted(result, key=lambda item: item[0])
        except Exception:
            pass
    for name, proto in sorted((getattr(state, "protocols", {}) or {}).items()):
        if getattr(proto, "enabled", False) and supports_personal_protocol_access(name):
            result.append((name, name))
    return result


# --- views -----------------------------------------------------------------


def users_view(app: ApplicationService, page: int = 1, *, query: str = "") -> PagedView:
    """Render one page of users."""
    try:
        all_users = _resolve_users(app)
        users = find_users_by_query(app, query) if query else all_users
    except Exception:
        return PagedView(
            text=f"{navigation.heading('users')}\n\n<i>Нет данных</i>",
            empty=True,
            extra={"users": [], "query": query},
        )
    active_count = sum(1 for item in all_users if _user_access(app, item)[0])
    rows, current, pages = navigation.page_slice(users, page)
    suffix = f" · 🔍 <code>{html.escape(query)}</code>" if query else ""
    header = (
        f"{navigation.heading('users')} · "
        f"{len(users)} (активны {active_count}){suffix}"
    )
    if not users:
        return PagedView(
            text=f"{header}\n\n<i>Пусто</i>",
            empty=True,
            extra={"users": [], "query": query},
        )
    lines = []
    meta = []
    for user in rows:
        ok, reason = _user_access(app, user)
        used = format_bytes(max(0, int(getattr(user, "traffic_used_bytes", 0) or 0)))
        limit_gb = float(getattr(user, "traffic_limit_gb", 0) or 0)
        traffic = f"{used} / {limit_gb:g} ГБ" if limit_gb > 0 else used
        expiry = _format_expiry(getattr(user, "expiry_date", ""))
        email = str(getattr(user, "email", "—"))
        tail = f" · {html.escape(reason)}" if not ok else ""
        lines.append(
            f"• <code>{html.escape(email)}</code> — "
            f"{traffic} · {html.escape(expiry)}{tail}",
        )
        meta.append((user_key(user), email, ok))
    return PagedView(
        text=f"{header}\n\n{navigation.card(lines)}",
        page=current,
        pages=pages,
        extra={"users": meta, "query": query},
    )


def users_list_keyboard(
    users: list[tuple[str, str, bool]],
    *,
    page: int,
    pages: int,
    query: str = "",
) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton("➕ Добавить", callback_data="uact:add:1:_"),
            InlineKeyboardButton(
                "✖️ Сбросить поиск" if query else "🔍 Найти",
                callback_data="view:users" if query else "uact:find:1:_",
            ),
        ],
    ]
    user_buttons = [
        InlineKeyboardButton(
            f"{'🟢' if active else '🔴'} {email}"[:32],
            callback_data=navigation.user_callback(key, page),
        )
        for key, email, active in users
    ]
    rows.extend(two_column_buttons(user_buttons))
    rows.extend(navigation_rows("users", page=page, pages=pages))
    return InlineKeyboardMarkup(rows)


def user_card_text(app: ApplicationService, key: str) -> str:
    """Render one user card in unified graphical layout."""
    state, user = find_user_by_key(app, key)
    if user is None:
        return "👤 <b>Пользователь</b>\n\n<i>Не найден</i>"
    ok, reason = _user_access(app, user)
    icon = "🟢" if ok else "🔴"
    used_bytes = max(0, int(getattr(user, "traffic_used_bytes", 0) or 0))
    limit_gb = float(getattr(user, "traffic_limit_gb", 0) or 0)
    if limit_gb > 0:
        limit_bytes = int(limit_gb * 1024**3)
        pct = min(100, int(round(used_bytes / limit_bytes * 100))) if limit_bytes > 0 else 0
        traffic_line = (
            f"<code>{navigation.progress_bar(pct)}</code> "
            f"{format_bytes(used_bytes)} / {limit_gb:g} ГБ ({pct}%)"
        )
    else:
        traffic_line = f"{format_bytes(used_bytes)} / безлимит"

    devices = user_hwid_devices(user)
    dev_limit = int(getattr(user, "device_limit", 0) or 0)
    dev_str = f"{len(devices)} / {dev_limit}" if dev_limit > 0 else f"{len(devices)} / безлимит"
    card_lines = [
        f"📊 <b>Трафик:</b> {traffic_line}",
        f"📅 <b>Срок:</b> {_format_expiry(getattr(user, 'expiry_date', ''))}",
        f"📱 <b>HWID-устройства:</b> {dev_str}",
    ]
    disabled = list(getattr(user, "disabled_protocols", []) or [])
    if disabled:
        card_lines.append(f"🔌 <b>Отключены:</b> <code>{html.escape(', '.join(disabled))}</code>")
    lines = [
        f"👤 <b>{html.escape(str(user.email))}</b> · {icon} {html.escape(reason)}",
        "",
        navigation.card(card_lines),
    ]
    sub_url = _safe_subscription_url(user, state)
    if sub_url:
        lines.extend(["", f"🔗 <code>{html.escape(sub_url)}</code>"])
    return "\n".join(lines)


def user_card_keyboard(
    key: str,
    *,
    page: int = 1,
    blocked: bool = False,
) -> InlineKeyboardMarkup:
    toggle_label = "🔓 Разблокировать" if blocked else "🔒 Заблокировать"
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    "🔗 Ссылки",
                    callback_data=navigation.user_action_callback("links", key, page),
                ),
                InlineKeyboardButton(
                    toggle_label,
                    callback_data=navigation.user_action_callback("toggle", key, page),
                ),
            ],
            [
                InlineKeyboardButton(
                    "📊 Лимит",
                    callback_data=navigation.user_action_callback("limit", key, page),
                ),
                InlineKeyboardButton(
                    "📅 Срок",
                    callback_data=navigation.user_action_callback("expiry", key, page),
                ),
                InlineKeyboardButton(
                    "📱 Устройства",
                    callback_data=navigation.user_action_callback("devs", key, page),
                ),
            ],
            [
                InlineKeyboardButton(
                    "🔌 Протоколы",
                    callback_data=navigation.user_action_callback("protos", key, page),
                ),
                InlineKeyboardButton(
                    "✏️ Имя",
                    callback_data=navigation.user_action_callback("rename", key, page),
                ),
                InlineKeyboardButton(
                    "🧹 Сброс трафика",
                    callback_data=navigation.user_action_callback("ask_reset", key, page),
                ),
            ],
            [
                InlineKeyboardButton(
                    "🗑️ Удалить",
                    callback_data=navigation.user_action_callback("ask_del", key, page),
                ),
                InlineKeyboardButton(
                    "🔄 Обновить",
                    callback_data=navigation.user_callback(key, page),
                ),
            ],
            [
                InlineKeyboardButton(
                    "⬅️ Пользователи",
                    callback_data=navigation.view_callback("users", page),
                ),
                InlineKeyboardButton(
                    "🏠 Меню",
                    callback_data=navigation.view_callback(navigation.HOME.name),
                ),
            ],
        ],
    )


def user_links_text(app: ApplicationService, key: str) -> str:
    """Render client subscription URLs for one user."""
    state, user = find_user_by_key(app, key)
    if user is None:
        return "🔗 <b>Ссылки</b>\n\n<i>Не найден</i>"
    network = getattr(state, "network", None)
    has_host = bool(
        getattr(network, "sub_domain", "")
        or getattr(network, "domain", "")
        or getattr(network, "server_ip", ""),
    )
    if not has_host:
        return (
            f"🔗 <b>{html.escape(str(user.email))} › Ссылки</b>\n\n"
            "<i>Домен или IP сервера не настроены</i>"
        )
    urls = get_subscription_urls(user, state)
    labels = [
        ("Auto", "auto"),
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
    body = "<blockquote>" + "\n\n".join(rows) + "</blockquote>" if rows else "<i>Пусто</i>"
    return f"🔗 <b>{html.escape(str(user.email))} › Ссылки</b>\n\n{body}"


def user_links_keyboard(key: str, *, page: int = 1) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    "🔑 Сменить JWE-ключ",
                    callback_data=navigation.user_action_callback("rotkey", key, page),
                ),
            ],
            [
                InlineKeyboardButton(
                    "⬅️ Пользователь",
                    callback_data=navigation.user_callback(key, page),
                ),
                InlineKeyboardButton(
                    "🏠 Меню",
                    callback_data=navigation.view_callback(navigation.HOME.name),
                ),
            ],
        ],
    )


def render_user_limit(app: ApplicationService, key: str, page: int = 1) -> tuple[str, InlineKeyboardMarkup]:
    _, user = find_user_by_key(app, key)
    if user is None:
        return "📊 <b>Лимит</b>\n\n<i>Не найден</i>", InlineKeyboardMarkup(navigation_rows("users"))
    limit_gb = float(getattr(user, "traffic_limit_gb", 0) or 0)
    current = f"{limit_gb:g} ГБ" if limit_gb > 0 else "безлимит"
    text = (
        f"📊 <b>{html.escape(str(user.email))} › Лимит</b>\n\n"
        + navigation.card(
            [
                f"Текущий: <b>{current}</b>",
                "Отправьте число в ГБ или выберите вариант.",
            ],
        )
    )
    presets = [
        InlineKeyboardButton("♾️ Безлимит", callback_data=navigation.user_set_callback("l", "0", key, page)),
        InlineKeyboardButton("📦 50 ГБ", callback_data=navigation.user_set_callback("l", "50", key, page)),
        InlineKeyboardButton("📦 100 ГБ", callback_data=navigation.user_set_callback("l", "100", key, page)),
        InlineKeyboardButton("📦 250 ГБ", callback_data=navigation.user_set_callback("l", "250", key, page)),
    ]
    markup = InlineKeyboardMarkup(
        [
            *two_column_buttons(presets),
            [InlineKeyboardButton("✖️ Отмена", callback_data=navigation.user_callback(key, page))],
        ],
    )
    return text, markup


def render_user_expiry(app: ApplicationService, key: str, page: int = 1) -> tuple[str, InlineKeyboardMarkup]:
    _, user = find_user_by_key(app, key)
    if user is None:
        return "📅 <b>Срок</b>\n\n<i>Не найден</i>", InlineKeyboardMarkup(navigation_rows("users"))
    current = _format_expiry(getattr(user, "expiry_date", ""))
    text = (
        f"📅 <b>{html.escape(str(user.email))} › Срок</b>\n\n"
        + navigation.card(
            [
                f"Текущий: <b>{current}</b>",
                "Отправьте дату YYYY-MM-DD или +Nд.",
            ],
        )
    )
    presets = [
        InlineKeyboardButton("♾️ Бессрочно", callback_data=navigation.user_set_callback("e", "0", key, page)),
        InlineKeyboardButton("📅 +30 дн.", callback_data=navigation.user_set_callback("e", "30", key, page)),
        InlineKeyboardButton("📅 +90 дн.", callback_data=navigation.user_set_callback("e", "90", key, page)),
        InlineKeyboardButton("📅 +365 дн.", callback_data=navigation.user_set_callback("e", "365", key, page)),
    ]
    markup = InlineKeyboardMarkup(
        [
            *two_column_buttons(presets),
            [InlineKeyboardButton("✖️ Отмена", callback_data=navigation.user_callback(key, page))],
        ],
    )
    return text, markup


def render_user_devices(app: ApplicationService, key: str, page: int = 1) -> tuple[str, InlineKeyboardMarkup]:
    _, user = find_user_by_key(app, key)
    if user is None:
        return "📱 <b>HWID-устройства</b>\n\n<i>Не найден</i>", InlineKeyboardMarkup(navigation_rows("users"))
    devices = user_hwid_devices(user)
    ordered = sorted(
        devices.items(),
        key=lambda item: str(item[1].get("last_seen", "")),
        reverse=True,
    )
    limit = int(getattr(user, "device_limit", 0) or 0)
    limit_str = str(limit) if limit > 0 else "безлимит"
    card_lines = [f"Лимит HWID: <b>{limit_str}</b> · привязано: <b>{len(ordered)}</b>"]
    remove_buttons: list[InlineKeyboardButton] = []
    for idx, (dev_id, meta) in enumerate(ordered[:8], 1):
        name = device_title(meta)[:28]
        seen = str(meta.get("last_seen", ""))[:10] or "—"
        card_lines.append(f"{idx}. <code>{html.escape(dev_id[:8])}</code> · {html.escape(name)} ({html.escape(seen)})")
        if idx <= 6:
            remove_buttons.append(
                InlineKeyboardButton(
                    f"🗑 {idx}. {name[:14]}",
                    callback_data=navigation.user_set_callback("dr", dev_id[:12], key, page),
                ),
            )
    card_lines.append("Отправьте лимит числом (0 — безлимит) или выберите вариант.")
    text = f"📱 <b>{html.escape(str(user.email))} › HWID-устройства</b>\n\n{navigation.card(card_lines)}"
    presets = [
        InlineKeyboardButton("♾️ Безлимит", callback_data=navigation.user_set_callback("d", "0", key, page)),
        InlineKeyboardButton("📱 1", callback_data=navigation.user_set_callback("d", "1", key, page)),
        InlineKeyboardButton("📱 3", callback_data=navigation.user_set_callback("d", "3", key, page)),
        InlineKeyboardButton("📱 5", callback_data=navigation.user_set_callback("d", "5", key, page)),
    ]
    rows = [*two_column_buttons(presets)]
    if remove_buttons:
        rows.extend(two_column_buttons(remove_buttons))
    if ordered:
        rows.append([
            InlineKeyboardButton("♻️ Сбросить все", callback_data=navigation.user_set_callback("dx", "all", key, page)),
        ])
    rows.append([InlineKeyboardButton("✖️ Отмена", callback_data=navigation.user_callback(key, page))])
    return text, InlineKeyboardMarkup(rows)


def render_user_protocols(app: ApplicationService, key: str, page: int = 1) -> tuple[str, InlineKeyboardMarkup]:
    """Text carries header only; buttons carry the ✅/❌ toggle states."""
    state, user = find_user_by_key(app, key)
    if user is None:
        return "🔌 <b>Протоколы</b>\n\n<i>Не найден</i>", InlineKeyboardMarkup(navigation_rows("users"))
    transports = _personal_transports(app, state)
    disabled = set(getattr(user, "disabled_protocols", []) or [])
    buttons = [
        InlineKeyboardButton(
            f"{'❌' if name in disabled else '✅'} {label}"[:28],
            callback_data=navigation.user_set_callback("p", name, key, page),
        )
        for name, label in transports
    ]
    rows = two_column_buttons(buttons)
    if not rows:
        text = f"🔌 <b>{html.escape(str(user.email))} › Протоколы</b>\n\n<i>Нет доступных протоколов</i>"
    else:
        text = f"🔌 <b>{html.escape(str(user.email))} › Протоколы</b>"
    rows.append(
        [
            InlineKeyboardButton("⬅️ Пользователь", callback_data=navigation.user_callback(key, page)),
            InlineKeyboardButton("🏠 Меню", callback_data=navigation.view_callback(navigation.HOME.name)),
        ],
    )
    return text, InlineKeyboardMarkup(rows)


# --- mutations -------------------------------------------------------------


def _reconcile_safely(app: ApplicationService, state: AppState) -> None:
    apply_fn = getattr(app, "apply", None)
    if callable(apply_fn):
        try:
            apply_fn(state)
        except Exception:
            pass


def _parse_limit_value(raw: object) -> float:
    cleaned = str(raw or "").strip().replace(",", ".")
    if not cleaned:
        return 0.0
    value = float(cleaned)
    if not math.isfinite(value) or value < 0:
        raise ValueError("Лимит должен быть неотрицательным числом")
    return value


def _parse_expiry_value(raw: object) -> str:
    cleaned = str(raw or "").strip()
    if cleaned in {"", "-", "0", "none", "inf"}:
        return ""
    if re.fullmatch(r"\+?\d+[дd]?", cleaned, flags=re.IGNORECASE):
        days = int(re.sub(r"[^0-9]", "", cleaned))
        if days <= 0:
            return ""
        target = datetime.now(timezone.utc) + timedelta(days=days)
        return target.strftime("%Y-%m-%dT23:59:59Z")
    datetime.strptime(cleaned, "%Y-%m-%d")
    return f"{cleaned}T23:59:59Z"


def create_user(app: ApplicationService, raw_input: str) -> tuple[bool, str, str]:
    """Create a user from ``name [limit_gb] [+Nd|YYYY-MM-DD]``."""
    tokens = str(raw_input or "").strip().split()
    if not tokens:
        return False, "Имя пустое", ""
    if len(tokens) > 3:
        return False, "Формат: имя [лимит_ГБ] [+Nd|YYYY-MM-DD]", ""
    email = tokens[0].lower()
    if not re.fullmatch(r"\S+", email):
        return False, "Имя не должно содержать пробелов", ""

    limit_gb = 0.0
    expiry_date = ""
    for token in tokens[1:]:
        if token.startswith("+") or "-" in token:
            try:
                expiry_date = _parse_expiry_value(token)
                continue
            except ValueError:
                return False, f"Некорректный срок: {token}", ""
        try:
            limit_gb = _parse_limit_value(token)
        except ValueError:
            return False, f"Некорректный лимит: {token}", ""

    state = app.admin.load_state()
    if any(str(getattr(u, "email", "")).casefold() == email.casefold() for u in state.users):
        return False, f"Пользователь {email} уже существует", ""
    user = User(
        email=email,
        uuid=str(_uuid.uuid4()),
        traffic_limit_gb=limit_gb,
        expiry_date=expiry_date,
        created_at=datetime.now().isoformat(),
    )
    result = app.user_result("add", state, email, user=user)
    if not getattr(result, "ok", False):
        err = getattr(result, "error", None)
        return False, str(getattr(err, "message", "") or "Не удалось создать пользователя"), ""
    return True, f"Создан: {email}", user_key(user)


def toggle_user_blocked(app: ApplicationService, key: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    operation = "unblock" if getattr(user, "blocked", False) else "block"
    result = app.user_result(operation, state, user.email)
    if not getattr(result, "ok", False):
        return False, "Не удалось изменить статус"
    return True, "Разблокирован" if operation == "unblock" else "Заблокирован"


def reset_user_traffic(app: ApplicationService, key: str) -> tuple[bool, str]:
    _, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    app.traffic.reset_user_traffic_state(user.email)
    return True, "Трафик сброшен"


def delete_user(app: ApplicationService, key: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    email = user.email
    result = app.user_result("remove", state, email)
    if not getattr(result, "ok", False):
        return False, "Не удалось удалить пользователя"
    return True, f"Удалён: {email}"


def rename_user(app: ApplicationService, key: str, new_email_raw: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    new_email = str(new_email_raw or "").strip().lower()
    if not new_email or not re.fullmatch(r"\S+", new_email):
        return False, "Имя должно быть без пробелов"
    result = app.user_result("rename", state, user.email, new_email=new_email)
    if not getattr(result, "ok", False):
        err = getattr(result, "error", None)
        return False, str(getattr(err, "message", "") or "Не удалось переименовать")
    return True, f"Переименован: {new_email}"


def set_user_limit(app: ApplicationService, key: str, raw_value: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    try:
        value = _parse_limit_value(raw_value)
    except ValueError as exc:
        return False, str(exc)
    previous = user.traffic_limit_gb
    user.traffic_limit_gb = value
    try:
        app.admin.save_state(state)
    except Exception as exc:
        user.traffic_limit_gb = previous
        return False, f"Ошибка сохранения: {exc}"
    _reconcile_safely(app, state)
    label = f"{value:g} ГБ" if value > 0 else "безлимит"
    return True, f"Лимит: {label}"


def set_user_expiry(app: ApplicationService, key: str, raw_value: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    try:
        expiry = _parse_expiry_value(raw_value)
    except ValueError:
        return False, "Формат срока: YYYY-MM-DD или +Nд"
    previous = user.expiry_date
    user.expiry_date = expiry
    try:
        app.admin.save_state(state)
    except Exception as exc:
        user.expiry_date = previous
        return False, f"Ошибка сохранения: {exc}"
    _reconcile_safely(app, state)
    return True, f"Срок: {_format_expiry(expiry)}"


def set_user_device_limit(app: ApplicationService, key: str, raw_value: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    cleaned = str(raw_value or "").strip()
    if not cleaned.isdigit():
        return False, "Лимит устройств должен быть целым числом >= 0"
    limit = int(cleaned)
    result = app.user_result("set_device_limit", state, user.email, limit=limit)
    if not getattr(result, "ok", False):
        return False, "Не удалось обновить лимит устройств"
    label = str(limit) if limit > 0 else "безлимит"
    return True, f"HWID-лимит: {label}"


def remove_user_device(app: ApplicationService, key: str, device_id: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    result = app.user_result("remove_device", state, user.email, device_id=device_id)
    if not getattr(result, "ok", False):
        return False, "Не удалось удалить устройство"
    return True, f"Устройство {str(device_id)[:8]} отвязано"


def reset_user_devices(app: ApplicationService, key: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    limit = int(getattr(user, "device_limit", 0) or 0)
    result = app.user_result("set_device_limit", state, user.email, limit=limit, reset=True)
    if not getattr(result, "ok", False):
        return False, "Не удалось сбросить устройства"
    return True, "Все HWID-привязки сброшены"


def toggle_user_protocol(
    app: ApplicationService,
    key: str,
    protocol_name: str,
) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    disabled = list(getattr(user, "disabled_protocols", []) or [])
    enable_proto = protocol_name in disabled
    result = app.user_result(
        "set_protocol_enabled",
        state,
        user.email,
        protocol=protocol_name,
        enabled=enable_proto,
    )
    if not getattr(result, "ok", False):
        return False, f"Не удалось обновить {protocol_name}"
    return True, f"{protocol_name}: {'включён' if enable_proto else 'отключён'}"


def rotate_user_jwe(app: ApplicationService, key: str) -> tuple[bool, str]:
    state, user = find_user_by_key(app, key)
    if user is None:
        return False, "Не найден"
    result = app.user_result("rotate_hydrabox_key", state, user.email)
    if not getattr(result, "ok", False):
        return False, "Не удалось обновить JWE-ключ"
    return True, "JWE-ключ обновлён"


__all__ = [
    "create_user",
    "delete_user",
    "find_user_by_key",
    "find_users_by_query",
    "remove_user_device",
    "rename_user",
    "render_user_devices",
    "render_user_expiry",
    "render_user_limit",
    "render_user_protocols",
    "reset_user_devices",
    "reset_user_traffic",
    "rotate_user_jwe",
    "set_user_device_limit",
    "set_user_expiry",
    "set_user_limit",
    "toggle_user_blocked",
    "toggle_user_protocol",
    "user_card_keyboard",
    "user_card_text",
    "user_key",
    "user_links_keyboard",
    "user_links_text",
    "users_list_keyboard",
    "users_view",
]
