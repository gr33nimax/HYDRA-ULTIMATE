"""Screen graph, breadcrumbs, and pagination for the Telegram admin adapter."""

from __future__ import annotations

import hashlib
import html
from dataclasses import dataclass, field

from hydra.contracts.coercion import as_int as _as_int
from hydra.services.telegram.sdk import InlineKeyboardButton

PAGE_SIZE = 5
MAX_PAGES = 99
VIEW_PREFIX = "view"
IP_PREFIX = "ip"
USER_PREFIX = "usr"
USER_ACTION_PREFIX = "uact"
USER_SET_PREFIX = "us"
GUARD_PREFIX = "g"


@dataclass(frozen=True)
class Screen:
    """One addressable screen of the admin bot."""

    name: str
    title: str
    parent: str = ""
    paged: bool = False
    icon: str = ""


@dataclass(frozen=True)
class PagedView:
    """One rendered page plus the addresses or extra rows its buttons open."""

    text: str
    addresses: tuple[str, ...] = ()
    page: int = 1
    pages: int = 1
    empty: bool = False
    extra: dict = field(default_factory=dict)


SCREENS: dict[str, Screen] = {
    screen.name: screen
    for screen in (
        Screen("home", "HYDRA", icon="🐉"),
        Screen("system", "Сервер", "home", icon="🖥️"),
        Screen("users", "Пользователи", "home", paged=True, icon="👥"),
        Screen("security", "Защита", "home", icon="🛡️"),
        Screen("security_bans", "Все баны", "security", paged=True, icon="📋"),
        Screen("antidpi", "AntiDPI", "security", icon="⚡"),
        Screen("antidpi_details", "Статистика", "antidpi", icon="⚡"),
        Screen("antidpi_bans", "Баны", "antidpi", paged=True, icon="⚡"),
        Screen("antidpi_wl", "Whitelist", "antidpi", paged=True, icon="⚡"),
        Screen("antidpi_logs", "Лог", "antidpi", icon="⚡"),
        Screen("fail2ban", "Fail2ban", "security", icon="🧱"),
        Screen("fail2ban_bans", "Баны", "fail2ban", paged=True, icon="🧱"),
        Screen("fail2ban_jails", "Джейлы", "fail2ban", icon="🧱"),
        Screen("fail2ban_wl", "Whitelist", "fail2ban", paged=True, icon="🧱"),
        Screen("fail2ban_logs", "Лог", "fail2ban", icon="🧱"),
        Screen("honeypot", "Honeypot", "security", icon="🍯"),
        Screen("honeypot_bans", "Баны", "honeypot", paged=True, icon="🍯"),
        Screen("honeypot_wl", "Whitelist", "honeypot", paged=True, icon="🍯"),
        Screen("honeypot_logs", "Лог", "honeypot", icon="🍯"),
        Screen("ipban", "IPBan", "security", icon="🚫"),
        Screen("ipban_bans", "Баны", "ipban", paged=True, icon="🚫"),
        Screen("notifications", "Уведомления", "home", icon="🔔"),
        Screen("quiet", "Тихие часы", "notifications", icon="🌙"),
    )
}

HOME = SCREENS["home"]


def screen(name: object) -> Screen:
    """Return one screen, falling back to the root for unknown names."""
    return SCREENS.get(str(name or "").strip(), HOME)


def parent_name(name: object) -> str:
    """Return the parent screen name, or an empty string at the root."""
    return screen(name).parent


def breadcrumb(name: object) -> str:
    """Render the path from the root to this screen."""
    trail = []
    current = screen(name)
    seen: set[str] = set()
    while current.name not in seen:
        seen.add(current.name)
        trail.append(current.title)
        if not current.parent:
            break
        current = screen(current.parent)
    return " › ".join(reversed(trail))


def heading(name: object) -> str:
    """Render a styled screen header with icon and compact parent › child title."""
    s = screen(name)
    prefix = f"{s.icon} " if s.icon else ""
    if s.parent in {"", HOME.name} or s.name in {"antidpi", "fail2ban", "honeypot", "ipban"}:
        return f"{prefix}<b>{html.escape(s.title)}</b>"
    parent_title = screen(s.parent).title
    return f"{prefix}<b>{html.escape(parent_title)} › {html.escape(s.title)}</b>"


def progress_bar(percent: float, width: int = 8) -> str:
    """Render a compact graphical bar using filled/empty blocks."""
    pct = max(0.0, min(100.0, float(percent)))
    filled = round(pct / 100.0 * width)
    return "▰" * filled + "▱" * (width - filled)


def card(lines: list[str] | tuple[str, ...]) -> str:
    """Wrap non-empty lines inside a Telegram HTML blockquote card."""
    body = [line for line in lines if line != ""]
    if not body:
        return ""
    return "<blockquote>" + "\n".join(body) + "</blockquote>"


def view_callback(name: object, page: int = 1) -> str:
    """Build the callback payload that addresses one screen page."""
    target = screen(name).name
    number = _as_int(page, 1)
    if number > 1:
        return f"{VIEW_PREFIX}:{target}:{number}"
    return f"{VIEW_PREFIX}:{target}"


def parse_view(data: object) -> tuple[str, int]:
    """Parse ``view:<screen>[:<page>]`` into a screen name and page number."""
    raw = str(data or "")
    if not raw.startswith(f"{VIEW_PREFIX}:"):
        return "", 1
    parts = raw.split(":")
    name = parts[1] if len(parts) > 1 else ""
    page = 1
    if len(parts) > 2:
        try:
            page = max(1, min(MAX_PAGES, int(parts[2])))
        except (TypeError, ValueError):
            page = 1
    return name, page


ORIGIN_CODES: dict[str, str] = {
    "a": "antidpi",
    "b": "antidpi_bans",
    "h": "honeypot_bans",
    "f": "fail2ban_bans",
    "s": "fail2ban",
    "g": "security_bans",
    "i": "ipban_bans",
    "q": "security",
}
_ORIGIN_BY_SCREEN = {scr: code for code, scr in ORIGIN_CODES.items()}


def address_callback(address: object, origin: str = "antidpi") -> str:
    """Build the payload that opens one address card from a given screen."""
    code = _ORIGIN_BY_SCREEN.get(str(origin), "a")
    return f"{IP_PREFIX}:{code}:{str(address).strip()}"


def parse_address(data: object) -> tuple[str, str]:
    """Parse ``ip:<origin>:<address>`` into ``(address, origin screen)``."""
    raw = str(data or "")
    if not raw.startswith(f"{IP_PREFIX}:"):
        return "", ""
    parts = raw.split(":", 2)
    if len(parts) == 3 and parts[1] in ORIGIN_CODES:
        return parts[2], ORIGIN_CODES[parts[1]]
    return raw[len(IP_PREFIX) + 1 :], "antidpi"


def user_callback(key: object, page: int = 1) -> str:
    """Build the payload that opens one user card from the users list."""
    number = max(1, min(MAX_PAGES, _as_int(page, 1)))
    safe_key = str(key or "").strip()[:20]
    return f"{USER_PREFIX}:{number}:{safe_key}"


def parse_user(data: object) -> tuple[str, int]:
    """Parse ``usr:<page>:<key>`` into ``(user key, page)``."""
    raw = str(data or "")
    if not raw.startswith(f"{USER_PREFIX}:"):
        return "", 1
    parts = raw.split(":", 2)
    if len(parts) != 3:
        return "", 1
    page = max(1, min(MAX_PAGES, _as_int(parts[1], 1)))
    return parts[2].strip(), page


def user_action_callback(action: str, key: object, page: int = 1) -> str:
    """Build a bounded callback payload for a single user-card action."""
    number = max(1, min(MAX_PAGES, _as_int(page, 1)))
    safe_key = str(key or "").strip()[:20]
    return f"{USER_ACTION_PREFIX}:{action}:{number}:{safe_key}"


def parse_user_action(data: object) -> tuple[str, str, int]:
    """Parse ``uact:<action>:<page>:<key>`` into ``(action, key, page)``."""
    raw = str(data or "")
    if not raw.startswith(f"{USER_ACTION_PREFIX}:"):
        return "", "", 1
    parts = raw.split(":", 3)
    if len(parts) != 4:
        return "", "", 1
    page = max(1, min(MAX_PAGES, _as_int(parts[2], 1)))
    return parts[1].strip(), parts[3].strip(), page


def user_set_callback(
    kind: str,
    value: object,
    key: object,
    page: int = 1,
) -> str:
    """Build ``us:<kind>:<val>:<page>:<key>`` within Telegram's 64-byte cap."""
    number = max(1, min(MAX_PAGES, _as_int(page, 1)))
    safe_val = str(value or "").strip()[:16]
    safe_key = str(key or "").strip()[:20]
    return f"{USER_SET_PREFIX}:{kind}:{safe_val}:{number}:{safe_key}"


def parse_user_set(data: object) -> tuple[str, str, str, int]:
    """Parse ``us:<kind>:<val>:<page>:<key>`` into ``(kind, value, key, page)``."""
    raw = str(data or "")
    if not raw.startswith(f"{USER_SET_PREFIX}:"):
        return "", "", "", 1
    parts = raw.split(":", 4)
    if len(parts) != 5:
        return "", "", "", 1
    page = max(1, min(MAX_PAGES, _as_int(parts[3], 1)))
    return parts[1].strip(), parts[2].strip(), parts[4].strip(), page


def item_token(value: object) -> str:
    """Return a deterministic 10-char token safe for callback_data."""
    return hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()[:10]


def guard_callback(mod: str, act: str, arg: object = "") -> str:
    """Build ``g:<mod>:<act>[:<arg>]`` for security module actions."""
    tail = str(arg or "").strip()
    if tail:
        return f"{GUARD_PREFIX}:{mod}:{act}:{tail}"[:64]
    return f"{GUARD_PREFIX}:{mod}:{act}"[:64]


def parse_guard(data: object) -> tuple[str, str, str]:
    """Parse ``g:<mod>:<act>[:<arg>]`` into ``(mod, act, arg)``."""
    raw = str(data or "")
    if not raw.startswith(f"{GUARD_PREFIX}:"):
        return "", "", ""
    parts = raw.split(":", 3)
    if len(parts) < 3:
        return "", "", ""
    arg = parts[3].strip() if len(parts) == 4 else ""
    return parts[1].strip(), parts[2].strip(), arg


def page_count(total: object, size: int = PAGE_SIZE) -> int:
    """Return how many pages a list of ``total`` items needs."""
    items = max(0, _as_int(total))
    span = max(1, size)
    return max(1, min(MAX_PAGES, -(-items // span)))


def page_slice(
    items: object,
    page: int = 1,
    size: int = PAGE_SIZE,
) -> tuple[list, int, int]:
    """Return ``(rows, page, pages)`` clamped to the available range."""
    values = list(items) if isinstance(items, (list, tuple)) else []
    span = max(1, size)
    pages = page_count(len(values), span)
    current = max(1, min(pages, _as_int(page, 1)))
    start = (current - 1) * span
    return values[start : start + span], current, pages


def page_label(page: int, pages: int) -> str:
    """Render the compact page indicator between the paging arrows."""
    return f"{page}/{pages}"


def paging_row(
    name: str,
    *,
    page: int,
    pages: int,
    callback_builder=None,
) -> list:
    builder = view_callback if callback_builder is None else callback_builder
    previous = page - 1 if page > 1 else pages
    following = page + 1 if page < pages else 1
    return [
        InlineKeyboardButton("◀️", callback_data=builder(name, previous)),
        InlineKeyboardButton(page_label(page, pages), callback_data=builder(name, page)),
        InlineKeyboardButton("▶️", callback_data=builder(name, following)),
    ]


def navigation_rows(
    name: str,
    *,
    page: int = 1,
    pages: int = 1,
) -> list[list]:
    """Build uniform paging and parent navigation for one screen."""
    rows: list[list] = []
    if pages > 1:
        rows.append(paging_row(name, page=page, pages=pages))
    parent = parent_name(name)
    controls = [
        InlineKeyboardButton("🔄 Обновить", callback_data=view_callback(name, page)),
    ]
    if parent == HOME.name:
        controls.append(
            InlineKeyboardButton("🏠 Меню", callback_data=view_callback(HOME.name)),
        )
    elif parent:
        controls.append(
            InlineKeyboardButton(
                f"⬅️ {screen(parent).title}",
                callback_data=view_callback(parent),
            ),
        )
        controls.append(
            InlineKeyboardButton("🏠 Меню", callback_data=view_callback(HOME.name)),
        )
    rows.append(controls)
    return rows


def two_column_buttons(buttons: list[InlineKeyboardButton]) -> list[list[InlineKeyboardButton]]:
    """Arrange buttons cleanly in 2-column rows."""
    return [buttons[idx : idx + 2] for idx in range(0, len(buttons), 2)]


__all__ = [
    "GUARD_PREFIX",
    "HOME",
    "IP_PREFIX",
    "ORIGIN_CODES",
    "PAGE_SIZE",
    "PagedView",
    "SCREENS",
    "USER_ACTION_PREFIX",
    "USER_PREFIX",
    "USER_SET_PREFIX",
    "VIEW_PREFIX",
    "Screen",
    "address_callback",
    "breadcrumb",
    "card",
    "guard_callback",
    "heading",
    "item_token",
    "navigation_rows",
    "page_count",
    "page_label",
    "page_slice",
    "paging_row",
    "parent_name",
    "parse_address",
    "parse_guard",
    "parse_user",
    "parse_user_action",
    "parse_user_set",
    "parse_view",
    "progress_bar",
    "screen",
    "two_column_buttons",
    "user_action_callback",
    "user_callback",
    "user_set_callback",
    "view_callback",
]
