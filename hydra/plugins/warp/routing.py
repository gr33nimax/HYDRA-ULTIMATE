"""WARP rule catalogue, external list syncing, route validation, and menu categories."""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from hydra.plugins.context import PluginStateAccess


CATALOG_URL = "https://raw.githubusercontent.com/Ground-Zerro/Geo-Aggregator/main/db/catalog.json"
CATALOG_BASE = "https://raw.githubusercontent.com/Ground-Zerro/Geo-Aggregator/main/"

EXTRA_SOURCES: dict[str, dict[str, str]] = {}
EXTERNAL_LISTS = {
    "category-ru": {
        "name": "Все российские сервисы",
        "url": CATALOG_BASE + "source1/category-ru.txt",
        "desc": "Российские сервисы",
        "group": "ru",
    },
}
RU_TLD_SOURCE = "category-ru"

CATALOG_TTL = timedelta(hours=24)
_REQUEST_TIMEOUT = 30
_HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}

DEFAULT_LOCAL_LIST = "default"
AI_GROUP = "ai"
LOCAL_GROUP = "local"
OTHER_GROUP = "other"
AVAILABILITY_GROUP = "availability"

SOURCE_GROUP_OVERRIDES: dict[str, str] = {}

GROUP_DIRECTIONS = {
    "ru": "",
    "blocked": "warp",
    AVAILABILITY_GROUP: "",
    LOCAL_GROUP: "",
}
DEFAULT_DIRECTION = "warp"

GROUP_LABELS = {
    "blocked": "Заблокированное в РФ",
    LOCAL_GROUP: "Мои списки",
    OTHER_GROUP: "Прочее",
}

GROUP_NOTES = {
    LOCAL_GROUP: "Списки, которые оператор завёл сам.",
}

GROUP_ORDER = (
    "blocked",
    "ru",
    "ai",
    "media",
    "social",
    "messengers",
    "gaming",
    "forums",
    "developer",
    "cloud",
    "cdn",
    "storage",
    "shopping",
    "finance",
    "education",
    "security",
    "platforms",
    "work",
    "tools",
    "adult",
    LOCAL_GROUP,
    OTHER_GROUP,
)


def is_granular_source(key: str) -> bool:
    name = key.lower()
    return name == RU_TLD_SOURCE or (
        name not in {"refilter", "antifilter"} and not name.startswith(("category-", "itdog-"))
    )


def validate_route_targets(
    list_targets: Mapping[object, object],
    destinations: set[str],
) -> None:
    """Reject unavailable egresses instead of silently leaking them to direct."""
    missing = [
        (str(list_key), str(target))
        for list_key, target in list_targets.items()
        if target and target != "none" and (not isinstance(target, str) or target not in destinations)
    ]
    if not missing:
        return
    assignments = ", ".join(
        f"{list_key} -> {target} (not configured)"
        for list_key, target in missing
    )
    raise ValueError(f"Invalid WARP route targets: {assignments}")


def _copy(sources: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
    return {key: dict(value) for key, value in sources.items() if is_granular_source(key)}


def fetch_sources(*, timeout: int = _REQUEST_TIMEOUT) -> dict[str, dict[str, str]]:
    """Download the upstream catalogue and normalise it into source records."""
    request = urllib.request.Request(CATALOG_URL, headers=_HEADERS)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read().decode("utf-8", errors="replace")
    try:
        document = json.loads(payload)
    except ValueError as exc:
        raise ValueError(f"catalogue is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("catalogue is not a JSON object")
    base = str(document.get("base") or "").strip()
    if not base:
        raise ValueError("catalogue has no base url")
    labels = {
        str(category.get("id")): str(category.get("name") or category.get("id"))
        for category in document.get("categories") or []
        if isinstance(category, dict)
    }
    sources = _copy(EXTRA_SOURCES)
    russian_urls: list[str] = []
    for service in document.get("services") or []:
        if not isinstance(service, dict):
            continue
        key = str(service.get("id") or "").strip()
        path = str(service.get("src") or "").strip()
        group = str(service.get("cat") or "other")
        if key and path and group == "ru" and key.lower().startswith("category-"):
            russian_urls.append(base + path)
        if not key or not path or not is_granular_source(key):
            continue
        sources[key] = {
            "name": str(service.get("name") or key),
            "url": base + path,
            "desc": labels.get(group, group),
            "group": group,
        }
    if not sources:
        raise ValueError("catalogue carries no services")
    if RU_TLD_SOURCE in sources and russian_urls:
        own = sources[RU_TLD_SOURCE]["url"]
        sources[RU_TLD_SOURCE]["urls"] = "\n".join(dict.fromkeys([own, *russian_urls]))
    return sources


def load_sources(
    cache: Path,
    fallback: dict[str, dict[str, str]] | None = None,
) -> dict[str, dict[str, str]]:
    """Return the cached catalogue, or the builtin fallback when unusable."""
    builtin = EXTERNAL_LISTS if fallback is None else fallback
    try:
        document = json.loads(cache.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _copy(builtin)
    stored = document.get("sources") if isinstance(document, dict) else None
    if not isinstance(stored, dict) or not stored:
        return _copy(builtin)
    return {
        **_copy(builtin),
        **{
            str(key): dict(value)
            for key, value in stored.items()
            if isinstance(value, dict) and is_granular_source(str(key))
        },
    }


def refresh_due(cache: Path, *, max_age: timedelta = CATALOG_TTL) -> bool:
    """Treat a missing, stale, or malformed catalogue cache as due for refresh."""
    try:
        document = json.loads(cache.read_text(encoding="utf-8"))
        updated_at = datetime.fromisoformat(str(document["updated_at"]))
        if not isinstance(document["sources"], dict) or not any(
            is_granular_source(str(key)) for key in document["sources"]
        ):
            return True
    except (OSError, ValueError, KeyError, TypeError):
        return True
    return datetime.now() - updated_at >= max_age


def refresh_sources(
    cache: Path,
    *,
    host: Any,
    timeout: int = _REQUEST_TIMEOUT,
) -> tuple[bool, str]:
    """Fetch and persist the catalogue; report why it could not be refreshed."""
    try:
        sources = fetch_sources(timeout=timeout)
    except Exception as exc:
        return False, f"Не удалось обновить каталог списков: {exc}"
    try:
        host.atomic_write(
            cache,
            json.dumps(
                {
                    "updated_at": datetime.now().isoformat(),
                    "sources": sources,
                },
                indent=2,
                ensure_ascii=False,
            ),
            mode=0o600,
        )
    except Exception as exc:
        return False, f"Не удалось сохранить каталог списков: {exc}"
    return True, f"Каталог списков обновлён: {len(sources)} источников."


def enabled_external_keys(state: PluginStateAccess) -> list[str]:
    plugin_state = state.protocols.get("warp")
    if not plugin_state:
        return []
    result = []
    for list_key, target in plugin_state.config.get("list_targets", {}).items():
        if list_key.startswith("ext:") and target and target != "none":
            key = list_key.split(":", 1)[1]
            if key not in result:
                result.append(key)
    return result


def parse_rule_list(
    content: str,
    *,
    validate_ip: Callable[[str], bool],
    validate_domain: Callable[[str], bool],
) -> dict[str, list[str]]:
    domains, ips = [], []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        line = re.split(r"\s+(?:#|//|;)", line, maxsplit=1)[0].strip()
        if not line:
            continue
        for token in line.split():
            token = token.strip()
            if validate_ip(token):
                ips.append(token)
            elif validate_domain(token):
                domains.append(token)
    return {"domains": sorted(set(domains)), "ips": sorted(set(ips))}


def download_rule_lists(
    enabled_keys: list[str],
    catalog: dict[str, dict[str, str]],
    *,
    validate_ip: Callable[[str], bool],
    validate_domain: Callable[[str], bool],
) -> tuple[dict, list[str]]:
    downloaded = {}
    errors = []
    for key in enabled_keys:
        if key not in catalog:
            errors.append(f"Неизвестный источник: {key}")
            continue
        item = catalog[key]
        try:
            raw_urls = item.get("urls")
            url_list = [u.strip() for u in raw_urls.splitlines() if u.strip()] if raw_urls else [item.get("url", "")]
            url_list = [u for u in url_list if u]
            if not url_list:
                raise ValueError("пустой URL источника")
            chunks = []
            for source_url in url_list:
                scheme = urllib.parse.urlsplit(source_url).scheme.lower()
                if scheme not in {"https", "http"}:
                    raise ValueError(f"недопустимая схема URL: {scheme or 'empty'}")
                request = urllib.request.Request(
                    source_url,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
                )
                with urllib.request.urlopen(request, timeout=30) as response:
                    chunks.append(response.read().decode("utf-8", errors="replace"))
            downloaded[key] = parse_rule_list(
                "\n".join(chunks),
                validate_ip=validate_ip,
                validate_domain=validate_domain,
            )
        except Exception as exc:
            errors.append(f"{item.get('name', key)}: {exc}")
    return downloaded, errors


def _load_existing_cache(cache: Path) -> dict:
    if not cache.exists():
        return {}
    try:
        existing = json.loads(cache.read_text(encoding="utf-8"))
        if not isinstance(existing, dict):
            return {}
        if "domains" in existing and not isinstance(existing["domains"], dict):
            return {}
        return existing
    except Exception:
        return {}


def persist_rule_cache(
    downloaded: dict,
    enabled_keys: list[str],
    errors: list[str],
    *,
    cache: Path,
    host: Any,
) -> None:
    existing = _load_existing_cache(cache)
    existing.update(downloaded)
    metadata = {"updated_at", "last_attempt_at"}
    for key in list(existing):
        if key not in metadata and key not in enabled_keys:
            existing.pop(key, None)
    attempted_at = datetime.now().isoformat()
    existing["last_attempt_at"] = attempted_at
    if errors:
        existing.pop("updated_at", None)
    else:
        existing["updated_at"] = attempted_at
    host.atomic_write(
        cache,
        json.dumps(existing, indent=2, ensure_ascii=False),
        mode=0o600,
    )


def update_external_rules(
    state: PluginStateAccess,
    *,
    catalog: dict[str, dict[str, str]],
    cache: Path,
    host: Any,
    validate_ip: Callable[[str], bool],
    validate_domain: Callable[[str], bool],
) -> tuple[bool, str]:
    if "warp" not in state.protocols:
        return False, "Плагин не настроен в state.json"
    keys = enabled_external_keys(state)
    if not keys:
        if cache.exists():
            try:
                cache.unlink()
            except Exception:
                pass
        return True, "Нет активных внешних списков"

    downloaded, errors = download_rule_lists(
        keys,
        catalog,
        validate_ip=validate_ip,
        validate_domain=validate_domain,
    )
    if not downloaded:
        message = "Ошибка обновления списков."
        if errors:
            message += f" Ошибки: {'; '.join(errors)}"
        return False, message
    try:
        persist_rule_cache(downloaded, keys, errors, cache=cache, host=host)
    except Exception as exc:
        return False, f"Ошибка сохранения кэша: {exc}"

    message = f"Обновлено списков: {len(downloaded)}/{len(keys)}."
    if errors:
        message += f" Ошибки: {'; '.join(errors)}"
    return not errors, message


@dataclass(frozen=True)
class RoutingCategory:
    """One menu entry: a group of sources routed to a single destination."""

    key: str
    label: str
    description: str
    direction: str
    source_keys: tuple[str, ...]
    sources: tuple[str, ...]
    order: int

    def as_dict(self) -> dict:
        return asdict(self)


def _order(key: str) -> int:
    try:
        return GROUP_ORDER.index(key)
    except ValueError:
        return len(GROUP_ORDER)


def _group_label(group: str, entries: list[tuple[str, str, str]]) -> str:
    label = GROUP_LABELS.get(group)
    if label:
        return label
    for _, _, description in entries:
        if description:
            return description
    return group


def build_routing_catalog(
    external_lists: dict[str, dict[str, str]],
    local_lists: dict,
) -> list[RoutingCategory]:
    """Group every routable source into semantic categories."""
    grouped: dict[str, list[tuple[str, str, str]]] = {}
    for key in sorted(external_lists):
        if not is_granular_source(key):
            continue
        item = external_lists[key]
        if not isinstance(item, dict):
            continue
        group = SOURCE_GROUP_OVERRIDES.get(
            key,
            str(item.get("group") or OTHER_GROUP),
        )
        grouped.setdefault(group, []).append(
            (
                f"ext:{key}",
                str(item.get("name") or key),
                str(item.get("desc") or ""),
            ),
        )
    if isinstance(local_lists, dict):
        for name in sorted(local_lists):
            if not isinstance(local_lists[name], dict):
                continue
            group = AI_GROUP if name == DEFAULT_LOCAL_LIST else LOCAL_GROUP
            label = f"HYDRA: {name}" if name == DEFAULT_LOCAL_LIST else f"Свой список: {name}"
            grouped.setdefault(group, []).append((f"local:{name}", label, ""))

    categories = []
    for group, entries in grouped.items():
        ordered = sorted(entries)
        direction = GROUP_DIRECTIONS.get(group, DEFAULT_DIRECTION)
        categories.append(
            RoutingCategory(
                key=group,
                label=_group_label(group, ordered),
                description=(f"{len(ordered)} источников" + (f" · обычно → {direction.upper()}" if direction else "")),
                direction=direction,
                source_keys=tuple(key for key, _, _ in ordered),
                sources=tuple(label for _, label, _ in ordered),
                order=_order(group),
            ),
        )
    return sorted(categories, key=lambda item: (item.order, item.label.lower()))


def category_target(category: RoutingCategory, list_targets: dict) -> str:
    """Report one category's destination, or ``mixed`` when its sources differ."""
    targets = {str(list_targets.get(key) or "none") for key in category.source_keys}
    targets.discard("none")
    if not targets:
        return "none"
    if len(targets) == 1:
        return next(iter(targets))
    return "mixed"


def category_menu(
    external_lists: dict[str, dict[str, str]],
    list_targets: dict | None = None,
    local_lists: dict | None = None,
) -> list[dict]:
    """Build the menu payload: every category with its current destination."""
    targets = list_targets if isinstance(list_targets, dict) else {}
    categories = build_routing_catalog(
        external_lists,
        local_lists if isinstance(local_lists, dict) else {},
    )
    return [
        {
            **item.as_dict(),
            "note": GROUP_NOTES.get(item.key, ""),
            "target": category_target(item, targets),
            "routed": sum(1 for key in item.source_keys if str(targets.get(key) or "none") != "none"),
            "total": len(item.source_keys),
        }
        for item in categories
    ]


__all__ = [
    "AI_GROUP",
    "AVAILABILITY_GROUP",
    "CATALOG_BASE",
    "CATALOG_TTL",
    "CATALOG_URL",
    "DEFAULT_DIRECTION",
    "DEFAULT_LOCAL_LIST",
    "EXTERNAL_LISTS",
    "EXTRA_SOURCES",
    "GROUP_DIRECTIONS",
    "GROUP_LABELS",
    "GROUP_NOTES",
    "GROUP_ORDER",
    "LOCAL_GROUP",
    "OTHER_GROUP",
    "RU_TLD_SOURCE",
    "RoutingCategory",
    "SOURCE_GROUP_OVERRIDES",
    "build_routing_catalog",
    "category_menu",
    "category_target",
    "download_rule_lists",
    "enabled_external_keys",
    "fetch_sources",
    "is_granular_source",
    "load_sources",
    "parse_rule_list",
    "persist_rule_cache",
    "refresh_due",
    "refresh_sources",
    "update_external_rules",
    "validate_route_targets",
]
