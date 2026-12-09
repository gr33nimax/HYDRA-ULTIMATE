"""Subscription links, client artifacts, and user device management views."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime

from hydra.core.state_models import AppState, User, find_user
from hydra.plugins.base import PluginCategory
from hydra.services.application import ApplicationService
from hydra.services.subscriptions.devices import user_hwid_devices
from hydra.services.subscriptions.links import tag_client_link
from hydra.services.subscriptions.metadata import get_subscription_urls
from hydra.services.subscriptions.node_exports import node_profiles_for_user
from hydra.services.user_access import access_status as get_user_access_status
from hydra.ui._menus.device_formatting import address_label, device_title, source_label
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
    clear,
    confirm,
    error,
    kv,
    menu,
    panel,
    prompt,
    success,
    title,
    warn,
)


def _application(app: ApplicationService | None = None) -> ApplicationService:
    if app is None:
        raise ValueError("ApplicationService must be injected by the UI facade")
    return app


@dataclass(frozen=True)
class _ClientArtifact:
    plugin_name: str
    display_name: str
    profile_name: str
    profile_label: str
    config: str
    links: tuple[str, ...]
    name_key: str = ""


def _profile_specs(
    state: AppState,
    plugin_name: str,
    app: ApplicationService,
) -> list[tuple[str, str]]:
    try:
        profiles = app.protocols.client_profiles(state, plugin_name)
    except Exception:
        profiles = []
    result = [
        (
            str(profile.get("name", "")).strip(),
            str(
                profile.get("label") or profile.get("name") or "",
            ).strip(),
        )
        for profile in profiles
        if isinstance(profile, dict) and profile.get("name")
    ]
    return result or [("", "")]


def _client_artifacts(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> list[_ClientArtifact]:
    artifacts: list[_ClientArtifact] = []
    plugin_names = app.protocols.enabled_subscription_names(
        state,
        PluginCategory.TRANSPORT,
    )
    for plugin_name in sorted(plugin_names):
        for profile_name, profile_label in _profile_specs(
            state,
            plugin_name,
            app,
        ):
            parameters = {"profile": profile_name} if profile_name else {}
            try:
                config = (
                    app.protocols.client_config(
                        state,
                        plugin_name,
                        user,
                        **parameters,
                    )
                    or ""
                )
            except Exception:
                config = ""
            try:
                links = tuple(
                    dict.fromkeys(
                        link
                        for link in app.protocols.client_links(
                            state,
                            plugin_name,
                            user,
                            **parameters,
                        )
                        if link
                    ),
                )
            except Exception:
                links = ()
            if config or links:
                artifacts.append(
                    _ClientArtifact(
                        plugin_name,
                        app.protocols.display_name(plugin_name),
                        profile_name,
                        profile_label,
                        config,
                        links,
                    ),
                )
    try:
        manual_artifacts = app.protocols.manual_client_artifacts(
            state,
            PluginCategory.TRANSPORT,
        )
    except Exception:
        manual_artifacts = []
    artifacts.extend(
        _ClientArtifact(
            artifact.plugin_name,
            artifact.display_name,
            artifact.profile_name,
            artifact.profile_label,
            artifact.config,
            artifact.links,
        )
        for artifact in manual_artifacts
    )
    nodes = getattr(app, "nodes", None)
    if nodes is not None:
        for profile in node_profiles_for_user(user, state, node_exports=nodes):
            artifacts.append(
                _ClientArtifact(
                    profile.protocol,
                    profile.name,
                    profile.profile,
                    "",
                    json.dumps(profile.singbox[0], ensure_ascii=False, indent=2) if profile.singbox else "",
                    profile.links,
                    profile.name_key,
                )
            )
    return artifacts


def _artifact_name_key(artifact: _ClientArtifact) -> str:
    return artifact.name_key or (
        f"{artifact.plugin_name}:{artifact.profile_name}" if artifact.profile_name else artifact.plugin_name
    )


def _artifact_title(
    artifact: _ClientArtifact,
    state: AppState | None = None,
    user: User | None = None,
    app: ApplicationService | None = None,
) -> str:
    label = protocol_label(
        artifact.plugin_name,
        artifact.display_name,
    )
    if artifact.profile_label:
        label = f"{label} ({artifact.profile_label})"
    if state is not None and user is not None and app is not None:
        return app.configuration_names.resolve(
            state,
            user,
            _artifact_name_key(artifact),
            label,
        )
    return label


def _link_caption(link: str) -> str:
    if link.startswith("qwdtt://"):
        return "qWDTT master URL"
    if link.startswith("vpn://"):
        return "Импорт в AmneziaVPN"
    if link.startswith("wg://"):
        return "WireGuard URL"
    return "Ссылка"


def _manual_config(artifact: _ClientArtifact) -> str:
    """Hide a JSON envelope that only repeats an already displayed link."""
    try:
        payload = json.loads(artifact.config)
    except (json.JSONDecodeError, TypeError):
        return artifact.config
    if (
        isinstance(payload, dict)
        and set(payload) == {"link", "protocol"}
        and payload.get("protocol") == artifact.plugin_name
        and payload.get("link") in artifact.links
    ):
        return ""
    return artifact.config


def _render_inline_artifact(
    artifact: _ClientArtifact,
    state: AppState | None = None,
    user: User | None = None,
    app: ApplicationService | None = None,
) -> None:
    heading = _artifact_title(artifact, state, user, app)
    fill = max(0, PANEL_W - 10 - len(heading))
    print(
        f"  {CYAN}── {BOLD}{heading}{NC}{CYAN}{'─' * fill}{NC}",
    )
    for link in artifact.links:
        print(f"  {GREEN}{_link_caption(link)}:{NC}")
        print(tag_client_link(link, user, state) if user and state and not artifact.name_key else link)
    config = _manual_config(artifact)
    if config:
        print(f"  {DIM}{'─' * PANEL_W}{NC}")
        for line in config.splitlines():
            print(line)
        print(f"  {DIM}{'─' * PANEL_W}{NC}")
    print()


def _clear_artifact_history() -> None:
    # ESC[3J removes scrollback in terminals that support it; clear() resets the viewport.
    print("\033[3J", end="", flush=True)
    clear()


def _show_subscription_links(
    state: AppState,
    user: User,
    app: ApplicationService | None = None,
) -> None:
    """Show canonical subscription endpoints separately from raw artifacts."""
    app = _application(app)
    while True:
        clear()
        title(f"Подписка: {user.email}")
        unit_active = app.admin.unit_active("hydra-sub")
        cert_file, key_file = app.admin.subscription_certificate(state)
        if not unit_active or not cert_file or not key_file:
            if not unit_active:
                warn(
                    "Сервер подписок не запущен. Включите его в меню «Сервер подписок», затем повторите попытку.",
                )
            else:
                warn(
                    "Сервер подписок не готов: HTTPS-сертификат отсутствует.",
                )
            if confirm("Открыть настройки сервера подписок сейчас?", default=True):
                from hydra.ui._menus.users_subscription import menu_subscription_server

                menu_subscription_server(state, app)
                continue
            prompt("Нажмите Enter")
            return
        break
    urls = get_subscription_urls(user, state)
    available, reason = get_user_access_status(user)
    panel(
        "ДОСТУП",
        [
            kv("Статус:", f"{GREEN if available else RED}{reason}{NC}"),
            kv("Обновление:", "каждые 6 часов"),
        ],
    )
    print()
    print(f"  {BOLD}Основная ссылка (рекомендуется){NC}")
    print(
        f"  {DIM}NekoBox, Shadowrocket, Throne, FlClash и Happ определяются автоматически по приложению.{NC}",
    )
    print(urls["auto"])
    print()
    print(f"  {BOLD}Ручной выбор формата{NC}")
    for label, key in (
        ("NekoBox", "nekobox"),
        ("Shadowrocket", "shadowrocket"),
        ("Throne", "throne"),
        ("FlClash / Mihomo", "flclash"),
        ("Happ", "happ"),
        ("Sing-Box JSON", "singbox"),
        ("HydraBox JWE", "hydrabox"),
    ):
        if key not in urls:
            continue
        print(f"  {label}:")
        print(urls[key])
    print(
        f"\n  {DIM}Ссылка содержит секретный токен — передавайте её только владельцу.{NC}",
    )
    prompt("Нажмите Enter (экран и история терминала будут очищены)")
    _clear_artifact_history()


def _user_configs(
    state: AppState,
    user: User,
    app: ApplicationService | None = None,
) -> None:
    """Render profiles and formats without protocol-name branches."""
    app = _application(app)
    clear()
    title(f"Конфигурации для пользователя: {user.email}")
    artifacts = _client_artifacts(state, user, app)
    if not artifacts:
        warn("Нет включённых протоколов с клиентскими конфигурациями.")
        prompt("Нажмите Enter")
        return
    for artifact in artifacts:
        _render_inline_artifact(artifact, state, user, app)
    print()
    prompt("Нажмите Enter (экран и история терминала будут очищены)")
    _clear_artifact_history()


def _timestamp(value: str) -> str:
    """Render a stored ISO timestamp compactly, leaving junk untouched."""
    try:
        return datetime.fromisoformat(value).strftime("%d.%m %H:%M")
    except (TypeError, ValueError):
        return value[:16] if value else "—"


def _sorted_hwid_devices(user: User) -> list[tuple[str, dict]]:
    return sorted(
        user_hwid_devices(user).items(),
        key=lambda item: str(item[1].get("last_seen", "")),
        reverse=True,
    )


def device_lines(state: AppState, user: User) -> list[str]:
    """Build the HWID device report shown in the user's device screen."""
    del state
    limit = int(getattr(user, "device_limit", 0) or 0)
    entries = _sorted_hwid_devices(user)
    lines = [
        f"  {DIM}Лимит HWID:{NC} "
        + (
            f"{BOLD}{len(entries)} / {limit}{NC} устр. (по подписке)"
            if limit
            else f"{BOLD}выключен{NC} (привязано: {len(entries)})"
        ),
    ]
    if limit:
        lines.append(
            f"  {DIM}Клиенты без заголовка X-HWID при обновлении подписки отклоняются.{NC}",
        )
    lines.extend(["", f"{BOLD}{WHITE}Привязанные устройства:{NC}"])
    if not entries:
        lines.append(f"  {DIM}HWID-устройств пока нет{NC}")
    name_width = min(34, max(16, PANEL_W - 36))
    meta_budget = max(24, PANEL_W - 26)
    for index, (device_id, record) in enumerate(entries, 1):
        name = device_title(record)
        if len(name) > name_width:
            name = name[: name_width - 1] + "…"
        lines.append(
            f"  {DIM}{index:>2}.{NC} {BOLD}{name:<{name_width}}{NC}  "
            f"{CYAN}{device_id[:12]}{NC}  {_timestamp(str(record.get('last_seen', '')))}",
        )
        client = str(record.get("user_agent", "")).strip()
        src = source_label(str(record.get("source", "")), client)
        addr = address_label(str(record.get("address", "")))
        first = _timestamp(str(record.get("first_seen", "")))
        parts = [src]
        if client and client != name:
            parts.append(client[:14])
        parts.append(addr)
        meta_line = " · ".join(parts)
        if len(meta_line) > meta_budget and len(parts) == 3:
            meta_line = f"{src} · {addr}"
        if len(meta_line) > meta_budget:
            meta_line = meta_line[: meta_budget - 1] + "…"
        lines.append(f"      {DIM}{meta_line} · с {first}{NC}")
    return lines


def _reload_user_state(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> tuple[AppState, User]:
    try:
        loaded = app.admin.load_state()
    except Exception:
        loaded = None
    if isinstance(loaded, AppState):
        refreshed = find_user(loaded, user.email)
        return loaded, refreshed if refreshed is not None else user
    return state, user


def _change_limit(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    raw_limit = prompt(
        "Лимит HWID-устройств по подписке (0 = выключить)",
        default=str(user.device_limit),
    )
    try:
        limit = int(raw_limit)
        if limit < 0:
            raise ValueError
    except ValueError:
        error("Лимит должен быть целым неотрицательным числом.")
        prompt("Нажмите Enter")
        return
    try:
        state, user = _reload_user_state(state, user, app)
        app.set_user_device_limit(state, user.email, limit, reset=False)
        user.device_limit = limit
        success(
            "Лимит HWID-устройств: "
            + (str(limit) if limit else "выключен (без лимита)"),
        )
    except Exception as exc:
        error(f"Не удалось обновить лимит устройств: {exc}")
    prompt("Нажмите Enter")


def _remove_one_device(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    entries = _sorted_hwid_devices(user)
    if not entries:
        warn("У пользователя нет привязанных HWID-устройств.")
        prompt("Нажмите Enter")
        return
    raw_index = prompt(
        f"Номер устройства для удаления (1-{len(entries)})",
    ).strip()
    if not raw_index:
        return
    try:
        index = int(raw_index)
        if not 1 <= index <= len(entries):
            raise ValueError
    except ValueError:
        error("Введите корректный номер устройства из списка.")
        prompt("Нажмите Enter")
        return
    device_id, record = entries[index - 1]
    label = f"{device_title(record)} [{device_id[:12]}]"
    if not confirm(f"Удалить устройство {label}?", default=False):
        return
    try:
        state, user = _reload_user_state(state, user, app)
        app.remove_user_device(state, user.email, device_id)
        user.devices.pop(device_id, None)
        success(f"Устройство {device_id[:12]} отвязано; слот освобождён.")
    except Exception as exc:
        error(f"Не удалось удалить устройство: {exc}")
    prompt("Нажмите Enter")


def _reset_devices(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    if not confirm("Отвязать все HWID-устройства пользователя?", default=False):
        return
    try:
        state, user = _reload_user_state(state, user, app)
        app.set_user_device_limit(
            state,
            user.email,
            user.device_limit,
            reset=True,
        )
        user.devices.clear()
        success("Все привязки HWID сброшены; слоты свободны.")
    except Exception as exc:
        error(f"Не удалось сбросить привязки устройств: {exc}")
    prompt("Нажмите Enter")


def open_device_menu(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    """Show bound HWID devices and let the operator manage limits and slots."""
    while True:
        state, user = _reload_user_state(state, user, app)

        clear()
        panel(f"📱  HWID-УСТРОЙСТВА: {user.email}", device_lines(state, user))
        print()
        choice = menu(
            [
                ("1", "Изменить лимит HWID", "Сколько устройств могут получать подписку (0 = без лимита)"),
                ("2", "Удалить устройство", "Освободить один слот по номеру"),
                ("3", "Сбросить все привязки", "Отвязать все устройства пользователя"),
                ("R", "🔄 Обновить", ""),
                ("0", "↩ Назад", ""),
            ],
            f"УСТРОЙСТВА {user.email}",
        )
        if choice == "0":
            return
        if choice == "1":
            _change_limit(state, user, app)
        elif choice == "2":
            _remove_one_device(state, user, app)
        elif choice == "3":
            _reset_devices(state, user, app)


open_menu = open_device_menu
