"""Subscription links, client artifacts, and user device management views."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone

from hydra.core.state_models import AppState, User
from hydra.plugins.base import PluginCategory
from hydra.services.application import ApplicationService
from hydra.services.device_sessions import user_sessions
from hydra.services.subscriptions.links import tag_client_link
from hydra.services.subscriptions.metadata import get_subscription_urls
from hydra.services.subscriptions.node_exports import node_profiles_for_user
from hydra.services.user_access import access_status as get_user_access_status
from hydra.ui._menus.device_formatting import address_label, source_label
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
    YELLOW,
    _bytes_auto,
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


def _ago(moment: float) -> str:
    """Render how long ago something happened, in words."""
    if moment <= 0:
        return "—"
    seconds = max(0, int(datetime.now(timezone.utc).timestamp() - moment))
    if seconds < 60:
        return "только что"
    if seconds < 3600:
        return f"{seconds // 60} мин. назад"
    if seconds < 86400:
        return f"{seconds // 3600} ч. назад"
    days = seconds // 86400
    return f"{days} дн. назад" if days < 100 else "давно"


def _timestamp(value: str) -> str:
    """Render a stored ISO timestamp compactly, leaving junk untouched."""
    try:
        return datetime.fromisoformat(value).strftime("%d.%m %H:%M")
    except (TypeError, ValueError):
        return value[:16] if value else "—"


def device_lines(state: AppState, user: User) -> list[str]:
    """Build the device report shown in the user's device screen."""
    limit = user.device_limit
    lines = [
        f"  {DIM}Лимит:{NC} "
        + (
            f"{BOLD}{limit}{NC} одновременно подключённых устройств"
            if limit
            else f"{BOLD}без ограничения{NC}"
        ),
        "",
        f"{BOLD}{WHITE}Зарегистрированные (по запросам подписки):{NC}",
    ]
    if not user.devices:
        lines.append(f"  {DIM}подписку ещё не запрашивали{NC}")
    for device_id, record in sorted(
        user.devices.items(),
        key=lambda item: str(item[1].get("last_seen", "")),
        reverse=True,
    ):
        client = str(record.get("user_agent", "")).strip() or "клиент не назвался"
        lines.append(
            f"  {CYAN}{device_id[:12]}{NC}  {client[:24]:<24} "
            f"{_timestamp(str(record.get('last_seen', '')))}",
        )
        lines.append(
            f"  {DIM}    {source_label(str(record.get('source', '')), client)[:22]} · "
            f"{address_label(str(record.get('address', '')))} · с "
            f"{_timestamp(str(record.get('first_seen', '')))}{NC}",
        )

    sessions = user_sessions(state, user.email)
    lines.extend(["", f"{BOLD}{WHITE}Подключены сейчас:{NC}"])
    if not sessions:
        lines.append(f"  {DIM}активных подключений нет{NC}")
    for session in sessions:
        marker = f"{GREEN}●{NC}" if session.connections else f"{DIM}○{NC}"
        state_text = (
            f"{RED}сверх лимита{NC}"
            if not session.allowed
            else f"{session.connections} соед."
        )
        lines.append(
            f"  {marker} {address_label(session.address)[:24]:<24} {state_text:<18} "
            f"{_bytes_auto(session.bytes_total):>9}  {_ago(session.last_seen)}",
        )
    if any(not session.allowed for session in sessions):
        lines.extend(
            [
                "",
                f"  {YELLOW}Подключения сверх лимита закрываются автоматически;{NC}",
                f"  {YELLOW}первыми остаются устройства, подключившиеся раньше.{NC}",
            ],
        )
    return lines


def _change_limit(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    raw_limit = prompt(
        "Максимум одновременных устройств (0 = без ограничений)",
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
        app.set_user_device_limit(state, user.email, limit, reset=False)
        user.device_limit = limit
        success(
            "Лимит устройств: "
            + (str(limit) if limit else "без ограничений"),
        )
    except Exception as exc:
        error(f"Не удалось обновить лимит устройств: {exc}")
    prompt("Нажмите Enter")


def _reset_devices(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    if not confirm("Сбросить зарегистрированные устройства?", default=False):
        return
    try:
        app.set_user_device_limit(
            state,
            user.email,
            user.device_limit,
            reset=True,
        )
        user.devices.clear()
        success("Привязки сброшены; следующие запросы подписки создадут их заново")
    except Exception as exc:
        error(f"Не удалось сбросить привязки устройств: {exc}")
    prompt("Нажмите Enter")


def open_device_menu(
    state: AppState,
    user: User,
    app: ApplicationService,
) -> None:
    """Show what connected and let the operator change the device limit."""
    while True:
        clear()
        panel(f"📱  УСТРОЙСТВА: {user.email}", device_lines(state, user))
        print()
        choice = menu(
            [
                ("1", "Изменить лимит", "Сколько устройств может быть онлайн"),
                ("2", "Сбросить привязки", "Забыть зарегистрированные устройства"),
                ("0", "↩ Назад", ""),
            ],
            f"УСТРОЙСТВА {user.email}",
        )
        if choice == "0":
            return
        if choice == "1":
            _change_limit(state, user, app)
        elif choice == "2":
            _reset_devices(state, user, app)


open_menu = open_device_menu
