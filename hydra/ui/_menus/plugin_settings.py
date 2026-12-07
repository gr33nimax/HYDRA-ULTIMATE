"""Specialised settings adapters kept outside the generic plugin menu."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from hydra.core.state_models import AppState, PluginState
from hydra.plugins.base import BasePlugin
from hydra.plugins.shadowtls.constants import SHADOWTLS_SNI_PRESETS
from hydra.services.application import ApplicationService
from hydra.ui._menus.vless_xhttp_settings import (
    open_menu as _menu_vless_xhttp,
    option as _vless_xhttp_option,
)
from hydra.ui.tui import confirm, error, info, menu, prompt, success
from hydra.utils.crypto import gen_token


SettingsOption = tuple[str, str]
OptionFactory = Callable[[PluginState], SettingsOption | None]
SettingsHandler = Callable[[AppState, object, ApplicationService], None]

FAILURE_TEXT = "Не удалось применить настройки; предыдущая конфигурация восстановлена"
UOT_OPTION = "UDP через TCP (UoT)"

_MTPROTO_ZIG_MODE_LABELS = {
    "off": "выключен · только FakeTLS",
    "hybrid": "FakeTLS + WEB",
    "web-only": "только WEB",
}


@dataclass(frozen=True)
class SettingsAdapter:
    option: OptionFactory
    open: SettingsHandler


def desired_state(state: AppState, name: str) -> PluginState:
    """Read one protocol's desired state, tolerating an unset protocol."""
    return state.protocols.get(name) or PluginState()


def report_change(
    app: ApplicationService,
    changed: bool,
    success_text: str,
    *,
    report_success: Callable[[str], object],
    report_error: Callable[[str], object],
) -> None:
    """Report a command result, preferring the recorded apply reason."""
    if changed:
        report_success(success_text)
        return
    report_error(app.apply_error() or FAILURE_TEXT)


def _desired_state(state: AppState, name: str) -> PluginState:
    return desired_state(state, name)


def _report_change(app: ApplicationService, changed: bool, success_text: str) -> None:
    report_change(app, changed, success_text, report_success=success, report_error=error)


def _parse_int(value: object, label: str) -> int:
    try:
        return int(value) if isinstance(value, (int, str)) else int(str(value))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label}: требуется целое число") from exc


def choose_shadowtls_sni(
    *,
    choose: Callable[..., str] = menu,
    ask: Callable[..., str] = prompt,
) -> str:
    """Choose a curated TLS 1.3 SNI or collect a custom value."""
    options = [
        (str(index), domain, label)
        for index, (domain, label) in enumerate(
            SHADOWTLS_SNI_PRESETS,
            start=1,
        )
    ]
    custom_key = str(len(options) + 1)
    options.extend(
        [
            (custom_key, "Свой домен", "Введите произвольный TLS 1.3 SNI"),
            ("0", "Отмена", ""),
        ],
    )
    choice = choose(options, "SNI ДЛЯ SHADOWTLS")
    if choice == "0":
        return ""
    if choice == custom_key:
        return ask("Введите сторонний TLS 1.3 домен").strip()
    try:
        return SHADOWTLS_SNI_PRESETS[int(choice) - 1][0]
    except (ValueError, IndexError):
        return ""


def uot_desired(state: AppState) -> bool:
    """The stored UoT mode; an absent value means enabled."""
    protocol = state.protocols.get("naive", PluginState())
    return bool(protocol.config.get("uot", True))


def uot_option_value(state: AppState) -> str:
    return "Включено" if uot_desired(state) else "Выключено"


def change_uot(
    state: AppState,
    app: ApplicationService,
) -> bool | None:
    """Flip UoT; returns None when the operator cancelled the warning."""
    enabled = uot_desired(state)
    if enabled and not confirm(
        "Выключить UoT? Caddy будет пересобран без него, и UDP по TCP-профилю перестанет ходить.",
        default=False,
    ):
        return None
    try:
        changed = app.plugin_command(state, "naive", "set_uot", uot=not enabled)
    except ValueError as exc:
        error(str(exc))
        prompt("Нажмите Enter")
        return None
    return changed


def _mtproto_zig_configuration():
    from hydra.plugins.mtproto_zig import configuration

    return configuration


def _mtproto_zig_web_mode(desired: PluginState) -> str:
    return _mtproto_zig_configuration().web_mode(desired.config)


def _mtproto_zig_mode_label(mode: str) -> str:
    return _MTPROTO_ZIG_MODE_LABELS.get(mode, mode)


def _mtproto_zig_cover_domain(desired: PluginState) -> str:
    return str(desired.config.get("domain", "")).strip().lower().rstrip(".")


def mtproto_zig_option(desired: PluginState) -> SettingsOption:
    cover = _mtproto_zig_cover_domain(desired) or "не задан"
    return "⚙️ Настройки MTProto Zig", f"WEB: {_mtproto_zig_mode_label(_mtproto_zig_web_mode(desired))} · FakeTLS: {cover}"


def open_mtproto_zig_menu(
    state: AppState,
    _plugin: object,
    app: ApplicationService,
) -> None:
    """Open the two independent settings: WEB access mode and FakeTLS cover."""
    desired = desired_state(state, "mtproto_zig")
    selected = menu(
        [
            ("1", "🌐 Режим WEB", _mtproto_zig_mode_label(_mtproto_zig_web_mode(desired))),
            ("2", "🔒 Домен FakeTLS", _mtproto_zig_cover_domain(desired) or "не задан"),
            ("0", "↩ Назад", ""),
        ],
        "НАСТРОЙКИ MTPROTO ZIG",
    )
    if selected == "1":
        _open_mtproto_zig_web_mode(state, desired, app)
    elif selected == "2":
        _open_mtproto_zig_cover_domain(state, desired, app)


def _open_mtproto_zig_web_mode(
    state: AppState,
    desired: PluginState,
    app: ApplicationService,
) -> None:
    """Choose the WEB access mode through the transactional plugin command."""
    configuration = _mtproto_zig_configuration()
    mode = _mtproto_zig_web_mode(desired)
    domain = configuration.web_domain(desired.config)
    try:
        changed = _change_mtproto_zig_mode(state, desired, app, mode, domain)
    except (TypeError, ValueError) as exc:
        error(str(exc))
        prompt("Нажмите Enter")
        return
    if changed is None:
        return
    _report_change(app, changed, "Настройки WEB MTProto Zig обновлены")
    prompt("Нажмите Enter")


def _open_mtproto_zig_cover_domain(
    state: AppState,
    desired: PluginState,
    app: ApplicationService,
) -> None:
    """Change the FakeTLS cover domain through the transactional command."""
    configuration = _mtproto_zig_configuration()
    current = _mtproto_zig_cover_domain(desired)
    entered = prompt(
        "Домен FakeTLS (чужой сайт для FakeTLS-handshake)",
        default=current,
    ).strip()
    try:
        chosen = configuration.normalize_cover_domain(entered)
    except ValueError as exc:
        error(str(exc))
        prompt("Нажмите Enter")
        return
    if chosen == current:
        info(f"Домен FakeTLS уже задан: {chosen}")
        prompt("Нажмите Enter")
        return
    if current and not confirm(
        "Смена домена FakeTLS сделает нерабочими все выданные FakeTLS-ссылки: "
        "домен вшит в секрет (ee<secret><domain hex>). Продолжить?",
        default=False,
    ):
        return
    try:
        changed = app.plugin_command(
            state,
            "mtproto_zig",
            "set_domain",
            domain=chosen,
            confirm_change=True,
        )
    except (TypeError, ValueError) as exc:
        error(str(exc))
        prompt("Нажмите Enter")
        return
    _report_change(app, changed, f"Домен FakeTLS изменён на {chosen}")
    prompt("Нажмите Enter")


def _mtproto_zig_unchanged(
    configuration,
    target: str,
    mode: str,
    domain: str,
    chosen: str,
) -> bool:
    """True when the operator re-selected exactly what is already stored."""
    if target != mode:
        return False
    if target == "off":
        return True
    try:
        return configuration.normalize_web_domain(chosen) == domain
    except ValueError:
        return False


def _change_mtproto_zig_mode(
    state: AppState,
    _desired: PluginState,
    app: ApplicationService,
    mode: str,
    domain: str,
) -> bool | None:
    """Return the command result, or ``None`` when cancelled or unchanged."""
    configuration = _mtproto_zig_configuration()
    mode_options = [
        ("1", "off", "Без WEB · только FakeTLS", "Останутся обычные FakeTLS-ссылки"),
        ("2", "hybrid", "FakeTLS + WEB", "Обе ссылки; WEB — Telegram Desktop 7.1+"),
        ("3", "web-only", "Только WEB", "Прямые ссылки перестанут подключаться"),
    ]
    selected = menu(
        [
            (key, f"{label} · сейчас" if target_mode == mode else label, hint)
            for key, target_mode, label, hint in mode_options
        ]
        + [("0", "Отмена", "")],
        f"РЕЖИМ WEB MTPROTO ZIG · сейчас {_mtproto_zig_mode_label(mode)}",
    )
    target = {"1": "off", "2": "hybrid", "3": "web-only"}.get(selected)
    if target is None:
        return None
    new_domain = ""
    if target != "off":
        entered = prompt(
            "Домен WEB-релея (A-запись на этот сервер)",
            default=domain,
        ).strip()
        try:
            new_domain = configuration.normalize_web_domain(entered)
        except ValueError:
            # Let the command report the exact field error.
            new_domain = entered
        if domain and new_domain != domain:
            if not confirm(
                "Смена домена релея сделает нерабочими все выданные WEB-ссылки. Продолжить?",
                default=False,
            ):
                return None
    if target == "web-only" and mode != "web-only":
        if not confirm(
            "Прямые FakeTLS-ссылки перестанут подключаться: вход останется только через WEB. Переключить?",
            default=False,
        ):
            return None
    chosen = new_domain or domain
    if _mtproto_zig_unchanged(configuration, target, mode, domain, chosen):
        info(f"Режим WEB уже выбран: {target}")
        prompt("Нажмите Enter")
        return None
    return app.plugin_command(
        state,
        "mtproto_zig",
        "set_web_settings",
        mode=target,
        domain=chosen,
        confirm_host_change=True,
    )


def _naive_option(desired: PluginState) -> SettingsOption | None:
    current = str(desired.config.get("network", "tcp"))
    label = {
        "tcp": "HTTP/2",
        "quic": "QUIC",
        "both": "HTTP/2+QUIC",
    }.get(current, current)
    return "⚙️ Домен и транспорт", f"Транспорт: {label}"


def _menu_naive(
    state: AppState,
    _plugin: object,
    app: ApplicationService,
) -> None:
    selected = menu(
        [
            (
                "1",
                "Сменить домен",
                state.network.domain or "Не настроен",
            ),
            ("2", "HTTP/2 (TCP)", "Максимальная совместимость"),
            ("3", "QUIC (UDP)", "HTTP/3 через UDP"),
            ("4", "HTTP/2 + QUIC", "Оба транспорта"),
            ("5", UOT_OPTION, uot_option_value(state)),
            ("0", "↩ Отмена", ""),
        ],
        "Настройки NaiveProxy",
    )
    if selected == "1":
        domain = prompt(
            "Введите домен NaiveProxy",
            default=state.network.domain,
        )
        try:
            changed = app.plugin_command(
                state,
                "naive",
                "set_domain",
                domain=domain,
            )
            enabled = bool(state.protocols.get("naive", PluginState()).enabled)
            message = (
                f"Домен изменён на {domain}"
                if enabled
                else (f"Домен сохранён: {domain}. TLS-сертификат будет получен при включении NaiveProxy")
            )
            _report_change(app, changed, message)
        except ValueError as exc:
            error(str(exc))
        prompt("Нажмите Enter")
        return

    if selected == "5":
        changed = change_uot(state, app)
        if changed is not None:
            _report_change(app, changed, "Настройки NaiveProxy обновлены")
            prompt("Нажмите Enter")
        return

    network = {"2": "tcp", "3": "quic", "4": "both"}.get(selected)
    if network is None:
        return
    changed = app.plugin_command(
        state,
        "naive",
        "set_transport",
        network=network,
    )
    _report_change(app, changed, f"Транспорт изменён на {network}")
    prompt("Нажмите Enter")


def _shadowtls_option(desired: PluginState) -> SettingsOption:
    current = str(
        desired.config.get("handshake_sni", "не выбран"),
    )
    return "🌐 Сменить SNI", f"Текущий: {current}"


def _menu_shadowtls(
    state: AppState,
    _plugin: object,
    app: ApplicationService,
) -> None:
    value = choose_shadowtls_sni()
    if not value:
        return
    try:
        changed = app.plugin_command(
            state,
            "shadowtls",
            "set_handshake_sni",
            value=value,
        )
        _report_change(
            app,
            changed,
            f"SNI ShadowTLS изменён на {value}",
        )
    except ValueError as exc:
        error(str(exc))
    prompt("Нажмите Enter")


def _standard_settings_option(
    _desired: PluginState,
) -> SettingsOption:
    return "⚙️  Настройки", "Параметры транспорта и обфускации"


def menu_hysteria2_settings(
    state: AppState,
    _plugin: object,
    app: ApplicationService,
) -> None:
    """Edit Hysteria2 desired settings through transactional commands."""
    while True:
        state = app.admin.load_state()
        desired = _desired_state(state, "hysteria2")
        mode = desired.config.get("congestion_mode", "bbr")
        bandwidth = ""
        if mode == "brutal":
            bandwidth = f" · {desired.config.get('up_mbps', 100)}/{desired.config.get('down_mbps', 100)} Mbps"
        choice = menu(
            [
                (
                    "1",
                    "🌐 Домен и TLS",
                    str(desired.config.get("domain", "не задан")),
                ),
                (
                    "2",
                    "🔌 UDP-порт",
                    str(desired.config.get("port", 8443)),
                ),
                (
                    "3",
                    "🚀 Congestion control",
                    f"{str(mode).upper()}{bandwidth}",
                ),
                (
                    "4",
                    "🔑 Сменить Salamander-пароль",
                    "Ссылки обновятся",
                ),
                ("0", "↩ Назад", ""),
            ],
            "НАСТРОЙКИ HYSTERIA2",
        )
        if choice == "0":
            return
        try:
            changed = _change_hysteria2(
                choice,
                state,
                desired,
                app,
            )
            if changed is None:
                continue
            _report_change(app, changed, "Настройки Hysteria2 обновлены")
        except (TypeError, ValueError) as exc:
            error(str(exc))
        prompt("Нажмите Enter")


def _change_hysteria2(
    choice: str,
    state: AppState,
    desired: PluginState,
    app: ApplicationService,
) -> bool | None:
    if choice == "1":
        domain = prompt(
            "Новый домен Hysteria2",
            default=str(desired.config.get("domain", "")),
        )
        return bool(domain) and app.plugin_command(
            state,
            "hysteria2",
            "set_domain",
            domain=domain,
        )
    if choice == "2":
        port = _parse_int(
            prompt(
                "Новый UDP-порт",
                default=str(desired.config.get("port", 8443)),
            ),
            "UDP-порт",
        )
        return app.plugin_command(
            state,
            "hysteria2",
            "set_port",
            port=port,
        )
    if choice == "3":
        return _change_hysteria2_congestion(state, desired, app)
    if choice == "4":
        password = prompt(
            "Новый пароль (пусто = сгенерировать)",
            default="",
        ).strip() or gen_token(24)
        return app.plugin_command(
            state,
            "hysteria2",
            "set_obfs_password",
            password=password,
        )
    return None


def _change_hysteria2_congestion(
    state: AppState,
    desired: PluginState,
    app: ApplicationService,
) -> bool | None:
    selected = menu(
        [
            ("1", "BBR", "Автоматическая оценка"),
            ("2", "Brutal", "Явные upload/download Mbps"),
            ("0", "Отмена", ""),
        ],
        "CONGESTION CONTROL HYSTERIA2",
    )
    if selected == "0":
        return None
    parameters: dict[str, object] = {
        "mode": "bbr" if selected == "1" else "brutal",
    }
    if selected == "2":
        parameters.update(
            up_mbps=_parse_int(
                prompt(
                    "Upload Mbps",
                    default=str(desired.config.get("up_mbps", 100)),
                ),
                "Upload Mbps",
            ),
            down_mbps=_parse_int(
                prompt(
                    "Download Mbps",
                    default=str(desired.config.get("down_mbps", 100)),
                ),
                "Download Mbps",
            ),
        )
    return app.plugin_command(
        state,
        "hysteria2",
        "set_congestion",
        **parameters,
    )


def menu_snell_settings(
    state: AppState,
    _plugin: object,
    app: ApplicationService,
) -> None:
    """Edit Snell desired settings through its public command."""
    while True:
        state = app.admin.load_state()
        desired = _desired_state(state, "snell")
        generation = _snell_generation(desired)
        if generation == 5:
            obfs_mode = str(desired.config.get("obfs_mode", "none"))
            host = str(desired.config.get("obfs_host", "www.bing.com"))
            transport_label = "🎭 Маскировка"
            transport_value = f"{obfs_mode.upper()} · {host}" if obfs_mode not in {"", "none"} else "выключена"
        else:
            transport_label = "🧩 Режим v6"
            transport_value = str(desired.config.get("mode", "default"))
        choice = menu(
            [
                ("1", "🔢 Поколение", f"v{generation}"),
                ("2", transport_label, transport_value),
                ("0", "↩ Назад", ""),
            ],
            f"НАСТРОЙКИ SNELL v{generation}",
        )
        if choice == "0":
            return
        try:
            changed = (
                _change_snell_generation(state, app) if choice == "1" else _change_snell_transport(state, desired, app)
            )
            if changed is None:
                continue
            _report_change(app, changed, "Настройки Snell обновлены")
        except (TypeError, ValueError) as exc:
            error(str(exc))
        prompt("Нажмите Enter")


def _snell_generation(desired: PluginState) -> int:
    """Read the stored generation the way the plugin does, legacy 4 included."""
    generation = _parse_int(desired.config.get("version", 5), "Поколение Snell")
    if generation == 4:
        return 5
    if generation not in {5, 6}:
        raise ValueError("Snell поддерживает поколения 5 и 6")
    return generation


def _change_snell_generation(
    state: AppState,
    app: ApplicationService,
) -> bool | None:
    selected = menu(
        [
            ("1", "Snell 5", "Классика: маскировка http/tls; клиенты v4"),
            ("2", "Snell 6", "Новое поколение: свой режим; только клиенты v6"),
            ("0", "Отмена", ""),
        ],
        "ПОКОЛЕНИЕ SNELL",
    )
    generation = {"1": 5, "2": 6}.get(selected)
    if generation is None:
        return None
    if generation == 6:
        confirmed = menu(
            [
                ("1", "Переключить", "Выданные ссылки (v4) перестанут подключаться"),
                ("0", "Отмена", ""),
            ],
            "ТОЛЬКО КЛИЕНТЫ V6",
        )
        if confirmed != "1":
            return None
    return app.plugin_command(
        state,
        "snell",
        "set_settings",
        version=generation,
        obfs_mode="none",
        mode="default",
    )


def _change_snell_transport(
    state: AppState,
    desired: PluginState,
    app: ApplicationService,
) -> bool | None:
    if _snell_generation(desired) == 6:
        selected = menu(
            [
                ("1", "default", "Упаковка по умолчанию"),
                ("2", "unshaped", "Без shaping"),
                ("3", "unsafe-raw", "Самый сырой поток"),
                ("0", "Отмена", ""),
            ],
            "РЕЖИМ SNELL 6",
        )
        mode = {"1": "default", "2": "unshaped", "3": "unsafe-raw"}.get(selected)
        if mode is None:
            return None
        return app.plugin_command(
            state,
            "snell",
            "set_settings",
            version=6,
            obfs_mode="none",
            mode=mode,
        )
    obfs_mode = str(desired.config.get("obfs_mode", "none"))
    host = str(desired.config.get("obfs_host", "www.bing.com"))
    selected = menu(
        [
            ("1", "HTTP", "Имитация HTTP-трафика"),
            ("2", "TLS", "Имитация HTTPS"),
            ("3", "Выключить", "Без маскировки"),
            ("0", "Отмена", ""),
        ],
        f"МАСКИРОВКА SNELL 5 · сейчас {obfs_mode.upper() or 'NONE'}",
    )
    new_mode = {"1": "http", "2": "tls", "3": "none"}.get(selected)
    if new_mode is None:
        return None
    new_host = prompt("Маскировочный host", default=host) if new_mode != "none" else host
    return app.plugin_command(
        state,
        "snell",
        "set_settings",
        version=5,
        obfs_mode=new_mode,
        obfs_host=new_host,
        mode="default",
    )


SETTINGS_ADAPTERS: dict[str, SettingsAdapter] = {
    "naive": SettingsAdapter(_naive_option, _menu_naive),
    "mtproto_zig": SettingsAdapter(mtproto_zig_option, open_mtproto_zig_menu),
    "shadowtls": SettingsAdapter(
        _shadowtls_option,
        _menu_shadowtls,
    ),
    "hysteria2": SettingsAdapter(
        _standard_settings_option,
        menu_hysteria2_settings,
    ),
    "snell": SettingsAdapter(
        _standard_settings_option,
        menu_snell_settings,
    ),
    "vless": SettingsAdapter(
        _vless_xhttp_option,
        _menu_vless_xhttp,
    ),
}


def settings_option(
    plugin_name: str,
    desired: PluginState,
) -> SettingsOption | None:
    adapter = SETTINGS_ADAPTERS.get(plugin_name)
    return adapter.option(desired) if adapter else None


def open_settings(
    state: AppState,
    plugin: BasePlugin,
    app: ApplicationService,
) -> bool:
    plugin_name = plugin.meta.name
    adapter = SETTINGS_ADAPTERS.get(plugin_name)
    if adapter is None:
        return False
    adapter.open(state, plugin, app)
    return True


__all__ = [
    "FAILURE_TEXT",
    "SETTINGS_ADAPTERS",
    "UOT_OPTION",
    "change_uot",
    "choose_shadowtls_sni",
    "desired_state",
    "menu_hysteria2_settings",
    "menu_snell_settings",
    "mtproto_zig_option",
    "open_mtproto_zig_menu",
    "open_settings",
    "report_change",
    "settings_option",
    "uot_desired",
    "uot_option_value",
]
