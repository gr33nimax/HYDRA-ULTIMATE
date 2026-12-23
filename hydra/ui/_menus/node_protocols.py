"""Protocol settings, profile names, parameter entry, and removal for one managed node."""
from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from hydra.contracts.managed_node_models import ProtocolAssignment
from hydra.contracts.managed_node_observations import NodeView
from hydra.contracts.utls import UTLS_FINGERPRINTS
from hydra.contracts.vless_cdn import (
    DEFAULT_XHTTP_PATH,
    ENCRYPTION_MODES,
    MEDIA_MODE_LABELS,
    MEDIA_MODE_PHOTO,
    MEDIA_MODE_VIDEO,
    normalize_hostname,
    normalize_path,
)
from hydra.plugins.base import PluginCategory
from hydra.services.application import ApplicationService
from hydra.ui._menus.users import edit_global_configuration_names
from hydra.ui.protocol_ui import protocol_label
from hydra.ui.tui import confirm, error, info, menu, prompt, success

ReportRenderer = Callable[[str, Any], None]

MAX_FIELD_ATTEMPTS = 3


@dataclass(frozen=True)
class NodeField:
    """One public protocol parameter asked in the node wizard."""

    key: str
    label: str
    kind: str = "text"  # text | int | bool | enum
    default: object = ""
    choices: tuple[tuple[str, str], ...] = ()
    hint: str = ""
    required: bool = False
    minimum: int | None = None
    maximum: int | None = None
    provider: str = ""
    show_if: tuple[tuple[str, tuple[str, ...]], ...] = ()


def _presets(module: str) -> tuple[tuple[str, str], ...]:
    """Expose a plugin's own obfuscation presets instead of a copied list."""
    from importlib import import_module

    listed = import_module(module).list_presets()
    return tuple((str(item["name"]), str(item.get("label") or item["name"])) for item in listed)


def _transport_choices() -> tuple[tuple[str, str], ...]:
    return (("tcp", "HTTP/2 (TCP)"), ("quic", "QUIC (UDP)"), ("both", "HTTP/2 + QUIC"))


PROTOCOL_FIELDS: dict[str, tuple[NodeField, ...]] = {
    "amneziawg": (
        NodeField(
            "protocol_mode",
            "Версия AmneziaWG",
            kind="enum",
            default="2.0",
            choices=(("2.0", "2.0 — базовая обфускация"), ("3.1", "3.1 — расширенная обфускация")),
        ),
    ),
    "anytls": (
        NodeField("domain", "Домен для AnyTLS", required=True, hint="A-запись уже должна указывать на эту ноду"),
        NodeField(
            "padding_preset",
            "Обфускация паддинга",
            kind="enum",
            choices=(),
            provider="hydra.plugins.anytls.presets",
        ),
    ),
    "calls": (NodeField("listen_port", "UDP-порт VK Tunnel", kind="int", default=56002, minimum=1, maximum=65535),),
    "hysteria2": (
        NodeField("domain", "Домен для Hysteria2", required=True),
        NodeField(
            "congestion_mode",
            "Управление скоростью",
            kind="enum",
            default="bbr",
            choices=(("bbr", "BBR — автоматическая оценка"), ("brutal", "Brutal — явные Mbps")),
        ),
        NodeField("port", "UDP-порт Hysteria2", kind="int", default=8443, minimum=1, maximum=65535),
        NodeField(
            "up_mbps",
            "Скорость отправки, Мбит/с",
            kind="int",
            default=100,
            minimum=1,
            maximum=100000,
            show_if=(("congestion_mode", ("brutal",)),),
        ),
        NodeField(
            "down_mbps",
            "Скорость загрузки, Мбит/с",
            kind="int",
            default=100,
            minimum=1,
            maximum=100000,
            show_if=(("congestion_mode", ("brutal",)),),
        ),
    ),
    "mieru": (
        NodeField(
            "traffic_preset",
            "Обфускация трафика",
            kind="enum",
            choices=(),
            provider="hydra.plugins.mieru.presets",
        ),
    ),
    "mtproto_zig": (
        NodeField("domain", "Домен FakeTLS", required=True),
        NodeField(
            "web_mode",
            "Режим WEB-ретранслятора",
            kind="enum",
            default="off",
            choices=(("off", "Выключен"), ("hybrid", "Hybrid — Telegram и WEB"), ("web-only", "Только WEB")),
        ),
        NodeField(
            "web_domain",
            "Домен WEB-ретранслятора",
            hint="нужен при включённом режиме",
            show_if=(("web_mode", ("hybrid", "web-only")),),
        ),
    ),
    "naive": (
        NodeField("domain", "Домен для NaiveProxy", required=True),
        NodeField("network", "Транспорт", kind="enum", default="tcp", choices=_transport_choices()),
        NodeField("uot", "UDP over TCP", kind="bool", default=True),
    ),
    "shadowtls": (
        NodeField("domain", "Домен ShadowTLS", required=True),
        NodeField("handshake_sni", "SNI-маскировка", hint="по умолчанию — домен ноды"),
    ),
    "snell": (
        NodeField(
            "obfs_mode",
            "Обфускация",
            kind="enum",
            default="none",
            choices=(("none", "Выключена"), ("http", "HTTP"), ("tls", "TLS")),
        ),
        NodeField("obfs_host", "Host для обфускации", default="www.bing.com"),
        NodeField(
            "mode",
            "Режим Snell v6",
            kind="enum",
            default="default",
            choices=(
                ("default", "default — штатный"),
                ("unshaped", "unshaped — без шейпинга"),
                ("unsafe-raw", "unsafe-raw — без обфускации v6"),
            ),
        ),
    ),
    "trusttunnel": (
        NodeField("domain", "Домен для TrustTunnel", required=True),
        NodeField("transport", "Транспорт", kind="enum", default="tcp", choices=_transport_choices()),
    ),
    "vless": (
        NodeField(
            "security",
            "Защита",
            kind="enum",
            default="tls",
            choices=(("tls", "TLS — свой домен и сертификат"), ("reality", "Reality — подмена чужого TLS")),
        ),
        NodeField(
            "domain",
            "Домен или домен-маска",
            hint="свой домен для TLS; в Reality — чужой TLS 1.3 хост, который маскирует рукопожатие",
        ),
        NodeField(
            "xhttp_mode",
            "Режим XHTTP",
            kind="enum",
            default="stream-up",
            choices=(
                ("stream-up", "stream-up — загрузка потоком"),
                ("packet-up", "packet-up — загрузка POST-запросами"),
                ("stream-one", "stream-one — один поток"),
            ),
        ),
        NodeField("xhttp_path", "Путь XHTTP", default="/xhttp"),
        NodeField(
            "utls_fingerprint",
            "Отпечаток uTLS",
            kind="enum",
            default="none",
            choices=tuple((value, value) for value in UTLS_FINGERPRINTS),
        ),
    ),
    "vless_cdn": (
        NodeField("cdn_domain", "CDN-домен", required=True, hint="домен, который вводит клиент"),
        NodeField("origin_host", "Origin-имя", required=True, hint="под каким именем CDN ходит на эту ноду"),
        NodeField(
            "media_mode",
            "Режим медиа",
            kind="enum",
            default=MEDIA_MODE_VIDEO,
            choices=(
                (MEDIA_MODE_VIDEO, MEDIA_MODE_LABELS[MEDIA_MODE_VIDEO]),
                (MEDIA_MODE_PHOTO, MEDIA_MODE_LABELS[MEDIA_MODE_PHOTO]),
            ),
        ),
        NodeField(
            "encryption_mode",
            "Шифрование профиля",
            kind="enum",
            default="native",
            choices=tuple((value, value) for value in ENCRYPTION_MODES),
        ),
        NodeField("xhttp_path", "Путь XHTTP", default="/api/media/session"),
    ),
    "wdtt": (NodeField("dtls_port", "DTLS-порт qWDTT", kind="int", default=56000, minimum=1, maximum=65535),),
}

_provider_cache: dict[str, tuple[tuple[str, str], ...]] = {}


def _choices(item: NodeField) -> tuple[tuple[str, str], ...]:
    provider = item.provider
    if not provider:
        return item.choices
    cached = _provider_cache.get(provider)
    if cached is None:
        cached = _presets(provider)
        _provider_cache[provider] = cached
    return cached


def _ask_choice(item: NodeField, current: object) -> str | None:
    choices = _choices(item)
    if not choices:
        return ""
    default = str(current if current not in (None, "") else item.default)
    options = []
    for index, (value, label) in enumerate(choices, 1):
        options.append((str(index), label, "текущий" if value == default else ""))
    options.append(("0", "Оставить как есть", ""))
    for _ in range(MAX_FIELD_ATTEMPTS):
        selected = menu(options, item.label.upper())
        if selected == "0":
            return default
        if selected.isdecimal() and 1 <= int(selected) <= len(choices):
            return choices[int(selected) - 1][0]
    error(f"{item.label}: выбор не распознан, оставляю текущее значение")
    return default


def _ask(item: NodeField, current: object) -> tuple[bool, object]:
    """Ask one field; the bool is False when the operator cancelled."""
    if item.kind == "bool":
        return True, confirm(item.label, default=bool(current if current is not None else item.default))
    if item.kind == "enum":
        value = _ask_choice(item, current)
        return value is not None, value
    shown = current if current not in (None, "") else item.default
    if item.hint:
        print(f"  {item.hint}")
    for _ in range(MAX_FIELD_ATTEMPTS):
        raw = prompt(f"{item.label} (0 — отмена)", str(shown)).strip()
        if raw == "0":
            return False, None
        if not raw:
            raw = str(shown)
        if item.kind != "int":
            if not raw and item.required:
                error(f"{item.label}: значение обязательно")
                continue
            return True, raw
        try:
            number = int(raw)
        except ValueError:
            error(f"{item.label}: нужно целое число")
            continue
        if item.minimum is not None and number < item.minimum or item.maximum is not None and number > item.maximum:
            error(f"{item.label}: допустимо от {item.minimum} до {item.maximum}")
            continue
        return True, number
    error(f"{item.label}: значения нет, настройка протокола отменена")
    return False, None


def _applies(item: NodeField, config: dict) -> bool:
    """Whether a parameter means anything for the configuration collected so far."""
    return all(
        str(config.get(key, "") or "") in allowed
        for key, allowed in item.show_if
    )


def collect_protocol_config(name: str, previous: dict) -> dict | None:
    """Collect one protocol's public parameters; None means the operator cancelled."""
    collected: dict = dict(previous)
    for item in PROTOCOL_FIELDS.get(name, ()):
        if not _applies(item, collected):
            collected.pop(item.key, None)
            continue
        accepted, value = _ask(item, previous.get(item.key))
        if not accepted:
            return None
        if value not in (None, ""):
            collected[item.key] = value
        elif item.kind == "text" and item.key in collected:
            collected.pop(item.key, None)
    return collected


def missing_required(name: str, config: dict) -> str:
    """Return the label of the first required field that is still empty."""
    for item in PROTOCOL_FIELDS.get(name, ()):
        if item.required and not str(config.get(item.key, "") or "").strip():
            return item.label
    return ""


def preflight_protocol(name: str, config: dict) -> str:
    """Reject a combination that cannot work, before anything reaches the VPS."""
    missing = missing_required(name, config)
    if missing:
        return f"{missing}: значение обязательно"
    if name == "vless":
        security = str(config.get("security", "tls") or "tls")
        domain = str(config.get("domain", "") or "").strip()
        if security == "tls" and not domain:
            return "VLESS в режиме TLS требует свой домен"
    if name == "mtproto_zig":
        mode = str(config.get("web_mode", "off") or "off")
        relay = str(config.get("web_domain", "") or "").strip()
        cover = str(config.get("domain", "") or "").strip().lower()
        if mode != "off" and not relay:
            return "WEB-режим требует отдельный домен: Telegram не принимает IP и одно слово"
        if relay and relay.lower() == cover:
            return "Домен WEB-релея совпадает с доменом FakeTLS: один домен не может нести два маршрута"
    if name == "vless_cdn":
        try:
            cdn = normalize_hostname(config.get("cdn_domain", ""), field="CDN-домен")
            origin = normalize_hostname(config.get("origin_host", ""), field="Origin-имя")
            if cdn == origin:
                return "CDN-домен и origin-имя должны быть разными именами"
            normalize_path(config.get("xhttp_path") or DEFAULT_XHTTP_PATH)
        except ValueError as exc:
            return str(exc)
    return ""


def protocol_field_names(name: str) -> tuple[str, ...]:
    return tuple(item.key for item in PROTOCOL_FIELDS.get(name, ()))


def protocol_config_changed(name: str, previous: dict, collected: dict) -> bool:
    """Compare effective settings, including defaults and conditional fields."""
    def effective(source: dict) -> dict:
        result = dict(source)
        for item in PROTOCOL_FIELDS.get(name, ()):
            if not _applies(item, result):
                result.pop(item.key, None)
                continue
            value = result.get(item.key)
            if value in (None, ""):
                value = item.default
            if value not in (None, ""):
                result[item.key] = value
            else:
                result.pop(item.key, None)
        if not any(key == "port" or key.endswith("_port") for key in result):
            result["port"] = 443
        return result
    return effective(previous) != effective(collected)


def protocol_field_labels(name: str) -> dict[str, str]:
    """Human-readable labels for the collected keys shown in the summary panel."""
    return {item.key: item.label for item in PROTOCOL_FIELDS.get(name, ())}


def manage_node_protocols(view: NodeView, app: ApplicationService, show_report: ReportRenderer) -> None:
    current = {item.name: item for item in view.definition.protocols}
    while True:
        names = sorted(current)
        options = [
            (str(index), protocol_label(name), "настройки, название и удаление")
            for index, name in enumerate(names, 1)
        ]
        add_key = str(len(options) + 1)
        options.extend([(add_key, "Добавить протокол", ""), ("0", "Назад", "")])
        choice = menu(options, "ПРОТОКОЛЫ НОДЫ")
        if choice == "0":
            return
        if choice == add_key:
            if _add_protocol(view, app, set(current), show_report):
                return
        elif choice.isdecimal() and 1 <= int(choice) <= len(names):
            assignment = current[names[int(choice) - 1]]
            if _protocol_settings(view, assignment, app, show_report):
                return


def _protocol_settings(
    view: NodeView,
    assignment: ProtocolAssignment,
    app: ApplicationService,
    show_report: ReportRenderer,
) -> bool:
    label = protocol_label(assignment.name)
    while True:
        choice = menu(
            [
                ("1", "Изменить настройки", ""),
                ("2", "Название конфигурации", "как профиль называется в подписках"),
                ("3", "Удалить протокол", "отключить на ноде и убрать его профили из подписок"),
                ("0", "Назад", ""),
            ],
            f"{label} · {view.definition.name}",
        )
        if choice == "0":
            return False
        if choice == "1":
            if _edit_protocol(view, assignment, app, show_report, adding=False):
                return True
        elif choice == "2":
            edit_global_configuration_names(
                app.admin.load_state(),
                app,
                node_id=view.definition.id,
                protocol_name=assignment.name,
            )
        elif choice == "3" and confirm(
            f"Удалить {label} на ноде {view.definition.name}? Его профили исчезнут из подписок.",
            default=False,
        ):
            info("Отключаю протокол. Ожидаю подтверждение ноды — до 60 секунд.")
            report = app.nodes.remove_protocol(view.definition.id, assignment.name, confirmed=True)
            show_report("УДАЛЕНИЕ ПРОТОКОЛА", report)
            return True


def _add_protocol(view: NodeView, app: ApplicationService, configured: set[str], show_report: ReportRenderer) -> bool:
    available = [
        item for item in app.protocols.list(PluginCategory.TRANSPORT)
        if item.meta.name in PROTOCOL_FIELDS
        and item.meta.name not in configured
        and (item.meta.capabilities.subscription_enabled or item.meta.capabilities.hydra_v2_subscription_enabled)
    ]
    choice = menu(
        [
            (str(index), protocol_label(item.meta.name, getattr(item.meta, "display_name", "")), "")
            for index, item in enumerate(available, 1)
        ] + [("0", "Назад", "")],
        "ДОБАВИТЬ ПРОТОКОЛ",
    )
    if not choice.isdecimal() or not 1 <= int(choice) <= len(available):
        return False
    assignment = ProtocolAssignment(available[int(choice) - 1].meta.name, {})
    return _edit_protocol(view, assignment, app, show_report, adding=True)


def _edit_protocol(
    view: NodeView,
    before: ProtocolAssignment,
    app: ApplicationService,
    show_report: ReportRenderer,
    *,
    adding: bool,
) -> bool:
    parameters = collect_protocol_config(before.name, deepcopy(before.parameters))
    if parameters is None:
        return False
    if not any(key == "port" or key.endswith("_port") for key in parameters):
        parameters["port"] = 443
    if not adding and not protocol_config_changed(before.name, before.parameters, parameters):
        success("Настройки не изменились.")
        return False
    problem = preflight_protocol(before.name, parameters)
    if problem:
        error(problem)
        return False
    if not confirm(f"Применить настройки {protocol_label(before.name)} на ноде {view.definition.name}?", default=False):
        return False
    info("Применяю настройки. Ожидаю подтверждение ноды — до 60 секунд.")
    report = app.nodes.configure_protocol(view.definition.id, ProtocolAssignment(before.name, parameters), confirmed=True)
    if report is not None:
        show_report("НАСТРОЙКИ ПРОТОКОЛА", report)
    return True


__all__ = [
    "NodeField",
    "PROTOCOL_FIELDS",
    "collect_protocol_config",
    "manage_node_protocols",
    "missing_required",
    "preflight_protocol",
    "protocol_config_changed",
    "protocol_field_labels",
    "protocol_field_names",
]
