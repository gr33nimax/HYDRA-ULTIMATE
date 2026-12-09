"""TUI rendering for IP, GeoIP, platform, and AI reachability diagnostics."""
from __future__ import annotations

from hydra.services.application import ApplicationService
from hydra.services.diagnostic_compatibility import operations_from_application
from hydra.ui._diagnostics.network_region_data import (
    GEOIP_SOURCES,
    SERVICE_PROBES,
    GeoProbeResult,
    IpIdentity,
    IpRegionReport,
    ServiceProbeResult,
    check_service,
    collect_region_data,
    get_ip_address,
    probe_http,
    query_geoip_source,
)
from hydra.ui._diagnostics.system_checks import format_row, run_function_with_spinner
from hydra.ui.tui import (
    CYAN,
    DIM,
    GREEN,
    NC,
    RED,
    WHITE,
    YELLOW,
    clear,
    error,
    kv,
    menu,
    panel,
    prompt,
)


def _format_identity(meta: IpIdentity | None) -> str:
    if not meta or not meta.ip:
        return f"{DIM}нет{NC}"
    parts = [f"{WHITE}{meta.ip}{NC}"]
    extra: list[str] = []
    if meta.country:
        extra.append(meta.country)
    if meta.asn:
        extra.append(meta.asn)
    if meta.org:
        extra.append(meta.org[:24])
    if meta.ip_type:
        extra.append(meta.ip_type)
    if extra:
        parts.append(f"{DIM}({' · '.join(extra)}){NC}")
    return " ".join(parts)


def _format_service_cell(item: ServiceProbeResult | None) -> str:
    if item is None or item.status == "na":
        return f"{DIM}—{NC}"
    if item.status == "ok":
        txt = f"✓ {item.country}" if item.country else "✓ доступен"
        return f"{GREEN}{txt}{NC}"
    if item.status == "geoblock":
        txt = f"✗ {item.country}" if item.country else "✗ геоблок"
        return f"{RED}{txt}{NC}"
    if item.status == "ipblock":
        return f"{YELLOW}⊘ блок IP{NC}"
    return f"{DIM}? н/д{NC}"


def _format_geo_cell(item: GeoProbeResult | None) -> str:
    if item is None or item.status == "na":
        return f"{DIM}—{NC}"
    if item.status == "ok":
        return f"{GREEN}✓ {item.country}{NC}"
    if item.status == "limit":
        return f"{YELLOW}⚠ лимит{NC}"
    return f"{RED}✗ {item.detail or 'ошибка'}{NC}"


def _geoip_summary_cell(items: dict[str, GeoProbeResult], verdict: str) -> str:
    if not items:
        return f"{DIM}—{NC}"
    ok_items = [v for v in items.values() if v.status == "ok" and v.country]
    if not ok_items:
        return f"{RED}✗ н/д{NC}"
    target = verdict or ok_items[0].country
    matched = sum(1 for v in ok_items if v.country == target)
    return f"{GREEN}✓ {target} ({matched}/{len(items)}){NC}"


def _geoip_detail_summary(items: dict[str, GeoProbeResult]) -> str:
    limits = sum(1 for v in items.values() if v.status == "limit")
    errs = sum(1 for v in items.values() if v.status == "err")
    parts: list[str] = ["консенсус"]
    if limits:
        parts.append(f"лимит: {limits}")
    if errs:
        parts.append(f"ошибка: {errs}")
    return ", ".join(parts)


def _render_geoip_breakdown(report: IpRegionReport) -> None:
    clear()
    lines: list[str] = []
    if report.has_ipv6:
        lines.append(format_row([("База GeoIP", 18, "left"), ("IPv4", 14, "left"), ("IPv6", 14, "left"), ("Детали (IPv4)", 20, "left")]))
        lines.append("─" * 60)
        for src in GEOIP_SOURCES:
            g4 = report.geoip_v4.get(src)
            g6 = report.geoip_v6.get(src)
            det = g4.detail if g4 and g4.detail else "—"
            lines.append(format_row([(src, 18, "left"), (_format_geo_cell(g4), 14, "left"), (_format_geo_cell(g6), 14, "left"), (f"{DIM}{det}{NC}", 20, "left")]))
    else:
        lines.append(format_row([("База GeoIP", 20, "left"), ("IPv4", 16, "left"), ("Детали", 30, "left")]))
        lines.append("─" * 60)
        for src in GEOIP_SOURCES:
            g4 = report.geoip_v4.get(src)
            det = g4.detail if g4 and g4.detail else "—"
            lines.append(format_row([(src, 20, "left"), (_format_geo_cell(g4), 16, "left"), (f"{DIM}{det}{NC}", 30, "left")]))
    panel("🗺️  ПОДРОБНО ПО GEOIP-БАЗАМ", lines)
    prompt("Нажмите Enter для возврата...")


def _render_region_report(report: IpRegionReport) -> None:
    verdict_str = (
        f"{GREEN}{report.verdict_country}{NC} {DIM}(совпало {report.verdict_votes}/{report.verdict_total}){NC}"
        if report.verdict_country
        else f"{YELLOW}не определён{NC}"
    )
    summary_lines = [
        kv("IPv4:", _format_identity(report.ipv4), label_w=12),
        kv("IPv6:", _format_identity(report.ipv6) if report.has_ipv6 else f"{DIM}не обнаружен{NC}", label_w=12),
        kv("Вердикт:", verdict_str, label_w=12),
    ]
    panel("🌐  IP И РЕГИОН СЕРВИСОВ (ipregion)", summary_lines)

    table_lines: list[str] = []
    if report.has_ipv6:
        table_lines.append(
            format_row([
                ("Сервис", 16, "left"),
                ("IPv4", 14, "left"),
                ("IPv6", 14, "left"),
                ("Детали", 22, "left"),
            ])
        )
        table_lines.append("─" * 60)
        table_lines.append(
            format_row([
                ("GeoIP базы", 16, "left"),
                (_geoip_summary_cell(report.geoip_v4, report.verdict_country), 14, "left"),
                (_geoip_summary_cell(report.geoip_v6, report.verdict_country), 14, "left"),
                (f"{DIM}{_geoip_detail_summary(report.geoip_v4)}{NC}", 22, "left"),
            ])
        )
        for srv in SERVICE_PROBES:
            s4 = report.services_v4.get(srv)
            s6 = report.services_v6.get(srv)
            det = (s4.detail if s4 and s4.detail else "") or (s6.detail if s6 and s6.detail else "")
            table_lines.append(
                format_row([
                    (srv, 16, "left"),
                    (_format_service_cell(s4), 14, "left"),
                    (_format_service_cell(s6), 14, "left"),
                    (f"{DIM}{det or '—'}{NC}", 22, "left"),
                ])
            )
    else:
        table_lines.append(
            format_row([
                ("Сервис", 18, "left"),
                ("Статус (IPv4)", 18, "left"),
                ("Детали", 30, "left"),
            ])
        )
        table_lines.append("─" * 60)
        table_lines.append(
            format_row([
                ("GeoIP базы", 18, "left"),
                (_geoip_summary_cell(report.geoip_v4, report.verdict_country), 18, "left"),
                (f"{DIM}{_geoip_detail_summary(report.geoip_v4)}{NC}", 30, "left"),
            ])
        )
        for srv in SERVICE_PROBES:
            s4 = report.services_v4.get(srv)
            det = s4.detail if s4 and s4.detail else "—"
            table_lines.append(
                format_row([
                    (srv, 18, "left"),
                    (_format_service_cell(s4), 18, "left"),
                    (f"{DIM}{det}{NC}", 30, "left"),
                ])
            )

    if report.attention:
        table_lines.append("─" * 60)
        table_lines.append(f"{YELLOW}Обратите внимание:{NC}")
        for note in report.attention:
            table_lines.append(f"  {DIM}•{NC} {note}")

    panel("📊  ПРОВЕРКА ПЛАТФОРМ И AI", table_lines, wrap=True)


def test_ip_region(app: ApplicationService | None = None) -> None:
    """Run and display multi-source GeoIP, platform, and AI availability report."""
    ops = operations_from_application(app) if app is not None else None
    report: IpRegionReport | None = None

    while True:
        clear()
        if report is None:
            try:
                report = run_function_with_spinner(
                    "Определение IP, GeoIP-баз и доступности AI/сервисов",
                    collect_region_data,
                    operations=ops,
                    timeout=45.0,
                )
            except KeyboardInterrupt:
                return
            except Exception as exc:
                error(f"Ошибка проверки IP/региона: {exc}")
                prompt("\nНажмите Enter для возврата в меню...")
                return

        clear()
        _render_region_report(report)
        choice = menu(
            [
                ("G", "🗺️  Подробно все GeoIP-базы", "Сверка по каждой из 9 баз отдельно"),
                ("R", "🔄 Повторить тест", "Перезапросить GeoIP и платформы"),
                ("0", "↩ Назад", "Возврат в меню тестов"),
            ],
            "ДЕЙСТВИЯ",
        )
        if choice == "0":
            return
        if choice == "G":
            _render_geoip_breakdown(report)
        elif choice == "R":
            report = None


__all__ = [
    "check_service",
    "get_ip_address",
    "probe_http",
    "query_geoip_source",
    "test_ip_region",
]
