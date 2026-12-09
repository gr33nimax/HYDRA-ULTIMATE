"""DPI, TCP 16-20KB drop, DNS spoofing, DoH/DoT, and Telegram DC checks."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
from typing import Iterable

from hydra.services.application import ApplicationService
from hydra.services.diagnostic_compatibility import (
    current_diagnostic_operations,
    operations_from_application,
)
from hydra.services.diagnostics import DiagnosticOperations
from hydra.ui._diagnostics.system_checks import format_row, run_function_with_spinner
from hydra.ui.tui import (
    CYAN,
    DIM,
    GREEN,
    NC,
    RED,
    YELLOW,
    ask,
    clear,
    error,
    kv,
    menu,
    panel,
    prompt,
    warn,
)


RKN_STUB_IPS = frozenset({
    "195.82.146.214",
    "195.82.146.50",
    "127.0.0.1",
    "0.0.0.0",
    "10.0.0.1",
    "192.168.0.1",
})

DPI_DOMAINS: tuple[str, ...] = (
    "youtube.com",
    "discord.com",
    "x.com",
    "instagram.com",
    "facebook.com",
    "rutracker.org",
    "meduza.io",
    "torproject.org",
    "proton.me",
    "signal.org",
    "linkedin.com",
    "soundcloud.com",
)

CDN_16K_TARGETS: tuple[tuple[str, str, str], ...] = (
    ("Cloudflare", "speed.cloudflare.com", "/__down?bytes=40960"),
    ("Hetzner HEL", "hel1-speed.hetzner.com", "/100MB.bin"),
    ("OVH Europe", "proof.ovh.net", "/files/100Mb.dat"),
    ("Fastly CDN", "www.fastly.com", "/"),
)

FOREIGN_DOMAINS: tuple[str, ...] = (
    "chatgpt.com",
    "claude.ai",
    "gemini.google.com",
    "spotify.com",
    "netflix.com",
    "twitch.tv",
)

TELEGRAM_DCS: tuple[tuple[str, str], ...] = (
    ("DC1 (US)", "149.154.175.53"),
    ("DC2 (NL)", "149.154.167.51"),
    ("DC3 (US)", "149.154.175.100"),
    ("DC4 (NL)", "149.154.167.91"),
    ("DC5 (SG)", "91.108.56.130"),
)


@dataclass(frozen=True)
class DnsCheckRow:
    name: str
    status: str  # "ok", "spoof", "blocked", "warn"
    detail: str


@dataclass(frozen=True)
class TelegramDcRow:
    name: str
    ip: str
    ok: bool
    rtt_ms: float
    detail: str


@dataclass(frozen=True)
class DomainDpiRow:
    target: str
    status: str  # "ok", "dpi_block", "dpi_16k", "geoblock", "antibot", "timeout", "dns_err"
    diagnosis: str
    latency_ms: float = 0.0
    bytes_read: int = 0


@dataclass(frozen=True)
class CensorshipReport:
    ip_version: int = 4
    dns_rows: tuple[DnsCheckRow, ...] = ()
    tg_rows: tuple[TelegramDcRow, ...] = ()
    cdn_16k_rows: tuple[DomainDpiRow, ...] = ()
    dpi_rows: tuple[DomainDpiRow, ...] = ()
    foreign_rows: tuple[DomainDpiRow, ...] = ()


def _ops(operations: DiagnosticOperations | None = None) -> DiagnosticOperations:
    return operations or current_diagnostic_operations()


def _doh_a_records(domain: str, ops: DiagnosticOperations) -> tuple[tuple[str, ...], float, str]:
    for name, url in (
        ("Cloudflare DoH", f"https://cloudflare-dns.com/dns-query?name={domain}&type=A"),
        ("Google DoH", f"https://dns.google/resolve?name={domain}&type=A"),
    ):
        res = ops.request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": "hydra-diag/2.0"},
            timeout=2.5,
        )
        if res.status == 200:
            try:
                data = json.loads(res.text())
                ips = tuple(
                    str(ans.get("data"))
                    for ans in data.get("Answer", [])
                    if ans.get("type") == 1 and ans.get("data")
                )
                return ips, res.latency_ms, name
            except Exception:
                continue
    return (), 0.0, ""


def check_dns_integrity(
    *,
    operations: DiagnosticOperations | None = None,
) -> tuple[DnsCheckRow, ...]:
    """Compare UDP/53 DNS answers against DoH and verify DoH/DoT reachability."""
    ops = _ops(operations)
    rows: list[DnsCheckRow] = []

    test_domain = "rutracker.org"
    doh_ips, doh_ms, doh_name = _doh_a_records(test_domain, ops)
    udp_ips, udp_ms, udp_err = ops.dns_udp_query("1.1.1.1", test_domain, timeout=2.0)

    if any(ip in RKN_STUB_IPS for ip in udp_ips):
        rows.append(DnsCheckRow("UDP/53 (1.1.1.1)", "spoof", f"подмена заглушкой ({udp_ips[0]})"))
    elif udp_err:
        rows.append(DnsCheckRow("UDP/53 (1.1.1.1)", "blocked", f"ошибка/таймаут ({udp_err})"))
    elif doh_ips and udp_ips and not (set(udp_ips) & set(doh_ips)):
        # Check prefix /24 overlap because Anycast/CDN can return adjacent IPs
        udp_net = {ip.rsplit(".", 1)[0] for ip in udp_ips if "." in ip}
        doh_net = {ip.rsplit(".", 1)[0] for ip in doh_ips if "." in ip}
        if udp_net & doh_net:
            rows.append(DnsCheckRow("UDP/53 (1.1.1.1)", "ok", f"совпадает с DoH ({udp_ms:.0f} ms)"))
        else:
            rows.append(DnsCheckRow("UDP/53 (1.1.1.1)", "warn", f"отличается от DoH: {udp_ips[0]} != {doh_ips[0]}"))
    elif udp_ips:
        rows.append(DnsCheckRow("UDP/53 (1.1.1.1)", "ok", f"чистый ({udp_ms:.0f} ms)"))
    else:
        rows.append(DnsCheckRow("UDP/53 (1.1.1.1)", "warn", "пустой ответ"))

    if doh_name:
        rows.append(DnsCheckRow("DoH (CF / Google)", "ok", f"{doh_name} OK ({doh_ms:.0f} ms)"))
    else:
        rows.append(DnsCheckRow("DoH (CF / Google)", "blocked", "DoH недоступен"))

    dot_cf = ops.tls_probe("1.1.1.1", 853, sni="cloudflare-dns.com", timeout=2.0)
    dot_gg = ops.tls_probe("8.8.8.8", 853, sni="dns.google", timeout=2.0)
    if dot_cf.ok or dot_gg.ok:
        best = dot_cf if dot_cf.ok else dot_gg
        rows.append(DnsCheckRow("DoT (853/tcp)", "ok", f"{best.tls_version or 'TLS'} ({best.latency_ms:.0f} ms)"))
    else:
        rows.append(DnsCheckRow("DoT (853/tcp)", "blocked", dot_cf.error_kind or "заблокирован"))

    return tuple(rows)


def check_telegram_dcs(
    *,
    operations: DiagnosticOperations | None = None,
) -> tuple[TelegramDcRow, ...]:
    """Probe Telegram Production DCs with an obfuscated MTProto init handshake."""
    ops = _ops(operations)

    def probe_one(item: tuple[str, str]) -> TelegramDcRow:
        name, ip = item
        ok, rtt, detail = ops.mtproto_tg_probe(ip, 443, timeout=2.5)
        return TelegramDcRow(name=name, ip=ip, ok=ok, rtt_ms=rtt, detail=detail)

    with ThreadPoolExecutor(max_workers=5) as pool:
        return tuple(pool.map(probe_one, TELEGRAM_DCS))


def classify_dpi_probe(
    target: str,
    *,
    path: str = "/",
    ip_version: int = 4,
    operations: DiagnosticOperations | None = None,
) -> DomainDpiRow:
    """Probe domain with TLS + 32KB read and classify DPI/16KB/WAF/geoblock."""
    ops = _ops(operations)
    host = target.strip().split("/")[0].split(":")[0]
    res = ops.dpi_http_probe(host, 443, path=path, timeout=4.0, target_bytes=32_768, ip_version=ip_version)

    if res.aborted_16k or res.error_kind in ("timeout_16k", "reset_16k"):
        kb = res.bytes_read / 1024.0
        return DomainDpiRow(
            target=target,
            status="dpi_16k",
            diagnosis=f"обрыв на {kb:.1f} KB (TCP 16-20KB DPI)",
            latency_ms=res.latency_ms,
            bytes_read=res.bytes_read,
        )
    if res.error_kind == "dns":
        return DomainDpiRow(target=target, status="dns_err", diagnosis="DNS не резолвится")
    if res.error_kind in ("reset", "refused"):
        return DomainDpiRow(target=target, status="dpi_block", diagnosis=f"TCP {res.error_kind} (блок DPI)")
    if res.error_kind == "tls":
        return DomainDpiRow(target=target, status="dpi_block", diagnosis="TLS/SNI обрыв (DPI)")
    if res.error_kind == "timeout":
        return DomainDpiRow(target=target, status="timeout", diagnosis="таймаут (фильтрация по IP/SNI)")

    if res.status == 451:
        return DomainDpiRow(target=target, status="geoblock", diagnosis="HTTP 451 (блок по закону/стране)", latency_ms=res.latency_ms)
    if res.status == 403:
        return DomainDpiRow(target=target, status="antibot", diagnosis="HTTP 403 (Cloudflare / WAF антибот)", latency_ms=res.latency_ms)
    if 100 <= res.status < 400:
        redir = f" → {res.redirect_url[:24]}" if (300 <= res.status < 400 and res.redirect_url) else ""
        return DomainDpiRow(
            target=target,
            status="ok",
            diagnosis=f"HTTP {res.status} ({res.latency_ms:.0f} ms){redir}",
            latency_ms=res.latency_ms,
            bytes_read=res.bytes_read,
        )
    if res.status >= 400:
        return DomainDpiRow(
            target=target,
            status="ok",
            diagnosis=f"ответ сервера HTTP {res.status} ({res.latency_ms:.0f} ms)",
            latency_ms=res.latency_ms,
            bytes_read=res.bytes_read,
        )
    return DomainDpiRow(target=target, status="timeout", diagnosis=res.error_detail or "нет ответа")


def collect_censorship_report(
    *,
    ip_version: int = 4,
    include_domains: bool = True,
    custom_domains: Iterable[str] = (),
    operations: DiagnosticOperations | None = None,
) -> CensorshipReport:
    """Run DNS integrity, Telegram DC, CDN 16-20KB, and site DPI checks."""
    ops = _ops(operations)
    custom_list = tuple(d.strip() for d in custom_domains if d.strip())

    with ThreadPoolExecutor(max_workers=12) as pool:
        dns_fut = pool.submit(check_dns_integrity, operations=ops)
        tg_fut = pool.submit(check_telegram_dcs, operations=ops)

        cdn_futs = (
            [pool.submit(classify_dpi_probe, label, path=path, ip_version=ip_version, operations=ops) for label, _host, path in CDN_16K_TARGETS]
            if include_domains and not custom_list
            else []
        )
        # Keep host lookup clean by mapping host directly for CDN targets
        if include_domains and not custom_list:
            cdn_futs = [
                (label, pool.submit(classify_dpi_probe, host, path=path, ip_version=ip_version, operations=ops))
                for label, host, path in CDN_16K_TARGETS
            ]
        else:
            cdn_futs = []

        if custom_list:
            dpi_futs = [pool.submit(classify_dpi_probe, dom, ip_version=ip_version, operations=ops) for dom in custom_list]
            foreign_futs = []
        elif include_domains:
            dpi_futs = [pool.submit(classify_dpi_probe, dom, ip_version=ip_version, operations=ops) for dom in DPI_DOMAINS]
            foreign_futs = [pool.submit(classify_dpi_probe, dom, ip_version=ip_version, operations=ops) for dom in FOREIGN_DOMAINS]
        else:
            dpi_futs = []
            foreign_futs = []

        dns_rows = dns_fut.result()
        tg_rows = tg_fut.result()
        cdn_rows = tuple(
            DomainDpiRow(
                target=label,
                status=row.status,
                diagnosis=row.diagnosis,
                latency_ms=row.latency_ms,
                bytes_read=row.bytes_read,
            )
            for label, fut in cdn_futs
            for row in (fut.result(),)
        )
        dpi_rows = tuple(f.result() for f in dpi_futs)
        foreign_rows = tuple(f.result() for f in foreign_futs)

    return CensorshipReport(
        ip_version=ip_version,
        dns_rows=dns_rows,
        tg_rows=tg_rows,
        cdn_16k_rows=cdn_rows,
        dpi_rows=dpi_rows,
        foreign_rows=foreign_rows,
    )


def _status_badge(status: str) -> str:
    if status == "ok":
        return f"{GREEN}✓ доступен{NC}"
    if status == "antibot":
        return f"{YELLOW}⊘ антибот WAF{NC}"
    if status == "dpi_16k":
        return f"{RED}✗ TCP 16KB DPI{NC}"
    if status == "dpi_block":
        return f"{RED}✗ блок DPI{NC}"
    if status == "geoblock":
        return f"{RED}✗ геоблок{NC}"
    if status == "spoof":
        return f"{RED}✗ подмена DNS{NC}"
    if status == "blocked":
        return f"{RED}✗ закрыт{NC}"
    if status == "warn":
        return f"{YELLOW}⚠ расхождение{NC}"
    if status == "dns_err":
        return f"{RED}✗ ошибка DNS{NC}"
    return f"{YELLOW}? таймаут{NC}"


def _render_censorship_report(report: CensorshipReport) -> None:
    dns_lines = [
        format_row([("Резолвер", 20, "left"), ("Статус", 16, "left"), ("Детали", 32, "left")]),
        "─" * 60,
    ]
    for row in report.dns_rows:
        dns_lines.append(
            format_row([
                (row.name, 20, "left"),
                (_status_badge(row.status), 16, "left"),
                (f"{DIM}{row.detail}{NC}", 32, "left"),
            ])
        )
    dns_lines.append("─" * 60)
    dns_lines.append(f"{CYAN}Telegram DC (MTProto handshake):{NC}")
    for dc in report.tg_rows:
        st = f"{GREEN}✓ {dc.rtt_ms:.0f} ms{NC}" if dc.ok else f"{RED}✗ {dc.detail}{NC}"
        dns_lines.append(
            format_row([
                (dc.name, 14, "left"),
                (f"{DIM}{dc.ip}{NC}", 18, "left"),
                (st, 16, "left"),
                (f"{DIM}{dc.detail}{NC}", 18, "left"),
            ])
        )
    panel(f"🛡️  DNS И TELEGRAM DC (IPv{report.ip_version})", dns_lines)

    if report.cdn_16k_rows:
        cdn_lines = [
            format_row([("CDN / Хостер", 18, "left"), ("Статус", 16, "left"), ("Тест TCP 16-20KB", 34, "left")]),
            "─" * 60,
        ]
        for row in report.cdn_16k_rows:
            cdn_lines.append(
                format_row([
                    (row.target, 18, "left"),
                    (_status_badge(row.status), 16, "left"),
                    (f"{DIM}{row.diagnosis}{NC}", 34, "left"),
                ])
            )
        panel("📦  ТЕСТ ОБРЫВА 16–20KB (CDN / ХОСТЕРЫ)", cdn_lines)

    if report.dpi_rows:
        dpi_lines = [
            format_row([("Домен", 22, "left"), ("Статус", 16, "left"), ("Диагноз", 30, "left")]),
            "─" * 60,
        ]
        for row in report.dpi_rows:
            dpi_lines.append(
                format_row([
                    (row.target, 22, "left"),
                    (_status_badge(row.status), 16, "left"),
                    (f"{DIM}{row.diagnosis}{NC}", 30, "left"),
                ])
            )
        if report.foreign_rows:
            dpi_lines.append("─" * 60)
            dpi_lines.append(f"{CYAN}Зарубежные / AI платформы:{NC}")
            for row in report.foreign_rows:
                dpi_lines.append(
                    format_row([
                        (row.target, 22, "left"),
                        (_status_badge(row.status), 16, "left"),
                        (f"{DIM}{row.diagnosis}{NC}", 30, "left"),
                    ])
                )
        panel(f"🌐  ДОСТУПНОСТЬ САЙТОВ И DPI (IPv{report.ip_version})", dpi_lines)


def test_censorcheck(
    app: ApplicationService | None = None,
    *,
    ip_version: int = 4,
) -> None:
    """Interactive DPI, DNS spoofing, Telegram DC, and 16-20KB drop diagnostics."""
    ops = operations_from_application(app) if app is not None else current_diagnostic_operations()
    has_ipv6 = ops.ipv6_available()
    current_v = ip_version if (ip_version == 4 or has_ipv6) else 4
    report: CensorshipReport | None = None
    custom_targets: tuple[str, ...] = ()
    include_domains = True

    while True:
        clear()
        if report is None:
            try:
                report = run_function_with_spinner(
                    f"Проверка DNS, Telegram DC и DPI-фильтров (IPv{current_v})",
                    collect_censorship_report,
                    ip_version=current_v,
                    include_domains=include_domains,
                    custom_domains=custom_targets,
                    operations=ops,
                    timeout=60.0,
                )
            except KeyboardInterrupt:
                return
            except Exception as exc:
                error(f"Ошибка проверки блокировок: {exc}")
                prompt("\nНажмите Enter для возврата...")
                return

        clear()
        _render_censorship_report(report)
        opts: list[tuple[str, str, str]] = [
            ("1", "🔄 Полный тест (DNS + TG + 16KB + DPI)", "Прогнать все списки заново"),
            ("2", "🔎 Проверить свой домен", "Указать один или несколько доменов через запятую"),
            ("3", "📡 Только DNS и Telegram DC", "Быстрая проверка без скана сайтов"),
        ]
        if has_ipv6:
            alt = 6 if current_v == 4 else 4
            opts.append(("V", f"🔀 Переключить на IPv{alt}", f"Сейчас выбран IPv{current_v}"))
        opts.append(("0", "↩ Назад", "Возврат в меню тестов"))

        choice = menu(opts, "УПРАВЛЕНИЕ ПРОВЕРКОЙ")
        if choice == "0":
            return
        if choice == "1":
            custom_targets = ()
            include_domains = True
            report = None
        elif choice == "2":
            raw = ask("Введите домен (или несколько через запятую):")
            if raw:
                custom_targets = tuple(part.strip() for part in raw.split(",") if part.strip())
                include_domains = True
                report = None
        elif choice == "3":
            custom_targets = ()
            include_domains = False
            report = None
        elif choice == "V" and has_ipv6:
            current_v = 6 if current_v == 4 else 4
            report = None


__all__ = [
    "CDN_16K_TARGETS",
    "DPI_DOMAINS",
    "FOREIGN_DOMAINS",
    "RKN_STUB_IPS",
    "TELEGRAM_DCS",
    "check_dns_integrity",
    "check_telegram_dcs",
    "classify_dpi_probe",
    "collect_censorship_report",
    "test_censorcheck",
]
