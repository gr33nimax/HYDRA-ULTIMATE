"""Network speed (itdoginfo RU iperf3 + multi-stream global CDN) and VPS resource benchmarks."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import re
from typing import Any

from hydra.services.application import ApplicationService
from hydra.services.diagnostic_compatibility import (
    current_diagnostic_operations,
    operations_from_application,
)
from hydra.services.diagnostics import DiagnosticOperations, DiskBenchResult, VpsSystemSnapshot
from hydra.ui._diagnostics.system_checks import (
    ensure_packages,
    format_row,
    run_function_with_spinner,
    run_with_spinner,
)
from hydra.ui.tui import (
    CYAN,
    DIM,
    GREEN,
    NC,
    RED,
    YELLOW,
    _bytes_auto,
    clear,
    error,
    kv,
    menu,
    panel,
    prompt,
    warn,
)


ITDOG_LIST_URL = "https://raw.githubusercontent.com/itdoginfo/russian-iperf3-servers/main/list.yml"


@dataclass(frozen=True)
class RuIperfNode:
    city: str
    provider: str
    host: str
    ports: tuple[int, ...] = (5201, 5202, 5203, 5204, 5205, 5206, 5207, 5208, 5209)
    fallback_host: str = ""
    fallback_ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class RuIperfResult:
    label: str
    port: int
    ping_ms: float | None
    down_mbps: float
    up_mbps: float
    error: str = ""
    used_fallback: bool = False


@dataclass(frozen=True)
class GlobalSpeedResult:
    label: str
    ping_ms: float | None
    down_mbps: float


DEFAULT_RU_NODES: tuple[RuIperfNode, ...] = (
    RuIperfNode("Москва", "Hostkey", "spd-rudp.hostkey.ru", (5204, 5205, 5206, 5207, 5208, 5209)),
    RuIperfNode("Санкт-Петербург", "ЭР-Телеком", "st.spb.ertelecom.ru", (5201, 5202, 5203, 5204, 5205, 5207, 5209)),
    RuIperfNode("Казань", "МТС / ЭР-Т", "kazst.st.mtsws.net", (3333,), "st.kzn.ertelecom.ru", (5202, 5204, 5205, 5206, 5207)),
    RuIperfNode("Екатеринбург", "ЭР-Телеком", "st.ekat.ertelecom.ru", (5201, 5203, 5204, 5205, 5206, 5207)),
    RuIperfNode("Нижний Новгород", "ТТК / ЭР-Т", "speed-nn.vtt.net", (5201,), "st.nn.ertelecom.ru", (5202, 5203, 5204, 5205)),
    RuIperfNode("Самара", "ЭР-Телеком", "st.samara.ertelecom.ru", (5201, 5202, 5203, 5204, 5205)),
    RuIperfNode("Ростов-на-Дону", "ЭР-Телеком", "st.rostov.ertelecom.ru", (5201, 5202, 5203, 5204, 5205)),
    RuIperfNode("Волгоград", "ТТК / ЭР-Т", "speed-vgd.vtt.net", (5201,), "st.volgograd.ertelecom.ru", (5202, 5205, 5206)),
)

GLOBAL_CDN_NODES: tuple[tuple[str, str], ...] = (
    ("Cloudflare (ближайший)", "https://speed.cloudflare.com/__down?bytes=100000000"),
    ("Финляндия · Hetzner HEL", "https://hel1-speed.hetzner.com/100MB.bin"),
    ("Германия · Hetzner FSN", "https://fsn1-speed.hetzner.com/100MB.bin"),
    ("Франция · OVH Europe", "https://proof.ovh.net/files/100Mb.dat"),
    ("США · Hetzner Ashburn", "https://ash-speed.hetzner.com/100MB.bin"),
)


def _ops(operations: DiagnosticOperations | None = None) -> DiagnosticOperations:
    return operations or current_diagnostic_operations()


def _parse_port_spec(raw: str) -> tuple[int, ...]:
    ports: list[int] = []
    for token in re.findall(r"\d+(?:-\d+)?", raw):
        if "-" in token:
            a_s, b_s = token.split("-", 1)
            a, b = int(a_s), int(b_s)
            if 1 <= a <= b <= 65535 and (b - a) <= 32:
                ports.extend(range(a, b + 1))
        else:
            p = int(token)
            if 1 <= p <= 65535:
                ports.append(p)
    return tuple(dict.fromkeys(ports)) or (5201,)


def parse_itdog_list_yml(raw_yml: str) -> tuple[RuIperfNode, ...]:
    """Parse itdoginfo/russian-iperf3-servers list.yml with zero PyYAML dependency."""
    entries: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for raw_line in raw_yml.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("- "):
            if current:
                entries.append(current)
            current = {}
            line = line[2:].strip()
        if current is None:
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            current[k.strip().lower()] = v.strip().strip("'\"")
    if current:
        entries.append(current)

    nodes: list[RuIperfNode] = []
    for item in entries:
        host = item.get("address") or item.get("host") or ""
        if not host:
            continue
        city = item.get("city") or item.get("name") or host
        provider = item.get("name") or "Server"
        ports = _parse_port_spec(item.get("ports") or item.get("port") or "5201-5209")
        fb_host = item.get("fallback") or ""
        nodes.append(
            RuIperfNode(
                city=city,
                provider=provider,
                host=host,
                ports=ports,
                fallback_host=fb_host,
                fallback_ports=(5201, 5202, 5203, 5204, 5205) if fb_host else (),
            )
        )
    return tuple(nodes)


def fetch_ru_iperf_nodes(*, operations: DiagnosticOperations | None = None) -> tuple[RuIperfNode, ...]:
    ops = _ops(operations)
    res = ops.request(ITDOG_LIST_URL, timeout=3.0)
    if res.status == 200 and res.text():
        parsed = parse_itdog_list_yml(res.text())
        if len(parsed) >= 4:
            return parsed
    return DEFAULT_RU_NODES


def _run_iperf_pair(
    host: str,
    ports: tuple[int, ...],
    app: ApplicationService,
    ops: DiagnosticOperations,
) -> tuple[int, float | None, float, float, str]:
    """Try available TCP ports on an iperf3 host, cycling on 'server is busy'."""
    open_ports = [p for p in ports if ops.tcp_connect(host, p, 0.45)]
    if not open_ports:
        return 0, None, 0.0, 0.0, "порты закрыты"

    last_err = "ошибка теста"
    for port in open_ports[:4]:
        ping_ms = ops.tcp_rtt_ms(host, port, timeout=1.0)
        try:
            down_raw = run_with_spinner(
                f"iPerf3 ↓ {host}:{port}",
                ["iperf3", "-c", host, "-p", str(port), "-P", "4", "-t", "4", "-R", "-J"],
                app,
                timeout=15.0,
            )
            down_json = json.loads(down_raw)
            if down_json.get("error"):
                last_err = str(down_json["error"])
                if "busy" in last_err.lower():
                    continue
                break
            down_mbps = float(down_json["end"]["sum_received"]["bits_per_second"]) / 1_000_000.0
        except Exception as exc:
            last_err = str(exc)
            continue

        up_mbps = 0.0
        try:
            up_raw = run_with_spinner(
                f"iPerf3 ↑ {host}:{port}",
                ["iperf3", "-c", host, "-p", str(port), "-P", "4", "-t", "4", "-J"],
                app,
                timeout=15.0,
            )
            up_json = json.loads(up_raw)
            if not up_json.get("error"):
                up_mbps = float(up_json["end"]["sum_sent"]["bits_per_second"]) / 1_000_000.0
        except Exception:
            up_mbps = 0.0

        return port, ping_ms, down_mbps, up_mbps, ""

    return 0, None, 0.0, 0.0, "сервер занят" if "busy" in last_err.lower() else last_err[:24]


def run_ru_iperf_suite(
    nodes: tuple[RuIperfNode, ...],
    app: ApplicationService,
    *,
    limit: int | None = None,
) -> list[RuIperfResult]:
    ops = operations_from_application(app)
    selected = nodes[:limit] if limit else nodes
    results: list[RuIperfResult] = []
    for node in selected:
        port, ping_ms, down, up, err = _run_iperf_pair(node.host, node.ports, app, ops)
        used_fb = False
        if err and node.fallback_host:
            fb_port, fb_ping, fb_down, fb_up, fb_err = _run_iperf_pair(
                node.fallback_host,
                node.fallback_ports or (5201, 5202, 5203),
                app,
                ops,
            )
            if not fb_err:
                port, ping_ms, down, up, err = fb_port, fb_ping, fb_down, fb_up, ""
                used_fb = True
        label = f"{node.city}" + (" (F)" if used_fb else "")
        results.append(
            RuIperfResult(
                label=label,
                port=port,
                ping_ms=ping_ms,
                down_mbps=down,
                up_mbps=up,
                error=err,
                used_fallback=used_fb,
            )
        )
    return results


def run_global_cdn_suite(
    *,
    operations: DiagnosticOperations | None = None,
    streams: int = 6,
) -> list[GlobalSpeedResult]:
    ops = _ops(operations)

    def probe_ping(item: tuple[str, str]) -> float | None:
        host = ops.url_hostname(item[1])
        return ops.tcp_rtt_ms(host, 443, timeout=1.5) if host else None

    with ThreadPoolExecutor(max_workers=len(GLOBAL_CDN_NODES)) as pool:
        pings = list(pool.map(probe_ping, GLOBAL_CDN_NODES))

    results: list[GlobalSpeedResult] = []
    for (label, url), ping_ms in zip(GLOBAL_CDN_NODES, pings):
        mbps = ops.download_speed_multi_mbps(url, streams=streams, timeout=4.0, duration=4.0)
        results.append(GlobalSpeedResult(label=label, ping_ms=ping_ms, down_mbps=mbps))
    return results


def _fmt_speed(mbps: float) -> str:
    if mbps <= 0:
        return f"{RED}ошибка{NC}"
    if mbps >= 1000.0:
        return f"{GREEN}{mbps / 1000.0:.2f} Gbps{NC}"
    color = GREEN if mbps >= 200 else (YELLOW if mbps >= 50 else RED)
    return f"{color}{mbps:.1f} Mbps{NC}"


def _render_speed_panels(
    ru_results: list[RuIperfResult],
    global_results: list[GlobalSpeedResult],
) -> None:
    if ru_results:
        ru_lines = [
            format_row([
                ("Город (РФ)", 20, "left"),
                ("Порт", 6, "left"),
                ("Пинг", 9, "left"),
                ("Приём (↓)", 14, "left"),
                ("Отдача (↑)", 14, "left"),
            ]),
            "─" * 60,
        ]
        for r in ru_results:
            if r.error:
                ru_lines.append(
                    format_row([
                        (r.label, 20, "left"),
                        ("—", 6, "left"),
                        ("—", 9, "left"),
                        (f"{RED}{r.error}{NC}", 30, "left"),
                    ])
                )
            else:
                ru_lines.append(
                    format_row([
                        (r.label, 20, "left"),
                        (str(r.port), 6, "left"),
                        (f"{r.ping_ms:.0f} ms" if r.ping_ms is not None else "—", 9, "left"),
                        (_fmt_speed(r.down_mbps), 14, "left"),
                        (_fmt_speed(r.up_mbps) if r.up_mbps > 0 else f"{DIM}—{NC}", 14, "left"),
                    ])
                )
        panel("🇷🇺  РОССИЯ (iPerf3 · 4 ПОТОКА · БАЗА ITDOGINFO)", ru_lines)

    if global_results:
        gl_lines = [
            format_row([
                ("Локация CDN", 28, "left"),
                ("TCP Пинг", 12, "left"),
                ("Приём (↓ 6 потоков)", 22, "left"),
            ]),
            "─" * 60,
        ]
        for g in global_results:
            gl_lines.append(
                format_row([
                    (g.label, 28, "left"),
                    (f"{g.ping_ms:.1f} ms" if g.ping_ms is not None else "—", 12, "left"),
                    (_fmt_speed(g.down_mbps), 22, "left"),
                ])
            )
        panel("🌍  МИР (HTTPS MULTI-STREAM CDN)", gl_lines)


def test_network_speed(app: ApplicationService) -> None:
    """Interactive RU iPerf3 + Global multi-stream CDN speedtest."""
    ops = operations_from_application(app)
    ru_results: list[RuIperfResult] = []
    global_results: list[GlobalSpeedResult] = []

    while True:
        clear()
        if ru_results or global_results:
            _render_speed_panels(ru_results, global_results)
        else:
            panel(
                "🚀  СКОРОСТЬ КАНАЛА: РФ И МИР",
                [
                    "  • РФ: актуальный список itdoginfo (автоподбор портов + fallback)",
                    "  • Мир: многопоточный HTTPS-замер (Cloudflare / Hetzner / OVH)",
                ],
            )

        choice = menu(
            [
                ("1", "⚡ Быстрый тест (Топ-4 РФ + Мир)", "Москва, СПб, Казань, Екб + 5 мировых CDN"),
                ("2", "🇷🇺 Все города РФ (iPerf3)", "Полный обход списка серверов по РФ"),
                ("3", "🌍 Только Мир (HTTPS CDN)", "Без установки пакетов, 6 потоков"),
                ("0", "↩ Назад", "Возврат в меню тестов"),
            ],
            "ВЫБОР ЗАМЕРА СКОРОСТИ",
        )
        if choice == "0":
            return
        if choice in ("1", "2"):
            if not ensure_packages(["iperf3"], app):
                continue
            nodes = run_function_with_spinner(
                "Загрузка актуального списка iPerf3-серверов РФ (itdoginfo)",
                fetch_ru_iperf_nodes,
                operations=ops,
                timeout=10.0,
            )
            limit = 4 if choice == "1" else 10
            ru_results = run_ru_iperf_suite(nodes, app, limit=limit)
            if choice == "1":
                global_results = run_function_with_spinner(
                    "Многопоточный тест до мировых CDN",
                    run_global_cdn_suite,
                    operations=ops,
                    timeout=45.0,
                )
            else:
                global_results = []
        elif choice == "3":
            ru_results = []
            global_results = run_function_with_spinner(
                "Многопоточный тест до мировых CDN",
                run_global_cdn_suite,
                operations=ops,
                timeout=45.0,
            )


@dataclass(frozen=True)
class VpsBenchmarkReport:
    sys_info: VpsSystemSnapshot
    cpu_single_mbps: float
    cpu_multi_mbps: float
    disk: DiskBenchResult


def collect_vps_benchmark(*, operations: DiagnosticOperations | None = None) -> VpsBenchmarkReport:
    ops = _ops(operations)
    sys_info = ops.vps_system_info()
    cpu_1 = ops.cpu_sha256_mbps(threads=1, duration=1.2)
    cpu_n = ops.cpu_sha256_mbps(threads=sys_info.cpu_cores, duration=1.2) if sys_info.cpu_cores > 1 else cpu_1
    disk = ops.disk_bench(size_mb=64)
    return VpsBenchmarkReport(
        sys_info=sys_info,
        cpu_single_mbps=cpu_1,
        cpu_multi_mbps=cpu_n,
        disk=disk,
    )


def _render_vps_report(report: VpsBenchmarkReport) -> None:
    s = report.sys_info
    ram_str = _bytes_auto(s.ram_total_bytes) if s.ram_total_bytes > 0 else "—"
    swap_str = _bytes_auto(s.swap_total_bytes) if s.swap_total_bytes > 0 else "нет"
    stack_str = f"{s.tcp_cc or '?'} / {s.qdisc or '?'}"
    panel(
        "⚙️  ЖЕЛЕЗО И СЕТЕВОЙ СТЕК VPS",
        [
            kv("CPU:", f"{s.cpu_model} ({s.cpu_cores} vCPU)", label_w=16),
            kv("RAM / Swap:", f"{ram_str} (Swap: {swap_str})", label_w=16),
            kv("Виртуализация:", s.virt_type, label_w=16),
            kv("TCP / qdisc:", stack_str, label_w=16),
        ],
    )

    steal = s.steal_pct
    if steal is None:
        steal_val = "—"
        steal_eval = f"{DIM}не поддерживается{NC}"
    elif steal <= 1.5:
        steal_val = f"{steal:.2f}%"
        steal_eval = f"{GREEN}✓ оверселла нет{NC}"
    elif steal <= 5.0:
        steal_val = f"{steal:.2f}%"
        steal_eval = f"{YELLOW}⚠ умеренный оверселл{NC}"
    else:
        steal_val = f"{steal:.2f}%"
        steal_eval = f"{RED}✗ нода перегружена!{NC}"

    ratio = (report.cpu_multi_mbps / report.cpu_single_mbps) if report.cpu_single_mbps > 0 else 1.0
    cpu1_eval = f"{GREEN}✓ быстрое ядро{NC}" if report.cpu_single_mbps >= 500 else f"{YELLOW}⚠ слабое ядро{NC}"
    cpun_eval = (
        f"{GREEN}✓ x{ratio:.2f} от 1 ядра{NC}"
        if (s.cpu_cores <= 1 or ratio >= s.cpu_cores * 0.65)
        else f"{YELLOW}⚠ x{ratio:.2f} (лимит CPU){NC}"
    )

    if report.disk.error:
        disk_val = "ошибка"
        disk_eval = f"{RED}{report.disk.error[:24]}{NC}"
        iops_val = "—"
        iops_eval = ""
    else:
        dw = report.disk.seq_write_mbps
        disk_val = f"{dw:.0f} MB/s"
        disk_eval = f"{GREEN}✓ NVMe / быстрый SSD{NC}" if dw >= 500 else (f"{YELLOW}⚠ обычный SSD{NC}" if dw >= 150 else f"{RED}✗ медленный диск{NC}")
        iops = report.disk.rand_4k_iops
        iops_val = f"{iops:,}".replace(",", " ")
        iops_eval = f"{GREEN}✓ высокий IOPS{NC}" if iops >= 10_000 else f"{YELLOW}⚠ средний/низкий IOPS{NC}"

    rows = [
        format_row([("Показатель", 24, "left"), ("Результат", 18, "left"), ("Оценка", 24, "left")]),
        "─" * 60,
        format_row([("CPU Steal %", 24, "left"), (steal_val, 18, "left"), (steal_eval, 24, "left")]),
        format_row([("CPU (1 поток SHA256)", 24, "left"), (f"{report.cpu_single_mbps:.0f} MB/s", 18, "left"), (cpu1_eval, 24, "left")]),
        format_row([(f"CPU ({s.cpu_cores} поток.)", 24, "left"), (f"{report.cpu_multi_mbps:.0f} MB/s", 18, "left"), (cpun_eval, 24, "left")]),
        format_row([("Диск (seq write 64MB)", 24, "left"), (disk_val, 18, "left"), (disk_eval, 24, "left")]),
        format_row([("Диск (4K rand IOPS)", 24, "left"), (iops_val, 18, "left"), (iops_eval, 24, "left")]),
    ]
    panel("📊  ПРОИЗВОДИТЕЛЬНОСТЬ И ОВЕРСЕЛЛ", rows)


def test_vps_resources(app: ApplicationService) -> None:
    """Measure CPU Steal %, single/multi CPU SHA256, disk write + 4K IOPS, and TCP BBR."""
    ops = operations_from_application(app)
    report: VpsBenchmarkReport | None = None

    while True:
        clear()
        if report is None:
            try:
                report = run_function_with_spinner(
                    "Замер CPU Steal%, вычислительной мощности и скорости диска",
                    collect_vps_benchmark,
                    operations=ops,
                    timeout=45.0,
                )
            except KeyboardInterrupt:
                return
            except Exception as exc:
                error(f"Ошибка теста VPS: {exc}")
                prompt("\nНажмите Enter...")
                return

        clear()
        _render_vps_report(report)
        choice = menu(
            [
                ("R", "🔄 Повторить замер", "Перезапустить тест CPU, Steal% и диска"),
                ("0", "↩ Назад", "Возврат в меню тестов"),
            ],
            "ДЕЙСТВИЯ",
        )
        if choice == "0":
            return
        if choice == "R":
            report = None


__all__ = [
    "DEFAULT_RU_NODES",
    "GLOBAL_CDN_NODES",
    "collect_vps_benchmark",
    "fetch_ru_iperf_nodes",
    "parse_itdog_list_yml",
    "run_global_cdn_suite",
    "run_ru_iperf_suite",
    "test_network_speed",
    "test_vps_resources",
]
