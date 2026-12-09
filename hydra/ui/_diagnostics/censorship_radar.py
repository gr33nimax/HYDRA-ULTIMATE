"""TSPU radar via RIPE Atlas (from Russian ISPs) and Reality SNI suitability tester."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
import re
from typing import Any

from hydra.services.application import ApplicationService
from hydra.services.diagnostic_compatibility import (
    current_diagnostic_operations,
    operations_from_application,
)
from hydra.services.diagnostics import DiagnosticOperations
from hydra.ui._diagnostics.network_region_data import get_ip_address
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


_ATLAS_API_URL = "https://atlas.ripe.net/api/v2/measurements/"
_DEFAULT_ATLAS_API_KEY = "dbfb4e08-e6fe-4d8c-a180-3a416688e7dc"

_ATLAS_GROUPS: tuple[tuple[str, tuple[int, ...], int], ...] = (
    ("Москва / Центр", (8359, 25513, 12389, 29076, 48347, 50979), 8),
    ("Санкт-Петербург", (35807, 42610, 49505, 8905), 6),
    ("Регионы РФ", (9049, 41668, 31200, 41733, 21127, 43936, 42632, 34123), 10),
    ("Мобильные / прочие РФ", (31133, 25159, 16345, 3216, 44812, 34665, 29497), 8),
)

CANDIDATE_SNIS: tuple[str, ...] = (
    "www.microsoft.com",
    "dl.google.com",
    "www.apple.com",
    "developer.apple.com",
    "aws.amazon.com",
    "www.cloudflare.com",
    "www.amd.com",
    "www.nvidia.com",
)


@dataclass(frozen=True)
class RealityTarget:
    sni: str
    port: int = 443
    source: str = ""


@dataclass(frozen=True)
class SniSuitabilityResult:
    domain: str
    tls13: bool = False
    h2: bool = False
    cert_valid: bool = False
    latency_ms: float = 0.0
    redirect: str = ""
    verdict: str = "bad"  # "great", "warn", "bad"
    note: str = ""
    is_current: bool = False


@dataclass(frozen=True)
class RadarGroupStat:
    name: str
    ok: int
    total: int
    avg_rtt_ms: float | None


@dataclass(frozen=True)
class TspuRadarReport:
    target_ip: str
    port: int
    sni: str
    total_probes: int = 0
    ok_probes: int = 0
    blocked_probes: int = 0
    groups: tuple[RadarGroupStat, ...] = ()
    error: str = ""


def _ops(operations: DiagnosticOperations | None = None) -> DiagnosticOperations:
    return operations or current_diagnostic_operations()


def extract_reality_targets(
    *,
    operations: DiagnosticOperations | None = None,
) -> tuple[RealityTarget, ...]:
    """Read Reality SNI(s) and port strictly from sing-box inbound sections."""
    ops = _ops(operations)
    found: list[RealityTarget] = []
    seen: set[tuple[str, int]] = set()

    cfg_path = "/etc/sing-box/config.json"
    if ops.path_exists(cfg_path):
        try:
            cfg = ops.read_json_file(cfg_path)
            inbounds = cfg.get("inbounds", []) if isinstance(cfg, dict) else []
            for inb in inbounds:
                if not isinstance(inb, dict):
                    continue
                port = int(inb.get("listen_port") or 443)
                tls = inb.get("tls")
                if not isinstance(tls, dict):
                    continue
                reality = tls.get("reality")
                if isinstance(reality, dict) and reality.get("enabled", True):
                    handshake = reality.get("handshake") or {}
                    candidates: list[str] = []
                    if tls.get("server_name"):
                        candidates.append(str(tls["server_name"]))
                    if isinstance(reality.get("server_names"), list):
                        candidates.extend(str(x) for x in reality["server_names"] if x)
                    if isinstance(handshake, dict) and handshake.get("server"):
                        candidates.append(str(handshake["server"]))
                    for sni in candidates:
                        key = (sni.strip(), port)
                        if key[0] and key not in seen:
                            seen.add(key)
                            found.append(RealityTarget(sni=key[0], port=port, source="sing-box"))
        except Exception:
            pass

    return tuple(found)


def check_sni_candidate(
    domain: str,
    *,
    is_current: bool = False,
    operations: DiagnosticOperations | None = None,
) -> SniSuitabilityResult:
    """Verify TLS 1.3, HTTP/2 ALPN, cert validity, latency, and redirects from this VPS."""
    ops = _ops(operations)
    host = domain.strip().lower()
    tls = ops.tls_probe(host, 443, sni=host, alpn=("h2", "http/1.1"), timeout=3.0)
    if not tls.ok:
        return SniSuitabilityResult(
            domain=host,
            tls13=False,
            h2=False,
            cert_valid=tls.cert_valid,
            latency_ms=tls.latency_ms,
            verdict="bad",
            note=tls.error_kind or "нет TLS",
            is_current=is_current,
        )

    tls13 = tls.tls_version == "TLSv1.3"
    h2 = tls.alpn == "h2"
    http = ops.dpi_http_probe(host, 443, path="/", timeout=3.0, target_bytes=4096)
    redirect = ""
    if 300 <= http.status < 400 and http.redirect_url:
        dest_host = ops.url_hostname(http.redirect_url)
        if dest_host and dest_host != host and dest_host != f"www.{host}":
            redirect = dest_host

    if tls13 and h2 and tls.cert_valid and not redirect:
        verdict = "great"
        note = "отличный SNI"
    elif tls13 and tls.cert_valid:
        verdict = "warn"
        note = f"редирект → {redirect}" if redirect else "без HTTP/2"
    else:
        verdict = "bad"
        note = f"только {tls.tls_version}" if not tls13 else "невалидный сертификат"

    return SniSuitabilityResult(
        domain=host,
        tls13=tls13,
        h2=h2,
        cert_valid=tls.cert_valid,
        latency_ms=tls.latency_ms,
        redirect=redirect,
        verdict=verdict,
        note=note,
        is_current=is_current,
    )


def _atlas_api_key(ops: DiagnosticOperations) -> str:
    env_key = ops.env_var("HYDRA_ATLAS_API_KEY", "").strip()
    return env_key or _DEFAULT_ATLAS_API_KEY


def _create_atlas_measurement(
    target_ip: str,
    port: int,
    sni: str,
    ops: DiagnosticOperations,
    api_key: str,
) -> tuple[int | None, dict[int, str], str]:
    probes_spec = [
        {"requested": req, "type": "asn", "value": asn}
        for _gname, asns, per_group in _ATLAS_GROUPS
        for req in [max(1, per_group // len(asns) or 1)]
        for asn in asns
    ]
    # Keep total probes reasonable (~28-32)
    probes_payload = []
    probe_group_map: dict[int, str] = {}
    for gname, asns, cap in _ATLAS_GROUPS:
        # Request 1-2 probes per ASN up to group cap
        per_asn = 2 if len(asns) <= 4 else 1
        for asn in asns:
            probes_payload.append({"requested": per_asn, "type": "asn", "value": asn})
            probe_group_map[asn] = gname
        _ = cap  # informational reference

    desc = f"HYDRA TSPU TLS check ({sni})" if sni else "HYDRA TSPU TCP check"
    definition: dict[str, Any] = {
        "target": target_ip,
        "af": 4,
        "port": port,
        "type": "sslcert" if sni else "ping",
        "description": desc,
        "is_oneoff": True,
        "is_public": False,
        "packets": 3,
    }
    if sni:
        definition["hostname"] = sni
    payload = {"definitions": [definition], "probes": probes_payload}

    res = ops.request(
        f"{_ATLAS_API_URL}?key={api_key}",
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        data=json.dumps(payload).encode("utf-8"),
        timeout=8.0,
    )
    if res.status == 401 or res.status == 403:
        return None, probe_group_map, "RIPE Atlas отклонил API-ключ (задайте HYDRA_ATLAS_API_KEY)"
    if res.status == 429:
        return None, probe_group_map, "превышен лимит RIPE Atlas API (HTTP 429)"
    if res.status >= 400 or res.error_kind:
        return None, probe_group_map, f"ошибка RIPE Atlas ({res.error_kind or res.status})"

    try:
        data = json.loads(res.text())
        msm_ids = data.get("measurements") or []
        if not msm_ids:
            return None, probe_group_map, "RIPE Atlas не создал измерение"
        return int(msm_ids[0]), probe_group_map, ""
    except Exception as exc:
        return None, probe_group_map, f"некорректный ответ RIPE Atlas: {exc}"


def _probe_asn_map(probe_ids: list[int], ops: DiagnosticOperations, api_key: str) -> dict[int, int]:
    """Fetch ASN for probe IDs returned in measurement results."""
    if not probe_ids:
        return {}
    ids_csv = ",".join(str(p) for p in probe_ids[:50])
    res = ops.request(
        f"https://atlas.ripe.net/api/v2/probes/?id__in={ids_csv}&fields=id,asn_v4&key={api_key}",
        headers={"Accept": "application/json"},
        timeout=5.0,
    )
    if res.status != 200:
        return {}
    try:
        data = json.loads(res.text())
        return {
            int(item["id"]): int(item["asn_v4"])
            for item in data.get("results", [])
            if item.get("id") and item.get("asn_v4")
        }
    except Exception:
        return {}


def run_tspu_radar(
    target_ip: str,
    *,
    port: int = 443,
    sni: str = "",
    operations: DiagnosticOperations | None = None,
) -> TspuRadarReport:
    """Run one-off RIPE Atlas TSPU reachability test from Russian ISPs."""
    ops = _ops(operations)
    if not target_ip:
        return TspuRadarReport(target_ip="", port=port, sni=sni, error="внешний IPv4 не определён")

    api_key = _atlas_api_key(ops)
    msm_id, asn_group_map, err = _create_atlas_measurement(target_ip, port, sni, ops, api_key)
    if err or msm_id is None:
        return TspuRadarReport(target_ip=target_ip, port=port, sni=sni, error=err or "нет ID измерения")

    results_list: list[dict[str, Any]] = []
    result_url = f"{_ATLAS_API_URL}{msm_id}/results/?key={api_key}"
    for _ in range(12):
        ops.sleep(2.0)
        res = ops.request(result_url, headers={"Accept": "application/json"}, timeout=5.0)
        if res.status == 200:
            try:
                parsed = json.loads(res.text())
                if isinstance(parsed, list) and len(parsed) >= 12:
                    results_list = parsed
                    break
                if isinstance(parsed, list) and parsed:
                    results_list = parsed
            except Exception:
                continue

    if not results_list:
        return TspuRadarReport(
            target_ip=target_ip,
            port=port,
            sni=sni,
            error="пробы РФ не успели прислать ответ (таймаут RIPE Atlas)",
        )

    probe_ids = [int(item["prb_id"]) for item in results_list if item.get("prb_id")]
    probe_to_asn = _probe_asn_map(probe_ids, ops, api_key)

    group_buckets: dict[str, list[float | None]] = {name: [] for name, _asns, _cap in _ATLAS_GROUPS}
    total = 0
    ok_count = 0

    for item in results_list:
        total += 1
        prb_id = int(item.get("prb_id") or 0)
        asn = probe_to_asn.get(prb_id, 0)
        gname = asn_group_map.get(asn, "Мобильные / прочие РФ")

        # Determine probe success + RTT for either sslcert or ping
        rtt: float | None = None
        if "err" in item or "alert" in item:
            ok = False
        elif sni:
            ok = bool(item.get("cert") or item.get("rt") is not None)
            if isinstance(item.get("rt"), (int, float)):
                rtt = float(item["rt"])
        else:
            rcvd = int(item.get("rcvd") or 0)
            ok = rcvd > 0
            if isinstance(item.get("avg"), (int, float)) and item["avg"] > 0:
                rtt = float(item["avg"])

        if ok:
            ok_count += 1
            group_buckets.setdefault(gname, []).append(rtt if rtt is not None else 0.0)
        else:
            group_buckets.setdefault(gname, []).append(None)

    groups: list[RadarGroupStat] = []
    for name, _asns, _cap in _ATLAS_GROUPS:
        vals = group_buckets.get(name, [])
        if not vals:
            continue
        ok_vals = [v for v in vals if v is not None]
        pos_rtts = [v for v in ok_vals if v > 0]
        avg_rtt = (sum(pos_rtts) / len(pos_rtts)) if pos_rtts else None
        groups.append(RadarGroupStat(name=name, ok=len(ok_vals), total=len(vals), avg_rtt_ms=avg_rtt))

    return TspuRadarReport(
        target_ip=target_ip,
        port=port,
        sni=sni,
        total_probes=total,
        ok_probes=ok_count,
        blocked_probes=total - ok_count,
        groups=tuple(groups),
    )


def _verdict_label(res: SniSuitabilityResult) -> str:
    if res.verdict == "great":
        return f"{GREEN}✓ {res.note}{NC}"
    if res.verdict == "warn":
        return f"{YELLOW}⚠ {res.note}{NC}"
    return f"{RED}✗ {res.note}{NC}"


def _render_sni_panel(results: list[SniSuitabilityResult]) -> None:
    lines = [
        format_row([
            ("Домен SNI", 23, "left"),
            ("TLS 1.3", 8, "left"),
            ("H2", 5, "left"),
            ("Пинг", 9, "left"),
            ("Вердикт", 18, "left"),
        ]),
        "─" * 60,
    ]
    for item in results:
        tag = f"{item.domain} *" if item.is_current else item.domain
        t13 = f"{GREEN}✓{NC}" if item.tls13 else f"{RED}✗{NC}"
        h2 = f"{GREEN}✓{NC}" if item.h2 else f"{YELLOW}✗{NC}"
        ping_s = f"{item.latency_ms:.1f} ms" if item.latency_ms > 0 else "—"
        lines.append(
            format_row([
                (tag, 23, "left"),
                (t13, 8, "left"),
                (h2, 5, "left"),
                (ping_s, 9, "left"),
                (_verdict_label(item), 18, "left"),
            ])
        )
    panel("🔐  ПРОВЕРКА REALITY SNI (ОТ ЭТОГО VPS)", lines)


def _render_radar_panel(radar: TspuRadarReport) -> None:
    if radar.error:
        panel(
            "📡  ТСПУ-РАДАР ИЗ РФ (RIPE ATLAS)",
            [f"{RED}✗ {radar.error}{NC}"],
        )
        return

    lines = [
        format_row([("Провайдеры РФ", 26, "left"), ("Успешно", 12, "left"), ("Сред. RTT", 12, "left"), ("Статус", 16, "left")]),
        "─" * 60,
    ]
    for grp in radar.groups:
        rtt_str = f"{grp.avg_rtt_ms:.0f} ms" if grp.avg_rtt_ms is not None else "—"
        if grp.ok == grp.total:
            st = f"{GREEN}✓ доступен{NC}"
        elif grp.ok > 0:
            st = f"{YELLOW}⚠ потери{NC}"
        else:
            st = f"{RED}✗ недоступен{NC}"
        lines.append(
            format_row([
                (grp.name, 26, "left"),
                (f"{grp.ok} / {grp.total}", 12, "left"),
                (rtt_str, 12, "left"),
                (st, 16, "left"),
            ])
        )
    lines.append("─" * 60)
    ratio = (radar.ok_probes / radar.total_probes) if radar.total_probes else 0.0
    if ratio >= 0.85:
        verdict = f"{GREEN}✓ Доступность из РФ отличная ({radar.ok_probes}/{radar.total_probes}){NC}"
    elif ratio >= 0.5:
        verdict = f"{YELLOW}⚠ Частичные блокировки / потери ({radar.ok_probes}/{radar.total_probes}){NC}"
    else:
        verdict = f"{RED}✗ Сервер массово недоступен из РФ ({radar.ok_probes}/{radar.total_probes}){NC}"
    lines.append(verdict)
    panel("📡  ТСПУ-РАДАР ИЗ РФ (RIPE ATLAS)", lines)


def test_tspu_and_sni(app: ApplicationService | None = None) -> None:
    """Interactive Reality SNI suitability checker + on-demand RIPE Atlas РФ TSPU radar."""
    ops = operations_from_application(app) if app is not None else current_diagnostic_operations()

    targets = extract_reality_targets(operations=ops)
    server_ip = run_function_with_spinner(
        "Определение внешнего IPv4 сервера",
        get_ip_address,
        4,
        operations=ops,
        timeout=15.0,
    )
    active_target = targets[0] if targets else RealityTarget(sni="", port=443 if ops.port_occupied(443) else 443)

    # Check active SNI + top candidate SNIs cleanly right away (fast ~2s)
    def initial_sni_scan() -> list[SniSuitabilityResult]:
        current_set = {t.sni for t in targets}
        domains = list(current_set) + [d for d in CANDIDATE_SNIS[:5] if d not in current_set]
        with ThreadPoolExecutor(max_workers=8) as pool:
            return list(pool.map(lambda d: check_sni_candidate(d, is_current=(d in current_set), operations=ops), domains))

    sni_results: list[SniSuitabilityResult] = run_function_with_spinner(
        "Проверка TLS 1.3 и HTTP/2 для Reality SNI",
        initial_sni_scan,
        timeout=25.0,
    )
    radar_report: TspuRadarReport | None = None

    while True:
        clear()
        sni_info = ", ".join(f"{t.sni}:{t.port}" for t in targets) if targets else f"{DIM}Reality inbound не обнаружен{NC}"
        panel(
            "📡  ТСПУ-РАДАР И ПРОВЕРКА SNI",
            [
                kv("Внешний IPv4:", server_ip or f"{RED}не определён{NC}", label_w=18),
                kv("Reality SNI:", sni_info, label_w=18),
            ],
        )
        if sni_results:
            _render_sni_panel(sni_results)
        if radar_report is not None:
            _render_radar_panel(radar_report)

        choice = menu(
            [
                ("1", "📡 Запустить ТСПУ-радар по РФ (RIPE Atlas)", "Проверка IP/порта с провайдеров РФ (~15-25 сек)"),
                ("2", "🔍 Проверить популярные SNI", "Полный список кандидатов под Reality (TLS 1.3 + H2)"),
                ("3", "✏️  Проверить свой SNI-домен", "Оценить любой домен как цель маскировки"),
                ("0", "↩ Назад", "Возврат в меню тестов"),
            ],
            "ДЕЙСТВИЯ",
        )
        if choice == "0":
            return
        if choice == "1":
            try:
                radar_report = run_function_with_spinner(
                    "Опрос российских провайдеров через RIPE Atlas",
                    run_tspu_radar,
                    server_ip,
                    port=active_target.port,
                    sni=active_target.sni,
                    operations=ops,
                    timeout=45.0,
                )
            except KeyboardInterrupt:
                warn("Опрос RIPE Atlas отменён.")
            except Exception as exc:
                error(f"Ошибка ТСПУ-радара: {exc}")
                prompt("\nНажмите Enter...")
        elif choice == "2":
            def full_scan() -> list[SniSuitabilityResult]:
                current_set = {t.sni for t in targets}
                domains = list(current_set) + [d for d in CANDIDATE_SNIS if d not in current_set]
                with ThreadPoolExecutor(max_workers=8) as pool:
                    return list(pool.map(lambda d: check_sni_candidate(d, is_current=(d in current_set), operations=ops), domains))

            sni_results = run_function_with_spinner("Сканирование кандидатов SNI", full_scan, timeout=30.0)
        elif choice == "3":
            custom = ask("Введите домен для проверки SNI (например www.apple.com):")
            if custom:
                res = run_function_with_spinner(
                    f"Проверка {custom}",
                    check_sni_candidate,
                    custom,
                    operations=ops,
                    timeout=15.0,
                )
                sni_results = [res] + [item for item in sni_results if item.domain != res.domain]


__all__ = [
    "CANDIDATE_SNIS",
    "check_sni_candidate",
    "extract_reality_targets",
    "run_tspu_radar",
    "test_tspu_and_sni",
]
