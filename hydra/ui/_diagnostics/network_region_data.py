"""IP geolocation, ASN metadata, and platform/AI reachability collectors."""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import ipaddress
import json
import re
from typing import Mapping

from hydra.services.diagnostic_compatibility import current_diagnostic_operations
from hydra.services.diagnostics import DiagnosticOperations, HttpProbeResult


BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

GEOIP_SOURCES: tuple[str, ...] = (
    "CLOUDFLARE",
    "IPINFO_IO",
    "IP_API",
    "IPWHO_IS",
    "IP_SB",
    "IPAPI_CO",
    "RIPE_STAT",
    "DB_IP",
    "IFCONFIG_CO",
)

SERVICE_PROBES: tuple[str, ...] = (
    "Cloudflare",
    "Google",
    "YouTube",
    "YouTube Ads",
    "Netflix",
    "ChatGPT",
    "Claude",
    "Gemini",
    "Spotify",
    "Steam",
)

GEMINI_BLOCKED_COUNTRIES = frozenset({"RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU"})


@dataclass(frozen=True)
class GeoProbeResult:
    """Single GeoIP database lookup result without silent cross-provider fallbacks."""

    source: str
    status: str  # "ok", "limit", "err", "na"
    country: str = ""
    detail: str = ""


@dataclass(frozen=True)
class ServiceProbeResult:
    """Single platform/AI/CDN availability result."""

    service: str
    status: str  # "ok", "geoblock", "ipblock", "unknown", "na"
    country: str = ""
    detail: str = ""


@dataclass(frozen=True)
class IpIdentity:
    """Exit IPv4/IPv6 identity with ASN and network classification."""

    ip: str = ""
    asn: str = ""
    org: str = ""
    country: str = ""
    ip_type: str = ""  # Hosting / ISP / Mobile / Proxy


@dataclass(frozen=True)
class IpRegionReport:
    """Aggregated IP, GeoIP, platform, AI, and attention report."""

    ipv4: IpIdentity = field(default_factory=IpIdentity)
    ipv6: IpIdentity | None = None
    has_ipv6: bool = False
    geoip_v4: dict[str, GeoProbeResult] = field(default_factory=dict)
    geoip_v6: dict[str, GeoProbeResult] = field(default_factory=dict)
    services_v4: dict[str, ServiceProbeResult] = field(default_factory=dict)
    services_v6: dict[str, ServiceProbeResult] = field(default_factory=dict)
    verdict_country: str = ""
    verdict_votes: int = 0
    verdict_total: int = 0
    attention: tuple[str, ...] = ()


def _ops(operations: DiagnosticOperations | None = None) -> DiagnosticOperations:
    return operations or current_diagnostic_operations()


def probe_http(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: str | bytes | None = None,
    timeout: float = 3.0,
    verify_tls: bool = True,
    ip_version: int | None = None,
    operations: DiagnosticOperations | None = None,
) -> HttpProbeResult:
    req_headers: dict[str, str] = {"User-Agent": BROWSER_UA}
    if headers:
        req_headers.update(dict(headers))
    data: bytes | None = None
    if body is not None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json"
    return _ops(operations).request(
        url,
        method=method,
        headers=req_headers,
        data=data,
        timeout=timeout,
        verify_tls=verify_tls,
        ip_version=ip_version,
    )


def get_ip_address(
    version: int,
    *,
    operations: DiagnosticOperations | None = None,
) -> str:
    """Detect external IPv4 or IPv6 using only endpoints for that family."""
    ops = _ops(operations)
    endpoints = (
        ("https://api4.ipify.org", "https://v4.ident.me", "https://ipv4.icanhazip.com")
        if version == 4
        else ("https://api6.ipify.org", "https://v6.ident.me", "https://ipv6.icanhazip.com")
    )
    expected_cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    for url in endpoints:
        res = probe_http(url, timeout=2.0, ip_version=version, operations=ops)
        candidate = res.text().strip()
        if not candidate or res.error_kind and res.status == 0:
            continue
        try:
            addr = ipaddress.ip_address(candidate)
            if isinstance(addr, expected_cls):
                return str(addr)
        except ValueError:
            continue
    return ""


def fetch_ip_metadata(
    ip: str,
    ip_version: int,
    *,
    operations: DiagnosticOperations | None = None,
) -> IpIdentity:
    """Fetch ASN, organization, registered country, and hosting flag without faking."""
    if not ip:
        return IpIdentity()
    ops = _ops(operations)
    if ip_version == 4:
        res = probe_http(
            f"http://ip-api.com/json/{ip}?fields=status,countryCode,as,org,isp,hosting,proxy",
            timeout=2.5,
            ip_version=4,
            operations=ops,
        )
        if res.status == 200:
            try:
                data = json.loads(res.text())
                if data.get("status") == "success":
                    as_raw = str(data.get("as") or "")
                    asn = as_raw.split(" ", 1)[0] if as_raw.startswith("AS") else ""
                    org = str(data.get("org") or data.get("isp") or "").strip()
                    country = str(data.get("countryCode") or "").upper()
                    if data.get("proxy"):
                        ip_type = "Proxy/VPN"
                    elif data.get("hosting"):
                        ip_type = "Hosting/DC"
                    else:
                        ip_type = "ISP/Res"
                    return IpIdentity(ip=ip, asn=asn, org=org, country=country, ip_type=ip_type)
            except Exception:
                pass

    res = probe_http(
        f"https://ipwho.is/{ip}",
        timeout=2.5,
        ip_version=ip_version,
        operations=ops,
    )
    if res.status == 200:
        try:
            data = json.loads(res.text())
            if data.get("success", True):
                conn = data.get("connection") or {}
                asn_num = conn.get("asn")
                asn = f"AS{asn_num}" if asn_num else ""
                org = str(conn.get("org") or conn.get("isp") or "").strip()
                country = str(data.get("country_code") or "").upper()
                return IpIdentity(ip=ip, asn=asn, org=org, country=country, ip_type="")
        except Exception:
            pass

    return IpIdentity(ip=ip)


def _valid_iso2(code: object) -> str:
    text = str(code or "").strip().upper()
    if len(text) == 2 and text.isalpha() and text not in {"XX", "T1", "ZZ"}:
        return text
    return ""


def query_geoip_source(
    source: str,
    ip: str,
    ip_version: int,
    *,
    operations: DiagnosticOperations | None = None,
) -> GeoProbeResult:
    """Query one GeoIP provider honestly — returns limit/err instead of cross-fallback."""
    if not ip:
        return GeoProbeResult(source=source, status="na", detail="нет IP")
    ops = _ops(operations)

    if source == "IP_API" and ip_version == 6:
        return GeoProbeResult(source=source, status="na", detail="только IPv4")

    urls = {
        "CLOUDFLARE": "https://www.cloudflare.com/cdn-cgi/trace",
        "IPINFO_IO": f"https://ipinfo.io/{ip}/json",
        "IP_API": f"http://ip-api.com/json/{ip}?fields=status,countryCode,message",
        "IPWHO_IS": f"https://ipwho.is/{ip}",
        "IP_SB": f"https://api.ip.sb/geoip/{ip}",
        "IPAPI_CO": f"https://ipapi.co/{ip}/country/",
        "RIPE_STAT": f"https://stat.ripe.net/data/rir-geo/data.json?resource={ip}",
        "DB_IP": f"https://api.db-ip.com/v2/free/{ip}",
        "IFCONFIG_CO": "https://ifconfig.co/json",
    }
    url = urls.get(source)
    if not url:
        return GeoProbeResult(source=source, status="err", detail="неизвестный источник")

    # ip-api / free endpoints work best when queried over their native stack
    req_family = ip_version if source in {"CLOUDFLARE", "IFCONFIG_CO"} else 4
    res = probe_http(
        url,
        headers={"Accept": "application/json,text/plain,*/*"},
        timeout=3.0,
        ip_version=req_family,
        operations=ops,
    )
    if res.status == 429:
        return GeoProbeResult(source=source, status="limit", detail="HTTP 429")
    if res.error_kind and res.status == 0:
        return GeoProbeResult(source=source, status="err", detail=res.error_kind)
    if res.status >= 400:
        return GeoProbeResult(source=source, status="err", detail=f"HTTP {res.status}")

    body = res.text().strip()
    if not body:
        return GeoProbeResult(source=source, status="err", detail="пустой ответ")

    try:
        if source == "CLOUDFLARE":
            loc_match = re.search(r"^loc=([A-Z]{2})$", body, re.M)
            colo_match = re.search(r"^colo=([A-Z0-9]+)$", body, re.M)
            country = _valid_iso2(loc_match.group(1) if loc_match else "")
            if country:
                colo = colo_match.group(1) if colo_match else ""
                return GeoProbeResult(source=source, status="ok", country=country, detail=colo)
            return GeoProbeResult(source=source, status="err", detail="нет loc")

        if source == "IPAPI_CO":
            if "rate" in body.lower() or "limit" in body.lower():
                return GeoProbeResult(source=source, status="limit", detail="rate limit")
            country = _valid_iso2(body)
            return (
                GeoProbeResult(source=source, status="ok", country=country)
                if country
                else GeoProbeResult(source=source, status="err", detail="не ISO2")
            )

        data = json.loads(body)
        if source == "IPINFO_IO":
            if "rate" in str(data.get("error", "")).lower():
                return GeoProbeResult(source=source, status="limit", detail="rate limit")
            country = _valid_iso2(data.get("country"))
        elif source == "IP_API":
            if data.get("status") != "success":
                return GeoProbeResult(source=source, status="err", detail=str(data.get("message") or "fail"))
            country = _valid_iso2(data.get("countryCode"))
        elif source == "IPWHO_IS":
            if data.get("success") is False:
                msg = str(data.get("message") or "fail")
                status_kind = "limit" if "limit" in msg.lower() else "err"
                return GeoProbeResult(source=source, status=status_kind, detail=msg)
            country = _valid_iso2(data.get("country_code"))
        elif source == "IP_SB":
            country = _valid_iso2(data.get("country_code"))
        elif source == "RIPE_STAT":
            locs = data.get("data", {}).get("located_resources") or []
            raw_cc = locs[0].get("location") if locs and isinstance(locs[0], dict) else ""
            country = _valid_iso2(raw_cc)
        elif source == "DB_IP":
            if "error" in data:
                return GeoProbeResult(source=source, status="limit", detail=str(data.get("error")))
            country = _valid_iso2(data.get("countryCode"))
        elif source == "IFCONFIG_CO":
            country = _valid_iso2(data.get("country_iso"))
        else:
            country = ""

        if country:
            return GeoProbeResult(source=source, status="ok", country=country)
        return GeoProbeResult(source=source, status="err", detail="нет кода страны")
    except Exception:
        return GeoProbeResult(source=source, status="err", detail="ошибка парсинга")


def _check_cloudflare(ip_version: int, ops: DiagnosticOperations) -> ServiceProbeResult:
    res = probe_http("https://www.cloudflare.com/cdn-cgi/trace", timeout=2.5, ip_version=ip_version, operations=ops)
    if res.status == 200:
        text = res.text()
        loc = re.search(r"^loc=([A-Z]{2})$", text, re.M)
        colo = re.search(r"^colo=([A-Z0-9]+)$", text, re.M)
        cc = _valid_iso2(loc.group(1) if loc else "")
        iata = colo.group(1) if colo else ""
        if cc:
            return ServiceProbeResult(service="Cloudflare", status="ok", country=cc, detail=f"узел {iata}" if iata else "")
    return ServiceProbeResult(service="Cloudflare", status="unknown", detail=res.error_kind or f"HTTP {res.status}")


def _check_google(ip_version: int, ops: DiagnosticOperations) -> ServiceProbeResult:
    res = probe_http("https://www.google.com/search?q=test&hl=en", timeout=3.0, ip_version=ip_version, operations=ops)
    body = res.text()
    if res.status == 429 or "/sorry/" in body or "unusual traffic" in body.lower():
        return ServiceProbeResult(service="Google", status="ipblock", detail="капча /sorry/")
    reg = probe_http(
        "https://accounts.google.com/v3/signin/identifier?flowName=GlifSetupAndroid",
        timeout=3.0,
        ip_version=ip_version,
        operations=ops,
    )
    m = re.search(r'name="region"\s+value="([^"]+)"', reg.text())
    cc = _valid_iso2(m.group(1) if m else "")
    if res.status in (200, 302) or cc:
        return ServiceProbeResult(service="Google", status="ok", country=cc, detail="без капчи")
    return ServiceProbeResult(service="Google", status="unknown", detail=res.error_kind or f"HTTP {res.status}")


def _check_youtube(service: str, ip_version: int, ops: DiagnosticOperations) -> ServiceProbeResult:
    if service == "YouTube Ads":
        res = probe_http(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&hl=ru",
            headers={"Accept-Language": "ru-RU,ru;q=0.9"},
            timeout=3.5,
            ip_version=ip_version,
            operations=ops,
        )
        if res.status == 200:
            body = res.text()
            has_ads = '"adPlacements"' in body or '"playerAds"' in body
            return (
                ServiceProbeResult(service=service, status="geoblock", detail="есть реклама")
                if has_ads
                else ServiceProbeResult(service=service, status="ok", detail="без видеорекламы")
            )
        return ServiceProbeResult(service=service, status="unknown", detail=res.error_kind or f"HTTP {res.status}")

    res = probe_http("https://www.youtube.com/", timeout=3.5, ip_version=ip_version, operations=ops)
    body = res.text()
    if res.status == 429:
        return ServiceProbeResult(service="YouTube", status="ipblock", detail="HTTP 429 / капча")
    m = re.search(r'"countryCode"\s*:\s*"([A-Z]{2})"', body) or re.search(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"', body)
    cc = _valid_iso2(m.group(1) if m else "")
    if res.status == 200 and cc:
        return ServiceProbeResult(service="YouTube", status="ok", country=cc)
    if res.status == 200:
        return ServiceProbeResult(service="YouTube", status="ok", detail="доступен")
    return ServiceProbeResult(service="YouTube", status="unknown", detail=res.error_kind or f"HTTP {res.status}")


def _check_netflix(ip_version: int, ops: DiagnosticOperations) -> ServiceProbeResult:
    res = probe_http("https://www.netflix.com/title/81280792", timeout=3.5, ip_version=ip_version, operations=ops)
    body = res.text()
    m = re.search(r'"requestCountry"\s*:\s*\{\s*"id"\s*:\s*"([A-Z]{2})"', body)
    cc = _valid_iso2(m.group(1) if m else "")
    if res.status == 200:
        return ServiceProbeResult(service="Netflix", status="ok", country=cc, detail="полный каталог")
    if res.status == 404:
        orig = probe_http("https://www.netflix.com/title/80018499", timeout=3.0, ip_version=ip_version, operations=ops)
        if orig.status == 200:
            return ServiceProbeResult(service="Netflix", status="ipblock", country=cc, detail="только Originals")
        return ServiceProbeResult(service="Netflix", status="geoblock", detail="недоступен")
    if res.status == 403:
        return ServiceProbeResult(service="Netflix", status="ipblock", detail="заблокирован IP/подсеть")
    return ServiceProbeResult(service="Netflix", status="unknown", detail=res.error_kind or f"HTTP {res.status}")


def _check_ai_service(service: str, ip_version: int, ops: DiagnosticOperations) -> ServiceProbeResult:
    if service == "ChatGPT":
        res = probe_http("https://api.openai.com/v1/models", timeout=3.0, ip_version=ip_version, operations=ops)
        body = res.text().lower()
        if res.status == 401 and "unsupported" not in body and "country" not in body:
            return ServiceProbeResult(service=service, status="ok", detail="API 401 (регион ОК)")
        if "unsupported_country" in body or "country_not_supported" in body or "region" in body:
            return ServiceProbeResult(service=service, status="geoblock", detail="геоблок страны")
        if res.status == 403 and ("cloudflare" in body or "<html" in body):
            return ServiceProbeResult(service=service, status="ipblock", detail="антибот Cloudflare (403)")
        if res.status == 403:
            return ServiceProbeResult(service=service, status="geoblock", detail="HTTP 403")
        return ServiceProbeResult(service=service, status="unknown", detail=res.error_kind or f"HTTP {res.status}")

    if service == "Claude":
        res = probe_http(
            "https://api.anthropic.com/v1/messages",
            method="POST",
            headers={"anthropic-version": "2023-06-01"},
            body="{}",
            timeout=3.0,
            ip_version=ip_version,
            operations=ops,
        )
        body = res.text().lower()
        if res.status in (400, 401) and ("authentication_error" in body or "x-api-key" in body or "invalid_request" in body):
            return ServiceProbeResult(service=service, status="ok", detail="API доступен")
        if "unsupported" in body or "not available in your" in body or "country" in body:
            return ServiceProbeResult(service=service, status="geoblock", detail="геоблок страны")
        if res.status == 403:
            return ServiceProbeResult(service=service, status="ipblock", detail="антибот / блок IP (403)")
        return ServiceProbeResult(service=service, status="unknown", detail=res.error_kind or f"HTTP {res.status}")

    res = probe_http("https://gemini.google.com/", timeout=3.0, ip_version=ip_version, operations=ops)
    trace = probe_http("https://www.google.com/cdn-cgi/trace", timeout=2.0, ip_version=ip_version, operations=ops)
    reg = probe_http(
        "https://accounts.google.com/v3/signin/identifier?flowName=GlifSetupAndroid",
        timeout=2.5,
        ip_version=ip_version,
        operations=ops,
    )
    m = re.search(r'name="region"\s+value="([^"]+)"', reg.text())
    cc = _valid_iso2(m.group(1) if m else "")
    if cc in GEMINI_BLOCKED_COUNTRIES:
        return ServiceProbeResult(service=service, status="geoblock", country=cc, detail="страна не поддерживается")
    if res.status in (200, 302) and trace.status != 403:
        return ServiceProbeResult(service=service, status="ok", country=cc, detail="доступен")
    return ServiceProbeResult(service=service, status="unknown", detail=res.error_kind or f"HTTP {res.status}")


def _check_store_service(service: str, ip_version: int, ops: DiagnosticOperations) -> ServiceProbeResult:
    if service == "Spotify":
        res = probe_http("https://www.spotify.com/api/signup/v1/signup-enabled", timeout=3.0, ip_version=ip_version, operations=ops)
        if res.status == 200:
            try:
                data = json.loads(res.text())
                if data.get("isSignupEnabled"):
                    return ServiceProbeResult(service=service, status="ok", detail="регистрация открыта")
                return ServiceProbeResult(service=service, status="geoblock", detail="страна ограничена")
            except Exception:
                pass
        if res.status == 403:
            return ServiceProbeResult(service=service, status="ipblock", detail="блок IP / WAF (403)")
        return ServiceProbeResult(service=service, status="unknown", detail=res.error_kind or f"HTTP {res.status}")

    res = probe_http("https://store.steampowered.com/app/761830", timeout=3.0, ip_version=ip_version, operations=ops)
    if res.status == 200:
        m = re.search(r'"priceCurrency"\s*:\s*"([A-Z]{3})"', res.text())
        curr = m.group(1) if m else ""
        return ServiceProbeResult(service=service, status="ok", detail=f"валюта {curr}" if curr else "магазин открыт")
    if res.status == 403:
        return ServiceProbeResult(service=service, status="ipblock", detail="HTTP 403")
    return ServiceProbeResult(service=service, status="unknown", detail=res.error_kind or f"HTTP {res.status}")


def check_service(
    service: str,
    ip_version: int,
    *,
    operations: DiagnosticOperations | None = None,
) -> ServiceProbeResult:
    """Check one platform/AI/CDN accurately, distinguishing geoblock from antibot 403."""
    ops = _ops(operations)
    if service == "Cloudflare":
        return _check_cloudflare(ip_version, ops)
    if service == "Google":
        return _check_google(ip_version, ops)
    if service in ("YouTube", "YouTube Ads"):
        return _check_youtube(service, ip_version, ops)
    if service == "Netflix":
        return _check_netflix(ip_version, ops)
    if service in ("ChatGPT", "Claude", "Gemini"):
        return _check_ai_service(service, ip_version, ops)
    if service in ("Spotify", "Steam"):
        return _check_store_service(service, ip_version, ops)
    return ServiceProbeResult(service=service, status="na")


def _compute_verdict(
    geoip_v4: dict[str, GeoProbeResult],
    services_v4: dict[str, ServiceProbeResult],
) -> tuple[str, int, int]:
    votes: list[str] = []
    for item in geoip_v4.values():
        if item.status == "ok" and item.country:
            votes.append(item.country)
    for item in services_v4.values():
        if item.status == "ok" and item.country:
            votes.append(item.country)
    if not votes:
        return "", 0, 0
    country, count = Counter(votes).most_common(1)[0]
    return country, count, len(votes)


def _build_attention(
    verdict_country: str,
    geoip_v4: dict[str, GeoProbeResult],
    geoip_v6: dict[str, GeoProbeResult],
    services_v4: dict[str, ServiceProbeResult],
    services_v6: dict[str, ServiceProbeResult],
) -> tuple[str, ...]:
    notes: list[str] = []
    rate_limited = [k for k, v in geoip_v4.items() if v.status == "limit"]
    if rate_limited:
        notes.append(f"GeoIP лимит ({', '.join(rate_limited)}) — не подменялись.")

    for label, s_map in (("IPv4", services_v4), ("IPv6", services_v6)):
        for name, item in s_map.items():
            if item.status == "ipblock":
                notes.append(f"{name} ({label}): {item.detail or 'блок подсети / антибот'}")
            elif item.status == "geoblock":
                notes.append(f"{name} ({label}): {item.detail or 'геоблок'}")
            elif verdict_country and item.country and item.country != verdict_country:
                notes.append(f"{name} ({label}): видит страну {item.country} вместо {verdict_country}")

    for label, g_map in (("IPv4", geoip_v4), ("IPv6", geoip_v6)):
        diff = [f"{k}={v.country}" for k, v in g_map.items() if v.status == "ok" and v.country and verdict_country and v.country != verdict_country]
        if diff:
            notes.append(f"Расхождение GeoIP ({label}): {', '.join(diff)}")

    return tuple(notes[:6])


def collect_region_data(
    *,
    operations: DiagnosticOperations | None = None,
) -> IpRegionReport:
    """Collect IPv4 (and IPv6 if actually present) GeoIP + platform/AI data concurrently."""
    ops = _ops(operations)
    has_ipv6 = ops.ipv6_available()

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_v4 = pool.submit(get_ip_address, 4, operations=ops)
        f_v6 = pool.submit(get_ip_address, 6, operations=ops) if has_ipv6 else None
        ipv4_str = f_v4.result()
        ipv6_str = f_v6.result() if f_v6 is not None else ""

    has_ipv6 = bool(has_ipv6 and ipv6_str)

    with ThreadPoolExecutor(max_workers=2) as pool:
        m4_fut = pool.submit(fetch_ip_metadata, ipv4_str, 4, operations=ops)
        m6_fut = pool.submit(fetch_ip_metadata, ipv6_str, 6, operations=ops) if has_ipv6 else None
        meta_v4 = m4_fut.result()
        meta_v6 = m6_fut.result() if m6_fut is not None else None

    geoip_v4: dict[str, GeoProbeResult] = {}
    geoip_v6: dict[str, GeoProbeResult] = {}
    services_v4: dict[str, ServiceProbeResult] = {}
    services_v6: dict[str, ServiceProbeResult] = {}

    with ThreadPoolExecutor(max_workers=14) as pool:
        g4_futs = {src: pool.submit(query_geoip_source, src, ipv4_str, 4, operations=ops) for src in GEOIP_SOURCES}
        s4_futs = {srv: pool.submit(check_service, srv, 4, operations=ops) for srv in SERVICE_PROBES}
        g6_futs = (
            {src: pool.submit(query_geoip_source, src, ipv6_str, 6, operations=ops) for src in GEOIP_SOURCES}
            if has_ipv6
            else {}
        )
        s6_futs = (
            {srv: pool.submit(check_service, srv, 6, operations=ops) for srv in SERVICE_PROBES}
            if has_ipv6
            else {}
        )

        for src, fut in g4_futs.items():
            geoip_v4[src] = fut.result()
        for srv, fut in s4_futs.items():
            services_v4[srv] = fut.result()
        for src, fut in g6_futs.items():
            geoip_v6[src] = fut.result()
        for srv, fut in s6_futs.items():
            services_v6[srv] = fut.result()

    verdict_country, verdict_votes, verdict_total = _compute_verdict(geoip_v4, services_v4)
    attention = _build_attention(verdict_country, geoip_v4, geoip_v6, services_v4, services_v6)

    return IpRegionReport(
        ipv4=meta_v4,
        ipv6=meta_v6,
        has_ipv6=has_ipv6,
        geoip_v4=geoip_v4,
        geoip_v6=geoip_v6,
        services_v4=services_v4,
        services_v6=services_v6,
        verdict_country=verdict_country,
        verdict_votes=verdict_votes,
        verdict_total=verdict_total,
        attention=attention,
    )
