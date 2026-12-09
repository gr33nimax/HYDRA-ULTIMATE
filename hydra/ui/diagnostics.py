"""Public entrypoints and exports for diagnostic UI modules."""
from __future__ import annotations

from hydra.services.application import ApplicationService
from hydra.services.diagnostic_compatibility import operations_from_application
from hydra.services.diagnostics import diagnostic_scope
from hydra.ui._diagnostics.censorship_checks import (
    CDN_16K_TARGETS,
    DPI_DOMAINS,
    FOREIGN_DOMAINS,
    RKN_STUB_IPS,
    TELEGRAM_DCS,
    check_dns_integrity,
    check_telegram_dcs,
    classify_dpi_probe,
    collect_censorship_report,
    test_censorcheck as _test_censorcheck,
)
from hydra.ui._diagnostics.censorship_radar import (
    CANDIDATE_SNIS,
    check_sni_candidate,
    extract_reality_targets,
    run_tspu_radar,
    test_tspu_and_sni as _test_tspu_and_sni,
)
from hydra.ui._diagnostics.network_checks import (
    check_service,
    get_ip_address,
    probe_http,
    query_geoip_source,
    test_ip_region as _test_ip_region,
)
from hydra.ui._diagnostics.network_region_data import (
    GEOIP_SOURCES,
    SERVICE_PROBES,
    collect_region_data,
)
from hydra.ui._diagnostics.performance_checks import (
    DEFAULT_RU_NODES,
    GLOBAL_CDN_NODES,
    collect_vps_benchmark,
    fetch_ru_iperf_nodes,
    parse_itdog_list_yml,
    run_global_cdn_suite,
    run_ru_iperf_suite,
    test_network_speed as _test_network_speed,
    test_vps_resources as _test_vps_resources,
)
from hydra.ui._diagnostics.render import menu_diagnostics as _menu_diagnostics
from hydra.ui._diagnostics.system_checks import (
    DEFAULT_TIMEOUT,
    _command_argv,
    _thread_local,
    check_system_ipv6,
    ensure_packages as _ensure_packages,
    filtered_getaddrinfo,
    format_row,
    original_getaddrinfo,
    pad_vis,
    run_direct_cmd as _run_direct_cmd,
    run_function_with_spinner,
    run_with_spinner as _run_with_spinner,
)


def _application(app: ApplicationService | None = None) -> ApplicationService:
    if app is None:
        raise ValueError("ApplicationService must be injected into diagnostics")
    return app


def ensure_packages(pkgs: list[str], app: ApplicationService | None = None) -> bool:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _ensure_packages(pkgs, application)


def run_with_spinner(title_text, cmd, app: ApplicationService | None = None, **kwargs):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _run_with_spinner(title_text, cmd, application, **kwargs)


def run_direct_cmd(title_text, cmd, app: ApplicationService | None = None) -> None:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        _run_direct_cmd(title_text, cmd, application)


def test_ip_region(app: ApplicationService | None = None) -> None:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        _test_ip_region(application)


def test_censorcheck(app: ApplicationService | None = None, *, ip_version: int = 4) -> None:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        _test_censorcheck(application, ip_version=ip_version)


def test_tspu_and_sni(app: ApplicationService | None = None) -> None:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        _test_tspu_and_sni(application)


def test_network_speed(app: ApplicationService | None = None) -> None:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        _test_network_speed(application)


def test_vps_resources(app: ApplicationService | None = None) -> None:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        _test_vps_resources(application)


def menu_diagnostics(state, app: ApplicationService | None = None) -> None:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        _menu_diagnostics(state, application)


__all__ = [
    "CANDIDATE_SNIS",
    "CDN_16K_TARGETS",
    "DEFAULT_RU_NODES",
    "DEFAULT_TIMEOUT",
    "DPI_DOMAINS",
    "FOREIGN_DOMAINS",
    "GEOIP_SOURCES",
    "GLOBAL_CDN_NODES",
    "RKN_STUB_IPS",
    "SERVICE_PROBES",
    "TELEGRAM_DCS",
    "_command_argv",
    "_thread_local",
    "check_dns_integrity",
    "check_service",
    "check_sni_candidate",
    "check_system_ipv6",
    "check_telegram_dcs",
    "classify_dpi_probe",
    "collect_censorship_report",
    "collect_region_data",
    "collect_vps_benchmark",
    "ensure_packages",
    "extract_reality_targets",
    "fetch_ru_iperf_nodes",
    "filtered_getaddrinfo",
    "format_row",
    "get_ip_address",
    "menu_diagnostics",
    "original_getaddrinfo",
    "pad_vis",
    "parse_itdog_list_yml",
    "probe_http",
    "query_geoip_source",
    "run_direct_cmd",
    "run_function_with_spinner",
    "run_global_cdn_suite",
    "run_ru_iperf_suite",
    "run_tspu_radar",
    "run_with_spinner",
    "test_censorcheck",
    "test_ip_region",
    "test_network_speed",
    "test_tspu_and_sni",
    "test_vps_resources",
]
