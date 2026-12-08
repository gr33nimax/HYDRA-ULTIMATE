"""Public entrypoints and exports for diagnostic UI modules."""
from __future__ import annotations

from hydra.services.application import ApplicationService
from hydra.services.diagnostic_compatibility import operations_from_application
from hydra.services.diagnostics import diagnostic_scope
from hydra.ui._diagnostics.censorship_checks import (
    DPI_BLOCKED_SITES,
    GEOBLOCK_INSPECT_DOMAINS,
    GEO_BLOCKED_SITES,
    RKN_STUB_IPS,
    check_domain_censor,
    classify_censor_status,
    get_reality_sni,
    is_port_listening,
    run_censorcheck_python,
    run_tspu_radar,
    test_censorcheck,
)
from hydra.ui._diagnostics.network_checks import (
    check_custom_service,
    get_ip_address,
    make_http_request,
    query_primary_geoip,
    test_ip_region,
)
from hydra.ui._diagnostics.performance_checks import (
    run_http_speed,
    run_parallel_pings as _run_parallel_pings,
    test_bench_speedtest as _test_bench_speedtest,
    test_cpu_sysbench as _test_cpu_sysbench,
    test_iperf3_ru as _test_iperf3_ru,
)
from hydra.ui._diagnostics.render import (
    menu_diagnostics as _menu_diagnostics,
    show_live_report as _show_live_report,
)
from hydra.ui._diagnostics.report_sections import (
    run_diagnostics_report as _run_diagnostics_report,
)
from hydra.ui._diagnostics.system_checks import (
    DEFAULT_TIMEOUT,
    _command_argv,
    _thread_local,
    check_system_ipv6,
    ensure_packages as _ensure_packages,
    filtered_getaddrinfo,
    original_getaddrinfo,
    run_direct_cmd as _run_direct_cmd,
    run_function_with_spinner,
    run_streaming_cmd as _run_streaming_cmd,
    run_with_spinner as _run_with_spinner,
)


def _application(app: ApplicationService | None = None) -> ApplicationService:
    if app is None:
        raise ValueError("ApplicationService must be injected into diagnostics")
    return app


def ensure_packages(
    pkgs: list[str],
    app: ApplicationService | None = None,
) -> bool:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _ensure_packages(pkgs, application)


def run_with_spinner(
    title_text,
    cmd,
    app: ApplicationService | None = None,
):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _run_with_spinner(title_text, cmd, application)


def run_streaming_cmd(
    title_text,
    cmd,
    app: ApplicationService | None = None,
):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _run_streaming_cmd(title_text, cmd, application)


def run_direct_cmd(
    title_text,
    cmd,
    app: ApplicationService | None = None,
):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _run_direct_cmd(title_text, cmd, application)


def test_iperf3_ru(app: ApplicationService | None = None):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _test_iperf3_ru(application)


def test_cpu_sysbench(app: ApplicationService | None = None):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _test_cpu_sysbench(application)


def run_parallel_pings(nodes, app: ApplicationService | None = None):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _run_parallel_pings(nodes, application)


def test_bench_speedtest(app: ApplicationService | None = None):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _test_bench_speedtest(application)


def run_diagnostics_report(
    app: ApplicationService | None = None,
) -> str:
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _run_diagnostics_report(application)


def show_live_report(app: ApplicationService | None = None):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _show_live_report(application)


test_generate_report = show_live_report


def menu_diagnostics(
    state,
    app: ApplicationService | None = None,
):
    application = _application(app)
    with diagnostic_scope(operations_from_application(application)):
        return _menu_diagnostics(state, application)


__all__ = [
    "DEFAULT_TIMEOUT",
    "DPI_BLOCKED_SITES",
    "GEOBLOCK_INSPECT_DOMAINS",
    "GEO_BLOCKED_SITES",
    "RKN_STUB_IPS",
    "_command_argv",
    "_thread_local",
    "check_custom_service",
    "check_domain_censor",
    "check_system_ipv6",
    "classify_censor_status",
    "ensure_packages",
    "filtered_getaddrinfo",
    "get_ip_address",
    "get_reality_sni",
    "is_port_listening",
    "make_http_request",
    "menu_diagnostics",
    "original_getaddrinfo",
    "query_primary_geoip",
    "run_censorcheck_python",
    "run_diagnostics_report",
    "run_direct_cmd",
    "run_function_with_spinner",
    "run_http_speed",
    "run_parallel_pings",
    "run_streaming_cmd",
    "run_tspu_radar",
    "run_with_spinner",
    "show_live_report",
    "test_bench_speedtest",
    "test_censorcheck",
    "test_cpu_sysbench",
    "test_generate_report",
    "test_ip_region",
    "test_iperf3_ru",
]
