"""Герметичные контрактные тесты для пересобранного раздела 8 (:mod:`hydra.ui.diagnostics`)."""
from __future__ import annotations

from email.message import Message
import io
import json
import socket
import struct
import subprocess
import urllib.error
import urllib.request
from unittest.mock import MagicMock, patch

import pytest

from hydra.core.state import AppState
from hydra.services.diagnostic_infrastructure import (
    HostDiagnosticOperations,
    _parse_dns_a_records,
)
from hydra.services.diagnostics import (
    DiskBenchResult,
    DpiProbeResult,
    HttpProbeResult,
    TlsProbeResult,
    VpsSystemSnapshot,
)
from hydra.services.system_monitoring_infrastructure import HOST_MONITORING
from hydra.ui import diagnostics
from hydra.ui._diagnostics import (
    performance_checks,
    render,
    system_checks,
)


def _set_ip_version(value: int | None) -> None:
    setattr(diagnostics._thread_local, "ip_version", value)


def response(body: bytes = b"", *, status: int = 200, headers=None):
    resp = MagicMock()
    resp.read.return_value = body
    resp.status = status
    resp.headers = headers or {}
    cm = MagicMock()
    cm.__enter__.return_value = resp
    return cm


def make_ops(**overrides) -> MagicMock:
    ops = MagicMock()
    ops.pipe = subprocess.PIPE
    ops.devnull = subprocess.DEVNULL
    ops.stdout = subprocess.STDOUT
    ops.monotonic.side_effect = [float(i) for i in range(1, 200)]
    ops.sleep.return_value = None
    ops.ipv6_available.return_value = False
    ops.which.return_value = "/usr/bin/tool"
    ops.env_var.return_value = ""
    ops.url_hostname.side_effect = lambda u: u.split("://")[-1].split("/")[0].split(":")[0]
    for k, v in overrides.items():
        setattr(ops, k, v)
    return ops


def diagnostic_app(admin: MagicMock | None = None, ops: MagicMock | None = None) -> MagicMock:
    app = MagicMock()
    app.admin = admin or MagicMock()
    app.monitoring = HOST_MONITORING
    app.diagnostics = ops or make_ops()
    return app


@pytest.fixture(autouse=True)
def reset_ip_selector():
    _set_ip_version(None)
    yield
    _set_ip_version(None)


class TestSystemAndFormattingHelpers:
    @pytest.mark.parametrize(
        ("version", "expected_family"),
        [(None, 0), (4, socket.AF_INET), (6, socket.AF_INET6)],
    )
    def test_filtered_getaddrinfo_selects_family(self, version, expected_family):
        _set_ip_version(version)
        with patch.object(system_checks, "original_getaddrinfo", return_value=["ok"]) as original:
            assert diagnostics.filtered_getaddrinfo("example.com", 443) == ["ok"]
        original.assert_called_once_with("example.com", 443, expected_family, 0, 0, 0)

    def test_pad_vis_ignores_ansi_escapes(self):
        colored = "\033[0;32m✓ доступен\033[0m"
        padded = diagnostics.pad_vis(colored, 16)
        assert padded.endswith("      ")

    def test_ensure_packages_installs_missing_when_confirmed(self):
        ops = make_ops()
        ops.which.return_value = None
        app = diagnostic_app(ops=ops)
        app.admin.install_packages.return_value = True
        with patch.object(system_checks, "confirm", return_value=True):
            assert diagnostics.ensure_packages(["iperf3"], app) is True
        app.admin.install_packages.assert_called_once_with(["iperf3"])

    def test_run_with_spinner_returns_stdout(self):
        proc = MagicMock(returncode=0)
        proc.poll.return_value = 0
        proc.communicate.return_value = ("ok\n", None)
        app = diagnostic_app()
        app.admin.popen_command.return_value = proc
        assert diagnostics.run_with_spinner("work", "echo ok", app) == "ok\n"

    def test_run_function_with_spinner_times_out_when_hung(self):
        import threading

        ops = make_ops()
        ops.monotonic.side_effect = [0.0, 10.0, 20.0]
        blocker = threading.Event()
        try:
            with diagnostics.diagnostic_scope(ops):
                with pytest.raises(TimeoutError):
                    diagnostics.run_function_with_spinner(
                        "slow",
                        blocker.wait,
                        2.0,
                        timeout=1.0,
                    )
        finally:
            blocker.set()


class TestHostInfrastructureProbes:
    def test_parse_dns_a_records_decodes_ipv4_answer(self):
        # Minimal DNS header + question (a.ru) + compressed pointer answer 1.2.3.4
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        qname = b"\x01a\x02ru\x00" + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("1.2.3.4")
        assert _parse_dns_a_records(header + qname + answer) == ("1.2.3.4",)

    def test_request_returns_http_error_body_and_status(self):
        err = urllib.error.HTTPError("https://api.openai.com/v1/models", 401, "Unauthorized", Message(), io.BytesIO(b'{"error":{"code":"missing_key"}}'))
        with patch.object(urllib.request, "urlopen", side_effect=err):
            res = HostDiagnosticOperations().request("https://api.openai.com/v1/models")
        assert res.status == 401
        assert "missing_key" in res.text()

    def test_vps_system_info_and_cpu_sha256_run_cleanly(self):
        host = HostDiagnosticOperations()
        snap = host.vps_system_info()
        assert snap.cpu_cores >= 1
        assert isinstance(snap.cpu_model, str)
        mbps = host.cpu_sha256_mbps(threads=1, duration=0.15)
        assert mbps > 0.0

    def test_download_speed_multi_rejects_html_error_page(self):
        html_resp = response(b"<html>error</html>" * 10000, status=200, headers={"Content-Type": "text/html"})
        with patch.object(urllib.request, "urlopen", return_value=html_resp):
            assert HostDiagnosticOperations().download_speed_multi_mbps("https://example.com/file", streams=2, duration=0.2) == 0.0


class TestIpRegionCollector:
    def test_get_ip_address_rejects_wrong_family(self):
        ops = make_ops()
        ops.request.side_effect = [
            HttpProbeResult(status=200, body=b"2001:db8::1"),
            HttpProbeResult(status=200, body=b"203.0.113.42\n"),
        ]
        assert diagnostics.get_ip_address(4, operations=ops) == "203.0.113.42"

    def test_query_geoip_source_does_not_silently_fallback_on_429(self):
        ops = make_ops()
        ops.request.return_value = HttpProbeResult(status=429, body=b"Too many requests")
        res = diagnostics.query_geoip_source("IPAPI_CO", "203.0.113.42", 4, operations=ops)
        assert res.status == "limit"
        assert res.country == ""

    def test_check_service_distinguishes_openai_claude_and_netflix(self):
        ops = make_ops()
        # OpenAI 401 without unsupported -> ok
        ops.request.return_value = HttpProbeResult(status=401, body=b'{"error":{"type":"invalid_request_error"}}')
        assert diagnostics.check_service("ChatGPT", 4, operations=ops).status == "ok"

        # Claude 403 Cloudflare HTML -> ipblock (NOT geoblock!)
        ops.request.return_value = HttpProbeResult(status=403, body=b"<html>Just a moment... cf-ray</html>")
        assert diagnostics.check_service("Claude", 4, operations=ops).status == "ipblock"

        # Claude 401 -> ok
        ops.request.return_value = HttpProbeResult(status=401, body=b'{"error":{"type":"authentication_error"}}')
        assert diagnostics.check_service("Claude", 4, operations=ops).status == "ok"

        # Netflix 404 then 200 -> ipblock (Originals only)
        ops.request.side_effect = [
            HttpProbeResult(status=404, body=b""),
            HttpProbeResult(status=200, body=b"{}"),
        ]
        res_nf = diagnostics.check_service("Netflix", 4, operations=ops)
        assert res_nf.status == "ipblock"
        assert "Originals" in res_nf.detail

    def test_collect_region_data_skips_ipv6_when_unavailable(self):
        ops = make_ops()
        ops.ipv6_available.return_value = False

        def fake_request(url, **_kw):
            if "ipify" in url or "ident.me" in url:
                return HttpProbeResult(status=200, body=b"203.0.113.10")
            if "cdn-cgi/trace" in url:
                return HttpProbeResult(status=200, body=b"loc=NL\ncolo=AMS\n")
            if "ip-api.com" in url:
                return HttpProbeResult(status=200, body=b'{"status":"success","countryCode":"NL","as":"AS1234 Host","org":"Host","hosting":true}')
            if "ipapi.co" in url:
                return HttpProbeResult(status=200, body=b"NL")
            return HttpProbeResult(status=200, body=b'{"country":"NL","country_code":"NL","countryCode":"NL","country_iso":"NL","isSignupEnabled":true}')

        ops.request.side_effect = fake_request
        report = diagnostics.collect_region_data(operations=ops)
        assert report.has_ipv6 is False
        assert report.geoip_v6 == {}
        assert report.verdict_country == "NL"


class TestCensorshipAndDns:
    def test_check_dns_integrity_detects_rkn_stub_ip(self):
        ops = make_ops()
        ops.dns_udp_query.return_value = (("195.82.146.214",), 5.0, "")
        ops.request.return_value = HttpProbeResult(
            status=200,
            body=b'{"Answer":[{"type":1,"data":"104.21.1.1"}]}',
            latency_ms=8.0,
        )
        ops.tls_probe.return_value = TlsProbeResult(ok=True, tls_version="TLSv1.3", latency_ms=4.0)
        rows = diagnostics.check_dns_integrity(operations=ops)
        assert rows[0].status == "spoof"
        assert rows[1].status == "ok"
        assert rows[2].status == "ok"

    def test_classify_dpi_probe_distinguishes_16k_waf_and_rst(self):
        ops = make_ops()
        ops.dpi_http_probe.return_value = DpiProbeResult(bytes_read=16384, aborted_16k=True, error_kind="timeout_16k")
        assert diagnostics.classify_dpi_probe("hetzner.com", operations=ops).status == "dpi_16k"

        ops.dpi_http_probe.return_value = DpiProbeResult(status=403, latency_ms=22.0)
        assert diagnostics.classify_dpi_probe("claude.ai", operations=ops).status == "antibot"

        ops.dpi_http_probe.return_value = DpiProbeResult(status=451, latency_ms=15.0)
        assert diagnostics.classify_dpi_probe("blocked.ru", operations=ops).status == "geoblock"

        ops.dpi_http_probe.return_value = DpiProbeResult(error_kind="reset")
        assert diagnostics.classify_dpi_probe("rutracker.org", operations=ops).status == "dpi_block"


class TestTspuRadarAndRealitySni:
    def test_extract_reality_targets_reads_only_inbounds(self):
        ops = make_ops()
        ops.path_exists.return_value = True
        ops.read_json_file.return_value = {
            "dns": {"servers": [{"server": "dns.google"}]},
            "outbounds": [{"tag": "proxy", "server": "wrong-outbound.example"}],
            "inbounds": [
                {
                    "tag": "vless-in",
                    "listen_port": 8443,
                    "tls": {
                        "server_name": "cdn.example.com",
                        "reality": {
                            "enabled": True,
                            "handshake": {"server": "cdn.example.com"},
                            "server_names": ["cdn.example.com"],
                        },
                    },
                }
            ],
        }
        targets = diagnostics.extract_reality_targets(operations=ops)
        assert len(targets) == 1
        assert targets[0].sni == "cdn.example.com"
        assert targets[0].port == 8443

    def test_check_sni_candidate_requires_tls13_and_h2(self):
        ops = make_ops()
        ops.tls_probe.return_value = TlsProbeResult(ok=True, tls_version="TLSv1.3", alpn="h2", cert_valid=True, latency_ms=3.5)
        ops.dpi_http_probe.return_value = DpiProbeResult(status=200)
        assert diagnostics.check_sni_candidate("www.microsoft.com", operations=ops).verdict == "great"

        ops.tls_probe.return_value = TlsProbeResult(ok=True, tls_version="TLSv1.2", alpn="http/1.1", cert_valid=True)
        assert diagnostics.check_sni_candidate("old.example.com", operations=ops).verdict == "bad"

    def test_run_tspu_radar_uses_env_api_key(self):
        ops = make_ops()
        ops.env_var.return_value = "custom-atlas-key"
        ops.request.side_effect = [
            HttpProbeResult(status=201, body=b'{"measurements":[999001]}'),
            HttpProbeResult(status=200, body=json.dumps([
                {"prb_id": i, "rt": 21.5, "cert": "ok"} for i in range(1, 14)
            ]).encode("utf-8")),
            HttpProbeResult(status=200, body=json.dumps({
                "results": [{"id": i, "asn_v4": 8359 if i <= 6 else 31133} for i in range(1, 14)]
            }).encode("utf-8")),
        ]
        radar = diagnostics.run_tspu_radar("203.0.113.2", port=443, sni="cdn.example.com", operations=ops)
        assert radar.ok_probes == 13
        first_kwargs = ops.request.call_args_list[0].kwargs
        assert first_kwargs["headers"]["Authorization"] == "Key custom-atlas-key"
        sent_payload = json.loads(first_kwargs["data"].decode("utf-8"))
        assert sent_payload["is_oneoff"] is True
        assert "packets" not in sent_payload["definitions"][0]


class TestSpeedAndVpsBenchmarks:
    def test_parse_itdog_list_yml_parses_ports_and_fallback(self):
        sample = """
- name: Hostkey Moscow
  city: Moscow
  address: spd-rudp.hostkey.ru
  ports: 5204-5206
- name: MTS Kazan
  city: Kazan
  address: kazst.st.mtsws.net
  ports: 3333
  fallback: st.kzn.ertelecom.ru
"""
        nodes = diagnostics.parse_itdog_list_yml(sample)
        assert len(nodes) == 2
        assert nodes[0].ports == (5204, 5205, 5206)
        assert nodes[1].fallback_host == "st.kzn.ertelecom.ru"

    def test_run_ru_iperf_suite_cycles_ports_on_busy_and_uses_fallback(self):
        ops = make_ops()
        ops.tcp_connect.return_value = True
        ops.tcp_rtt_ms.return_value = 18.0
        app = diagnostic_app(ops=ops)

        node = performance_checks.RuIperfNode(
            city="Казань",
            provider="Test",
            host="primary.example",
            ports=(5201, 5202),
            fallback_host="fallback.example",
            fallback_ports=(5205,),
        )
        busy = json.dumps({"error": "the server is busy running a test"})
        down_ok = json.dumps({"end": {"sum_received": {"bits_per_second": 500_000_000}}})
        up_ok = json.dumps({"end": {"sum_sent": {"bits_per_second": 450_000_000}}})

        with patch.object(performance_checks, "run_with_spinner", side_effect=[busy, busy, down_ok, up_ok]):
            results = performance_checks.run_ru_iperf_suite((node,), app)

        assert len(results) == 1
        assert results[0].used_fallback is True
        assert results[0].port == 5205
        assert results[0].down_mbps == pytest.approx(500.0)
        assert results[0].up_mbps == pytest.approx(450.0)

    def test_run_global_cdn_suite_measures_without_ping_package(self):
        ops = make_ops()
        ops.tcp_rtt_ms.return_value = 12.5
        ops.download_speed_multi_mbps.return_value = 950.0
        results = diagnostics.run_global_cdn_suite(operations=ops)
        assert len(results) == len(diagnostics.GLOBAL_CDN_NODES)
        assert all(r.down_mbps == 950.0 and r.ping_ms == 12.5 for r in results)

    def test_collect_vps_benchmark_and_render_steal(self, capsys):
        ops = make_ops()
        ops.vps_system_info.return_value = VpsSystemSnapshot(
            cpu_model="AMD EPYC 7763",
            cpu_cores=2,
            ram_total_bytes=2 * 1024**3,
            swap_total_bytes=0,
            virt_type="kvm",
            tcp_cc="bbr",
            qdisc="fq",
            steal_pct=0.25,
        )
        ops.cpu_sha256_mbps.side_effect = [1400.0, 2700.0]
        ops.disk_bench.return_value = DiskBenchResult(seq_write_mbps=1200.0, rand_4k_iops=35000)

        app = diagnostic_app(ops=ops)
        with patch.object(performance_checks, "clear"), patch.object(performance_checks, "menu", return_value="0"):
            diagnostics.test_vps_resources(app)

        out = capsys.readouterr().out
        assert "AMD EPYC 7763" in out
        assert "0.25%" in out
        assert "1200 MB/s" in out


class TestMenuDiagnosticsDispatch:
    def test_menu_diagnostics_dispatches_all_5_tools(self):
        app = diagnostic_app()
        with patch.object(render, "clear"), patch.object(
            render, "menu", side_effect=["1", "2", "3", "4", "5", "0"]
        ), patch.object(render, "test_ip_region") as p1, patch.object(
            render, "test_censorcheck"
        ) as p2, patch.object(render, "test_tspu_and_sni") as p3, patch.object(
            render, "test_network_speed"
        ) as p4, patch.object(render, "test_vps_resources") as p5:
            diagnostics.menu_diagnostics(AppState(), app)

        p1.assert_called_once_with(app)
        p2.assert_called_once_with(app)
        p3.assert_called_once_with(app)
        p4.assert_called_once_with(app)
        p5.assert_called_once_with(app)

    def test_entrypoints_require_injected_application(self):
        with pytest.raises(ValueError, match="ApplicationService"):
            diagnostics.test_ip_region()
        with pytest.raises(ValueError, match="ApplicationService"):
            diagnostics.test_censorcheck()
        with pytest.raises(ValueError, match="ApplicationService"):
            diagnostics.test_tspu_and_sni()
        with pytest.raises(ValueError, match="ApplicationService"):
            diagnostics.test_network_speed()
        with pytest.raises(ValueError, match="ApplicationService"):
            diagnostics.test_vps_resources()
