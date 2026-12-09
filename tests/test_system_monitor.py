from hydra.services.system_monitoring_infrastructure import HOST_MONITORING


def test_read_proc_cpu(tmp_path):
    stat = tmp_path / "stat"
    stat.write_text("cpu  10 2 3 40 5 6 7 8\n", encoding="utf-8")

    assert HOST_MONITORING.cpu_counters(stat) == (45.0, 73.0)


def test_read_proc_mem_uses_available(tmp_path):
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(
        "MemTotal: 1000 kB\nMemAvailable: 250 kB\n",
        encoding="utf-8",
    )

    used, total, percent = HOST_MONITORING.memory_usage(meminfo)

    assert (used, total) == (750 * 1024, 1000 * 1024)
    assert percent == 75.0


def test_read_proc_mem_supports_legacy_kernel_fields(tmp_path):
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(
        "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\n"
        "Cached: 200 kB\nSReclaimable: 25 kB\nShmem: 25 kB\n",
        encoding="utf-8",
    )

    used, _, percent = HOST_MONITORING.memory_usage(meminfo)

    assert used == 650 * 1024
    assert percent == 65.0


def test_read_proc_net_uses_default_route_interface(tmp_path):
    route = tmp_path / "route"
    route.write_text(
        "Iface Destination Gateway Flags\neth0 00000000 00000000 0003\n",
        encoding="utf-8",
    )
    dev = tmp_path / "dev"
    dev.write_text(
        "Inter-| Receive | Transmit\n face |bytes |bytes\n"
        "lo: 1 0 0 0 0 0 0 0 2 0\n"
        "eth0: 100 0 0 0 0 0 0 0 200 0\n"
        "wg0: 300 0 0 0 0 0 0 0 400 0\n",
        encoding="utf-8",
    )

    assert HOST_MONITORING.network_counters(route, dev) == (100, 200)


def test_read_proc_net_skips_virtual_interfaces_and_supports_ipv6_default(tmp_path):
    route = tmp_path / "route"
    route.write_text("Iface Destination Gateway Flags\n", encoding="utf-8")
    ipv6_route = tmp_path / "ipv6_route"
    ipv6_route.write_text(
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 ens3\n",
        encoding="utf-8",
    )
    dev = tmp_path / "dev"
    dev.write_text(
        "Inter-| Receive | Transmit\n face |bytes |bytes\n"
        "lo: 1 0 0 0 0 0 0 0 2 0\n"
        "ens3: 150 0 0 0 0 0 0 0 250 0\n"
        "wg0: 900 0 0 0 0 0 0 0 900 0\n"
        "docker0: 500 0 0 0 0 0 0 0 500 0\n",
        encoding="utf-8",
    )

    assert HOST_MONITORING.network_counters(route, dev, ipv6_route) == (150, 250)

    empty_v6 = tmp_path / "empty_ipv6_route"
    empty_v6.write_text("", encoding="utf-8")
    assert HOST_MONITORING.network_counters(route, dev, empty_v6) == (150, 250)


def test_show_realtime_first_frame_uses_pre_sleep_baseline(capsys):
    from hydra.services.system_monitoring import SystemMetrics
    from hydra.ui import system_monitor

    times = iter([10.0, 10.5])
    nets = iter([(1000, 2000), (1500, 3000)])

    class FakeMon:
        def cpu_counters(self):
            return (0.0, 100.0)

        def memory_usage(self):
            return (100, 1000, 10.0)

        def network_counters(self):
            return next(nets)

        def snapshot(self):
            return SystemMetrics(cpu_percent=5.0, memory_used=100, memory_total=1000, memory_percent=10.0, disk_used=100, disk_total=1000, disk_percent=10.0, network_rx=0, network_tx=0)

        def sleep(self, _seconds):
            pass

        def now(self):
            return next(times)

    entered = iter([False, True])
    system_monitor.show_realtime(
        enter_pressed=lambda: next(entered),
        bytes_auto=lambda value: f"{value} B",
        monitoring=FakeMon(),
    )
    out = capsys.readouterr().out
    assert "1000 B/s" in out
    assert "2000 B/s" in out
