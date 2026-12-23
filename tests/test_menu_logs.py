from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from hydra.services.logs import LogReadResult, LogSourceInfo
from hydra.ui._menus.monitoring_logs import (
    _log_source_status,
    _read_log_source,
    _sync_agent_log_snapshot,
)


def _application(
    *,
    result: LogReadResult = LogReadResult(),
    source: LogSourceInfo = LogSourceInfo(available=False),
):
    logs = MagicMock()
    logs.read.return_value = result
    logs.source_info.return_value = source
    return SimpleNamespace(logs=logs), logs


def test_read_log_source_uses_bounded_log_port(tmp_path):
    path = str(tmp_path / "service.log")
    app, logs = _application(
        result=LogReadResult(("three", "four"), ""),
    )

    lines, message = _read_log_source("file", path, 2, app)

    assert lines == ["three", "four"]
    assert message == ""
    logs.read.assert_called_once_with("file", path, 2)


def test_read_log_source_reports_normalized_missing_file(tmp_path):
    path = str(tmp_path / "missing.log")
    app, logs = _application(
        result=LogReadResult((), "Файл ещё не создан."),
    )

    lines, message = _read_log_source("file", path, 10, app)

    assert lines == []
    assert "не создан" in message
    logs.read.assert_called_once_with("file", path, 10)


def test_read_log_source_requests_journal_without_spawning_from_ui():
    app, logs = _application(
        result=LogReadResult(
            ("2026-01-01 first", "2026-01-01 second"),
            "",
        ),
    )

    lines, message = _read_log_source("journal", "sing-box", 25, app)

    assert lines == ["2026-01-01 first", "2026-01-01 second"]
    assert message == ""
    logs.read.assert_called_once_with("journal", "sing-box", 25)


def test_journal_status_distinguishes_active_and_missing_units():
    active_app, _ = _application(
        source=LogSourceInfo(available=True, active=True, loaded=True),
    )
    stopped_app, _ = _application(
        source=LogSourceInfo(available=True, active=False, loaded=True),
    )
    missing_app, _ = _application(
        source=LogSourceInfo(available=False, active=False, loaded=False),
    )

    assert _log_source_status("journal", "sing-box", active_app) == "активно"
    assert _log_source_status("journal", "caddy-naive", stopped_app) == "остановлено"
    assert _log_source_status("journal", "missing", missing_app) == "не установлено"


def test_sync_agent_log_snapshot_reports_latest_line_and_freshness(tmp_path):
    log = tmp_path / "sync-agent.log"
    modified = 1_784_900_000.0
    app, logs = _application(
        result=LogReadResult(("old", "", "latest"), ""),
        source=LogSourceInfo(available=True, modified_at=modified),
    )

    line, freshness, stale = _sync_agent_log_snapshot(
        log,
        app,
        modified + 301,
    )

    assert line == "latest"
    assert freshness == "5 мин назад"
    assert stale is False
    logs.read.assert_called_once_with("file", str(log), 5)


def test_sync_agent_log_snapshot_marks_missed_intervals_as_stale(tmp_path):
    log = tmp_path / "sync-agent.log"
    modified = 1_784_900_000.0
    app, _logs = _application(
        result=LogReadResult(("last run",), ""),
        source=LogSourceInfo(available=True, modified_at=modified),
    )

    _, freshness, stale = _sync_agent_log_snapshot(
        log,
        app,
        modified + 601,
    )

    assert freshness == "10 мин назад"
    assert stale is True


def test_monitoring_opens_logs_from_top_level() -> None:
    from hydra.core.state import AppState
    from hydra.ui._menus import monitoring

    state = AppState()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.admin.unit_active.return_value = False
    app.monitoring.load_averages.return_value = (0.1, 0.2)
    app.monitoring.memory_usage.return_value = (100, 1000, 10.0)
    app.monitoring.snapshot.return_value = SimpleNamespace(disk_total=1000, disk_percent=20.0)
    app.protocols.enabled_names.return_value = set()
    app.protocols.statuses.return_value = {}
    app.nodes.list.return_value = []
    app.certificates.inventory.return_value = []

    with patch.object(monitoring, "clear"), \
         patch.object(monitoring, "panel"), \
         patch.object(monitoring, "menu", side_effect=["5", "0"]), \
         patch.object(monitoring, "_menu_logs") as menu_logs:
        monitoring.menu_monitoring(state, app)

    menu_logs.assert_called_once_with(state, app)


def test_resolve_log_sources_shows_only_present_core_logs(tmp_path):
    from hydra.core.state import AppState, PluginState
    from hydra.ui._menus.monitoring_logs import _resolve_log_sources

    sync_log = tmp_path / "sync-agent.log"
    state = AppState(
        protocols={
            "mtproto_zig": PluginState(enabled=True, installed=True, config={"web_mode": "off"}),
        },
    )
    info_map = {
        ("journal", "sing-box"): LogSourceInfo(available=True, active=True, loaded=True),
        ("journal", "mtproto-zig"): LogSourceInfo(available=True, active=True, loaded=True),
        ("file", str(sync_log)): LogSourceInfo(available=True, size_bytes=2048),
    }
    app = SimpleNamespace(
        logs=SimpleNamespace(source_info=lambda t, s: info_map.get((t, s), LogSourceInfo(available=False))),
        admin=SimpleNamespace(unit_active=lambda _u: False),
        monitoring=SimpleNamespace(sync_agent_log_path=lambda: sync_log),
    )

    items = _resolve_log_sources(state, app)
    sources = [src for _, _, src, _ in items]
    assert sources == ["sing-box", "mtproto-zig", str(sync_log)]

    state.protocols["mtproto_zig"].config["web_mode"] = "hybrid"
    state.network.clash_api_enabled = True
    state.protocols["naive"] = PluginState(enabled=True, installed=True)
    items_full = _resolve_log_sources(state, app)
    assert [src for _, _, src, _ in items_full] == [
        "sing-box",
        "mtproto-zig",
        "mtproto-zig-web",
        "caddy-naive",
        "hydra-traffic-daemon",
        str(sync_log),
    ]


def test_log_viewer_renders_json_colors_and_filters(capsys):
    from hydra.ui import log_viewer

    logs = MagicMock()
    logs.read.return_value = LogReadResult(
        lines=(
            "INFO service started",
            '{"ts": 1700000000, "status": 502, "user_id": "u1", "request": {"method": "CONNECT", "remote_ip": "1.2.3.4"}, "size": 0}',
            "WARNING high latency timeout",
        ),
        message="",
    )

    with patch.object(log_viewer, "clear"), \
         patch.object(log_viewer, "menu", side_effect=["E", "F", "0"]), \
         patch.object(log_viewer, "prompt", return_value="timeout"):
        log_viewer.show_source(
            "Sing-Box",
            "journal",
            "sing-box",
            10,
            logs=logs,
            enter_pressed=lambda: False,
        )

    out = capsys.readouterr().out
    assert "INFO service started" in out
    assert "CONNECT" in out and "1.2.3.4" in out
    assert logs.read.call_args_list[0].args == ("journal", "sing-box", 10)
    assert logs.read.call_args_list[1].args == ("journal", "sing-box", 200)
