"""Monitoring traffic view: honest availability, labels, status and geometry."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from hydra.core.state import AppState, PluginState, User
from hydra.plugins.mtproto_zig.plugin import MtprotoZigPlugin
from hydra.services.protocols import ProtocolService
from hydra.services.traffic import TrafficService, protocol_totals
from hydra.ui._menus.monitoring_support import (
    ACCOUNTING_WIDTH,
    PROTOCOL_WIDTH,
    SHARE_WIDTH,
    STATUS_WIDTH,
    TABLE_WIDTH,
    TRAFFIC_WIDTH,
    _cell,
    _share_bar,
    _status_text,
)
from hydra.ui._menus.monitoring_traffic import (
    _TrafficView,
    _load_traffic_view,
    _protocol_row,
    _render_protocol_traffic,
)
from hydra.ui.tui import _strip, visible_width

PREFIX = 2
TRAFFIC_START = PREFIX + PROTOCOL_WIDTH + 1
SHARE_START = TRAFFIC_START + TRAFFIC_WIDTH + 2
ACCOUNTING_START = SHARE_START + SHARE_WIDTH + 1
STATUS_START = ACCOUNTING_START + ACCOUNTING_WIDTH + 1


class _FakeProtocols:
    """Traffic port with injectable snapshots, reasons and enabled names."""

    def __init__(self, *, names=("demo",), snapshots=None, reasons=None):
        self.names = set(names)
        self.snapshots = dict(snapshots or {})
        self.reasons = dict(reasons or {})

    def enabled_names(self, state):
        return set(self.names)

    def traffic(self, state, name):
        return dict(self.snapshots.get(name) or {})

    def traffic_snapshot(self, state, name):
        return self.snapshots.get(name)

    def traffic_source_reason(self, state, name):
        return self.reasons.get(name, "")

    def aggregate_traffic_snapshot(self, state, name):
        return None

    def ingest_traffic(self, state, name, cursors):
        return None


def _plugin(name):
    return SimpleNamespace(meta=SimpleNamespace(name=name, display_name=""))


def _app(service, state, plugins):
    app = MagicMock()
    app.traffic.refresh_state.return_value = state
    app.traffic.protocol_totals.side_effect = service.protocol_totals
    app.traffic.source_availability.side_effect = service.source_availability
    app.protocols.enabled_names.return_value = set(service.protocols.names)
    app.protocols.list.return_value = plugins
    app.protocols.display_name.side_effect = lambda name: ""
    app.protocols.status.side_effect = lambda name, s=None: SimpleNamespace(
        installed=True,
        running=True,
        enabled=True,
    )
    return app


def _view(
    names,
    *,
    by_protocol=None,
    enabled=None,
    runtime=None,
    reasons=None,
    labels=None,
    aggregate=None,
):
    by_protocol = dict(by_protocol or {})
    return _TrafficView(
        state=AppState(),
        by_protocol=by_protocol,
        enabled_names=set(enabled if enabled is not None else names),
        names=list(names),
        labels=dict(labels or {}),
        aggregate_totals=dict(aggregate or {}),
        legacy_unattributed=0,
        total_traffic=sum(by_protocol.values()),
        runtime=dict(runtime or {name: (True, True) for name in names}),
        source_reasons=dict(reasons or {}),
    )


def test_table_width_matches_the_design_layout():
    assert TABLE_WIDTH == 77
    assert PROTOCOL_WIDTH == 16
    assert TRAFFIC_WIDTH == 12
    assert SHARE_WIDTH == 23
    assert ACCOUNTING_WIDTH == 13
    assert STATUS_WIDTH == 8


def test_snapshot_reaches_the_monitoring_view_through_credentials_and_report_totals():
    user = User(email="a@example.com", uuid="u1")
    state = AppState(users=[user], protocols={"demo": PluginState(enabled=True)})
    protocols = _FakeProtocols(snapshots={"demo": {user.email: 500}})
    service = TrafficService(protocols=protocols)

    service.refresh(state)

    assert user.credentials["demo"]["traffic_used_bytes"] == 500
    assert service.protocol_totals(state) == {"demo": 500}

    view = _load_traffic_view(_app(service, state, [_plugin("demo")]))

    assert view.by_protocol == {"demo": 500}
    assert view.names == ["demo"]
    assert view.source_reasons == {"demo": ""}
    assert view.runtime == {"demo": (True, True)}
    assert view.total_traffic == 500


def test_protocol_service_exposes_the_plugin_source_reason():
    """The production boundary: ProtocolService -> PluginInvoker -> plugin."""
    plugin = MtprotoZigPlugin()
    plugin._traffic_reason = "control API недоступен (URLError)"
    catalog = MagicMock()
    catalog.get.side_effect = lambda name: plugin if name == "mtproto_zig" else None
    catalog.transports.return_value = [plugin]
    catalog.enhancements.return_value = []
    catalog.security.return_value = []
    protocol_service = ProtocolService(operations=MagicMock(), catalog=catalog)
    state = AppState(protocols={"mtproto_zig": PluginState(enabled=True)})

    availability = TrafficService(protocols=protocol_service).source_availability(state)

    assert availability == {"mtproto_zig": plugin._traffic_reason}


def test_unavailable_source_is_rendered_instead_of_a_zero(capsys):
    view = _view(
        ["mtproto_zig"],
        by_protocol={"mtproto_zig": 0},
        reasons={"mtproto_zig": "control API недоступен"},
        labels={"mtproto_zig": "MTProto Zig"},
    )

    _render_protocol_traffic(view)

    row = next(line for line in capsys.readouterr().out.splitlines() if "MTProto Zig" in line)
    assert "источник недоступен" in row
    assert "0 B" not in row
    assert "MTProto Zig" in row


def test_protocol_rows_keep_the_77_cell_layout_for_short_and_long_labels():
    names = ["short", "amneziawg_mobile", "a_very_long_protocol_name"]
    view = _view(names, by_protocol={name: 500 for name in names})

    for name in names:
        line = _strip(_protocol_row(view, name))
        assert visible_width(line) == PREFIX + TABLE_WIDTH
        assert line[PREFIX : PREFIX + PROTOCOL_WIDTH] == _cell(name, PROTOCOL_WIDTH)
        assert line[PREFIX + PROTOCOL_WIDTH] == " "
        assert line[TRAFFIC_START : TRAFFIC_START + TRAFFIC_WIDTH].strip() == "500 B"
        assert line[SHARE_START] == "█"
        assert line[SHARE_START - 1] == " "
        assert line[ACCOUNTING_START : ACCOUNTING_START + ACCOUNTING_WIDTH].strip() == "по пользов."
        assert line[STATUS_START : STATUS_START + STATUS_WIDTH].strip() == "Работает"

    assert _cell("amneziawg_mobile", PROTOCOL_WIDTH) == "amneziawg_mobile"
    truncated = _cell("a_very_long_protocol_name", PROTOCOL_WIDTH)
    assert truncated == "a_very_long_pro…"
    assert visible_width(truncated) == PROTOCOL_WIDTH


def test_protocol_table_header_and_divider_match_the_column_layout(capsys):
    _render_protocol_traffic(_view(["short"]))

    output = capsys.readouterr().out
    header = next(line for line in output.splitlines() if "Протокол" in line)
    divider = next(line for line in output.splitlines() if "─" in line)
    assert visible_width(_strip(header)) == PREFIX + TABLE_WIDTH
    assert _strip(divider) == "  " + "─" * TABLE_WIDTH


def test_status_column_reports_runtime_state_not_desired_enablement():
    view = _view(["demo"], enabled={"demo"}, runtime={"demo": (True, False)})

    row = _strip(_protocol_row(view, "demo"))

    assert "включён" not in row
    assert "Не рабо" in row
    assert _status_text(True, True, False) == "Не работает"
    assert _status_text(True, True, True) == "Работает"
    assert _status_text(False, True, False) == "Не установлен"
    assert _status_text(True, False, False) == "Отключён"


def test_share_bar_is_23_cells_and_small_nonzero_shares_show_one_block():
    assert visible_width(_share_bar(3, 100)) == SHARE_WIDTH
    assert _share_bar(3, 100).count("█") == 1
    assert _share_bar(1, 1000).count("█") == 1
    assert _share_bar(0, 100).count("█") == 0
    assert _share_bar(100, 100).count("█") == 16


def test_table_geometry_does_not_depend_on_terminal_width(monkeypatch):
    monkeypatch.setattr("hydra.ui.tui.TERM_WIDTH", 40)
    monkeypatch.setattr("hydra.ui.tui.PANEL_W", 36)

    line = _strip(_protocol_row(_view(["demo"], by_protocol={"demo": 500}), "demo"))

    assert visible_width(line) == PREFIX + TABLE_WIDTH


def test_profile_credentials_do_not_become_protocols(capsys):
    user = User(email="a@example.com", uuid="u1")
    user.credentials["amneziawg"] = {"traffic_used_bytes": 700}
    user.credentials["amneziawg_mobile"] = {"mobile_key": "secret"}
    state = AppState(
        users=[user],
        protocols={
            "amneziawg": PluginState(enabled=True),
            "zero_proto": PluginState(enabled=True),
        },
    )
    protocols = _FakeProtocols(names=("amneziawg", "zero_proto"))
    service = TrafficService(protocols=protocols)

    service.refresh(state)

    assert protocol_totals(state) == {"amneziawg": 700}

    view = _load_traffic_view(
        _app(service, state, [_plugin("amneziawg"), _plugin("zero_proto")])
    )
    assert view.names == ["amneziawg", "zero_proto"]

    _render_protocol_traffic(view)
    output = capsys.readouterr().out
    rows = [line for line in output.splitlines() if line.strip() and "─" not in line]
    assert sum("AmneziaWG" in line for line in rows) == 1
    assert any("zero_proto" in line for line in rows)
    assert "amneziawg_mobile" not in output


def test_managed_node_traffic_is_separate_from_legacy_and_resets_cleanly(capsys):
    from hydra.contracts.managed_node_observations import TrafficSample
    from hydra.services.managed_nodes.accounting import apply_traffic_samples
    from hydra.services.traffic import reset_global_report_traffic
    from hydra.ui._menus.monitoring_traffic import _render_user_traffic

    user = User(email="node@example.com", uuid="u-node")
    user.credentials["vless"] = {"traffic_used_bytes": 1000}
    state = AppState(
        users=[user],
        protocols={"vless": PluginState(enabled=True)},
    )
    service = TrafficService(protocols=_FakeProtocols(names=("vless",)))
    service.refresh(state)
    apply_traffic_samples(
        state,
        "de-1",
        [TrafficSample("u-node", "vless", "direct", 0, "c-1", 2000)],
    )

    view = _load_traffic_view(_app(service, state, [_plugin("vless")]))
    assert view.remote_nodes_traffic == 2000
    assert view.legacy_unattributed == 0
    assert view.total_traffic == 3000

    _render_protocol_traffic(view)
    out = capsys.readouterr().out
    assert "Управляемые ноды" in out
    assert "Старая статист." not in out

    reset_global_report_traffic(state)
    view_after = _load_traffic_view(_app(service, state, [_plugin("vless")]))
    assert view_after.remote_nodes_traffic == 0
    assert view_after.legacy_unattributed == 0
    assert view_after.total_traffic == 0
    assert user.traffic_used_bytes == 3000

    _render_user_traffic(state, "traffic", True)
    user_out = capsys.readouterr().out
    assert "node@example.com" in user_out


def test_disabled_clash_api_shows_honest_reason_and_warning_for_tracked_protocols(capsys):
    from hydra.plugins.base import PluginCategory, PluginMeta

    user = User(email="u@example.com", uuid="u1")
    state = AppState(
        users=[user],
        protocols={"vless": PluginState(enabled=True)},
    )
    tracked_plugin = SimpleNamespace(
        meta=PluginMeta(
            name="vless",
            description="VLESS",
            display_name="VLESS",
            category=PluginCategory.TRANSPORT,
            connection_source="tracked",
        ),
    )
    service = TrafficService(protocols=_FakeProtocols(names=("vless",)))
    service.refresh(state)

    view = _load_traffic_view(_app(service, state, [tracked_plugin]))
    assert view.source_reasons["vless"] == "Clash API выкл."
    assert "Clash API выключен" in view.clash_warning

    _render_protocol_traffic(view)
    out = capsys.readouterr().out
    assert "Clash API выкл." in out
    assert "⚠ Clash API выключен" in out


def test_user_traffic_alignment_and_connections_labels(capsys):
    from hydra.ui._menus.monitoring_traffic import _render_connections, _render_user_traffic

    expired = User(email="exp@example.com", uuid="u1", expiry_date="2020-01-01T00:00:00+00:00", traffic_used_bytes=500)
    perpetual = User(email="ok@example.com", uuid="u2", traffic_limit_gb=1, traffic_used_bytes=2 * 1073741824)
    state = AppState(users=[expired, perpetual])

    _render_user_traffic(state, "name", True)
    lines = [_strip(line) for line in capsys.readouterr().out.splitlines() if "@example.com" in line]
    assert len(lines) == 2
    assert "истёк" in lines[0]
    assert "лимит" in lines[1]
    assert visible_width(lines[0]) == visible_width(lines[1])

    _render_connections(
        [{"plugin": "mtproto_zig", "email": "very_long_subscriber_email_address@example.com", "rx": 100, "tx": 200, "connections": 2, "online": True}],
        1000,
    )
    conn_out = _strip(capsys.readouterr().out)
    assert "MTProto Zig" in conn_out
    assert "..." in conn_out


def test_zero_leftovers_excluded_protocols_sorted_and_reason_shown_below_table(capsys):
    from hydra.ui._menus.monitoring_traffic import _render_traffic_summary

    state = AppState(
        users=[User(email="a@example.com", uuid="u1")],
        protocols={
            "vless": PluginState(enabled=True),
            "mtproto_zig": PluginState(enabled=True),
        },
    )
    state.install["traffic_report_totals"] = {
        "amneziawg_mobile": 0,
        "amneziawg": 900,
        "vless": 500,
        "mtproto_zig": 0,
    }
    service = TrafficService(
        protocols=_FakeProtocols(
            names=("vless", "mtproto_zig"),
            reasons={"mtproto_zig": "metrics недоступны (ConnectionRefusedError)"},
        ),
    )

    view = _load_traffic_view(
        _app(service, state, [_plugin("amneziawg"), _plugin("vless"), _plugin("mtproto_zig")])
    )

    assert "amneziawg_mobile" not in view.names
    # Enabled protocols first sorted descending by traffic, then disabled with nonzero traffic
    assert view.names == ["vless", "mtproto_zig", "amneziawg"]

    _render_traffic_summary(view)
    _render_protocol_traffic(view)
    out = _strip(capsys.readouterr().out)
    assert "архив:" not in out
    assert "Отключённые (" not in out
    assert "источник недоступен" in out
    assert "⚠ MTProto Zig: metrics недоступны (ConnectionRefusedError)" in out


def test_period_view_and_user_share_column(capsys):
    from hydra.services.traffic_history import record_history_delta
    from hydra.ui._menus.monitoring_traffic import _render_traffic_summary, _render_user_traffic

    alice = User(email="alice@example.com", uuid="u1", traffic_used_bytes=10_000)
    bob = User(email="bob@example.com", uuid="u2", traffic_used_bytes=5_000)
    state = AppState(
        users=[alice, bob],
        protocols={"vless": PluginState(enabled=True)},
    )
    record_history_delta(state, delta=300, protocol="vless", user_uuid="u1")
    record_history_delta(state, delta=100, protocol="vless", user_uuid="u2")
    service = TrafficService(protocols=_FakeProtocols(names=("vless",)))

    view = _load_traffic_view(_app(service, state, [_plugin("vless")]), period="24h")
    assert view.total_traffic == 400
    assert view.by_protocol == {"vless": 400}
    assert view.user_totals == {"alice@example.com": 300, "bob@example.com": 100}

    _render_traffic_summary(view)
    _render_user_traffic(state, "traffic", True, user_totals=view.user_totals)
    out = _strip(capsys.readouterr().out)
    assert "Сутки (24ч)" in out
    assert "75.0%" in out
    assert "25.0%" in out
