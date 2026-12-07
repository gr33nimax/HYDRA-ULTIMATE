import copy
from types import SimpleNamespace
from typing import Any, cast

from hydra.bootstrap import production_application
from hydra.contracts.managed_node_models import CascadeDefinition, Operation, canonical_digest
from hydra.core import state as state_backend
from hydra.core.host import HostBackend
from hydra.core.state import AppState, PluginState, User
from hydra.core.state_managed_nodes import ManagedNodesState, store_managed_nodes
from hydra.services.application import ApplicationService
from hydra.services.managed_nodes.probe_clients import ManagedNodeProbeIdentityStore
from hydra.services.managed_nodes.operations import ManagedNodeOperationsService


def _application(**dependencies: Any) -> ApplicationService:
    return cast(ApplicationService, ApplicationService(**dependencies))


class _Users:
    def __init__(self):
        self.calls = []

    def list(self, state):
        return list(state.users)

    def add(self, state, user):
        self.calls.append(("add", user.email))
        return user

    def remove(self, state, email):
        self.calls.append(("remove", email))

    def block(self, state, email):
        self.calls.append(("block", email))

    def unblock(self, state, email):
        self.calls.append(("unblock", email))


def test_application_service_delegates_user_lifecycle_and_apply():
    users = _Users()
    applied = []
    app = _application(
        users=users,
        protocols=SimpleNamespace(),
        apply_config=lambda state: applied.append(state) or True,
        last_apply_error=lambda: "",
        plugin_statuses=lambda state: {},
    )
    state = AppState()
    user = User(email="alice@example.com", uuid="u1")

    assert app.add_user(state, user) is user
    app.block_user(state, user.email)
    app.unblock_user(state, user.email)
    app.remove_user(state, user.email)
    assert app.apply(state) is True
    assert [kind for kind, _ in users.calls] == ["add", "block", "unblock", "remove"]
    assert applied == [state]


def test_production_application_wires_ephemeral_node_rendering(tmp_path):
    identity = ManagedNodeProbeIdentityStore(
        host=HostBackend(),
        root=tmp_path / "managed-node",
        node_id="node-a",
    )
    expected = identity.ensure()
    application = production_application(managed_node_probe_identity=identity)
    plugins = cast(Any, application.apply_config).__self__.plugins

    state = AppState()
    contributions = plugins.runtime_contributions(state)

    assert [(user.email, user.uuid) for user in contributions.users] == [
        (expected.email, expected.uuid),
    ]
    assert state.users == []


def test_production_application_wires_cascade_overlay_rendering(tmp_path):
    from hydra.contracts.managed_node_cascade import (
        CascadeEntryRoute,
        CascadeOverlay,
        CascadeTransitRule,
    )
    from hydra.services.managed_nodes.cascade_overlay import (
        CascadeOverlayStore,
        cascade_outbound_tag,
        derive_entry_uuid,
        entry_user_email,
        probe_email,
        transit_email,
    )

    overlay_store = CascadeOverlayStore(
        host=HostBackend(),
        root=state_backend.STATE_DIR / "managed-nodes",
        participant_id="base",
    )
    overlay = CascadeOverlay(
        participant_id="base",
        transit_rules=[
            CascadeTransitRule(
                cascade_id="route-in",
                protocol="vless",
                transit_email=transit_email("route-in", "vless"),
                transit_uuid="11111111-1111-4111-8111-111111111111",
            )
        ],
        entry_routes=[
            CascadeEntryRoute(
                cascade_id="route-out",
                cascade_name="Route Out",
                protocol="vless",
                outbound={"type": "vless", "server": "203.0.113.20", "server_port": 443, "uuid": "exit-transit"},
                entry_seed="0123456789abcdef0123456789abcdef",
                probe_email=probe_email("route-out", "vless"),
                probe_uuid="22222222-2222-4222-8222-222222222222",
            )
        ],
    )
    overlay_store.write(overlay)

    application = production_application()
    plugins = cast(Any, application.apply_config).__self__.plugins

    alice = User(email="alice@example.com", uuid="alice-uuid")
    blocked = User(email="blocked@example.com", uuid="blocked-uuid", blocked=True)
    state = AppState(
        users=[alice, blocked],
        protocols={"vless": PluginState(enabled=True)},
    )
    contributions = plugins.runtime_contributions(state)
    rendered_users = {(item.email, item.uuid, item.protocols) for item in contributions.users}

    assert (transit_email("route-in", "vless"), "11111111-1111-4111-8111-111111111111", ("vless",)) in rendered_users
    expected_entry_email = entry_user_email("route-out", "vless", "alice-uuid")
    assert (
        expected_entry_email,
        derive_entry_uuid("0123456789abcdef0123456789abcdef", "vless", "alice-uuid"),
        ("vless",),
    ) in rendered_users
    assert all("blocked-uuid" not in item.email for item in contributions.users)
    assert (probe_email("route-out", "vless"), "22222222-2222-4222-8222-222222222222", ("vless",)) in rendered_users

    fragment = contributions.fragments["cascades"]
    expected_tag = cascade_outbound_tag("route-out", "vless")
    assert fragment.outbounds == [
        {"type": "vless", "server": "203.0.113.20", "server_port": 443, "uuid": "exit-transit", "tag": expected_tag}
    ]
    assert fragment.route_rules == [
        {"auth_user": [expected_entry_email, probe_email("route-out", "vless")], "outbound": expected_tag},
        {"auth_user": [expected_entry_email, probe_email("route-out", "vless")], "action": "reject"},
    ]
    assert len(state.users) == 2

    overlay_store.write(CascadeOverlay.empty("base"))
    assert plugins.runtime_contributions(state).users == ()


def test_production_ordinary_apply_succeeds_without_cascade_lease_blocking(tmp_path, monkeypatch):
    import hydra.bootstrap_application as application_wiring

    monkeypatch.setenv("HYDRA_APPLY_LOCK_FILE", str(tmp_path / "apply.lock"))
    persisted = AppState()
    state_backend.save_state(persisted)
    saved = []
    monkeypatch.setattr(application_wiring, "save_state", lambda state: saved.append(copy.deepcopy(state)))
    application = production_application()
    orchestration = cast(Any, application.apply_config).__self__
    attempted = []
    cast(Any, orchestration)._configuration_applier = lambda: SimpleNamespace(
        apply=lambda state: attempted.append(copy.deepcopy(state)) or True
    )
    desired = AppState()
    desired.install["marker"] = "ok"

    assert application.apply(desired) is True
    assert len(attempted) == 1
    assert attempted[0].install["marker"] == "ok"





def test_application_service_exposes_the_new_managed_node_port():
    nodes = production_application().nodes
    app = _application(
        users=SimpleNamespace(),
        protocols=SimpleNamespace(),
        apply_config=lambda state: True,
        last_apply_error=lambda: "",
        plugin_statuses=lambda state: {},
        nodes=nodes,
    )

    assert isinstance(app.nodes, ManagedNodeOperationsService)
    assert callable(app.nodes.plan)
    assert callable(app.nodes.install)
    assert callable(app.nodes.resume)
    assert callable(app.nodes.list)
    assert callable(app.nodes.remove)
    assert not hasattr(app.nodes, "refresh")


def test_application_service_exposes_last_apply_error_without_leaking_exceptions():
    app = _application(
        users=SimpleNamespace(),
        protocols=SimpleNamespace(),
        apply_config=lambda state: False,
        last_apply_error=lambda: "configuration failed",
        plugin_statuses=lambda state: {},
    )
    assert app.apply(AppState()) is False
    assert app.apply_error() == "configuration failed"


def test_application_check_combines_validation_host_and_change_preview():
    system = SimpleNamespace(
        validate=lambda state: {"valid": True, "schema_version": state.version},
        doctor=lambda state: {"ok": True, "required_failures": []},
    )
    planner = SimpleNamespace(
        build=lambda state: {
            "valid": True,
            "plugins": ["naive"],
            "reconciliation": [],
            "tls_mux": {"ok": True},
        },
    )
    app = _application(
        users=SimpleNamespace(),
        protocols=SimpleNamespace(),
        apply_config=lambda state: True,
        last_apply_error=lambda: "",
        plugin_statuses=lambda state: {},
        system=system,
        planner=planner,
    )

    assert app.check(AppState()) == {
        "ok": True,
        "configuration": {"valid": True, "schema_version": AppState().version},
        "host": {"ok": True, "required_failures": []},
        "changes": {
            "valid": True,
            "plugins": ["naive"],
            "reconciliation": [],
            "tls_mux": {"ok": True},
        },
    }


def test_application_check_includes_tls_runtime_audit_in_result():
    app = _application(
        users=SimpleNamespace(),
        protocols=SimpleNamespace(),
        apply_config=lambda state: True,
        last_apply_error=lambda: "",
        plugin_statuses=lambda state: {},
        system=SimpleNamespace(
            validate=lambda state: {"valid": True},
            doctor=lambda state: {"ok": True},
        ),
        planner=SimpleNamespace(
            build=lambda state: {
                "valid": True,
                "tls_mux": {"ok": False, "required": True},
            },
        ),
    )

    assert app.check(AppState())["ok"] is False


def test_application_service_status_uses_injected_plugin_reader():
    calls = []
    app = _application(
        users=SimpleNamespace(),
        protocols=SimpleNamespace(),
        apply_config=lambda state: True,
        last_apply_error=lambda: "",
        plugin_statuses=lambda state: calls.append(state) or {"demo": {"running": True}},
    )
    state = AppState()

    payload = app.status(state)

    assert calls == [state]
    assert payload["runtime"]["demo"]["running"] is True


def test_production_applications_do_not_share_plugin_or_orchestrator_state():
    first = production_application()
    second = production_application()

    assert first.protocols.operations is not second.protocols.operations
    assert isinstance(first.nodes, ManagedNodeOperationsService)
    assert first.nodes is not second.nodes
    assert first.users.after_node_change() is None
    assert first.protocols.require("antidpi") is not second.protocols.require(
        "antidpi",
    )
