from __future__ import annotations

import copy
from pathlib import Path
from types import SimpleNamespace

import pytest

from hydra.contracts.managed_node_cascade import CascadeOverlay
from hydra.contracts.managed_node_models import (
    CascadeDefinition,
    NodeDefinition,
    Operation,
    ProtocolAssignment,
)
from hydra.contracts.managed_node_observations import CheckResult, ConfirmedProfile, ConfirmedProfiles
from hydra.core import state as state_backend
from hydra.core.host import HostBackend
from hydra.core.state_managed_nodes import ManagedNodesState, store_managed_nodes
from hydra.core.state_models import AppState, PluginState, User
from hydra.services.managed_nodes.cascade_overlay import (
    CascadeOverlayStore,
    CascadeSecretStore,
    build_entry_profiles,
    derive_entry_uuid,
)
from hydra.services.managed_nodes.cascades import ManagedNodeCascadeService
from hydra.services.managed_nodes.profile_store import ManagedNodeProfileStore
from hydra.services.managed_nodes.records import ManagedNodeRecords
from hydra.services.subscriptions.node_exports import ManagedNodeSubscriptionReader


def _node(node_id: str, name: str, ip: str, protocols: tuple[str, ...]) -> NodeDefinition:
    return NodeDefinition(
        node_id,
        name,
        ip,
        "root",
        "main",
        "a" * 40,
        9443,
        [ProtocolAssignment(proto, {"port": 443 if proto == "vless" else 8443}) for proto in protocols],
        f"managed-node/{node_id}",
        22,
    )


class _FakeProtocols:
    def __init__(self) -> None:
        self._meta = SimpleNamespace(capabilities=SimpleNamespace(subscription_enabled=True))

    def get(self, name: str):
        return SimpleNamespace(meta=self._meta) if name in {"vless", "anytls"} else None

    def client_profiles(self, state: AppState, protocol: str):
        return []

    def client_links(self, state: AppState, protocol: str, user: User, **_kwargs):
        if protocol == "vless":
            return [f"vless://{user.uuid}@203.0.113.10:443#vless"]
        return [f"anytls://pw-{user.uuid[:8]}@203.0.113.10:8443#anytls"]

    def client_config(self, state: AppState, protocol: str, user: User, **kwargs) -> str:
        return self.singbox_client_config(state, protocol, user, **kwargs)

    def singbox_client_config(self, state: AppState, protocol: str, user: User, **_kwargs) -> str:
        import json

        port = 443 if protocol == "vless" else 8443
        outbound = (
            {"type": "vless", "tag": "proxy", "server": "203.0.113.10", "server_port": port, "uuid": user.uuid}
            if protocol == "vless"
            else {"type": "anytls", "tag": "proxy", "server": "203.0.113.10", "server_port": port, "password": f"pw-{user.uuid[:8]}"}
        )
        return json.dumps({"outbounds": [outbound, {"type": "direct", "tag": "direct"}]})


def _setup(tmp_path: Path):
    alice = User(email="alice@example.com", uuid="11111111-1111-4111-8111-111111111111")
    blocked = User(email="blocked@example.com", uuid="22222222-2222-4222-8222-222222222222", blocked=True)
    entry = _node("entry-1", "Entry Node", "203.0.113.11", ("vless", "anytls"))
    exit_node = _node("exit-1", "Exit Node", "203.0.113.12", ("vless", "anytls"))
    state = AppState(
        users=[alice, blocked],
        protocols={
            "vless": PluginState(enabled=True, installed=True, port=443),
            "anytls": PluginState(enabled=True, installed=True, port=8443),
        },
    )
    store_managed_nodes(state.feature_extensions, ManagedNodesState(definitions=[entry, exit_node]))
    state_backend.save_state(state)

    records = ManagedNodeRecords(state_reader=state_backend.load_state, state_updater=state_backend.update_state)
    host = HostBackend()
    secrets = CascadeSecretStore(host=host, root=tmp_path / "cascade-secrets")
    base_overlay = CascadeOverlayStore(host=host, root=tmp_path / "base-overlay", participant_id="base")
    protocols = _FakeProtocols()
    overlays: dict[str, CascadeOverlay] = {}
    sync_order: list[str] = []
    fail_on_node: set[str] = set()
    probe_results: dict[str, str] = {}
    base_applies: list[CascadeOverlay] = []

    class _FakeClient:
        def __init__(self, definition: NodeDefinition) -> None:
            self._definition = definition

        def cascade_outbounds(self, _deadline: float):
            out = {}
            state_now = state_backend.load_state()
            namespace = ManagedNodesState.from_document(state_now.feature_extensions["managed_nodes"])
            for cascade in namespace.cascades:
                secret = secrets.read(cascade.id)
                if secret is None:
                    continue
                for proto in cascade.protocols:
                    if cascade.exit_id == self._definition.id:
                        out[f"transit:{cascade.id}:{proto}"] = {
                            "type": proto,
                            "server": self._definition.address,
                            "server_port": 443 if proto == "vless" else 8443,
                            **(
                                {"uuid": secret["transit_uuid"]}
                                if proto == "vless"
                                else {"password": f"exit-{secret['transit_uuid'][:8]}"}
                            ),
                        }
                    if cascade.entry_id == self._definition.id:
                        out[f"probe:{cascade.id}:{proto}"] = {
                            "type": proto,
                            "server": self._definition.address,
                            "server_port": 443 if proto == "vless" else 8443,
                            **(
                                {"uuid": secret["probe_uuid"]}
                                if proto == "vless"
                                else {"password": f"probe-{secret['probe_uuid'][:8]}"}
                            ),
                        }
            return out

    service_box: list[ManagedNodeCascadeService] = []

    def sync_node(node_id: str):
        sync_order.append(node_id)
        if node_id in fail_on_node:
            return SimpleNamespace(nodes={node_id: {"status": "error", "error": f"{node_id} unreachable"}})
        overlays[node_id] = service_box[0].overlay_for_participant(node_id, state_backend.load_state())
        return SimpleNamespace(nodes={node_id: {"status": "ok"}})

    def apply_base(app_state: AppState) -> bool:
        sync_order.append("base")
        if "base" in fail_on_node:
            return False
        base_applies.append(base_overlay.read())
        return True

    probe_client = SimpleNamespace(
        probe_client=lambda material, *, node_id, deadline: CheckResult(
            "connection",
            node_id,
            probe_results.get(material.protocol, "ok"),
            stage="" if probe_results.get(material.protocol, "ok") == "ok" else "probe",
            reason="" if probe_results.get(material.protocol, "ok") == "ok" else "proxy timeout",
        )
    )

    service = ManagedNodeCascadeService(
        records=records,
        state_reader=state_backend.load_state,
        secrets_store=secrets,
        base_overlay=base_overlay,
        protocols=protocols,
        apply_base_config=apply_base,
        sync_node=sync_node,
        client_factory=lambda definition: _FakeClient(definition),
        probe_client=probe_client,
    )
    service_box.append(service)
    return SimpleNamespace(
        service=service,
        records=records,
        secrets=secrets,
        base_overlay=base_overlay,
        overlays=overlays,
        sync_order=sync_order,
        fail_on_node=fail_on_node,
        probe_results=probe_results,
        base_applies=base_applies,
        protocols=protocols,
    )


def test_validation_and_cascade_options_reflect_participant_protocols(tmp_path: Path):
    env = _setup(tmp_path)
    ManagedNodeCascadeService.validate_protocol_pair("vless", "vless")
    with pytest.raises(ValueError, match="same protocol"):
        ManagedNodeCascadeService.validate_protocol_pair("vless", "anytls")
    with pytest.raises(ValueError, match="not supported"):
        ManagedNodeCascadeService.validate_protocol_pair("wireguard", "wireguard")

    state = state_backend.load_state()
    state.protocols["anytls"].enabled = False
    state_backend.save_state(state)

    options = {opt.name: opt for opt in env.service.cascade_options("base", "exit-1")}
    assert options["vless"].supported is True
    assert options["anytls"].supported is False
    assert "входном" in options["anytls"].reason


@pytest.mark.parametrize("entry_id,exit_id", [("base", "exit-1"), ("entry-1", "base"), ("entry-1", "exit-1")])
def test_save_rename_check_and_remove_cascade_across_topologies(tmp_path: Path, entry_id: str, exit_id: str):
    env = _setup(tmp_path)
    route = CascadeDefinition("c1", "EU Relay", entry_id, exit_id, ["vless", "anytls"])
    op = env.service.save_cascade(route, confirmed=True)
    assert op.state == "succeeded"
    assert env.records.find_cascade("c1") == route
    assert env.secrets.read("c1") is not None
    # Exit must be synced before entry so entry obtains live transit credentials
    assert env.sync_order == [exit_id, entry_id]

    entry_overlay = env.base_overlay.read() if entry_id == "base" else env.overlays[entry_id]
    assert {r.protocol for r in entry_overlay.entry_routes} == {"vless", "anytls"}
    vless_route = next(r for r in entry_overlay.entry_routes if r.protocol == "vless")
    assert vless_route.outbound["server"] == ("203.0.113.10" if exit_id == "base" else "203.0.113.12")

    check = env.service.check_cascade("c1")
    assert check["ok"] is True
    assert set(check["protocols"]) == {"vless", "anytls"}

    env.probe_results["anytls"] = "error"
    failed_check = env.service.check_cascade("c1")
    assert failed_check["ok"] is False
    assert failed_check["protocols"]["vless"]["outcome"] == "ok"
    assert failed_check["protocols"]["anytls"]["outcome"] == "error"

    env.service.rename_cascade("c1", "Fast Relay")
    assert env.records.find_cascade("c1").name == "Fast Relay"

    rem_op = env.service.remove_cascade("c1", confirmed=True)
    assert rem_op.state == "succeeded"
    assert env.records.find_cascade("c1") is None
    assert env.secrets.read("c1") is None


def test_save_cascade_rolls_back_on_entry_failure_and_force_remove_ignores_offline(tmp_path: Path):
    env = _setup(tmp_path)
    env.fail_on_node.add("entry-1")
    route = CascadeDefinition("c-fail", "Broken", "entry-1", "exit-1", ["vless"])
    op = env.service.save_cascade(route, confirmed=True)
    assert op.state == "failed"
    assert env.records.find_cascade("c-fail") is None
    assert env.secrets.read("c-fail") is None

    env.fail_on_node.clear()
    assert env.service.save_cascade(route, confirmed=True).state == "succeeded"
    env.fail_on_node.add("exit-1")

    # Non-forced remove rolls back cascade when exit is offline
    non_forced = env.service.remove_cascade("c-fail", confirmed=True, force=False)
    assert non_forced.state == "failed"
    assert env.records.find_cascade("c-fail") is not None

    # Forced remove drops cascade and secrets cleanly
    forced = env.service.remove_cascade("c-fail", confirmed=True, force=True)
    assert forced.state == "succeeded"
    assert env.records.find_cascade("c-fail") is None
    assert env.secrets.read("c-fail") is None


def test_subscription_exports_cascade_profiles_for_base_and_remote_entry(tmp_path: Path):
    env = _setup(tmp_path)
    assert env.service.save_cascade(CascadeDefinition("base-out", "Via Base", "base", "exit-1", ["vless"]), confirmed=True).state == "succeeded"
    assert env.service.save_cascade(CascadeDefinition("node-out", "Via Entry", "entry-1", "exit-1", ["anytls"]), confirmed=True).state == "succeeded"

    state = state_backend.load_state()
    alice = state.users[0]
    blocked = state.users[1]

    # Remote node profiles returned by agent for entry-1 would contain cascade-node-out
    entry_overlay = env.overlays["entry-1"]
    remote_profiles = build_entry_profiles(state, entry_overlay, env.protocols)
    assert len(remote_profiles) == 1
    assert remote_profiles[0].route_id == "cascade-node-out"
    assert remote_profiles[0].user_uuid == alice.uuid

    profile_store = ManagedNodeProfileStore(host=HostBackend(), root=tmp_path / "node-profiles")
    records = env.records
    records.begin_operation(Operation("apply-entry", "apply", "entry-1", "b" * 64, "running"))
    from hydra.contracts.managed_node_models import ApplyReceipt, canonical_digest

    profiles_sha = canonical_digest([item.to_document() for item in remote_profiles])
    receipt = ApplyReceipt("apply-entry", 1, "b" * 64, "run-1", "c" * 64, profiles_sha)
    records.update_operation(Operation("apply-entry", "apply", "entry-1", "b" * 64, "succeeded", ["apply"], receipt=receipt))
    profile_store.commit(
        ConfirmedProfiles("entry-1", receipt, copy.deepcopy(remote_profiles), profiles_sha),
        expected_users={alice.uuid},
    )

    reader = ManagedNodeSubscriptionReader(
        profile_store=profile_store,
        base_overlay=env.base_overlay,
        protocols=env.protocols,
    )
    state = state_backend.load_state()
    alice_exports = reader.profiles_for_user(alice, state)
    assert {item.name for item in alice_exports} == {"Via Base · vless", "Via Entry · anytls"}
    secret = env.secrets.read("base-out")
    expected_uuid = derive_entry_uuid(secret["entry_seed"], "vless", alice.uuid)
    base_item = next(item for item in alice_exports if item.node_id == "cascade-base-out")
    assert expected_uuid in base_item.links[0]

    assert reader.profiles_for_user(blocked, state) == ()
