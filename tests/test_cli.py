from __future__ import annotations

from unittest.mock import MagicMock, patch

from hydra import cli
from hydra.core.state import AppState, PluginState, User


def test_build_plan_uses_copy_and_reports_changes():
    state = AppState(protocols={"mock": PluginState(enabled=True)})
    app = MagicMock()
    app.plan.return_value = {
        "valid": True,
        "reconciliation": [],
    }

    result = cli.build_plan(state, app)

    assert result["valid"] is True
    assert state.network.tproxy_enabled is False
    assert result["reconciliation"] == []
    app.plan.assert_called_once_with(state)


def test_validate_command_prints_json(capsys):
    with patch.object(cli, "load_state", return_value=AppState()):
        assert cli.main(["validate"]) == 0
    assert '"valid": true' in capsys.readouterr().out


def test_user_list_does_not_require_root(capsys):
    state = AppState(users=[User(email="u@example.com", uuid="u1", credentials={"naive": {"password": "secret"}})])
    with patch.object(cli, "load_state", return_value=state):
        assert cli.main(["user", "list"]) == 0
    output = capsys.readouterr().out
    assert "u@example.com" in output
    assert "secret" not in output
    assert '"protocols": [\n        "naive"' in output


def test_ensure_default_user_only_creates_on_empty_state(capsys):
    state = AppState()
    app = MagicMock()
    app.add_user.side_effect = lambda current, user: current.users.append(user)
    with patch.object(cli, "load_state", return_value=state), \
         patch.object(cli, "production_application", return_value=app), \
         patch.object(cli, "_require_root"):
        assert cli.main(["user", "ensure-default"]) == 0
    assert len(state.users) == 1
    assert state.users[0].email == "default"
    app.add_user.assert_called_once_with(state, state.users[0])
    assert '"created": true' in capsys.readouterr().out


def test_uninstall_requires_confirmation(capsys):
    with patch.object(cli, "load_state", return_value=AppState()), \
         patch.object(cli, "_require_root"):
        assert cli.main(["uninstall"]) == 1
    assert "uninstall requires --yes" in capsys.readouterr().out


def test_direct_cli_uninstall_requires_root_before_cleanup(capsys):
    app = MagicMock()
    with (
        patch.object(cli, "load_state", return_value=AppState()),
        patch.object(cli, "production_application", return_value=app),
        patch.object(cli.os, "geteuid", return_value=1000),
    ):
        assert cli.main(["uninstall", "--yes"]) == 1
    app.uninstall.assert_not_called()
    assert "root" in capsys.readouterr().out


def test_uninstall_dispatches_through_application_boundary(capsys):
    state = AppState()
    app = MagicMock()
    app.uninstall.return_value = {
        "ok": True,
        "dry_run": True,
        "plugins": [],
        "services": [],
        "paths": [],
        "keep_data": True,
    }
    with patch.object(cli, "load_state", return_value=state), \
         patch.object(cli, "_require_root"), \
         patch.object(cli, "production_application", return_value=app):
        assert cli.main(
            ["uninstall", "--yes", "--dry-run", "--keep-data"],
        ) == 0

    app.uninstall.assert_called_once_with(
        state,
        confirmed=True,
        dry_run=True,
        keep_data=True,
    )
    assert '"dry_run": true' in capsys.readouterr().out


def test_backup_command_dispatches_to_backup_service(capsys):
    result = {"ok": True, "archive": "/tmp/hydra.tar.gz", "files": 1, "bytes": 42}
    app = MagicMock()
    app.backups.create.return_value = result
    with patch.object(cli, "load_state", return_value=AppState()), \
         patch.object(cli, "_require_root"), \
         patch.object(cli, "production_application", return_value=app):
        assert cli.main(["backup", "--output", "/tmp/hydra.tar.gz"]) == 0
    app.backups.create.assert_called_once_with("/tmp/hydra.tar.gz")
    assert '"archive": "/tmp/hydra.tar.gz"' in capsys.readouterr().out


def test_restore_requires_confirmation(capsys):
    with patch.object(cli, "load_state", return_value=AppState()), \
         patch.object(cli, "_require_root"):
        assert cli.main(["restore", "/tmp/backup.tar.gz"]) == 1
    assert "restore requires --yes" in capsys.readouterr().out


def test_restore_dry_run_dispatches(capsys):
    result = {"valid": True, "dry_run": True, "changes": 1}
    app = MagicMock()
    app.backups.restore.return_value = result
    with patch.object(cli, "load_state", return_value=AppState()), \
         patch.object(cli, "_require_root"), \
         patch.object(cli, "production_application", return_value=app):
        assert cli.main(["restore", "/tmp/backup.tar.gz", "--dry-run"]) == 0
    app.backups.restore.assert_called_once_with(
        "/tmp/backup.tar.gz",
        dry_run=True,
    )
    assert '"dry_run": true' in capsys.readouterr().out


def test_antidpi_selftest_dispatches(capsys):
    result = {"ok": True, "archive": "/tmp/antidpi.tar.gz"}
    app = MagicMock()
    app.plugin_action.return_value = result
    with patch.object(cli, "load_state", return_value=AppState()), \
         patch.object(cli, "_require_root"), \
         patch.object(cli, "production_application", return_value=app):
        assert cli.main(["antidpi", "selftest", "--output", "/tmp/antidpi.tar.gz", "--wait", "0", "--full"]) == 0
    app.plugin_action.assert_called_once_with(
        "antidpi",
        "run_selftest",
        state=AppState(),
        output="/tmp/antidpi.tar.gz",
        wait_seconds=0.0,
        full=True,
        protocols=app.protocols,
    )
    assert '"archive": "/tmp/antidpi.tar.gz"' in capsys.readouterr().out


def test_antidpi_capture_dispatches(capsys):
    result = {"ok": True, "archive": "/tmp/capture.tar.gz"}
    app = MagicMock()
    app.plugin_action.return_value = result
    with patch.object(cli, "load_state", return_value=AppState()), \
         patch.object(cli, "_require_root"), \
         patch.object(cli, "production_application", return_value=app):
        assert cli.main([
            "antidpi", "capture", "--output", "/tmp/capture.tar.gz", "--seconds", "30",
        ]) == 0
    app.plugin_action.assert_called_once_with(
        "antidpi",
        "capture_external_tests",
        state=AppState(),
        output="/tmp/capture.tar.gz",
        seconds=30.0,
    )


def test_kernel_status_is_read_only_and_structured(capsys):
    app = MagicMock()
    app.kernel.status.return_value.as_dict.return_value = {
        "desired_provider": "hydracore",
        "runtime": {"provider": "hydracore", "running": True},
    }
    state = AppState()
    with patch.object(cli, "load_state", return_value=state), \
         patch.object(cli, "production_application", return_value=app), \
         patch.object(cli, "_require_root") as require_root:
        assert cli.main(["kernel", "status"]) == 0
    require_root.assert_not_called()
    app.kernel.status.assert_called_once_with(state)
    assert '"desired_provider": "hydracore"' in capsys.readouterr().out


def test_kernel_switch_dispatches_through_application_port(capsys):
    app = MagicMock()
    app.kernel.switch.return_value.as_dict.return_value = {
        "ok": True,
        "changed": True,
    }
    state = AppState()
    with patch.object(cli, "load_state", return_value=state), \
         patch.object(cli, "production_application", return_value=app), \
         patch.object(cli, "_require_root") as require_root:
        assert cli.main([
            "kernel", "switch", "hydracore", "--channel", "debug",
        ]) == 0
    require_root.assert_called_once()
    app.kernel.switch.assert_called_once_with(
        state,
        "hydracore",
        channel="debug",
        force=False,
    )


def test_kernel_switch_defaults_to_the_stable_channel(capsys):
    app = MagicMock()
    app.kernel.switch.return_value.as_dict.return_value = {"ok": True}
    state = AppState()
    with patch.object(cli, "load_state", return_value=state), \
         patch.object(cli, "production_application", return_value=app), \
         patch.object(cli, "_require_root"):
        assert cli.main(["kernel", "switch", "hydracore"]) == 0

    app.kernel.switch.assert_called_once_with(
        state,
        "hydracore",
        channel="stable",
        force=False,
    )



def test_antidpi_sync_reinstalls_and_reports_health(capsys):
    health = type("Health", (), {
        "healthy": True,
        "as_dict": lambda self: {"healthy": True, "checks": {"udp": True}},
    })()
    protocols = MagicMock()
    protocols.install.return_value = True
    protocols.health.return_value = health
    app = MagicMock(protocols=protocols)
    app.plugin_action.return_value = True
    with patch.object(cli, "load_state", return_value=AppState()), \
         patch.object(cli, "_require_root"), \
         patch.object(cli, "production_application", return_value=app):
        assert cli.main(["antidpi", "sync"]) == 0
    protocols.install.assert_called_once_with(AppState(), "antidpi")
    app.plugin_action.assert_called_once_with(
        "antidpi", "sync_runtime", state=AppState(),
    )
    protocols.health.assert_called_once_with(AppState(), "antidpi")
    output = capsys.readouterr().out
    assert '"ok": true' in output
    assert '"udp": true' in output


def test_node_and_cascade_cli_commands_dispatch_properly(capsys):
    from hydra.contracts.managed_node_models import CascadeDefinition, NodeDefinition, Operation, ProtocolAssignment
    from hydra.contracts.managed_node_observations import CheckResult, NodeView

    node_def = NodeDefinition("n1", "EU", "203.0.113.5", "root", "main", "a" * 40, 25555, [ProtocolAssignment("vless")], "node/n1")
    app = MagicMock()
    app.nodes.list.return_value = [NodeView(node_def, management_check=CheckResult("management", "n1", "ok", "2026-01-01T00:00:00Z"), users_applied=2, users_total=2, sub_state="ready")]
    app.nodes.upgrade.return_value = {"updated": True, "revision": "b" * 40, "sync_status": "ok"}
    app.nodes.forget.return_value = Operation("op-f", "forget", "n1", "a" * 64, "succeeded")
    app.nodes.list_cascades.return_value = [CascadeDefinition("c1", "Relay", "base", "n1", ["vless"])]
    app.nodes.check_cascade.return_value = {"ok": True, "cascade_id": "c1", "protocols": {"vless": {"outcome": "ok"}}}
    app.nodes.remove_cascade.return_value = Operation("op-r", "cascade_remove", "c1", "a" * 64, "succeeded")

    with patch.object(cli, "load_state", return_value=AppState()), \
         patch.object(cli, "production_application", return_value=app), \
         patch.object(cli, "_require_root") as require_root:
        assert cli.main(["node", "list"]) == 0
        assert cli.main(["cascade", "list"]) == 0
        assert cli.main(["cascade", "check", "c1"]) == 0
        require_root.assert_not_called()

        # Mutating commands require --yes
        assert cli.main(["node", "upgrade", "n1"]) == 1
        assert cli.main(["node", "forget", "n1"]) == 1
        assert cli.main(["cascade", "remove", "c1"]) == 1

        assert cli.main(["node", "upgrade", "n1", "--yes"]) == 0
        assert cli.main(["node", "forget", "n1", "--remove-cascades", "--yes"]) == 0
        assert cli.main(["cascade", "remove", "c1", "--force", "--yes"]) == 0

    app.nodes.upgrade.assert_called_once_with("n1", None)
    app.nodes.forget.assert_called_once_with("n1", True, remove_cascades=True)
    app.nodes.remove_cascade.assert_called_once_with("c1", confirmed=True, force=True)
    capsys.readouterr()

