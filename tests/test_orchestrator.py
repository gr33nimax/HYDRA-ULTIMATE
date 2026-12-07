"""Тесты OrchestrationService: pipeline, fan-out, rollback, моки."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import pytest

from hydra.core.state_models import (
    AppState,
    NetworkConfig,
    PluginState,
    User,
    get_protocol,
)
from hydra.plugins.base import (
    BasePlugin,
    ConfigFragment,
    PluginCategory,
    PluginMeta,
    PluginStatus,
)
from hydra.services.orchestration_service import OrchestrationService


class _MockTransport(BasePlugin):
    meta = PluginMeta(
        name="mock_transport",
        description="Mock transport для тестов",
        category=PluginCategory.TRANSPORT,
    )

    def __init__(self):
        self.added_users: list[str] = []
        self.blocked_users: list[str] = []
        self.removed_users: list[str] = []

    def install(self) -> bool:
        return True

    def uninstall(self) -> bool:
        return True

    def status(self, state=None) -> PluginStatus:
        return PluginStatus(installed=True, enabled=True, running=True)

    def configure(self, state: AppState) -> ConfigFragment:
        return ConfigFragment(nft_tproxy_ports=[9999])

    def on_user_add(self, user, state) -> None:
        self.added_users.append(user.email)

    def on_user_block(self, user, state) -> None:
        self.blocked_users.append(user.email)

    def on_user_remove(self, user, state) -> None:
        self.removed_users.append(user.email)


def _state_with_mock_transport() -> tuple[AppState, _MockTransport]:
    state = AppState()
    state.network = NetworkConfig(tproxy_enabled=False)
    mock = _MockTransport()
    state.protocols["mock_transport"] = PluginState(enabled=True, installed=True)
    return state, mock


def _make_plugins(
    *,
    enabled=None,
    collect_fragments=None,
    apply_enabled=None,
    rollback=None,
    health_all=None,
    get=None,
    transports=None,
) -> SimpleNamespace:
    return SimpleNamespace(
        enabled=enabled or MagicMock(return_value=[]),
        collect_fragments=collect_fragments or MagicMock(return_value={}),
        apply_enabled=apply_enabled or MagicMock(return_value=[]),
        rollback=rollback
        or MagicMock(
            side_effect=lambda plugin, state, snapshot: plugin.rollback(
                state,
                snapshot,
            )
        ),
        health_all=health_all or MagicMock(return_value={}),
        get=get or MagicMock(return_value=None),
        transports=transports or MagicMock(return_value=[]),
    )


def _make_singbox(
    *,
    config_path: Path | None = None,
    generate_config=None,
    write_config=None,
    reload=None,
    log=None,
) -> SimpleNamespace:
    return SimpleNamespace(
        SINGBOX_CONFIG=config_path or Path("/tmp/test-singbox-config.json"),
        generate_config=generate_config or MagicMock(return_value={}),
        write_config=write_config or MagicMock(return_value=True),
        reload=reload or MagicMock(return_value=True),
        log=log or MagicMock(),
    )


def _service(
    *,
    plugins=None,
    singbox=None,
    nft=None,
    host=None,
    save_state=None,
    certificates=None,
    traffic_daemon_service: Path | None = None,
    apply_journal: Path | None = None,
    apply_lock_file: Path | None = None,
) -> OrchestrationService:
    return OrchestrationService(
        plugins=plugins or _make_plugins(),
        singbox=singbox or _make_singbox(),
        nft=nft
        or SimpleNamespace(
            snapshot_tproxy=MagicMock(return_value=MagicMock()),
            apply_tproxy=MagicMock(),
            restore_tproxy=MagicMock(),
        ),
        host=host or MagicMock(run=MagicMock(return_value=MagicMock(returncode=0))),
        save_state=save_state or MagicMock(),
        get_protocol=get_protocol,
        certificates=certificates
        or SimpleNamespace(obtain_certificate=MagicMock(return_value=True)),
        traffic_daemon_service=traffic_daemon_service
        or Path("/tmp/test-hydra-traffic-daemon.service"),
        apply_journal=apply_journal or Path("/tmp/test-apply-journal.json"),
        apply_lock_file=apply_lock_file or Path("/tmp/test-apply.lock"),
    )


def test_apply_config_pipeline():
    state = AppState()
    state.network = NetworkConfig(tproxy_enabled=False)
    frag = ConfigFragment(nft_tproxy_ports=[1234])
    mock_write = MagicMock(return_value=True)
    mock_reload = MagicMock(return_value=True)
    svc = _service(
        plugins=_make_plugins(collect_fragments=MagicMock(return_value={"p": frag})),
        singbox=_make_singbox(write_config=mock_write, reload=mock_reload),
    )

    result = svc.apply_config(state)

    assert result is True
    mock_write.assert_called_once()
    mock_reload.assert_called_once()


def test_apply_config_returns_false_on_write_error():
    state = AppState()
    state.network = NetworkConfig()
    mock_reload = MagicMock()
    svc = _service(
        singbox=_make_singbox(
            write_config=MagicMock(return_value=False),
            reload=mock_reload,
        ),
    )

    result = svc.apply_config(state)

    assert result is False
    mock_reload.assert_not_called()


def test_active_traffic_daemon_is_not_restarted_when_unit_is_unchanged(tmp_path):
    state = AppState()
    state.network.clash_api_enabled = True
    service_file = tmp_path / "hydra-traffic-daemon.service"
    run = MagicMock(return_value=MagicMock(returncode=0))
    svc = _service(
        host=MagicMock(run=run),
        traffic_daemon_service=service_file,
    )

    svc._manage_traffic_daemon(state)
    run.reset_mock()
    svc._manage_traffic_daemon(state)

    commands = [call.args[0] for call in run.call_args_list]
    assert ["systemctl", "restart", "hydra-traffic-daemon"] not in commands
    assert ["systemctl", "start", "hydra-traffic-daemon"] not in commands


def test_inactive_traffic_daemon_is_started_without_forced_restart(tmp_path):
    state = AppState()
    state.network.clash_api_enabled = True
    service_file = tmp_path / "hydra-traffic-daemon.service"

    first_svc = _service(
        host=MagicMock(run=MagicMock(return_value=MagicMock(returncode=0))),
        traffic_daemon_service=service_file,
    )
    first_svc._manage_traffic_daemon(state)

    def result_for(command, **kwargs):
        return MagicMock(returncode=1 if "is-active" in command else 0)

    run = MagicMock(side_effect=result_for)
    second_svc = _service(
        host=MagicMock(run=run),
        traffic_daemon_service=service_file,
    )
    second_svc._manage_traffic_daemon(state)

    commands = [call.args[0] for call in run.call_args_list]
    assert ["systemctl", "start", "hydra-traffic-daemon"] in commands
    assert ["systemctl", "restart", "hydra-traffic-daemon"] not in commands


def test_reinstall_plugin_preserves_configuration_and_enabled_state():
    state, mock = _state_with_mock_transport()
    state.protocols["mock_transport"].port = 9443
    state.protocols["mock_transport"].config = {
        "domain": "vpn.example",
        "transport": "quic",
    }
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=mock)))

    with patch.object(svc, "apply_config", return_value=True):
        result = svc.reinstall_plugin(state, "mock_transport")

    protocol = state.protocols["mock_transport"]
    assert result is True
    assert protocol.installed is True
    assert protocol.enabled is True
    assert protocol.port == 9443
    assert protocol.config == {
        "domain": "vpn.example",
        "transport": "quic",
    }


def test_reinstall_plugin_restores_original_install_when_repair_fails():
    state = AppState(
        protocols={
            "mock": PluginState(
                enabled=True,
                installed=True,
                port=9443,
                config={"domain": "vpn.example"},
            )
        }
    )
    plugin = MagicMock()
    plugin.uninstall.return_value = True
    plugin.install.side_effect = [False, True]
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    with patch.object(svc, "apply_config", return_value=True):
        assert svc.reinstall_plugin(state, "mock") is False

    assert plugin.install.call_count == 2
    plugin.on_enable.assert_called_once_with(state)
    restored = state.protocols["mock"]
    assert restored.installed is True
    assert restored.enabled is True
    assert restored.port == 9443
    assert restored.config == {"domain": "vpn.example"}


def test_add_user_fanout():
    state, mock = _state_with_mock_transport()
    user = User(email="alice@test", uuid="uuid-1")
    svc = _service(plugins=_make_plugins(transports=MagicMock(return_value=[mock])))

    svc.add_user(state, user)

    assert "alice@test" in mock.added_users
    assert user in state.users


def test_add_user_rolls_back_plugin_hooks_and_state_when_apply_fails():
    state, mock = _state_with_mock_transport()
    user = User(email="rollback@test", uuid="uuid-rollback")
    svc = _service(plugins=_make_plugins(transports=MagicMock(return_value=[mock])))

    with (
        patch.object(svc, "apply_config", side_effect=[False, True]),
        pytest.raises(RuntimeError, match="user change"),
    ):
        svc.add_user(state, user)

    assert not any(existing.email == user.email for existing in state.users)
    assert mock.added_users == [user.email]
    assert mock.removed_users == [user.email]


def test_block_user_calls_on_user_block():
    state, mock = _state_with_mock_transport()
    user = User(email="bob@test", uuid="uuid-2")
    state.users.append(user)
    svc = _service(plugins=_make_plugins(transports=MagicMock(return_value=[mock])))

    svc.block_user(state, "bob@test")

    assert "bob@test" in mock.blocked_users
    assert user.blocked is True


def test_remove_user_calls_on_user_remove():
    state, mock = _state_with_mock_transport()
    user = User(email="charlie@test", uuid="uuid-3")
    state.users.append(user)
    svc = _service(plugins=_make_plugins(transports=MagicMock(return_value=[mock])))

    svc.remove_user(state, "charlie@test")

    assert "charlie@test" in mock.removed_users
    assert not any(u.email == "charlie@test" for u in state.users)


def test_add_user_skips_disabled_transport():
    state = AppState()
    state.network = NetworkConfig()
    mock = _MockTransport()
    user = User(email="dave@test", uuid="uuid-4")
    svc = _service(plugins=_make_plugins(transports=MagicMock(return_value=[mock])))

    svc.add_user(state, user)

    assert mock.added_users == []


def test_unblock_user_reenables():
    state, mock = _state_with_mock_transport()
    user = User(email="bob@test", uuid="uuid-2")
    state.users.append(user)
    user.blocked = True
    svc = _service(plugins=_make_plugins(transports=MagicMock(return_value=[mock])))

    svc.unblock_user(state, "bob@test")

    assert user.blocked is False
    assert "bob@test" in mock.added_users


def test_apply_config_calls_tproxy_when_enabled():
    state = AppState()
    state.network = NetworkConfig(tproxy_enabled=True, tproxy_port=1081)
    mock_tproxy = MagicMock()
    svc = _service(
        nft=SimpleNamespace(
            snapshot_tproxy=MagicMock(return_value=MagicMock()),
            apply_tproxy=mock_tproxy,
            restore_tproxy=MagicMock(),
        ),
    )

    svc.apply_config(state)

    mock_tproxy.assert_called_once_with({}, 1081)


def test_enable_trusttunnel_rolls_back_plugin_state_on_apply_failure():
    state = AppState()
    state.protocols["trusttunnel"] = PluginState(
        enabled=False,
        installed=True,
        config={"domain": "old.example", "transport": "tcp"},
    )
    plugin = MagicMock()

    def mutate_on_enable(current_state):
        current_state.protocols["trusttunnel"].config["transport"] = "quic"

    plugin.on_enable.side_effect = mutate_on_enable
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    with (
        patch.object(svc, "apply_config", side_effect=[False, True]) as apply,
        patch.object(svc, "_prepare_enable"),
    ):
        result = svc.enable(state, "trusttunnel")

    assert result is False
    restored = state.protocols["trusttunnel"]
    assert restored.enabled is False
    assert restored.config == {"domain": "old.example", "transport": "tcp"}
    assert apply.call_count == 2


def test_enable_preserves_apply_error_across_successful_rollback():
    state = AppState(protocols={"mock": PluginState(installed=True)})
    plugin = MagicMock()
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    def apply(current_state):
        if current_state.protocols["mock"].enabled:
            svc._set_apply_error("kernel module requires reboot")
            return False
        svc._set_apply_error("")
        return True

    with patch.object(svc, "apply_config", side_effect=apply):
        assert svc.enable(state, "mock") is False

    assert svc.last_apply_error() == "kernel module requires reboot"


def test_disable_rolls_back_hook_and_state_on_apply_failure():
    state = AppState()
    state.protocols["mock"] = PluginState(enabled=True, installed=True)
    plugin = MagicMock()
    plugin.meta.name = "mock"
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    with patch.object(svc, "apply_config", side_effect=[False, True]) as apply:
        result = svc.disable(state, "mock")

    assert result is False
    assert state.protocols["mock"].enabled is True
    plugin.on_disable.assert_called_once_with(state)
    plugin.on_enable.assert_called_once_with(state)
    assert apply.call_count == 2


def test_disable_preserves_apply_error_across_successful_rollback():
    state = AppState(protocols={"mock": PluginState(enabled=True, installed=True)})
    plugin = MagicMock()
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    def apply(current_state):
        if not current_state.protocols["mock"].enabled:
            svc._set_apply_error("disable rejected by service")
            return False
        svc._set_apply_error("")
        return True

    with patch.object(svc, "apply_config", side_effect=apply):
        assert svc.disable(state, "mock") is False

    assert svc.last_apply_error() == "disable rejected by service"


def test_apply_config_returns_false_when_caddy_rebuild_fails():
    state = AppState()
    fake_socket = MagicMock()
    fake_socket.__enter__.return_value.connect_ex.return_value = 1

    snapshot = MagicMock()
    plugin = MagicMock()
    plugin.meta.name = "mock"
    plugin_snapshot = {"old": True}
    restore_nft = MagicMock()
    svc = _service(
        plugins=_make_plugins(
            apply_enabled=MagicMock(return_value=[(plugin, plugin_snapshot)]),
        ),
        nft=SimpleNamespace(
            snapshot_tproxy=MagicMock(return_value=snapshot),
            apply_tproxy=MagicMock(),
            restore_tproxy=restore_nft,
        ),
    )

    with (
        patch("hydra.core.sni_router.needs_mux", return_value=True),
        patch("hydra.core.sni_router.rebuild", return_value=False),
        patch("socket.socket", return_value=fake_socket),
    ):
        assert svc.apply_config(state) is False

    restore_nft.assert_called_once_with(snapshot)
    plugin.rollback.assert_called_once_with(state, plugin_snapshot)


def test_apply_config_rolls_back_when_caddy_rebuild_raises(tmp_path):
    state = AppState()
    fake_socket = MagicMock()
    fake_socket.__enter__.return_value.connect_ex.return_value = 1
    config_path = tmp_path / "config.json"
    config_path.write_bytes(b'{"previous": true}')

    plugin = MagicMock()
    plugin.meta.name = "vless"
    plugin_snapshot = {"old": True}
    nft_snapshot = MagicMock()
    restore_nft = MagicMock()
    reload_singbox = MagicMock(return_value=True)

    def write_config(_config):
        config_path.write_bytes(b'{"reality": true}')
        return True

    svc = _service(
        plugins=_make_plugins(
            apply_enabled=MagicMock(return_value=[(plugin, plugin_snapshot)]),
        ),
        singbox=_make_singbox(
            config_path=config_path,
            write_config=MagicMock(side_effect=write_config),
            reload=reload_singbox,
        ),
        nft=SimpleNamespace(
            snapshot_tproxy=MagicMock(return_value=nft_snapshot),
            apply_tproxy=MagicMock(),
            restore_tproxy=restore_nft,
        ),
    )

    with (
        patch("hydra.core.sni_router.needs_mux", return_value=True),
        patch(
            "hydra.core.sni_router.rebuild",
            side_effect=ValueError(
                "Invalid plugin-owned TLS route for vless: domain is required",
            ),
        ),
        patch("socket.socket", return_value=fake_socket),
    ):
        assert svc.apply_config(state) is False

    assert config_path.read_bytes() == b'{"previous": true}'
    assert reload_singbox.call_count == 2
    restore_nft.assert_called_once_with(nft_snapshot)
    plugin.rollback.assert_called_once_with(state, plugin_snapshot)
    assert "domain is required" in svc.last_apply_error()


def test_apply_config_rolls_back_when_vless_route_health_fails():
    state = AppState()
    plugin = MagicMock()
    plugin.meta.name = "vless"
    plugin_snapshot = {"configured": True}
    fake_socket = MagicMock()
    fake_socket.__enter__.return_value.connect_ex.return_value = 1
    rollback = MagicMock(return_value=True)
    svc = _service(
        plugins=_make_plugins(
            apply_enabled=MagicMock(return_value=[(plugin, plugin_snapshot)]),
            health_all=MagicMock(
                return_value={
                    "vless": (
                        "VLESS XHTTP Caddy route is not active for "
                        "xhttp.example.com"
                    ),
                },
            ),
            rollback=rollback,
        ),
    )

    with (
        patch("hydra.core.sni_router.needs_mux", return_value=False),
        patch("hydra.core.sni_router.stop"),
        patch("socket.socket", return_value=fake_socket),
    ):
        assert svc.apply_config(state) is False

    rollback.assert_called_once_with(plugin, state, plugin_snapshot)
    assert "Caddy route is not active" in svc.last_apply_error()


def test_apply_config_rejects_parallel_transaction():
    state = AppState()
    svc = _service()
    svc._apply_lock.acquire()
    try:
        assert svc.apply_config(state) is False
        assert svc.last_apply_error() == "Применение конфигурации уже выполняется"
    finally:
        svc._apply_lock.release()


def test_apply_config_rejects_other_process_transaction():
    @contextmanager
    def busy_guard():
        yield False

    svc = _service()
    with patch.object(svc, "_process_apply_guard", busy_guard):
        assert svc.apply_config(AppState()) is False
    assert "другом процессе" in svc.last_apply_error()


def test_traffic_daemon_failure_fails_apply_and_rolls_back():
    state = AppState()
    state.network.clash_api_enabled = True
    plugin = MagicMock()
    plugin.meta.name = "mock"
    fake_socket = MagicMock()
    fake_socket.__enter__.return_value.connect_ex.return_value = 1
    svc = _service(
        plugins=_make_plugins(
            apply_enabled=MagicMock(return_value=[(plugin, {"old": True})]),
        ),
    )

    with (
        patch.object(svc, "_manage_traffic_daemon", side_effect=RuntimeError("boom")),
        patch("hydra.core.sni_router.needs_mux", return_value=False),
        patch("hydra.core.sni_router.stop"),
        patch("socket.socket", return_value=fake_socket),
    ):
        assert svc.apply_config(state) is False
    plugin.rollback.assert_called_once_with(state, {"old": True})
    assert "учёта трафика" in svc.last_apply_error()


def test_install_plugin_rolls_back_state_when_apply_fails():
    state = AppState()
    state.protocols["mock_transport"] = PluginState(enabled=True, installed=False)
    plugin = _MockTransport()
    save_state = MagicMock()
    svc = _service(
        plugins=_make_plugins(get=MagicMock(return_value=plugin)),
        save_state=save_state,
    )

    with patch.object(svc, "apply_config", side_effect=[False, True]) as apply:
        result = svc.install_plugin(state, "mock_transport")

    assert result is False
    assert state.protocols["mock_transport"].installed is False
    assert state.protocols["mock_transport"].enabled is True
    assert apply.call_count == 2
    assert save_state.call_count == 2


def test_rename_user_preserves_identity_and_refreshes_plugins():
    user = User(
        email="old-name",
        uuid="stable-token",
        credentials={"mock": {"secret": "stable-secret"}},
    )
    state = AppState(
        users=[user],
        protocols={"mock": PluginState(enabled=True, installed=True)},
    )
    plugin = MagicMock()
    plugin.meta.name = "mock"
    svc = _service(plugins=_make_plugins(transports=MagicMock(return_value=[plugin])))

    with (
        patch.object(svc, "apply_config", return_value=True),
        patch("hydra.core.systemd.is_active", return_value=False),
    ):
        svc.rename_user(state, "old-name", "new-name")

    assert user.email == "new-name"
    assert user.uuid == "stable-token"
    assert user.credentials["mock"]["secret"] == "stable-secret"
    assert plugin.on_user_remove.call_args.args[0].email == "old-name"
    assert plugin.on_user_add.call_args.args[0].email == "new-name"


def test_install_preserves_apply_error_across_successful_rollback():
    state = AppState(
        protocols={"mock": PluginState(enabled=True, installed=False)},
    )
    plugin = MagicMock()
    plugin.install.return_value = True
    plugin.uninstall.return_value = True
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    def apply(current_state):
        if current_state.protocols["mock"].installed:
            svc._set_apply_error("installed config is invalid")
            return False
        svc._set_apply_error("")
        return True

    with patch.object(svc, "apply_config", side_effect=apply):
        assert svc.install_plugin(state, "mock") is False

    assert svc.last_apply_error() == "installed config is invalid"


def test_install_plugin_removes_new_install_when_apply_fails():
    state = AppState(protocols={"mock": PluginState(enabled=True, installed=False)})
    plugin = MagicMock()
    plugin.install.return_value = True
    plugin.uninstall.return_value = True
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    with patch.object(svc, "apply_config", side_effect=[False, True]):
        assert svc.install_plugin(state, "mock") is False

    plugin.uninstall.assert_called_once_with()
    assert state.protocols["mock"].installed is False


def test_uninstall_plugin_reinstalls_and_restores_state_when_apply_fails():
    state = AppState(
        protocols={
            "mock": PluginState(
                enabled=True,
                installed=True,
                port=9443,
                config={"domain": "vpn.example"},
            )
        }
    )
    plugin = MagicMock()
    plugin.uninstall.return_value = True
    plugin.install.return_value = True
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    with patch.object(svc, "apply_config", side_effect=[False, True]):
        assert svc.uninstall_plugin(state, "mock") is False

    plugin.install.assert_called_once_with()
    plugin.on_enable.assert_called_once_with(state)
    restored = state.protocols["mock"]
    assert restored.installed is True
    assert restored.enabled is True
    assert restored.port == 9443
    assert restored.config == {"domain": "vpn.example"}


def test_uninstall_preserves_apply_error_across_successful_rollback():
    state = AppState(
        protocols={"mock": PluginState(enabled=True, installed=True)},
    )
    plugin = MagicMock()
    plugin.install.return_value = True
    plugin.uninstall.return_value = True
    svc = _service(plugins=_make_plugins(get=MagicMock(return_value=plugin)))

    def apply(current_state):
        if not current_state.protocols["mock"].installed:
            svc._set_apply_error("removal would break routing")
            return False
        svc._set_apply_error("")
        return True

    with patch.object(svc, "apply_config", side_effect=apply):
        assert svc.uninstall_plugin(state, "mock") is False

    assert svc.last_apply_error() == "removal would break routing"


def test_apply_snapshots_the_frontend_before_stopping_it():
    """A failed transition to direct mode restores the previous mux ownership."""
    state = AppState()
    order: list[str] = []
    backup = SimpleNamespace(config=b"previous", caddy_unit=b"unit")
    plugin = MagicMock()
    plugin.meta.name = "mtproto_zig"
    plugin.rollback.side_effect = lambda *_args: order.append("plugin") or True
    fake_socket = MagicMock()
    fake_socket.__enter__.return_value.connect_ex.return_value = 1
    svc = _service(
        plugins=_make_plugins(
            apply_enabled=MagicMock(return_value=[(plugin, {"old": True})]),
            health_all=MagicMock(return_value={"mtproto_zig": "route is not active"}),
        ),
    )

    with (
        patch("hydra.core.sni_router.needs_mux", return_value=False),
        patch("hydra.core.sni_router.stop", side_effect=lambda: order.append("stop")),
        patch(
            "hydra.core.sni_router.snapshot_runtime",
            side_effect=lambda: order.append("snapshot") or backup,
        ),
        patch(
            "hydra.core.sni_router.restore_runtime",
            side_effect=lambda _backup: order.append("restore"),
        ),
        patch("socket.socket", return_value=fake_socket),
    ):
        assert svc.apply_config(state) is False

    assert order == ["snapshot", "stop", "restore", "plugin"]
    assert (
        svc.last_apply_error()
        == "Проверка сервисов не пройдена: mtproto_zig: route is not active"
    )


def test_apply_aborts_and_rolls_back_when_finalization_fails():
    """A plugin that cannot prove its path must fail the whole apply."""
    state = AppState()
    order: list[str] = []
    backup = SimpleNamespace(config=b"previous", caddy_unit=b"unit")
    plugin = MagicMock()
    plugin.meta.name = "mtproto_zig"
    plugin.finalize_apply.return_value = False
    plugin.apply_failure.return_value = "WEB-мост не подтверждён: нет WELCOME"
    plugin.rollback.side_effect = lambda *_args: order.append("plugin") or True
    fake_socket = MagicMock()
    fake_socket.__enter__.return_value.connect_ex.return_value = 1
    svc = _service(
        plugins=_make_plugins(
            apply_enabled=MagicMock(return_value=[(plugin, {"old": True})]),
        ),
    )

    with (
        patch("hydra.core.sni_router.needs_mux", return_value=True),
        patch("hydra.core.sni_router.rebuild", return_value=True),
        patch("hydra.core.sni_router.snapshot_runtime", return_value=backup),
        patch(
            "hydra.core.sni_router.restore_runtime",
            side_effect=lambda _backup: order.append("caddy"),
        ),
        patch("socket.socket", return_value=fake_socket),
    ):
        assert svc.apply_config(state) is False

    plugin.finalize_apply.assert_called_once()
    assert order == ["caddy", "plugin"]
    assert svc.last_apply_error() == "WEB-мост не подтверждён: нет WELCOME"


def test_apply_restores_caddy_runtime_before_plugin_rollback():
    """A failure after the frontend was activated must free TCP/443 first.

    The plugin rollback restarts a backend that may need the public port, so the
    frontend has to return to its captured state before that restart happens —
    and the original failure must survive the rollback.
    """
    state = AppState()
    order: list[str] = []
    backup = MagicMock()
    plugin = MagicMock()
    plugin.meta.name = "mtproto_zig"
    plugin.rollback.side_effect = lambda *_args: order.append("plugin") or True
    fake_socket = MagicMock()
    fake_socket.__enter__.return_value.connect_ex.return_value = 1
    svc = _service(
        plugins=_make_plugins(
            apply_enabled=MagicMock(return_value=[(plugin, {"old": True})]),
            health_all=MagicMock(return_value={"mtproto_zig": "WEB bridge is down"}),
        ),
    )

    with (
        patch("hydra.core.sni_router.needs_mux", return_value=True),
        patch("hydra.core.sni_router.rebuild", return_value=True),
        patch("hydra.core.sni_router.snapshot_runtime", return_value=backup) as snapshot,
        patch(
            "hydra.core.sni_router.restore_runtime",
            side_effect=lambda _backup: order.append("caddy"),
        ),
        patch("socket.socket", return_value=fake_socket),
    ):
        assert svc.apply_config(state) is False

    snapshot.assert_called_once_with()
    assert order == ["caddy", "plugin"]
    plugin.rollback.assert_called_once_with(state, {"old": True})
    assert (
        svc.last_apply_error()
        == "Проверка сервисов не пройдена: mtproto_zig: WEB bridge is down"
    )


def test_sync_user_configs_prefers_the_plugin_apply_stage():
    state = AppState()
    state.protocols["mock_transport"] = PluginState(enabled=True, installed=True)
    plugin = MagicMock()
    plugin.meta.name = "mock_transport"
    plugin.apply.return_value = False
    plugin.apply_failure.return_value = "служба не запустилась: journalctl -u mock"
    svc = _service(plugins=_make_plugins(transports=MagicMock(return_value=[plugin])))

    with pytest.raises(RuntimeError) as raised:
        svc.sync_user_configs(state)

    assert str(raised.value) == (
        "Plugin mock_transport apply returned false: "
        "служба не запустилась: journalctl -u mock"
    )
