from hydra.core.transaction_helpers import state_transaction


def test_state_transaction_registers_canonical_restore_order():
    events: list[str] = []
    transaction = state_transaction(
        lambda: events.append("state"),
        lambda: events.append("config"),
    )
    transaction.add_rollback("plugin", lambda: events.append("plugin"), priority=10)
    transaction.rollback(lambda _: None)
    assert events == ["plugin", "state", "config"]


def test_state_transaction_rollback_is_at_most_once():
    calls: list[str] = []
    transaction = state_transaction(
        lambda: calls.append("state"),
        lambda: calls.append("config"),
    )
    transaction.rollback(lambda _: None)
    transaction.rollback(lambda _: None)
    assert calls == ["state", "config"]


def test_user_lifecycle_block_rollback_restores_state_before_plugin_hook():
    from hydra.core.state_models import AppState, PluginState, User
    from hydra.plugins.base import BasePlugin, PluginMeta
    from hydra.plugins.invoker import PluginInvoker
    from hydra.services.user_lifecycle import UserLifecycleOperations

    observed_blocked: list[bool] = []

    class ProbePlugin(BasePlugin):
        meta = PluginMeta(name="probe", display_name="Probe", description="Probe")

        def install(self) -> bool:
            return True

        def uninstall(self) -> bool:
            return True

        def configure(self, state):
            return None

        def status(self, state=None):
            return None

        def on_user_block(self, user: User, state) -> None:
            pass

        def on_user_add(self, user: User, state) -> None:
            observed_blocked.append(user.blocked)

    plugin = ProbePlugin()
    state = AppState(
        users=[User(email="alice", uuid="u1", blocked=False)],
        protocols={"probe": PluginState(enabled=True, installed=True)},
    )
    apply_calls = 0

    def apply(_state):
        nonlocal apply_calls
        apply_calls += 1
        return apply_calls > 1

    ops = UserLifecycleOperations(
        transports=lambda: [plugin],
        apply_config=apply,
        save_state=lambda _state: None,
        last_apply_error=lambda: "",
        log_rollback_error=lambda _msg: None,
        invoker=PluginInvoker(),
    )

    import pytest

    with pytest.raises(RuntimeError, match="rolled back"):
        ops.block(state, "alice")

    assert observed_blocked == [False]
    assert state.users[0].blocked is False


def test_user_lifecycle_set_device_limit_rejects_bool():
    import pytest
    from hydra.core.state_models import AppState, User
    from hydra.plugins.invoker import PluginInvoker
    from hydra.services.user_lifecycle import UserLifecycleOperations

    state = AppState(users=[User(email="alice", uuid="u1")])
    ops = UserLifecycleOperations(
        transports=lambda: [],
        apply_config=lambda _s: True,
        save_state=lambda _s: None,
        last_apply_error=lambda: "",
        log_rollback_error=lambda _m: None,
        invoker=PluginInvoker(),
    )
    with pytest.raises(ValueError, match="non-negative integer"):
        ops.set_device_limit(state, "alice", True)


def test_plugin_lifecycle_enable_skips_on_disable_when_prepare_enable_fails():
    import pytest
    from hydra.core.state_models import AppState, PluginState
    from hydra.plugins.base import BasePlugin, PluginMeta
    from hydra.plugins.invoker import PluginInvoker
    from hydra.services.plugin_lifecycle import PluginLifecycleOperations

    events: list[str] = []

    class ProbePlugin(BasePlugin):
        meta = PluginMeta(name="probe", display_name="Probe", description="Probe")

        def install(self) -> bool:
            return True

        def uninstall(self) -> bool:
            return True

        def configure(self, state):
            return None

        def status(self, state=None):
            return None

        def on_disable(self, state) -> None:
            events.append("disable")

    plugin = ProbePlugin()
    state = AppState(protocols={"probe": PluginState(installed=True, enabled=False)})

    def fail_prepare(_state, _name):
        raise ValueError("missing domain")

    ops = PluginLifecycleOperations(
        get_plugin=lambda _name: plugin,
        get_protocol=lambda s, name: s.protocols[name],
        lifecycle_result=lambda p, hook, *args: getattr(p, f"on_{hook}" if hook in ("enable", "disable") else hook)(*args),
        apply_config=lambda _s: True,
        save_state=lambda _s: None,
        last_apply_error=lambda: "",
        set_apply_error=lambda _msg: None,
        log_rollback_error=lambda _msg: None,
        invoker=PluginInvoker(),
        prepare_enable=fail_prepare,
    )

    with pytest.raises(ValueError, match="missing domain"):
        ops.enable(state, "probe")

    assert events == []
    assert state.protocols["probe"].enabled is False

