from unittest.mock import MagicMock, patch

from hydra.core.state import AppState, PluginState, User
from hydra.ui._menus import users


def test_monitoring_user_detail_contains_stats_but_no_secrets_or_system_plugins(capsys):
    user = User(
        email="alice", uuid="secret-uuid", traffic_used_bytes=150,
        credentials={
            "anytls": {"traffic_used_bytes": 100, "password": "secret-password"},
            "mieru": {"traffic_used_bytes": 50, "password": "another-secret"},
        },
    )
    state = AppState(
        users=[user],
        protocols={
            "anytls": PluginState(enabled=True),
            "mieru": PluginState(enabled=True),
            "warp": PluginState(enabled=True),
        },
    )

    app = MagicMock()
    app.protocols.enabled_names.return_value = {"anytls", "mieru"}

    with patch.object(users, "clear"), \
         patch.object(users, "prompt", return_value=""):
        users._show_user_detail(state, user, app)

    output = capsys.readouterr().out
    assert "AnyTLS" in output
    assert "Mieru" in output
    assert "secret-uuid" not in output
    assert "secret-password" not in output
    assert "another-secret" not in output
    assert "warp" not in output.lower()


def test_user_detail_includes_calls_and_separates_managed_nodes(capsys):
    from hydra.services.managed_nodes.accounting import apply_traffic_samples
    from hydra.contracts.managed_node_observations import TrafficSample

    user = User(
        email="calls@example.com",
        uuid="u-calls",
        credentials={"calls": {"traffic_used_bytes": 400}},
    )
    state = AppState(
        users=[user],
        protocols={"calls": PluginState(enabled=True)},
    )
    from hydra.plugins.calls.plugin import CallsPlugin

    apply_traffic_samples(
        state,
        "de-1",
        [TrafficSample("u-calls", "vless", "direct", 0, "c-1", 600)],
    )
    app = MagicMock()
    app.protocols.enabled_subscription_names.return_value = {"calls"}
    app.protocols.list.return_value = [CallsPlugin()]
    app.protocols.display_name.side_effect = lambda name: "Hydra VK Tunnel" if name == "calls" else name

    with patch.object(users, "clear"), \
         patch.object(users, "prompt", return_value=""):
        users._show_user_detail(state, user, app)

    output = capsys.readouterr().out
    assert "Hydra VK Tunnel" in output
    assert "Управляемые ноды" in output
    assert "Без разбивки" not in output
