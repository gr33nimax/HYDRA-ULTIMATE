from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from hydra.core.state import AppState, PluginState

from hydra.ui._menus.protocols import _menu_hysteria2_settings, _menu_snell_settings
from hydra.ui._menus.extended_protocol_awg import _menu_amneziawg


def test_hysteria2_tui_changes_congestion_mode():
    state = AppState()
    state.protocols["hysteria2"] = PluginState(
        installed=True,
        enabled=True,
        config={
            "domain": "hy.example.com",
            "port": 8443,
            "congestion_mode": "bbr",
        },
    )
    plugin = MagicMock()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.plugin_command.return_value = True

    with (
        patch("hydra.ui._menus.plugin_settings.menu", side_effect=["3", "1", "0"]),
        patch("hydra.ui._menus.plugin_settings.prompt", return_value=""),
    ):
        _menu_hysteria2_settings(state, plugin, app)

    app.plugin_command.assert_called_once_with(
        state,
        "hysteria2",
        "set_congestion",
        mode="bbr",
    )


def test_snell_tui_changes_obfs_to_tls_on_the_classic_generation():
    state = AppState()
    state.protocols["snell"] = PluginState(
        installed=True,
        enabled=True,
        config={
            "version": 4,
            "obfs_mode": "http",
            "obfs_host": "www.bing.com",
        },
    )
    plugin = MagicMock()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.plugin_command.return_value = True

    with (
        patch("hydra.ui._menus.plugin_settings.menu", side_effect=["2", "2", "0"]),
        patch("hydra.ui._menus.plugin_settings.prompt", return_value="cdn.example.com"),
    ):
        _menu_snell_settings(state, plugin, app)

    # The stored version 4 is the classic generation; its client half stays a 4. Option 2 is the
    # TLS obfuscation, which our own implementation wraps on both ends.
    app.plugin_command.assert_called_once_with(
        state,
        "snell",
        "set_settings",
        version=5,
        obfs_mode="tls",
        obfs_host="cdn.example.com",
        mode="default",
    )
    assert plugin.method_calls == []


def test_snell_tui_switches_to_generation_six_after_the_warning():
    state = AppState()
    state.protocols["snell"] = PluginState(
        installed=True,
        enabled=True,
        config={
            "version": 5,
            "obfs_mode": "http",
            "obfs_host": "www.bing.com",
        },
    )
    plugin = MagicMock()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.plugin_command.return_value = True

    with (
        patch("hydra.ui._menus.plugin_settings.menu", side_effect=["1", "2", "1", "0"]),
        patch("hydra.ui._menus.plugin_settings.prompt", return_value=""),
    ):
        _menu_snell_settings(state, plugin, app)

    app.plugin_command.assert_called_once_with(
        state,
        "snell",
        "set_settings",
        version=6,
        obfs_mode="none",
        mode="default",
    )


def test_snell_tui_keeps_the_generation_when_the_v6_warning_is_cancelled():
    state = AppState()
    state.protocols["snell"] = PluginState(
        installed=True,
        enabled=True,
        config={
            "version": 5,
            "obfs_mode": "http",
            "obfs_host": "www.bing.com",
        },
    )
    plugin = MagicMock()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.plugin_command.return_value = True

    with (
        patch("hydra.ui._menus.plugin_settings.menu", side_effect=["1", "2", "0", "0"]),
        patch("hydra.ui._menus.plugin_settings.prompt", return_value=""),
    ):
        _menu_snell_settings(state, plugin, app)

    app.plugin_command.assert_not_called()


def test_awg_tui_hides_passive_export_omissions():
    state = AppState(
        protocols={"amneziawg": PluginState(installed=True, enabled=True)},
    )
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.protocols.status.return_value = SimpleNamespace(
        installed=True,
        enabled=True,
        running=True,
        port=51820,
    )
    app.plugin_query.side_effect = lambda _plugin, query, **_kwargs: {
        "get_issued_profiles": [
            {"label": "Desktop", "interface": "awg0", "port": 51820, "preset": "wired"},
        ],
        "protocol_mode_status": {
            "desired": "3.1",
            "observed": "3.1",
            "exports": {"sn_awg": "unsupported: importer compatibility is unverified"},
        },
    }[query]

    with (
        patch("hydra.ui._menus.extended_protocol_awg.clear"),
        patch("hydra.ui._menus.extended_protocol_awg.menu", return_value="0"),
        patch("hydra.ui._menus.extended_protocol_awg.protocol_status_panel") as status_panel,
    ):
        _menu_amneziawg(
            state,
            SimpleNamespace(meta=SimpleNamespace(name="amneziawg")),
            app,
        )

    details = status_panel.call_args.kwargs["details"]
    assert ("AWG", "3.1 / 3.1") in details
    assert not any(label == "Экспорты" or "не выдаются" in str(value) for label, value in details)


def test_snell_tui_picks_a_v6_mode():
    state = AppState()
    state.protocols["snell"] = PluginState(
        installed=True,
        enabled=True,
        config={
            "version": 6,
            "mode": "default",
        },
    )
    plugin = MagicMock()
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.plugin_command.return_value = True

    with (
        patch("hydra.ui._menus.plugin_settings.menu", side_effect=["2", "3", "0"]),
        patch("hydra.ui._menus.plugin_settings.prompt", return_value=""),
    ):
        _menu_snell_settings(state, plugin, app)

    app.plugin_command.assert_called_once_with(
        state,
        "snell",
        "set_settings",
        version=6,
        obfs_mode="none",
        mode="unsafe-raw",
    )


def test_anytls_disabled_still_offers_enable_alongside_decoy():
    from hydra.plugins.anytls.plugin import AnyTLSPlugin
    from hydra.ui._menus import extended_protocols

    state = AppState(
        protocols={"anytls": PluginState(installed=True, enabled=False)},
    )
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.protocols.status.return_value = SimpleNamespace(
        installed=True, enabled=False, running=False, port=443, info={},
    )
    app.plugin_query.return_value = "web_browsing"
    captured = {}

    def choose(options, _title):
        captured["options"] = options
        return "0"

    with (
        patch.object(extended_protocols, "clear"),
        patch.object(extended_protocols, "protocol_status_panel"),
        patch.object(extended_protocols, "menu", side_effect=choose),
    ):
        extended_protocols._menu_anytls(state, AnyTLSPlugin(), app)

    by_key = {key: label for key, label, _ in captured["options"]}
    assert by_key["1"] == "▶️  Включить"
    assert "4" in by_key


def test_anytls_uninstall_failure_does_not_exit_or_claim_success():
    from hydra.plugins.anytls.plugin import AnyTLSPlugin
    from hydra.ui._menus import extended_protocols

    state = AppState(
        protocols={"anytls": PluginState(installed=True, enabled=False)},
    )
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.protocols.status.return_value = SimpleNamespace(
        installed=True, enabled=False, running=False, port=443, info={},
    )
    app.plugin_query.return_value = "web_browsing"
    app.protocols.uninstall.return_value = False
    app.apply_error.return_value = "caddy failed"
    errors = []
    successes = []
    choices = iter(["9", "0"])

    with (
        patch.object(extended_protocols, "clear"),
        patch.object(extended_protocols, "protocol_status_panel"),
        patch.object(extended_protocols, "menu", side_effect=lambda *_: next(choices)),
        patch.object(extended_protocols, "confirm", return_value=True),
        patch.object(extended_protocols, "error", errors.append),
        patch.object(extended_protocols, "success", successes.append),
        patch.object(extended_protocols, "prompt", return_value=""),
    ):
        extended_protocols._menu_anytls(state, AnyTLSPlugin(), app)

    assert errors == ["caddy failed"]
    assert successes == []


def test_mieru_install_uses_transactional_activate_and_refreshes_state():
    from hydra.ui._menus import extended_protocols

    stale = AppState(protocols={"mieru": PluginState(installed=False, enabled=False)})
    fresh = AppState(protocols={"mieru": PluginState(installed=True, enabled=True)})
    plugin = SimpleNamespace(meta=SimpleNamespace(name="mieru", description="Mieru"))
    app = MagicMock()
    app.admin.load_state.side_effect = [stale, fresh]
    app.protocols.status.return_value = SimpleNamespace(
        installed=True, enabled=True, running=True, port=20443, info={},
    )
    app.plugin_query.return_value = "default"
    app.protocols.activate.return_value = True
    choices = iter(["1", "0"])

    with (
        patch.object(extended_protocols, "clear"),
        patch.object(extended_protocols, "protocol_status_panel"),
        patch.object(extended_protocols, "menu", side_effect=lambda *_: next(choices)),
        patch.object(extended_protocols, "info"),
        patch.object(extended_protocols, "success"),
        patch.object(extended_protocols, "prompt", return_value=""),
    ):
        extended_protocols._menu_mieru(stale, plugin, app)

    assert app.admin.load_state.call_count == 2
    app.protocols.activate.assert_called_once_with(stale, "mieru")
    app.protocols.install.assert_not_called()


def test_awg_uninstall_exits_menu_on_success_and_tuning_confirms():
    from hydra.ui._menus import extended_protocol_awg

    state = AppState(protocols={"amneziawg": PluginState(installed=True, enabled=True)})
    plugin = SimpleNamespace(meta=SimpleNamespace(name="amneziawg", description="AWG"))
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.protocols.status.return_value = SimpleNamespace(
        installed=True, enabled=True, running=True, port=51820,
    )
    app.plugin_query.return_value = []
    app.protocols.uninstall.return_value = True

    with (
        patch.object(extended_protocol_awg, "clear"),
        patch.object(extended_protocol_awg, "protocol_status_panel"),
        patch.object(extended_protocol_awg, "menu", return_value="9"),
        patch.object(extended_protocol_awg, "confirm", return_value=True),
        patch.object(extended_protocol_awg, "success"),
        patch.object(extended_protocol_awg, "prompt", return_value=""),
    ):
        extended_protocol_awg._menu_amneziawg(state, plugin, app)

    app.protocols.uninstall.assert_called_once_with(state, "amneziawg")

    with patch.object(extended_protocol_awg, "confirm", return_value=False):
        extended_protocol_awg._tune_awg_hardware(state, plugin, app)
    app.admin.apply_network_tuning.assert_not_called()


def test_shadowtls_cancel_does_not_prompt_for_enter():
    from hydra.ui._menus import plugin_settings

    with (
        patch("hydra.ui._menus.plugin_settings.choose_shadowtls_sni", return_value=""),
        patch.object(plugin_settings, "prompt") as prompt_mock,
    ):
        plugin_settings._menu_shadowtls(AppState(), object(), MagicMock())

    prompt_mock.assert_not_called()


def test_anytls_menu_dispatches_to_obfuscation_submenu(monkeypatch):
    from hydra.plugins.base import PluginStatus
    from hydra.ui._menus import extended_protocols

    state = AppState(
        protocols={
            "anytls": PluginState(installed=True, enabled=True),
        },
    )
    plugin = MagicMock()
    plugin.meta.name = "anytls"
    app = MagicMock()
    app.admin.load_state.return_value = state
    app.protocols.status.return_value = PluginStatus(
        installed=True,
        enabled=True,
        running=True,
        port=443,
    )
    app.plugin_query.return_value = "web_browsing"
    choices = iter(("3", "0"))
    nested = MagicMock()

    monkeypatch.setattr(extended_protocols, "clear", MagicMock())
    monkeypatch.setattr(extended_protocols, "protocol_status_panel", MagicMock())
    monkeypatch.setattr(extended_protocols, "menu", lambda *_args: next(choices))
    monkeypatch.setattr(
        extended_protocols,
        "_menu_anytls_obfuscation",
        nested,
    )

    extended_protocols._menu_anytls(state, plugin, app)

    nested.assert_called_once_with(state, plugin, app)
