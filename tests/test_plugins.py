"""tests/test_plugins.py — Тесты для плагинной системы."""
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from hydra.plugins.base import BasePlugin, PluginMeta, PluginStatus, PluginCategory, ConfigFragment
from hydra.plugins.context import PluginStateAccess
from hydra.core.state import AppState, PluginState


class MockPlugin(BasePlugin):
    """Тестовый плагин для проверки интерфейса."""
    meta = PluginMeta(
        name="mock",
        description="Mock plugin for testing",
        category=PluginCategory.ENHANCEMENT,
        version="0.0.1",
    )

    def install(self) -> bool:
        return True

    def uninstall(self) -> bool:
        return True

    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        return ConfigFragment(
            inbounds=[{"type": "http", "tag": "mock-in", "listen": "127.0.0.1", "listen_port": 9999}],
        )

    def status(self, state=None) -> PluginStatus:
        return PluginStatus(
            installed=True,
            enabled=True,
            running=True,
            port=9999,
        )

    def traffic(self, state: PluginStateAccess) -> dict[str, int]:
        return {"test@example.com": 1024}


def test_plugin_meta():
    """Метаданные плагина."""
    plugin = MockPlugin()
    assert plugin.meta.name == "mock"
    assert plugin.meta.version == "0.0.1"


def test_plugin_install():
    """Установка плагина."""
    plugin = MockPlugin()
    assert plugin.install() is True


def test_plugin_configure():
    """Конфигурация плагина возвращает фрагмент."""
    plugin = MockPlugin()
    state = AppState()
    frag = plugin.configure(state)
    assert len(frag.inbounds) == 1
    assert frag.inbounds[0]["type"] == "http"
    assert frag.inbounds[0]["listen_port"] == 9999


def test_plugin_status():
    """Статус плагина."""
    plugin = MockPlugin()
    status = plugin.status()
    assert status.installed is True
    assert status.running is True
    assert status.port == 9999


def test_plugin_traffic():
    """Трафик плагина."""
    plugin = MockPlugin()
    state = AppState()
    traffic = plugin.traffic(state)
    assert traffic["test@example.com"] == 1024


def test_plugin_on_enable_disable():
    """Включение/выключение плагина."""
    plugin = MockPlugin()
    state = AppState()
    # Эти методы не должны падать
    plugin.on_enable(state)
    plugin.on_disable(state)


def test_status_all_returns_all_plugins():
    """status_all возвращает статусы всех зарегистрированных плагинов."""
    from hydra.plugins.catalog import PluginCatalog

    result = PluginCatalog([MockPlugin()]).status_all()
    assert isinstance(result, dict)
    assert "mock" in result
    assert result["mock"]["running"] is True
    assert result["mock"]["installed"] is True


def test_status_all_separates_desired_state_from_runtime():
    from hydra.plugins.catalog import PluginCatalog

    plugin = MockPlugin()
    plugin.status = MagicMock(
        return_value=PluginStatus(installed=True, enabled=False, running=False)
    )
    state = AppState(protocols={"mock": PluginState(enabled=True)})

    result = PluginCatalog([plugin]).status_all(state)["mock"]

    assert result["desired_enabled"] is True
    assert result["actual_state"] == "stopped"
    assert result["drift"] == "stopped"
    plugin.status.assert_called_once_with(state)


def test_status_all_isolates_broken_plugin():
    """Ошибка одного status() не должна скрывать остальные протоколы."""
    from hydra.plugins.catalog import PluginCatalog

    healthy = MockPlugin()
    broken = MockPlugin()
    broken.meta = PluginMeta(name="broken", description="broken")
    broken.status = MagicMock(side_effect=RuntimeError("service unavailable"))

    result = PluginCatalog([broken, healthy]).status_all()

    assert result["broken"]["running"] is False
    assert result["broken"]["error"] == "service unavailable"
    assert result["mock"]["running"] is True


def test_config_fragment_empty():
    """Пустой фрагмент конфига."""
    frag = ConfigFragment()
    assert frag.inbounds == []
    assert frag.outbounds == []
    assert frag.route_rules == []


def test_collect_fragments_fails_closed_for_enabled_plugin():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginConfigurationError, PluginExecutor

    plugin = MockPlugin()
    plugin.configure = MagicMock(side_effect=ValueError("invalid config"))
    state = AppState(protocols={"mock": PluginState(enabled=True)})
    executor = PluginExecutor(PluginCatalog([plugin]))

    with pytest.raises(PluginConfigurationError, match="mock"):
        executor.collect_fragments(state, log_error=lambda _msg: None)


def test_collect_fragments_keeps_endpoint_only_fragment():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginExecutor

    plugin = MockPlugin()
    plugin.configure = MagicMock(
        return_value=ConfigFragment(endpoints=[{"type": "wireguard", "tag": "ep"}])
    )
    state = AppState(protocols={"mock": PluginState(enabled=True)})

    fragments = PluginExecutor(PluginCatalog([plugin])).collect_fragments(
        state,
        log_error=lambda _msg: None,
    )

    assert "mock" in fragments
    assert fragments["mock"].endpoints[0]["tag"] == "ep"


@pytest.mark.parametrize(
    "fragment",
    [
        ConfigFragment(inbounds=["not-an-object"]),  # type: ignore[list-item]
        ConfigFragment(nft_tproxy_ports=[0]),
        ConfigFragment(nft_tproxy_ports=[True]),
        ConfigFragment(nft_tproxy_ifaces=[""]),
    ],
)
def test_collect_fragments_rejects_invalid_plugin_output(fragment):
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginConfigurationError, PluginExecutor

    state = AppState(protocols={"mock": PluginState(enabled=True)})
    plugin = MockPlugin()
    executor = PluginExecutor(PluginCatalog([plugin]))

    with patch.object(plugin, "configure", return_value=fragment), \
         pytest.raises(PluginConfigurationError, match="mock"):
        executor.collect_fragments(state, log_error=lambda _msg: None)


def test_central_apply_preserves_wdtt_legacy_lifecycle():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginExecutor

    plugin = MockPlugin()
    plugin.meta = PluginMeta(name="wdtt", description="legacy")
    plugin.apply = MagicMock(return_value=True)
    state = AppState(protocols={"wdtt": PluginState(enabled=True)})

    PluginExecutor(PluginCatalog([plugin])).apply_enabled(
        state,
        log_error=lambda _msg: None,
    )

    plugin.apply.assert_not_called()


def test_central_apply_rolls_back_previous_plugins_on_failure():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginExecutor

    first = MockPlugin()
    first.meta = PluginMeta(name="first", description="first")
    first.snapshot = MagicMock(return_value={"old": 1})
    first.rollback = MagicMock(return_value=True)
    second = MockPlugin()
    second.meta = PluginMeta(name="second", description="second")
    second.snapshot = MagicMock(return_value={"old": 2})
    second.apply = MagicMock(side_effect=RuntimeError("boom"))
    second.rollback = MagicMock(return_value=True)
    state = AppState(protocols={"first": PluginState(enabled=True), "second": PluginState(enabled=True)})
    executor = PluginExecutor(PluginCatalog([first, second]))

    with pytest.raises(RuntimeError):
        executor.apply_enabled(state, log_error=lambda _msg: None)

    first.rollback.assert_called_once_with(state, {"old": 1})
    second.rollback.assert_called_once_with(state, {"old": 2})


def test_central_apply_rolls_back_current_plugin_on_false_result():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginExecutor

    plugin = MockPlugin()
    plugin.meta = PluginMeta(name="broken", description="broken")
    plugin.snapshot = MagicMock(return_value={"old": True})
    plugin.apply = MagicMock(return_value=False)
    plugin.rollback = MagicMock(return_value=True)
    state = AppState(protocols={"broken": PluginState(enabled=True)})
    executor = PluginExecutor(PluginCatalog([plugin]))

    with pytest.raises(RuntimeError):
        executor.apply_enabled(state, log_error=lambda _msg: None)

    plugin.rollback.assert_called_once_with(state, {"old": True})


def test_central_apply_does_not_reuse_previous_snapshot_when_snapshot_fails():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginExecutor

    first = MockPlugin()
    first.meta = PluginMeta(name="first", description="first")
    first.snapshot = MagicMock(return_value={"first": True})
    first.rollback = MagicMock(return_value=True)
    second = MockPlugin()
    second.meta = PluginMeta(name="second", description="second")
    second.snapshot = MagicMock(side_effect=RuntimeError("snapshot failed"))
    second.rollback = MagicMock(return_value=True)
    state = AppState(protocols={"first": PluginState(enabled=True), "second": PluginState(enabled=True)})
    executor = PluginExecutor(PluginCatalog([first, second]))

    with pytest.raises(RuntimeError):
        executor.apply_enabled(state, log_error=lambda _msg: None)

    first.rollback.assert_called_once_with(state, {"first": True})
    second.rollback.assert_not_called()


def test_central_apply_rolls_back_plugins_in_reverse_order():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginExecutor

    events = []
    plugins = []
    for name in ("first", "second", "third"):
        plugin = MockPlugin()
        plugin.meta = PluginMeta(name=name, description=name)
        plugin.snapshot = MagicMock(return_value={"name": name})
        plugin.rollback = MagicMock(side_effect=lambda state, snapshot: events.append(snapshot["name"]))
        plugins.append(plugin)
    plugins[-1].apply = MagicMock(return_value=False)
    state = AppState(protocols={name: PluginState(enabled=True) for name in ("first", "second", "third")})
    executor = PluginExecutor(PluginCatalog(plugins))

    with pytest.raises(RuntimeError):
        executor.apply_enabled(state, log_error=lambda _msg: None)

    assert events == ["third", "second", "first"]


def test_health_all_reports_only_unhealthy_enabled_plugins():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginExecutor

    healthy = MockPlugin()
    healthy.meta = PluginMeta(name="healthy", description="healthy")
    healthy.healthcheck = MagicMock(return_value=(True, ""))
    broken = MockPlugin()
    broken.meta = PluginMeta(name="broken", description="broken")
    broken.healthcheck = MagicMock(return_value=(False, "порт недоступен"))
    state = AppState(protocols={"healthy": PluginState(enabled=True), "broken": PluginState(enabled=True)})

    failures = PluginExecutor(PluginCatalog([healthy, broken])).health_all(state)
    assert failures == {"broken": "порт недоступен"}

    healthy.healthcheck.assert_called_once_with()
    broken.healthcheck.assert_called_once_with()


def test_health_all_explains_how_to_disable_stopped_enabled_plugin():
    from hydra.plugins.catalog import PluginCatalog
    from hydra.plugins.executor import PluginExecutor

    plugin = MockPlugin()
    plugin.meta = PluginMeta(name="mtproto_zig", description="MTProto Zig")
    plugin.healthcheck = MagicMock(return_value=(False, "service is not active"))
    state = AppState(protocols={"mtproto_zig": PluginState(enabled=True)})

    failures = PluginExecutor(PluginCatalog([plugin])).health_all(state)
    assert failures == {
        "mtproto_zig": (
            "service is not active while enabled in configuration; "
            "disable mtproto_zig in the TUI protocol menu"
        )
    }
