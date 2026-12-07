"""tests/test_fail2ban_plugin.py — Тесты для Fail2banPlugin."""
from pathlib import Path
from unittest.mock import patch, MagicMock, ANY
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from hydra.plugins.fail2ban.plugin import Fail2banPlugin
from hydra.plugins.base import PluginCategory, ConfigFragment
from hydra.core.state import AppState, PluginState


def _make_state() -> AppState:
    state = AppState()
    state.protocols["fail2ban"] = PluginState(enabled=True)
    return state


def test_plugin_meta():
    p = Fail2banPlugin()
    assert p.meta.name == "fail2ban"
    assert p.meta.category == PluginCategory.SECURITY
    assert p.meta.version == "2.3.0"
    assert set(p.meta.capabilities.commands) == {
        "add_whitelist",
        "remove_whitelist",
        "reset_jails",
        "set_jail_enabled",
        "set_jail_options",
    }
    assert set(p.meta.capabilities.queries) == {
        "jail_options",
        "recent_logs",
    }


def test_desired_state_commands_are_public_and_side_effect_free():
    plugin = Fail2banPlugin()
    state = _make_state()

    assert plugin.add_whitelist(
        state=state,
        network="192.0.2.14/24",
    ) is True
    assert state.protocols["fail2ban"].config["whitelist"] == [
        "192.0.2.0/24",
    ]
    assert plugin.set_jail_options(
        state=state,
        jail="hydra-sshd",
        bantime="7200",
        findtime="900",
        maxretry="4",
    ) is True
    assert plugin.set_jail_enabled(
        state=state,
        jail="hydra-sshd",
        enabled=False,
    ) is True
    assert state.protocols["fail2ban"].config["jails"]["hydra-sshd"] == {
        "bantime": "7200",
        "findtime": "900",
        "maxretry": "4",
        "enabled": False,
    }
    assert plugin.remove_whitelist(
        state=state,
        network="192.0.2.0/24",
    ) is True
    assert plugin.reset_jails(state=state) is True
    assert "jails" not in state.protocols["fail2ban"].config


def test_configure_returns_empty_fragment():
    p = Fail2banPlugin()
    frag = p.configure(_make_state())
    assert isinstance(frag, ConfigFragment)
    assert frag.inbounds == []
    assert frag.outbounds == []


def test_status_returns_plugin_status():
    p = Fail2banPlugin()
    with patch("pathlib.Path.exists", return_value=True), \
         patch("subprocess.run") as mock_run:
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="active"),                    # is-active
            MagicMock(returncode=0, stdout="Jail list: sshd, nginx"),    # client status
            MagicMock(returncode=0, stdout="  Currently banned: 3\n  Total banned: 5\n  Banned IP list: 1.1.1.1 2.2.2.2 3.3.3.3\n"),  # sshd
            MagicMock(returncode=0, stdout="  Currently banned: 1\n  Total banned: 2\n  Banned IP list: 4.4.4.4\n"),  # nginx
        ]
        s = p.status()
        assert s.installed is True
        assert s.running is True
        assert s.info.get("banned_ips") == 4  # 3 + 1


def test_status_not_installed():
    p = Fail2banPlugin()
    with patch.object(Fail2banPlugin, "_installed", return_value=False):
        s = p.status()
        assert s.installed is False


def test_traffic_returns_empty():
    p = Fail2banPlugin()
    assert p.traffic(_make_state()) == {}


def test_install_already_installed():
    p = Fail2banPlugin()
    with patch.object(Fail2banPlugin, "_installed", return_value=True), \
         patch.object(Fail2banPlugin, "_write_jails", return_value=True), \
         patch.object(Fail2banPlugin, "status", return_value=MagicMock(running=True)), \
         patch("hydra.plugins.fail2ban.plugin._run", return_value=MagicMock(returncode=0)):
        assert p.install() is True


def test_portscan_cleanup_is_bounded_when_rule_never_disappears():
    with patch("hydra.plugins.fail2ban.plugin.shutil.which", return_value="/usr/sbin/iptables"), \
         patch("hydra.plugins.fail2ban.plugin._run", return_value=MagicMock(returncode=0)) as run:
        assert Fail2banPlugin._remove_legacy_portscan_rule() is True
    # check + (delete, check) repeated at most 32 times.
    assert run.call_count == 1 + (32 * 2)


def test_install_with_success():
    p = Fail2banPlugin()
    with patch.object(Fail2banPlugin, "_installed", side_effect=[False, True]), \
         patch.object(Fail2banPlugin, "_write_jails", return_value=True), \
         patch.object(Fail2banPlugin, "status", return_value=MagicMock(running=True)), \
         patch("hydra.plugins.fail2ban.plugin._run", return_value=MagicMock(returncode=0)) as mock_run:
        assert p.install() is True
        assert mock_run.call_count >= 2


def test_uninstall():
    p = Fail2banPlugin()
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0)
        assert p.uninstall() is True


def test_write_jails_with_whitelist():
    p = Fail2banPlugin()
    state = _make_state()
    state.protocols["fail2ban"].config["whitelist"] = ["192.168.1.100", "10.0.0.0/24"]
    
    written_files = {}
    def mock_atomic_write(path, text):
        written_files[path.name] = text

    with patch("pathlib.Path.mkdir"), \
         patch("hydra.plugins.fail2ban.plugin._atomic_write", side_effect=mock_atomic_write), \
         patch("hydra.plugins.fail2ban.plugin.host_ip_addresses", return_value=("203.0.113.10",)), \
         patch("hydra.plugins.fail2ban.plugin._run", return_value=MagicMock(returncode=0, stdout="", stderr="")), \
         patch("pathlib.Path.unlink"):
        assert p._write_jails(state) is True
        
    assert "00-hydra-defaults.local" in written_files
    assert written_files["zz-hydra-disable-default-sshd.local"] == "[sshd]\nenabled = false\n"
    content = written_files["00-hydra-defaults.local"]
    assert "ignoreip = 127.0.0.1/8 ::1 203.0.113.10 192.168.1.100 10.0.0.0/24" in content


def test_only_filters_with_trustworthy_public_sources_are_generated():
    filters = Fail2banPlugin._filters()
    assert filters == {}


def test_tls_transport_jails_and_legacy_overrides_are_ignored():
    p = Fail2banPlugin()
    state = _make_state()
    for name in ("anytls", "trusttunnel", "naive"):
        state.protocols[name] = PluginState(enabled=True, port=443)
    state.protocols["fail2ban"].config["jails"] = {
        "hydra-anytls": {"enabled": True},
        "hydra-trusttunnel": {"enabled": True},
        "hydra-trusttunnel-quic": {"enabled": True},
        "hydra-naive": {"enabled": True},
    }

    jails = p.jail_options(state)
    assert not ({
        "hydra-anytls", "hydra-trusttunnel",
        "hydra-trusttunnel-quic", "hydra-naive",
    } & set(jails))
    assert set(jails) == {"hydra-sshd", "hydra-recidive"}


def test_invalid_generated_configuration_is_rolled_back(tmp_path):
    p = Fail2banPlugin()
    jail_dir = tmp_path / "jail.d"
    filter_dir = tmp_path / "filter.d"
    jail_dir.mkdir()
    filter_dir.mkdir()
    defaults = jail_dir / "00-hydra-defaults.local"
    defaults.write_text("original", encoding="utf-8")
    legacy_jail = jail_dir / "hydra-anytls.local"
    legacy_filter = filter_dir / "hydra-anytls.conf"
    legacy_jail.write_text("legacy jail", encoding="utf-8")
    legacy_filter.write_text("legacy filter", encoding="utf-8")

    with patch("hydra.plugins.fail2ban.plugin.JAIL_DIR", jail_dir), \
         patch("hydra.plugins.fail2ban.plugin.FILTER_DIR", filter_dir), \
         patch("hydra.plugins.fail2ban.plugin.F2B_LOG", tmp_path / "fail2ban.log"), \
         patch("hydra.plugins.fail2ban.plugin._run", return_value=MagicMock(returncode=1, stdout="", stderr="bad config")):
        assert p._write_jails(_make_state()) is False

    assert defaults.read_text(encoding="utf-8") == "original"
    assert legacy_jail.read_text(encoding="utf-8") == "legacy jail"
    assert legacy_filter.read_text(encoding="utf-8") == "legacy filter"


def test_current_ssh_client_is_effective_without_mutating_desired_whitelist():
    state = _make_state()
    with patch.dict("os.environ", {"SSH_CONNECTION": "203.0.113.7 50000 192.0.2.1 22"}):
        whitelist = Fail2banPlugin._valid_whitelist(state)

    assert "203.0.113.7" in whitelist
    assert state.protocols["fail2ban"].config.get("whitelist") is None


def test_effective_whitelist_includes_generated_ignoreip(tmp_path):
    jail_dir = tmp_path / "jail.d"
    jail_dir.mkdir()
    (jail_dir / "00-hydra-defaults.local").write_text(
        "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 185.79.103.56\n",
        encoding="utf-8",
    )
    state = AppState()
    with patch("hydra.plugins.fail2ban.plugin.JAIL_DIR", jail_dir), \
         patch.dict("os.environ", {"SSH_CONNECTION": ""}):
        whitelist = Fail2banPlugin.effective_whitelist(state)
    assert "185.79.103.56" in whitelist


def test_legacy_portscan_rule_is_cleanup_only():
    with patch("shutil.which", return_value="/usr/sbin/iptables"), \
         patch("hydra.plugins.fail2ban.plugin._run", side_effect=[
             MagicMock(returncode=0), MagicMock(returncode=0), MagicMock(returncode=1),
         ]) as run:
        assert Fail2banPlugin._remove_legacy_portscan_rule() is True
    assert "-D" in run.call_args_list[1].args[0]
    assert all("-I" not in call.args[0] for call in run.call_args_list)


def test_restore_defaults_keeps_stopped_service_stopped():
    p = Fail2banPlugin()
    state = _make_state()
    state.protocols["fail2ban"].config["jails"] = {
        "hydra-sshd": {"maxretry": "9"},
    }

    with patch.object(Fail2banPlugin, "_installed", return_value=True), \
         patch.object(Fail2banPlugin, "status", return_value=MagicMock(running=False)), \
         patch.object(Fail2banPlugin, "_write_jails", return_value=True), \
         patch.object(Fail2banPlugin, "_remove_legacy_portscan_rule", return_value=True) as sync, \
         patch("hydra.plugins.fail2ban.plugin._run") as run:
        assert p.restore_defaults(state) is True

    assert "jails" not in state.protocols["fail2ban"].config
    sync.assert_called_once_with()
    run.assert_not_called()


def test_write_jails_removes_obsolete_tls_transport_files(tmp_path):
    p = Fail2banPlugin()
    state = _make_state()
    state.protocols["fail2ban"].config["jails"] = {
        "hydra-anytls": {"enabled": True},
        "hydra-sshd": {"maxretry": "8"},
    }
    jail_dir = tmp_path / "jail.d"
    filter_dir = tmp_path / "filter.d"
    jail_dir.mkdir()
    filter_dir.mkdir()
    for name in ("hydra-anytls", "hydra-trusttunnel", "hydra-trusttunnel-quic", "hydra-naive"):
        (jail_dir / f"{name}.local").write_text("legacy", encoding="utf-8")
        (filter_dir / f"{name}.conf").write_text("legacy", encoding="utf-8")

    with patch("hydra.plugins.fail2ban.plugin.JAIL_DIR", jail_dir), \
         patch("hydra.plugins.fail2ban.plugin.FILTER_DIR", filter_dir), \
         patch("hydra.plugins.fail2ban.plugin.F2B_LOG", tmp_path / "fail2ban.log"), \
         patch("hydra.plugins.fail2ban.plugin._run", return_value=MagicMock(returncode=0, stdout="", stderr="")):
        assert p._write_jails(state) is True

    for name in ("hydra-anytls", "hydra-trusttunnel", "hydra-trusttunnel-quic", "hydra-naive"):
        assert not (jail_dir / f"{name}.local").exists()
        assert not (filter_dir / f"{name}.conf").exists()
    assert state.protocols["fail2ban"].config["jails"] == {
        "hydra-sshd": {"maxretry": "8"},
    }


def test_awg_probe_detection_is_not_owned_by_fail2ban():
    p = Fail2banPlugin()
    state = _make_state()
    state.protocols["amneziawg"] = PluginState(
        enabled=True,
        port=51820,
        config={"profiles": {"mobile": {"port": 51821}}},
    )
    state.protocols["fail2ban"].config["jails"] = {
        "hydra-awg": {"enabled": True},
    }

    assert "hydra-awg" not in p.jail_options(state)


def test_fail2ban_cleanup_does_not_disable_antidpi_rejection_debug(tmp_path):
    plugin = Fail2banPlugin()
    control = tmp_path / "dynamic_debug_control"
    legacy_service = tmp_path / "hydra-awg-fail2ban-debug.service"
    antidpi_service = tmp_path / "hydra-awg-antidpi-debug.service"
    control.touch()
    legacy_service.touch()
    antidpi_service.touch()
    with patch("hydra.plugins.fail2ban.plugin.AWG_DYNAMIC_DEBUG_PATHS", (control,)), \
         patch("hydra.plugins.fail2ban.plugin.AWG_DEBUG_SERVICE", legacy_service), \
         patch("hydra.plugins.fail2ban.plugin.ANTIDPI_AWG_DEBUG_SERVICE", antidpi_service), \
         patch("hydra.plugins.fail2ban.plugin._run", return_value=MagicMock(returncode=0)) as run:
        assert plugin._cleanup_legacy_awg_debug() is True

    control_text = control.read_text(encoding="utf-8")
    assert "prepare_awg_message -p" in control_text
    assert "wg_receive_handshake_packet -p" not in control_text
    assert ["systemctl", "try-restart", "hydra-awg-antidpi-debug.service"] in [
        call.args[0] for call in run.call_args_list
    ]


def test_remove_whitelist_normalizes_and_write_jails_does_not_reinject_disk_entries(tmp_path):
    p = Fail2banPlugin()
    state = _make_state()
    assert p.add_whitelist(state=state, network="192.0.2.14/24") is True
    assert p.remove_whitelist(state=state, network="192.0.2.14/24") is True

    jail_dir = tmp_path / "jail.d"
    jail_dir.mkdir()
    (jail_dir / "00-hydra-defaults.local").write_text("[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 198.51.100.99\n", encoding="utf-8")

    written = {}
    with patch("hydra.plugins.fail2ban.plugin.JAIL_DIR", jail_dir), \
         patch("hydra.plugins.fail2ban.plugin.FILTER_DIR", tmp_path / "filter.d"), \
         patch("hydra.plugins.fail2ban.plugin.F2B_LOG", tmp_path / "fail2ban.log"), \
         patch("hydra.plugins.fail2ban.plugin.host_ip_addresses", return_value=()), \
         patch("hydra.plugins.fail2ban.plugin._atomic_write", side_effect=lambda path, text: written.__setitem__(path.name, text)), \
         patch("hydra.plugins.fail2ban.plugin._run", return_value=MagicMock(returncode=0, stdout="", stderr="")), \
         patch.dict("os.environ", {"SSH_CONNECTION": ""}):
        assert p._write_jails(state) is True

    assert "198.51.100.99" not in written["00-hydra-defaults.local"]

