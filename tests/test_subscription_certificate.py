from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from hydra.core.state import AppState
from hydra.ui._menus import users_subscription


def _state() -> AppState:
    state = AppState()
    state.network.sub_domain = "sub.example.com"
    return state


def _application(result):
    obtain = MagicMock(return_value=result)
    return (
        SimpleNamespace(
            admin=SimpleNamespace(obtain_subscription_certificate=obtain),
        ),
        obtain,
    )


def test_subscription_certificate_uses_injected_admin_boundary():
    result = SimpleNamespace(ok=True, code="issued", message="", detail="")
    app, obtain = _application(result)
    with patch.object(users_subscription, "success") as success_message:
        assert users_subscription._obtain_cert_for_sub(_state(), app) is True

    obtain.assert_called_once_with("sub.example.com")
    success_message.assert_called_once_with("Сертификат успешно получен!")


def test_subscription_certificate_reports_normalized_admin_failure():
    result = SimpleNamespace(
        ok=False,
        code="certbot_failed",
        message="certbot failed",
        detail="challenge rejected",
    )
    app, obtain = _application(result)
    with patch.object(users_subscription, "error") as error_message:
        assert users_subscription._obtain_cert_for_sub(_state(), app) is False

    obtain.assert_called_once_with("sub.example.com")
    error_message.assert_called_once_with("Ошибка работы certbot!")


def test_obtain_subscription_certificate_reports_frontend_restart_failure(monkeypatch):
    import contextlib
    from hydra.services import admin_infrastructure

    admin = admin_infrastructure.AdminInfrastructure()
    monkeypatch.setattr(admin_infrastructure.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("hydra.utils.firewall.temporary_open_port", lambda *_a, **_kw: contextlib.nullcontext())

    def fake_run(cmd, **_kw):
        if cmd[:2] == ["systemctl", "is-active"]:
            return SimpleNamespace(returncode=0, stdout="active\n" if cmd[2] == "nginx" else "inactive\n", stderr="")
        if cmd[:2] == ["systemctl", "stop"]:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if cmd[:2] == ["systemctl", "start"]:
            return SimpleNamespace(returncode=1, stdout="", stderr="start failed")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(admin_infrastructure.HOST, "run", fake_run)

    result = admin.obtain_subscription_certificate("sub.example.com")

    assert result.ok is False
    assert result.code == "frontend_restart_failed"
    assert "nginx" in result.detail


def test_update_subscription_domain_rolls_back_on_routing_failure(monkeypatch):
    from hydra.services import admin_infrastructure

    admin = admin_infrastructure.AdminInfrastructure()
    state = AppState()
    state.network.sub_domain = "old.example.com"
    saved = []
    monkeypatch.setattr(admin_infrastructure, "save_state", lambda st: saved.append(st.network.sub_domain))
    monkeypatch.setattr(admin, "refresh_subscription_routing", lambda _st: False)
    monkeypatch.setattr(admin, "install_subscription_service", lambda _st: True)

    result = admin.update_subscription_domain(state, "new.example.com")

    assert result.ok is False
    assert result.code == "partial_update"
    assert state.network.sub_domain == "old.example.com"
    assert saved == ["new.example.com", "old.example.com"]

