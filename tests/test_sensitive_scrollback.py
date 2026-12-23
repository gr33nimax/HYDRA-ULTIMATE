"""Manual client artifacts and subscription tokens should not remain in terminal scrollback."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from hydra.core.state_models import AppState, User
from hydra.ui._menus import users_links


def test_manual_screens_erase_history_on_exit(capsys):
    user = User(email="alice@example.com", uuid="token")
    artifact = users_links._ClientArtifact(
        plugin_name="anytls",
        display_name="AnyTLS",
        profile_name="",
        profile_label="",
        config="",
        links=("anytls://fake@example.com#alice",),
    )
    with (
        patch.object(users_links, "_client_artifacts", return_value=[artifact]),
        patch("builtins.input", return_value=""),
    ):
        users_links._user_configs(AppState(users=[user]), user, MagicMock())
    output = capsys.readouterr().out
    assert "anytls://fake@example.com#alice" in output
    assert output.endswith("\033[3J\033[2J\033[H")


def test_subscription_links_screen_erases_history_on_exit(capsys):
    user = User(email="alice@example.com", uuid="token")
    state = AppState(users=[user])
    app = SimpleNamespace(
        admin=SimpleNamespace(
            unit_active=lambda _name: True,
            subscription_certificate=lambda _state: ("cert", "key"),
        ),
    )
    urls = {"auto": "https://sub.example.com/sub/token"}
    with (
        patch.object(users_links, "get_subscription_urls", return_value=urls),
        patch("builtins.input", return_value=""),
    ):
        users_links._show_subscription_links(state, user, app)  # type: ignore[arg-type]
    output = capsys.readouterr().out
    assert "https://sub.example.com/sub/token" in output
    assert output.endswith("\033[3J\033[2J\033[H")
