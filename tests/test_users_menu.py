from unittest.mock import MagicMock, patch

from hydra.core.state import AppState, User
from hydra.ui._menus import users, users_links


def test_add_user_normalizes_email_and_rejects_case_insensitive_duplicate():
    state = AppState(users=[User(email="alice@example.com", uuid="existing")])
    app = MagicMock()

    with patch.object(users, "clear"), \
         patch.object(users, "title"), \
         patch.object(users, "prompt", side_effect=["  ALICE@EXAMPLE.COM  ", ""]), \
         patch.object(users, "error") as show_error:
        users._add_user(state, app)

    app.add_user.assert_not_called()
    show_error.assert_called_once()


def test_add_user_accepts_username_without_email_domain():
    state = AppState()
    app = MagicMock()
    with patch.object(users, "clear"), \
         patch.object(users, "title"), \
         patch.object(users, "prompt", side_effect=["testik", ""]):
        users._add_user(state, app)

    assert app.add_user.call_args.args[1].email == "testik"


def test_reconcile_blocks_user_immediately_when_quota_is_exhausted():
    user = User(
        email="alice@example.com",
        uuid="token",
        traffic_limit_gb=1,
        traffic_used_bytes=1073741824,
    )
    state = AppState(users=[user])
    app = MagicMock()

    with patch.object(users, "warn"):
        users._reconcile_user_access(state, user, app)

    app.block_user.assert_called_once_with(state, "alice@example.com")


def test_reconcile_offers_unblock_after_limits_are_extended():
    user = User(email="alice@example.com", uuid="token", blocked=True)
    state = AppState(users=[user])
    app = MagicMock()

    with patch.object(users, "confirm", return_value=True), \
         patch.object(users, "success"):
        users._reconcile_user_access(state, user, app)

    app.unblock_user.assert_called_once_with(state, "alice@example.com")


def test_manual_unblock_is_rejected_while_subscription_is_expired():
    user = User(
        email="alice@example.com",
        uuid="token",
        blocked=True,
        expiry_date="2000-01-01T00:00:00Z",
    )
    state = AppState(users=[user])
    app = MagicMock()

    with patch.object(users, "error") as show_error, \
         patch.object(users, "prompt", return_value=""):
        users._toggle_block(state, user, app)

    app.unblock_user.assert_not_called()
    assert "срок истёк" in show_error.call_args.args[0]


def test_subscription_urls_are_hidden_until_server_is_ready():
    user = User(email="alice@example.com", uuid="token")
    state = AppState(users=[user])
    app = MagicMock()
    app.admin.unit_active.return_value = False
    app.admin.subscription_certificate.return_value = (None, None)

    with patch.object(users_links, "clear"), \
         patch.object(users_links, "title"), \
         patch.object(users_links, "warn") as show_warning, \
         patch.object(users_links, "prompt"), \
         patch.object(users_links, "get_subscription_urls") as get_urls:
        users_links._show_subscription_links(state, user, app)

    get_urls.assert_not_called()
    assert "не запущен" in show_warning.call_args.args[0]


def test_subscription_urls_are_hidden_without_https_material():
    user = User(email="alice@example.com", uuid="token")
    state = AppState(users=[user])
    app = MagicMock()
    app.admin.unit_active.return_value = True
    app.admin.subscription_certificate.return_value = (None, None)

    with patch.object(users_links, "clear"), \
         patch.object(users_links, "title"), \
         patch.object(users_links, "warn") as show_warning, \
         patch.object(users_links, "prompt"), \
         patch.object(users_links, "get_subscription_urls") as get_urls:
        users_links._show_subscription_links(state, user, app)

    get_urls.assert_not_called()
    assert "сертификат отсутствует" in show_warning.call_args.args[0]


def test_client_uri_is_printed_as_one_unframed_exact_line():
    link = (
        "vless://token@example.com:443?security=tls&type=xhttp"
        "#Default%20VLESS%20XHTTP"
    )
    artifact = users_links._ClientArtifact(
        plugin_name="vless",
        display_name="VLESS",
        profile_name="",
        profile_label="",
        config="",
        links=(link,),
    )

    with patch("builtins.print") as output:
        users_links._render_inline_artifact(artifact)

    rendered = [call.args[0] for call in output.call_args_list if call.args]
    assert link in rendered
    assert not any("║" in line for line in rendered)


def test_subscription_urls_are_printed_as_exact_unframed_lines():
    user = User(email="alice@example.com", uuid="token")
    state = AppState(users=[user])
    app = MagicMock()
    app.admin.unit_active.return_value = True
    app.admin.subscription_certificate.return_value = ("cert", "key")
    urls = {
        "auto": "https://sub.example.com/sub/token",
        "nekobox": "https://sub.example.com/sub/token?client=nekobox",
        "shadowrocket": (
            "https://sub.example.com/sub/token?format=shadowrocket"
        ),
        "throne": "https://sub.example.com/sub/token?client=throne",
        "singbox": "https://sub.example.com/sub/token?format=singbox",
        "hydrabox": "https://sub.example.com/sub/token?format=hydrabox",
    }

    with patch.object(users_links, "clear"), \
         patch.object(users_links, "title"), \
         patch.object(users_links, "panel"), \
         patch.object(users_links, "prompt"), \
         patch.object(users_links, "get_subscription_urls", return_value=urls), \
         patch("builtins.print") as output:
        users_links._show_subscription_links(state, user, app)

    rendered = [call.args[0] for call in output.call_args_list if call.args]
    assert all(url in rendered for url in urls.values())


def test_global_configuration_name_editor_selects_from_visible_configs() -> None:
    user = User(email="alice@example.com", uuid="token")
    state = AppState(users=[user])
    artifact = users_links._ClientArtifact(
        plugin_name="calls",
        display_name="Hydra VK Tunnel",
        profile_name="",
        profile_label="",
        config="{}",
        links=(),
    )
    app = MagicMock()

    with (
        patch.object(
            users,
            "_client_artifacts",
            return_value=[artifact],
        ),
        patch.object(users, "menu", return_value="1"),
        patch.object(
            users,
            "prompt",
            side_effect=["Домашний VK", ""],
        ),
        patch.object(users, "success"),
    ):
        users.edit_configuration_name(
            state,
            user,
            app,
            global_scope=True,
        )

    app.configuration_names.set_global.assert_called_once_with(
        state,
        "calls",
        "Домашний VK",
    )
    app.configuration_names.set_user.assert_not_called()
    app.admin.save_state.assert_called_once_with(state)


def test_users_menu_dispatches_to_show_users(monkeypatch) -> None:
    choices = iter(("1", "0"))
    show_users = MagicMock()
    monkeypatch.setattr(users, "clear", MagicMock())
    monkeypatch.setattr(users, "title", MagicMock())
    monkeypatch.setattr(users, "info", MagicMock())
    monkeypatch.setattr(users, "menu", lambda *_args: next(choices))
    monkeypatch.setattr(users, "_show_users", show_users)

    users.menu_users(AppState(), MagicMock())

    show_users.assert_called_once()


def test_user_detail_hydrabox_action_is_valid_utf8() -> None:
    choices = users.detail_menu_choices(blocked=False)
    action = next(item for item in choices if item[0] == "9")

    assert action == (
        "9",
        "🔑 Сменить HydraBox JWE-ключ",
        "Немедленно отозвать все старые HydraBox-ссылки",
    )
