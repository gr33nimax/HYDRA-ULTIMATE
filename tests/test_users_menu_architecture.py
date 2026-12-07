"""Architecture and compatibility contracts for consolidated user-menu controllers."""
from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import MagicMock

from hydra.core.state import AppState
from hydra.ui._menus import users, users_links, users_subscription


ROOT = Path(__file__).parents[1]
USER_MODULES = (
    "users.py",
    "users_links.py",
    "users_subscription.py",
)


def test_user_menu_modules_and_functions_stay_bounded() -> None:
    menu_root = ROOT / "hydra" / "ui" / "_menus"
    for name in USER_MODULES:
        source = (menu_root / name).read_text(encoding="utf-8")
        assert len(source.splitlines()) <= 850, name
        tree = ast.parse(source)
        for function in (
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            size = (function.end_lineno or function.lineno) - function.lineno + 1
            assert size <= 120, f"{name}:{function.name} ({size} lines)"


def test_user_facade_keeps_the_historical_symbol_surface() -> None:
    expected = {
        "_add_user",
        "_application",
        "_obtain_cert_for_sub",
        "_reconcile_user_access",
        "_select_user",
        "_show_subscription_links",
        "_show_user_detail",
        "_show_users",
        "_toggle_block",
        "_user_configs",
        "_user_detail_menu",
        "_user_links",
        "install_sub_systemd_service",
        "menu_subscription_server",
        "menu_users",
    }
    assert expected <= set(vars(users))
    assert hasattr(users_links, "_user_links")
    assert hasattr(users_subscription, "menu_subscription_server")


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
