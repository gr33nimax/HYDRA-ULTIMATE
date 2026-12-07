"""Contract tests for qWDTT call-pool link helpers and non-creator plugin surface."""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from hydra.plugins.wdtt.call_pool import build_qwdtt_link
from hydra.plugins.wdtt.plugin import WdttPlugin


def test_creator_actions_and_commands_are_not_part_of_wdtt_plugin_contract() -> None:
    plugin = WdttPlugin()
    capabilities = plugin.meta.capabilities
    assert "setup_headless_creator" not in capabilities.actions
    assert "refresh_headless_creator" not in capabilities.actions
    assert "stop_headless_creator" not in capabilities.actions
    assert "set_headless_refresh_interval" not in capabilities.commands


def test_qwdtt_link_builder_encodes_ipv4_and_hashes() -> None:
    link = build_qwdtt_link(
        "203.0.113.10",
        56000,
        "master",
        ["a", "b", "c", "d"],
    )
    assert link.startswith("qwdtt://config?")
    assert "hashes=a,b,c,d" in link


def test_qwdtt_link_preserves_variable_hash_count_order_and_encoding() -> None:
    hashes = ["room+one==", "room%2Ftwo", "room&three"]

    link = build_qwdtt_link(
        "2001:db8::10",
        56000,
        "p+a&s=s",
        hashes,
    )

    query = parse_qs(urlsplit(link).query, strict_parsing=True)
    assert query["hashes"] == [",".join(hashes)]
    assert query["hashes"][0].split(",") == hashes
    assert query["pass"] == ["p+a&s=s"]
    assert query["peer"] == ["[2001:db8::10]:56000"]


@pytest.mark.parametrize("hashes", [[], ["same", "same"], ["bad,separator"]])
def test_qwdtt_link_rejects_hash_lists_that_cannot_round_trip(hashes) -> None:
    with pytest.raises(ValueError):
        build_qwdtt_link("203.0.113.10", 56000, "secret", hashes)
