from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from hydra.core import source_transparency as source


def test_clear_restores_baseline(tmp_path):
    sysctl_file = tmp_path / "sysctl.conf"
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps({
        "sysctl": "0",
        "sysctl_file": "original=1\n",
    }), encoding="utf-8")

    with patch.object(source, "SYSCTL_FILE", sysctl_file), \
         patch.object(source, "STATE_FILE", state_file), \
         patch.object(source, "_run", return_value=MagicMock(returncode=0)) as run:
        source.clear()

    assert sysctl_file.read_text(encoding="utf-8") == "original=1\n"
    assert not state_file.exists()
    run.assert_any_call(["sysctl", "-w", f"{source.SYSCTL_KEY}=0"])


def test_clear_does_not_flush_unowned_policy_table(tmp_path):
    state_file = tmp_path / "missing-state.json"

    def fake_run(command, **kwargs):
        if command[:4] == ["nft", "list", "table", "inet"]:
            return MagicMock(returncode=1, stdout="", stderr="")
        if command[:4] == ["ip", "-4", "rule", "show"]:
            return MagicMock(
                returncode=0,
                stdout=f"100: from all lookup {source.ROUTE_TABLE}\n",
                stderr="",
            )
        raise AssertionError(f"unexpected destructive command: {command}")

    with patch.object(source, "STATE_FILE", state_file), \
         patch.object(source, "_run", side_effect=fake_run):
        source.clear()
