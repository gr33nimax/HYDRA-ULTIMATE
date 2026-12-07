"""Tests for GitHub release notes generation and funding packaging."""
from __future__ import annotations

import importlib.util
from pathlib import Path

from hydra import __version__

ROOT = Path(__file__).parents[1]


def _load_release_notes_module():
    script_path = ROOT / ".github" / "scripts" / "release_notes.py"
    spec = importlib.util.spec_from_file_location("release_notes", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_release_notes_extracts_current_version_with_install_and_support_footer(tmp_path, monkeypatch):
    module = _load_release_notes_module()
    output_file = tmp_path / "release-notes.md"
    monkeypatch.chdir(ROOT)
    monkeypatch.setattr("sys.argv", ["release_notes.py", f"v{__version__}", "--output", str(output_file)])

    assert module.main() == 0

    rendered = output_file.read_text(encoding="utf-8")
    assert "### Установка и обновление" in rendered
    assert "bootstrap.sh | sudo bash" in rendered
    assert "updater.sh | sudo bash" in rendered
    assert "### Поддержать проект" in rendered
    assert "https://web.tribute.tg/d/QHN" in rendered
    assert "https://t.me/hydraucb" in rendered


def test_github_funding_config_exposes_support_and_channel():
    funding = (ROOT / ".github" / "FUNDING.yml").read_text(encoding="utf-8")
    assert "https://web.tribute.tg/d/QHN" in funding
    assert "https://t.me/hydraucb" in funding


def test_release_notes_runs_as_standalone_script_without_pythonpath(tmp_path):
    import os
    import subprocess
    import sys

    output_file = tmp_path / "cli-release-notes.md"
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    result = subprocess.run(
        [sys.executable, str(ROOT / ".github" / "scripts" / "release_notes.py"), f"v{__version__}", "--output", str(output_file)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "### Поддержать проект" in output_file.read_text(encoding="utf-8")
