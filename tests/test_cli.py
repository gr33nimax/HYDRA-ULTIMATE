"""Tests for compact CLI and password hashing helpers."""

from __future__ import annotations

import json
from pathlib import Path

from hydra.cli import hash_password, main, verify_password
from hydra.db import Database


def test_password_hash_and_verify() -> None:
    hashed = hash_password("correct-horse-battery-staple")
    assert hashed.startswith(("argon2id$", "scrypt$"))
    assert verify_password("correct-horse-battery-staple", hashed) is True
    assert verify_password("wrong-password", hashed) is False
    assert verify_password("anything", "") is False


def test_cli_status_panel_backup_restore_doctor(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "hydra.db"
    sock = str(tmp_path / "missing-hydrad.sock")
    hc_sock = str(tmp_path / "missing-core.sock")

    assert main(["--db", str(db_path), "--socket", sock, "--hydractl-socket", hc_sock, "status", "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["users_total"] == 0

    assert main(["--db", str(db_path), "panel", "url"]) == 0
    url1 = capsys.readouterr().out.strip()
    assert url1.startswith("/p/")

    assert main(["--db", str(db_path), "panel", "url", "--rotate"]) == 0
    url2 = capsys.readouterr().out.strip()
    assert url2 != url1 and url2.startswith("/p/")

    assert main(["--db", str(db_path), "panel", "reset-password", "--password", "supersecret99"]) == 0
    capsys.readouterr()
    db = Database(db_path)
    try:
        pw_hash = db.get_setting("panel")["password_hash"]
        assert verify_password("supersecret99", pw_hash) is True
        db.create_user(name="charlie")
    finally:
        db.close()

    backup_file = tmp_path / "backup.db"
    assert main(["--db", str(db_path), "backup", "--output", str(backup_file)]) == 0
    capsys.readouterr()
    assert backup_file.exists()

    # Restore into a fresh target DB.
    restored_path = tmp_path / "restored.db"
    assert main(["--db", str(restored_path), "restore", str(backup_file)]) == 0
    capsys.readouterr()
    r_db = Database(restored_path)
    try:
        assert r_db.get_user_by_name("charlie") is not None
    finally:
        r_db.close()

    assert main(["--db", str(db_path), "--hydractl-socket", hc_sock, "doctor", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "ok"
    assert any(c["name"] == "sqlite" and c["status"] == "ok" for c in doc["checks"])
