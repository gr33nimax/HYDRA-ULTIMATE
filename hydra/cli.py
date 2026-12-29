"""Compact CLI for HYDRA control plane communicating over /run/hydra/hydrad.sock."""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import http.client
import json
import os
import secrets
import shutil
import socket
import sys
import time
from pathlib import Path
from typing import Any

from hydra.db import Database
from hydra.diagnostics import run_diagnostics
from hydra.hydractl import DEFAULT_HYDRACTL_SOCKET, HydraCtlClient
from hydra.runtime import ApplyEngine
from hydra.stats import overview_summary

DEFAULT_HYDRAD_SOCKET = "/run/hydra/hydrad.sock"
DEFAULT_DB_PATH = Path("/var/lib/hydra/hydra.db")
DEFAULT_BACKUP_DIR = Path("/var/backups/hydra")


def hash_password(password: str) -> str:
    """Hash admin password with Argon2id when installed, else stdlib scrypt."""
    try:
        from argon2 import PasswordHasher  # type: ignore[import-not-found]

        return f"argon2id${PasswordHasher().hash(password)}"
    except ImportError:
        salt = secrets.token_bytes(16)
        n, r, p = 16384, 8, 1
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
        s_b64 = base64.urlsafe_b64encode(salt).decode("ascii").rstrip("=")
        d_b64 = base64.urlsafe_b64encode(dk).decode("ascii").rstrip("=")
        return f"scrypt${n}${r}${p}${s_b64}${d_b64}"


def verify_password(password: str, stored: str) -> bool:
    """Verify a password produced by hash_password()."""
    if not stored:
        return False
    if stored.startswith("argon2id$"):
        try:
            from argon2 import PasswordHasher  # type: ignore[import-not-found]

            return bool(PasswordHasher().verify(stored.removeprefix("argon2id$"), password))
        except Exception:
            return False
    if stored.startswith("scrypt$"):
        parts = stored.split("$")
        if len(parts) != 6:
            return False
        _, n_s, r_s, p_s, s_b64, d_b64 = parts
        try:
            salt = base64.urlsafe_b64decode(s_b64 + "=" * (-len(s_b64) % 4))
            expected = base64.urlsafe_b64decode(d_b64 + "=" * (-len(d_b64) % 4))
            actual = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=int(n_s),
                r=int(r_s),
                p=int(p_s),
                dklen=len(expected),
            )
            return hmac.compare_digest(actual, expected)
        except Exception:
            return False
    return False


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class HydraDaemonClient:
    """Minimal stdlib UDS client for local hydrad administrative socket."""

    def __init__(self, socket_path: str = DEFAULT_HYDRAD_SOCKET, timeout: float = 15.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        conn = _UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        headers: dict[str, str] = {"Accept": "application/json"}
        raw: bytes | None = None
        if body is not None:
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=raw, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        payload = json.loads(data.decode("utf-8")) if data else {}
        if resp.status >= 400:
            raise RuntimeError(f"hydrad HTTP {resp.status}: {payload.get('error') or resp.reason}")
        return dict(payload)

    def status(self) -> dict[str, Any]:
        return self.request("GET", "/status")

    def apply(self) -> dict[str, Any]:
        return self.request("POST", "/apply", {})


def _print_json(data: dict[str, Any]) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _cmd_status(args: argparse.Namespace) -> int:
    try:
        data = HydraDaemonClient(args.socket).status()
    except OSError:
        db = Database(args.db)
        try:
            hc = HydraCtlClient(args.hydractl_socket) if Path(args.hydractl_socket).exists() else None
            data = overview_summary(db, hydractl=hc)
        finally:
            db.close()
    if args.json:
        _print_json(data)
    else:
        print(
            f"core={data.get('core_status')} users={data.get('users_active')}/{data.get('users_total')} "
            f"inbounds={data.get('inbounds_enabled')}/{data.get('inbounds_total')} "
            f"bans={data.get('bans_active')} pending={data.get('pending_changes')}",
        )
    return 0


def _cmd_apply(args: argparse.Namespace) -> int:
    if not args.offline and Path(args.socket).exists():
        res = HydraDaemonClient(args.socket).apply()
        _print_json(res)
        return 0 if res.get("status") in ("ok", "queued") else 1
    db = Database(args.db)
    try:
        job = ApplyEngine(db).apply()
        _print_json({"job_id": job.id, "status": job.status, "summary": job.summary})
        return 0 if job.status == "ok" else 1
    finally:
        db.close()


def _cmd_panel_url(args: argparse.Namespace) -> int:
    db = Database(args.db)
    try:
        panel = db.get_setting("panel", {})
        if args.rotate:
            panel["secret_path"] = f"/p/{secrets.token_hex(8)}"
            db.set_setting("panel", panel)
            db.increment_pending("rotated panel secret path")
        domain = str(panel.get("domain") or "").strip()
        secret_path = str(panel.get("secret_path") or "/p/hydra")
        if domain:
            print(f"https://{domain}{secret_path}/")
        else:
            print(f"{secret_path}/")
        return 0
    finally:
        db.close()


def _cmd_panel_reset_password(args: argparse.Namespace) -> int:
    pw = args.password
    if not pw:
        pw = getpass.getpass("New panel password: ")
    if len(pw) < 8:
        print("error: password must be at least 8 characters", file=sys.stderr)
        return 2
    db = Database(args.db)
    try:
        panel = db.get_setting("panel", {})
        panel["password_hash"] = hash_password(pw)
        db.set_setting("panel", panel)
        print("panel password updated")
        return 0
    finally:
        db.close()


def _cmd_backup(args: argparse.Namespace) -> int:
    db = Database(args.db)
    try:
        if args.output:
            dest = Path(args.output)
        else:
            stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
            dest = DEFAULT_BACKUP_DIR / f"hydra-{stamp}.db"
        out = db.backup_to(dest)
        print(str(out))
        return 0
    finally:
        db.close()


def _cmd_restore(args: argparse.Namespace) -> int:
    src = Path(args.file)
    if not src.is_file():
        print(f"error: backup file not found: {src}", file=sys.stderr)
        return 1
    check_db = Database(src)
    try:
        ok, msg = check_db.quick_check()
        if not ok:
            print(f"error: backup failed integrity check: {msg}", file=sys.stderr)
            return 1
    finally:
        check_db.close()
    target = Path(args.db)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.restore-{os.getpid()}")
    shutil.copy2(src, tmp)
    os.replace(tmp, target)
    print(f"restored {target} from {src}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    db = Database(args.db)
    try:
        hc = HydraCtlClient(args.hydractl_socket) if Path(args.hydractl_socket).exists() else None
        report = run_diagnostics(db, hydractl=hc, probe_warp=bool(args.probe_warp))
    finally:
        db.close()
    if args.json:
        _print_json(report)
    else:
        print(f"overall: {report['status']}")
        for item in report["checks"]:
            print(f"  [{item['status'].upper():4s}] {item['name']}: {item['summary']}")
    return 0 if report["status"] != "fail" else 1


def _cmd_hook(module_name: str, label: str, extra_argv: list[str] | None = None) -> int:
    try:
        mod = __import__(module_name, fromlist=["main"])
    except ImportError:
        print(f"{label} is not installed in this build", file=sys.stderr)
        return 2
    argv = list(extra_argv or ())
    if argv and argv[0] == "--":
        argv = argv[1:]
    return int(mod.main(argv))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hydra", description="HYDRA control-plane CLI")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite database")
    parser.add_argument("--socket", default=DEFAULT_HYDRAD_SOCKET, help="Path to hydrad UDS socket")
    parser.add_argument("--hydractl-socket", default=DEFAULT_HYDRACTL_SOCKET, help="Path to hydractl UDS socket")

    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show system status")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=_cmd_status)

    p_apply = sub.add_parser("apply", help="Validate and apply configuration")
    p_apply.add_argument("--offline", action="store_true", help="Run ApplyEngine directly instead of via hydrad")
    p_apply.set_defaults(func=_cmd_apply)

    p_panel = sub.add_parser("panel", help="Manage panel URL and admin password")
    panel_sub = p_panel.add_subparsers(dest="panel_cmd", required=True)

    p_url = panel_sub.add_parser("url", help="Print (or rotate) panel URL")
    p_url.add_argument("--rotate", action="store_true")
    p_url.set_defaults(func=_cmd_panel_url)

    p_pw = panel_sub.add_parser("reset-password", help="Reset admin password")
    p_pw.add_argument("--password", default="")
    p_pw.set_defaults(func=_cmd_panel_reset_password)

    p_bak = sub.add_parser("backup", help="Create atomic SQLite backup")
    p_bak.add_argument("--output", default="")
    p_bak.set_defaults(func=_cmd_backup)

    p_res = sub.add_parser("restore", help="Verify and restore SQLite backup")
    p_res.add_argument("file")
    p_res.set_defaults(func=_cmd_restore)

    p_doc = sub.add_parser("doctor", help="Run redacted diagnostics")
    p_doc.add_argument("--json", action="store_true")
    p_doc.add_argument("--probe-warp", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_mig = sub.add_parser("migrate-legacy", help="Migrate legacy v3 state.json installation")
    p_mig.set_defaults(func=None, hook_module="hydra.migrate_legacy", hook_label="migrate-legacy")

    p_un = sub.add_parser("uninstall", help="Uninstall HYDRA cleanly from manifest")
    p_un.set_defaults(func=None, hook_module="hydra.uninstall", hook_label="uninstall")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    hook_module = getattr(args, "hook_module", None)
    if hook_module:
        hook_args = list(extra)
        if hook_module == "hydra.migrate_legacy" and "--db" not in hook_args:
            hook_args = ["--db", args.db, *hook_args]
        return _cmd_hook(hook_module, args.hook_label, hook_args)
    if extra:
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
