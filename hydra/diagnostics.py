"""Structured redacted JSON diagnostics for `hydra doctor` and panel System -> Diagnostics."""

from __future__ import annotations

import datetime
import shutil
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509

from hydra.db import Database
from hydra.hydractl import HydraCtlClient
from hydra.runtime import preflight_check
from hydra.security import get_fail2ban_status, redact_config


@dataclass
class CheckItem:
    name: str
    status: str  # "ok" | "warn" | "fail" | "skip"
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


def _check_sqlite(db: Database) -> CheckItem:
    try:
        ok, msg = db.quick_check()
        return CheckItem(
            name="sqlite",
            status="ok" if ok else "fail",
            summary=f"WAL user_version={db.user_version()}: {msg}",
            details={"user_version": db.user_version(), "result": msg},
        )
    except Exception as exc:
        return CheckItem(name="sqlite", status="fail", summary=str(exc))


def _check_preflight(db: Database, *, cert_dir: str, decoy_dir: str) -> CheckItem:
    try:
        bundle = preflight_check(db, cert_dir=cert_dir, decoy_dir=decoy_dir)
        return CheckItem(
            name="preflight",
            status="ok",
            summary=f"valid ({len(bundle.hydracore_config.get('inbounds', []))} inbounds)",
            details={
                "tcp_ports": [list(p) if isinstance(p, tuple) else p for p in bundle.tcp_ports],
                "udp_ports": [list(p) if isinstance(p, tuple) else p for p in bundle.udp_ports],
            },
        )
    except Exception as exc:
        return CheckItem(name="preflight", status="fail", summary=str(exc))


def _check_hydractl(hydractl: HydraCtlClient | None) -> CheckItem:
    if hydractl is None:
        return CheckItem(name="hydractl", status="skip", summary="hydractl client not provided")
    try:
        health = hydractl.health()
        return CheckItem(
            name="hydractl",
            status="ok",
            summary=f"online ({health.get('version', 'unknown')})",
            details=health,
        )
    except Exception as exc:
        return CheckItem(name="hydractl", status="fail", summary=str(exc))


def _check_calls_pool(db: Database, hydractl: HydraCtlClient | None) -> CheckItem:
    call_inbounds = [ib for ib in db.list_inbounds(enabled_only=True) if ib.protocol == "calls"]
    if not call_inbounds:
        return CheckItem(name="calls_pool", status="skip", summary="no active calls inbound")
    if hydractl is None:
        return CheckItem(name="calls_pool", status="skip", summary="hydractl client not provided")
    ib = call_inbounds[0]
    try:
        pool = hydractl.calls_pool(ib.tag)
        active = int(pool.get("active_count") or 0)
        size = int(pool.get("pool_size") or 0)
        status = "ok" if active > 0 else "warn"
        return CheckItem(
            name="calls_pool",
            status=status,
            summary=f"{active}/{size} active rooms (state={pool.get('state', 'unknown')})",
            details=pool,
        )
    except Exception as exc:
        return CheckItem(name="calls_pool", status="warn", summary=str(exc))


def _check_certificates(db: Database, cert_dir: Path, *, now: int) -> CheckItem:
    domains = sorted({ib.domain.strip() for ib in db.list_inbounds(enabled_only=True) if ib.domain.strip()})
    if not domains:
        return CheckItem(name="certificates", status="skip", summary="no domain inbounds configured")
    results: dict[str, dict[str, Any]] = {}
    worst = "ok"
    now_dt = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc)
    for dom in domains:
        cert_file = cert_dir / dom / "fullchain.pem"
        if not cert_file.exists():
            results[dom] = {"present": False}
            if worst == "ok":
                worst = "warn"
            continue
        try:
            cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
            if hasattr(cert, "not_valid_after_utc"):
                not_after = cert.not_valid_after_utc
            else:
                not_after = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
            days_left = (not_after - now_dt).days
            results[dom] = {"present": True, "days_left": days_left}
            if days_left <= 0:
                worst = "fail"
            elif days_left < 14 and worst == "ok":
                worst = "warn"
        except Exception as exc:
            results[dom] = {"present": True, "error": str(exc)}
            worst = "fail"
    return CheckItem(
        name="certificates",
        status=worst,
        summary=f"checked {len(domains)} domain(s)",
        details={"domains": results},
    )


def _check_disk(disk_path: str) -> CheckItem:
    try:
        usage = shutil.disk_usage(disk_path)
        pct_free = (usage.free / usage.total * 100.0) if usage.total else 0.0
        status = "ok" if pct_free >= 10.0 else ("warn" if pct_free >= 5.0 else "fail")
        return CheckItem(
            name="disk",
            status=status,
            summary=f"{usage.free / (1024 ** 3):.1f} GiB free ({pct_free:.1f}%)",
            details={"total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free},
        )
    except Exception as exc:
        return CheckItem(name="disk", status="warn", summary=str(exc))


def _check_security(
    db: Database,
    *,
    fail2ban_runner: Callable[[list[str]], tuple[bool, str]] | None,
    now: int,
) -> CheckItem:
    all_bans = db.list_bans(active_only=False, now=now)
    active_bans = [b for b in all_bans if b.expires_at is None or b.expires_at > now]
    expired_bans = len(all_bans) - len(active_bans)
    f2b = get_fail2ban_status(runner=fail2ban_runner)
    return CheckItem(
        name="security",
        status="ok",
        summary=f"{len(active_bans)} active ban(s), {expired_bans} expired",
        details={
            "active_bans": len(active_bans),
            "expired_bans": expired_bans,
            "fail2ban": f2b,
        },
    )


def _check_warp_probe(hydractl: HydraCtlClient | None, enabled: bool) -> CheckItem:
    if not enabled:
        return CheckItem(name="warp_probe", status="skip", summary="skipped (pass probe_warp=True to run)")
    if hydractl is None:
        return CheckItem(name="warp_probe", status="skip", summary="hydractl client not provided")
    try:
        res = hydractl.warp_probe("masque")
        return CheckItem(name="warp_probe", status="ok", summary="probe completed", details=res)
    except Exception as exc:
        return CheckItem(name="warp_probe", status="warn", summary=str(exc))


def run_diagnostics(
    db: Database,
    *,
    hydractl: HydraCtlClient | None = None,
    cert_dir: str | Path = "/var/lib/hydra/certs",
    decoy_dir: str | Path = "/var/lib/hydra/decoys",
    disk_path: str = "/",
    probe_warp: bool = False,
    fail2ban_runner: Callable[[list[str]], tuple[bool, str]] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Run all system checks and return a strictly redacted JSON-ready dictionary."""
    ts = int(time.time()) if now is None else int(now)
    checks = [
        _check_sqlite(db),
        _check_preflight(db, cert_dir=str(cert_dir), decoy_dir=str(decoy_dir)),
        _check_hydractl(hydractl),
        _check_calls_pool(db, hydractl),
        _check_certificates(db, Path(cert_dir), now=ts),
        _check_disk(disk_path),
        _check_security(db, fail2ban_runner=fail2ban_runner, now=ts),
        _check_warp_probe(hydractl, probe_warp),
    ]
    overall = "ok"
    if any(c.status == "fail" for c in checks):
        overall = "fail"
    elif any(c.status == "warn" for c in checks):
        overall = "warn"
    payload = {
        "timestamp": ts,
        "status": overall,
        "checks": [asdict(c) for c in checks],
    }
    return dict(redact_config(payload))
