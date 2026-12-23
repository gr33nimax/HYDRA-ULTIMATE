"""Cleanup helper for legacy transparent-source routing state on upgraded hosts."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from hydra.core.host import HOST
from hydra.utils.commands import DEFAULT_TIMEOUT


NFT_TABLE = "hydra-caddy-source"
FWMARK = "0x4859"
ROUTE_TABLE = "51822"
RULE_PRIORITY = "10282"
SYSCTL_KEY = "net.ipv4.ip_nonlocal_bind"
SYSCTL_FILE = Path("/etc/sysctl.d/99-hydra-caddy-source.conf")
STATE_FILE = Path("/var/lib/hydra/caddy-source-state.json")


def _run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    kwargs.setdefault("timeout", DEFAULT_TIMEOUT)
    return HOST.run(command, **kwargs)


def clear() -> None:
    """Remove legacy owned routing state and restore the pre-Hydra sysctl value."""
    nft_owned = _run(["nft", "list", "table", "inet", NFT_TABLE]).returncode == 0
    rules = _run(["ip", "-4", "rule", "show"], text=True)
    rule_owned = rules.returncode == 0 and any(
        f"fwmark {FWMARK}" in line and f"lookup {ROUTE_TABLE}" in line
        for line in rules.stdout.splitlines()
    )
    if not (STATE_FILE.exists() or nft_owned or rule_owned):
        return
    _run(["nft", "delete", "table", "inet", NFT_TABLE])
    _run([
        "ip", "-4", "rule", "del", "priority", RULE_PRIORITY,
        "fwmark", FWMARK, "lookup", ROUTE_TABLE,
    ])
    _run(["ip", "-4", "route", "flush", "table", ROUTE_TABLE])

    if not STATE_FILE.exists():
        return
    try:
        baseline = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        previous_file = baseline.get("sysctl_file")
        if previous_file is None:
            SYSCTL_FILE.unlink(missing_ok=True)
        else:
            SYSCTL_FILE.parent.mkdir(parents=True, exist_ok=True)
            SYSCTL_FILE.write_text(str(previous_file), encoding="utf-8")
        previous_value = str(baseline.get("sysctl", "0"))
        _run(["sysctl", "-w", f"{SYSCTL_KEY}={previous_value}"])
    finally:
        STATE_FILE.unlink(missing_ok=True)
