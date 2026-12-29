"""Declarative single-table nftables renderer (table inet hydra)."""

from __future__ import annotations

import ipaddress
import subprocess
import time
from collections.abc import Iterable

from hydra.models import SecurityBan

PortSpec = int | tuple[int, int]


def _format_port_elements(ports: Iterable[PortSpec]) -> str:
    items: list[str] = []
    seen: set[tuple[int, int]] = set()
    for p in ports:
        if isinstance(p, tuple):
            pair = (int(p[0]), int(p[1]))
        else:
            pair = (int(p), int(p))
        if pair in seen:
            continue
        seen.add(pair)
    for lo, hi in sorted(seen):
        items.append(str(lo) if lo == hi else f"{lo}-{hi}")
    return ", ".join(items)


def _format_ban_elements(bans: Iterable[SecurityBan], *, version: int, now: int) -> str:
    entries: list[str] = []
    for ban in bans:
        try:
            net = ipaddress.ip_network(ban.ip_cidr.strip(), strict=False)
        except ValueError:
            continue
        if net.version != version:
            continue
        elem = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        if ban.expires_at is not None:
            remaining = ban.expires_at - now
            if remaining <= 0:
                continue
            entries.append(f"{elem} timeout {remaining}s")
        else:
            entries.append(elem)
    return ", ".join(sorted(entries))


def render_nftables(
    *,
    tcp_ports: Iterable[PortSpec],
    udp_ports: Iterable[PortSpec],
    bans: Iterable[SecurityBan] = (),
    ssh_port: int = 22,
    now: int | None = None,
) -> str:
    """Render an atomic nftables script owning only table inet hydra."""
    ts = int(time.time()) if now is None else now
    all_tcp: list[PortSpec] = [80, 443, int(ssh_port), *tcp_ports]
    tcp_elems = _format_port_elements(all_tcp)
    udp_elems = _format_port_elements(udp_ports)
    ban_v4 = _format_ban_elements(bans, version=4, now=ts)
    ban_v6 = _format_ban_elements(bans, version=6, now=ts)

    lines = [
        "#!/usr/sbin/nft -f",
        "table inet hydra",
        "delete table inet hydra",
        "table inet hydra {",
        "    set allowed_tcp_ports {",
        "        type inet_service",
        "        flags interval",
    ]
    if tcp_elems:
        lines.append(f"        elements = {{ {tcp_elems} }}")
    lines.extend([
        "    }",
        "    set allowed_udp_ports {",
        "        type inet_service",
        "        flags interval",
    ])
    if udp_elems:
        lines.append(f"        elements = {{ {udp_elems} }}")
    lines.extend([
        "    }",
        "    set banned_v4 {",
        "        type ipv4_addr",
        "        flags interval, timeout",
    ])
    if ban_v4:
        lines.append(f"        elements = {{ {ban_v4} }}")
    lines.extend([
        "    }",
        "    set banned_v6 {",
        "        type ipv6_addr",
        "        flags interval, timeout",
    ])
    if ban_v6:
        lines.append(f"        elements = {{ {ban_v6} }}")
    lines.extend([
        "    }",
        "    chain input {",
        "        type filter hook input priority 0; policy accept;",
        "        iifname \"lo\" accept",
        "        ct state established,related accept",
        "        ip saddr @banned_v4 drop",
        "        ip6 saddr @banned_v6 drop",
        "        ip protocol icmp limit rate 10/second accept",
        "        ip6 nexthdr icmpv6 limit rate 10/second accept",
        "        tcp dport @allowed_tcp_ports accept",
        "        udp dport @allowed_udp_ports accept",
        "    }",
        "}",
        "",
    ])
    return "\n".join(lines)


def apply_nftables(script_path: str, *, dry_run: bool = False) -> None:
    """Validate script via `nft -c -f`, then atomically load via `nft -f`."""
    check = subprocess.run(["nft", "-c", "-f", script_path], capture_output=True, text=True, check=False)
    if check.returncode != 0:
        raise RuntimeError(f"nftables check failed: {check.stderr.strip() or check.stdout.strip()}")
    if dry_run:
        return
    load = subprocess.run(["nft", "-f", script_path], capture_output=True, text=True, check=False)
    if load.returncode != 0:
        raise RuntimeError(f"nftables apply failed: {load.stderr.strip() or load.stdout.strip()}")
