"""
hydra/utils/firewall.py — Менеджер firewall: авто-выбор UFW/iptables, persist правил.

Логика портирована из legacy-модулей NaiveProxy и Mieru
(_ipt_*/_ufw_* хелперы — идентичны в обоих модулях).
"""

from __future__ import annotations

import shutil
import subprocess
import re
from contextlib import contextmanager
from pathlib import Path
from hydra.utils.commands import DEFAULT_TIMEOUT
from hydra.core.host import HOST


# ══════════════════════════════════════════════════════════════════════════════
#  Внутренние хелперы
# ══════════════════════════════════════════════════════════════════════════════


def _run(cmd: list[str], capture: bool = True) -> subprocess.CompletedProcess:
    """Выполнить команду, вернуть CompletedProcess."""
    return HOST.run(cmd, capture_output=capture, timeout=DEFAULT_TIMEOUT, text=True)


def _run_checked(cmd: list[str], error_context: str) -> subprocess.CompletedProcess:
    result = _run(cmd, capture=True)
    if isinstance(result.returncode, int) and result.returncode != 0:
        detail = ((result.stderr or "") or (result.stdout or "")).strip()
        raise RuntimeError(f"{error_context}: {detail}" if detail else error_context)
    return result


def _ipt_rule_exists(table: str, chain: str, spec: list[str]) -> bool:
    """Проверяет существование iptables-правила по спецификации."""
    r = _run(["iptables", "-t", table, "-C", chain] + spec, capture=True)
    return r.returncode == 0


# ══════════════════════════════════════════════════════════════════════════════
#  UFW
# ══════════════════════════════════════════════════════════════════════════════


def is_ufw_active() -> bool:
    """True если ufw есть и status: active.

    ВАЖНО: «inactive» содержит подстроку «active» — поэтому проверяем
    именно «status: active», а не просто «active» в выводе.
    """
    if not HOST.which("ufw"):
        return False
    r = _run(["ufw", "status"], capture=True)
    return isinstance(r.returncode, int) and r.returncode == 0 and "status: active" in (r.stdout or "").lower()


def _ufw_open(proto: str, port_start: int, port_end: int, comment: str) -> None:
    """Открывает порты через UFW."""
    proto = proto.lower()
    port_spec = f"{port_start}/{proto}" if port_start == port_end else f"{port_start}:{port_end}/{proto}"
    _run_checked(
        ["ufw", "allow", port_spec, "comment", comment],
        f"UFW allow failed for {port_spec}",
    )


def _ufw_close(proto: str, port_start: int, port_end: int, comment: str | None = None) -> None:
    """Закрывает порты через UFW."""
    proto = proto.lower()
    port_spec = f"{port_start}/{proto}" if port_start == port_end else f"{port_start}:{port_end}/{proto}"
    if comment:
        status = _run_checked(["ufw", "status", "numbered"], "UFW status failed")
        port_pattern = re.compile(rf"(?:^|\s){re.escape(port_spec)}(?:\s|$)")
        comment_pattern = re.compile(rf"#\s*{re.escape(comment)}(?:\s|$)")
        numbers = []
        for line in (status.stdout or "").splitlines():
            match = re.match(r"^\[\s*(\d+)\]", line.strip())
            if match and port_pattern.search(line) and comment_pattern.search(line):
                numbers.append(int(match.group(1)))
        for number in sorted(numbers, reverse=True):
            _run_checked(
                ["ufw", "--force", "delete", str(number)],
                f"UFW delete rule #{number} failed",
            )
        return
    _run_checked(["ufw", "delete", "allow", port_spec], f"UFW delete failed for {port_spec}")


# ══════════════════════════════════════════════════════════════════════════════
#  iptables
# ══════════════════════════════════════════════════════════════════════════════


def _ipt_open(proto: str, port_start: int, port_end: int, comment: str) -> None:
    """Открывает порты через iptables INPUT."""
    proto = proto.lower()
    dport = str(port_start) if port_start == port_end else f"{port_start}:{port_end}"
    spec = ["-p", proto, "--dport", dport, "-j", "ACCEPT", "-m", "comment", "--comment", comment]
    if not _ipt_rule_exists("filter", "INPUT", spec):
        _run_checked(
            ["iptables", "-t", "filter", "-I", "INPUT", "1"] + spec,
            f"iptables open failed for {proto}/{dport}",
        )


def _ipt_close(proto: str, port_start: int, port_end: int, comment: str | None = None) -> None:
    """Закрывает порты через iptables INPUT."""
    proto = proto.lower()
    dport = str(port_start) if port_start == port_end else f"{port_start}:{port_end}"
    spec = ["-p", proto, "--dport", dport, "-j", "ACCEPT"]
    if comment:
        spec += ["-m", "comment", "--comment", comment]
    for _ in range(5):
        if not _ipt_rule_exists("filter", "INPUT", spec):
            break
        _run_checked(
            ["iptables", "-t", "filter", "-D", "INPUT"] + spec,
            f"iptables close failed for {proto}/{dport}",
        )


# ══════════════════════════════════════════════════════════════════════════════
#  Persist
# ══════════════════════════════════════════════════════════════════════════════


def persist() -> None:
    """Сохраняет текущие правила: netfilter-persistent save либо /etc/iptables/rules.v4."""
    HOST.persist_firewall()


# ══════════════════════════════════════════════════════════════════════════════
#  Публичный API
# ══════════════════════════════════════════════════════════════════════════════


def open_tcp(port: int, comment: str = "hydra") -> str:
    """Открывает TCP порт через UFW (если активен) иначе iptables. Возвращает описание."""
    if is_ufw_active():
        _ufw_open("tcp", port, port, comment)
        return f"UFW: TCP {port} открыт."
    _ipt_open("tcp", port, port, comment)
    persist()
    return f"iptables: TCP {port} открыт."


def open_udp(port: int, comment: str = "hydra") -> str:
    """Открывает UDP порт через UFW (если активен) иначе iptables. Возвращает описание."""
    if is_ufw_active():
        _ufw_open("udp", port, port, comment)
        return f"UFW: UDP {port} открыт."
    _ipt_open("udp", port, port, comment)
    persist()
    return f"iptables: UDP {port} открыт."


def open_range(proto: str, start: int, end: int, comment: str = "hydra") -> str:
    """Открывает диапазон портов. proto = 'tcp' | 'udp'."""
    if is_ufw_active():
        _ufw_open(proto, start, end, comment)
        return f"UFW: {proto} {start}-{end} открыт."
    _ipt_open(proto, start, end, comment)
    persist()
    return f"iptables: {proto} {start}-{end} открыт."


def close_tcp(port: int, comment: str | None = None) -> None:
    """Закрывает TCP порт через UFW (если активен) иначе iptables."""
    if is_ufw_active():
        _ufw_close("tcp", port, port, comment)
    else:
        _ipt_close("tcp", port, port, comment)
        persist()


def close_udp(port: int, comment: str | None = None) -> None:
    """Закрывает UDP порт через UFW (если активен) иначе iptables."""
    if is_ufw_active():
        _ufw_close("udp", port, port, comment)
    else:
        _ipt_close("udp", port, port, comment)
        persist()


def close_range(proto: str, start: int, end: int, comment: str | None = None) -> None:
    """Закрывает диапазон портов. proto = 'tcp' | 'udp'."""
    if is_ufw_active():
        _ufw_close(proto, start, end, comment)
    else:
        _ipt_close(proto, start, end, comment)
        persist()


def port_is_open(proto: str, port: int) -> bool:
    """Return whether an allow rule already exists for a port."""
    proto = proto.lower()
    if is_ufw_active():
        result = _run(["ufw", "status"])
        pattern = re.compile(rf"\b{port}/{re.escape(proto)}\b.*\bALLOW\b", re.IGNORECASE)
        return any(pattern.search(line) for line in result.stdout.splitlines())
    spec = ["-p", proto, "--dport", str(port), "-j", "ACCEPT"]
    return _ipt_rule_exists("filter", "INPUT", spec)


@contextmanager
def temporary_open_port(proto: str, port: int, comment: str = "hydra-temporary"):
    """Open a firewall port only when needed and restore its prior state."""
    already_open = port_is_open(proto, port)
    try:
        if not already_open:
            if proto.lower() == "tcp":
                open_tcp(port, comment)
            else:
                open_udp(port, comment)
        yield
    finally:
        if not already_open:
            if proto.lower() == "tcp":
                close_tcp(port, comment)
            else:
                close_udp(port, comment)
