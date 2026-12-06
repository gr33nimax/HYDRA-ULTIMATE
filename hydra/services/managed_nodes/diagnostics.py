"""Human-readable, redacted diagnostics for managed-node SSH and record errors."""

from __future__ import annotations

import re

from hydra.utils.commands import bounded_reason, redact_text

_PORT = re.compile(r"(?<!\d)(\d{1,5})$")


def safe_reason(reason: str) -> str:
    text = redact_text(str(reason))
    return "".join(char for char in text if char.isprintable())[:256]


def parse_listening_ports(output: str | bytes) -> set[int]:
    if isinstance(output, bytes):
        output = output.decode("utf-8", "strict")
    ports: set[int] = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            raise ValueError("ss output is incomplete")
        match = _PORT.search(fields[4])
        if match is None:
            raise ValueError("ss returned an invalid local endpoint")
        port = int(match.group(1))
        if not 1 <= port <= 65535:
            raise ValueError("ss returned an invalid listening port")
        ports.add(port)
    return ports


def ssh_failure_reason(result: object) -> str:
    """Turn OpenSSH stderr into a clear message before bounded_reason truncates it."""
    raw_stderr = getattr(result, "stderr", b"")
    text = (
        raw_stderr.decode("utf-8", "replace")
        if isinstance(raw_stderr, bytes)
        else str(raw_stderr or "")
    )
    lowered = text.lower()
    if "remote host identification has changed" in lowered or "host key verification failed" in lowered:
        return (
            "SSH-ключ сервера изменился или не совпадает с закреплённым. "
            "Проверьте сервер и при смене VPS удалите ноду из панели без SSH."
        )
    if "permission denied" in lowered or "authentication failed" in lowered:
        return "SSH отклонил авторизацию. Проверьте пароль, ключ и пользователя."
    if "timed out" in lowered or "no route to host" in lowered or "network is unreachable" in lowered:
        return "Сервер недоступен по SSH (таймаут или нет сети). Оффлайн-ноду можно удалить из панели без SSH."
    if "connection refused" in lowered:
        return "Сервер отклонил SSH-соединение. Проверьте SSH-порт и службу SSH."
    return bounded_reason(result) or "SSH operation failed"


__all__ = ["parse_listening_ports", "safe_reason", "ssh_failure_reason"]
