"""Installation, runtime apply, polling, and rollback for mtproto.zig."""

from __future__ import annotations

import platform
import shutil
import tarfile
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from hydra.utils.commands import bounded_reason
from hydra.utils.downloader import download_release_asset, extract_tarball, verify_elf

from .configuration import SERVICE_USER


RELOAD_RETRY_SECONDS = 1.0
READY_POLLS = 12
READY_INTERVAL_SECONDS = 0.5


def report_stage(on_failure: Callable[[str], None] | None, stage: str) -> None:
    """Report one redacted failure stage without leaking host output."""
    if on_failure is None:
        return
    try:
        on_failure(stage)
    except Exception:
        pass


def _remove_tree(path: Path) -> None:
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass


def ensure_service_user(host: Any) -> bool:
    present = host.run(["getent", "passwd", SERVICE_USER], capture_output=True)
    if present.returncode == 0:
        return True
    return (
        host.run(
            ["useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", SERVICE_USER],
            capture_output=True,
        ).returncode
        == 0
    )


def write_service(
    *,
    host: Any,
    service_file: Path,
    binary: Path,
    config: Path,
    work_dir: Path,
    service: str,
    on_failure: Callable[[str], None] | None = None,
) -> bool:
    del service
    service_file.parent.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    work_dir.chmod(0o750)
    ownership = host.run(["chown", f"{SERVICE_USER}:{SERVICE_USER}", str(work_dir)], capture_output=True)
    if ownership.returncode != 0:
        report_stage(on_failure, "не удалось назначить владельца рабочего каталога mtproto-zig")
        return False
    service_file.write_text(
        "[Unit]\nDescription=Hydra MTProto Zig\nAfter=network-online.target\nWants=network-online.target\n\n"
        "[Service]\nType=simple\n"
        f"User={SERVICE_USER}\nGroup={SERVICE_USER}\nWorkingDirectory={work_dir}\n"
        f"ExecStart={binary} {config}\nRestart=on-failure\nRestartSec=2\nLimitNOFILE=1048576\n"
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
        "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=full\n"
        f"ReadWritePaths={work_dir}\n\n[Install]\nWantedBy=multi-user.target\n",
        encoding="utf-8",
    )
    result = host.run(["systemctl", "daemon-reload"], capture_output=True)
    if result.returncode == 0:
        return True
    reason = bounded_reason(result) or "проверьте systemctl daemon-reload на хосте"
    report_stage(on_failure, f"systemd не принял юнит mtproto-zig: {reason}")
    return False


def download_binary(
    *,
    host: Any,
    repo: str,
    binary: Path,
    on_failure: Callable[[str], None] | None = None,
) -> bool:
    """Resolve, digest-verify and atomically install the proxy binary."""
    del host
    machine = platform.machine().lower()
    candidates = (
        ("mtproto-proxy-linux-aarch64_crypto.tar.gz", "mtproto-proxy-linux-aarch64.tar.gz")
        if machine in {"aarch64", "arm64"}
        else ("mtproto-proxy-linux-x86_64_v3.tar.gz", "mtproto-proxy-linux-x86_64.tar.gz")
    )
    destination = Path(tempfile.mkdtemp(prefix="hydra-mtproto-zig-"))
    try:
        archive = destination / "mtproto-proxy.tar.gz"
        reasons: list[str] = []
        if not download_release_asset(repo, candidates, archive, on_error=reasons.append):
            report_stage(on_failure, reasons[-1] if reasons else "не удалось скачать релизный архив mtproto.zig")
            return False
        extracted = destination / "extracted"
        binary_names = {
            "mtproto-proxy",
            "mtproto-zig",
            *(Path(candidate).name.removesuffix(".tar.gz") for candidate in candidates),
        }
        try:
            extract_tarball(archive, extracted)
            found = next(
                (item for item in extracted.rglob("*") if item.is_file() and item.name in binary_names),
                None,
            )
        except (OSError, ValueError, tarfile.TarError) as exc:
            report_stage(on_failure, f"не удалось распаковать релизный архив mtproto.zig: {exc}")
            return False
        if found is None:
            report_stage(on_failure, "в релизном архиве mtproto.zig нет бинарника mtproto-proxy")
            return False
        if not verify_elf(found):
            report_stage(on_failure, "загруженный бинарник mtproto.zig не является исполняемым ELF")
            return False
        pending = binary.with_suffix(".pending")
        try:
            binary.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(found, pending)
            pending.chmod(0o755)
            if not verify_elf(pending):
                pending.unlink(missing_ok=True)
                report_stage(on_failure, "проверка подготовленного бинарника mtproto.zig не прошла")
                return False
            pending.replace(binary)
        except OSError as exc:
            pending.unlink(missing_ok=True)
            report_stage(on_failure, f"не удалось установить бинарник mtproto.zig: {exc}")
            return False
        return True
    finally:
        _remove_tree(destination)


def write_web_service(
    *,
    host: Any,
    service_file: Path,
    binary: Path,
    config: Path,
    work_dir: Path,
    service: str,
    proxy_service: str,
    on_failure: Callable[[str], None] | None = None,
) -> bool:
    """Write the WEB relay unit running from the verified proxy binary."""
    del service
    service_file.parent.mkdir(parents=True, exist_ok=True)
    service_file.write_text(
        "[Unit]\nDescription=Hydra MTProto Zig WEB relay\n"
        f"After=network-online.target {proxy_service}.service\n"
        "Wants=network-online.target\n"
        f"Requires={proxy_service}.service\nPartOf={proxy_service}.service\n\n"
        "[Service]\nType=simple\n"
        f"User={SERVICE_USER}\nGroup={SERVICE_USER}\nWorkingDirectory={work_dir}\n"
        f"ExecStart={binary} web-relay {config}\n"
        "Restart=on-failure\nRestartSec=2\nLimitNOFILE=65536\n"
        "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\n"
        "ProtectHome=true\nCapabilityBoundingSet=\nUMask=0077\n\n"
        "[Install]\nWantedBy=multi-user.target\n",
        encoding="utf-8",
    )
    result = host.run(["systemctl", "daemon-reload"], capture_output=True)
    if result.returncode == 0:
        return True
    reason = bounded_reason(result) or "проверьте systemctl daemon-reload на хосте"
    report_stage(on_failure, f"systemd не принял юнит WEB-релея mtproto-zig: {reason}")
    return False


def uninstall_web(*, host: Any, service: str, service_file: Path) -> None:
    """Remove only the Hydra-owned WEB relay unit."""
    host.run(["systemctl", "disable", "--now", service], capture_output=True)
    service_file.unlink(missing_ok=True)
    host.run(["systemctl", "daemon-reload"], capture_output=True)


def uninstall(*, host: Any, service: str, service_file: Path, binary: Path, directories: tuple[Path, ...]) -> bool:
    host.run(["systemctl", "disable", "--now", service], capture_output=True)
    service_file.unlink(missing_ok=True)
    host.run(["systemctl", "daemon-reload"], capture_output=True)
    binary.unlink(missing_ok=True)
    for directory in directories:
        _remove_tree(directory)
    return True


def service_state(host: Any, service: str, *, polls: int = 1) -> tuple[str, Any]:
    """Read the unit state, polling while it is still starting."""
    result = _systemctl(host, "is-active", service)
    state = (result.stdout or "").strip()
    for _ in range(max(0, polls - 1)):
        if state == "active":
            return state, result
        time.sleep(READY_INTERVAL_SECONDS)
        result = _systemctl(host, "is-active", service)
        state = (result.stdout or "").strip()
    return state, result


def ready_probe(check: Callable[[], tuple[bool, str]], *, polls: int = READY_POLLS) -> tuple[bool, str]:
    """Retry one readiness check until it passes or the poll budget is spent."""
    budget = max(1, polls)
    healthy, reason = False, ""
    for attempt in range(budget):
        healthy, reason = check()
        if healthy:
            return True, ""
        if attempt + 1 < budget:
            time.sleep(READY_INTERVAL_SECONDS)
    return False, reason


def _systemctl(host: Any, action: str, service: str = "") -> Any:
    command = ["systemctl", action]
    if service:
        command.append(service)
    return host.run(command, capture_output=True, text=True)


def apply(
    config: str | None,
    *,
    host: Any,
    config_file: Path,
    work_dir: Path,
    service: str,
    binary: Path,
    on_failure: Callable[[str], None] | None = None,
) -> bool:
    del binary
    if not config:
        report_stage(on_failure, "конфигурация mtproto.zig не построена")
        return False
    host.ensure_directory(work_dir, mode=0o750)
    work_owner = host.run(["chown", f"{SERVICE_USER}:{SERVICE_USER}", str(work_dir)], capture_output=True)
    if work_owner.returncode != 0:
        report_stage(on_failure, "не удалось назначить владельца рабочего каталога mtproto-zig")
        return False
    host.atomic_write(config_file, config, mode=0o640)
    ownership = host.run(["chown", f"root:{SERVICE_USER}", str(config_file)], capture_output=True)
    if ownership.returncode != 0:
        report_stage(on_failure, "не удалось назначить владельца конфигурации mtproto.zig")
        return False
    reload_result = _systemctl(host, "daemon-reload")
    if reload_result.returncode != 0:
        time.sleep(RELOAD_RETRY_SECONDS)
        reload_result = _systemctl(host, "daemon-reload")
    if reload_result.returncode != 0:
        reason = bounded_reason(reload_result)
        suffix = f": {reason}" if reason else ""
        report_stage(on_failure, f"systemctl daemon-reload не выполнился для {service}{suffix}")
        return False
    for action in ("enable", "restart"):
        result = _systemctl(host, action, service)
        if result.returncode != 0:
            reason = bounded_reason(result)
            suffix = f": {reason}" if reason else ""
            report_stage(on_failure, f"systemctl {action} не выполнился для {service}{suffix}")
            return False
    state, result = service_state(host, service, polls=READY_POLLS)
    if state != "active":
        reason = bounded_reason(result)
        suffix = f" ({reason})" if reason else ""
        report_stage(
            on_failure,
            f"служба {service} не запустилась (state={state or 'unknown'}): смотрите journalctl -u {service}{suffix}",
        )
        return False
    time.sleep(READY_INTERVAL_SECONDS)
    settled, settled_result = service_state(host, service)
    if settled != "active":
        reason = bounded_reason(settled_result)
        suffix = f" ({reason})" if reason else ""
        report_stage(
            on_failure,
            f"служба {service} завершилась сразу после запуска (state={settled or 'unknown'}): "
            f"смотрите journalctl -u {service}{suffix}",
        )
        return False
    return True


def snapshot(*, config_file: Path, service_file: Path, running: bool) -> dict:
    return {
        "config": config_file.read_bytes() if config_file.exists() else None,
        "service": service_file.read_bytes() if service_file.exists() else None,
        "running": running,
    }


def rollback(previous: dict | None, *, host: Any, config_file: Path, service_file: Path, service: str) -> bool:
    for key, target in (("config", config_file), ("service", service_file)):
        content = (previous or {}).get(key)
        if content is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
    action = "restart" if (previous or {}).get("running") else "stop"
    return host.run(["systemctl", action, service], capture_output=True).returncode == 0
