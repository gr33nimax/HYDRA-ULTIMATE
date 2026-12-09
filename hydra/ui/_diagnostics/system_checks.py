"""System, package, spinner, and ANSI-safe formatting helpers for diagnostics."""
from __future__ import annotations

import contextvars
import shlex
import sys
import threading

from hydra.services.application import ApplicationService
from hydra.services.diagnostic_compatibility import (
    address_family,
    current_diagnostic_operations,
    operations_from_application,
    original_getaddrinfo as _original_getaddrinfo,
    selector_state,
)
from hydra.ui.tui import (
    CYAN,
    DIM,
    NC,
    RED,
    clear,
    confirm,
    error,
    info,
    prompt,
    success,
    visible_width,
    warn,
)
from hydra.utils.commands import DEFAULT_TIMEOUT


_thread_local = selector_state()
original_getaddrinfo = _original_getaddrinfo


def filtered_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    version = getattr(_thread_local, "ip_version", None)
    return original_getaddrinfo(
        host,
        port,
        address_family(version, family),
        type,
        proto,
        flags,
    )


def pad_vis(text: str, width: int, *, align: str = "left") -> str:
    """Pad string by terminal visual width (ignoring ANSI colors)."""
    w = visible_width(text)
    pad = max(0, width - w)
    if align == "right":
        return (" " * pad) + text
    return text + (" " * pad)


def format_row(cells: list[tuple[str, int, str]]) -> str:
    """Format a row of `(text, width, align)` cells separated by two spaces."""
    return "  ".join(pad_vis(text, width, align=align) for text, width, align in cells)


def check_system_ipv6(app: ApplicationService | None = None) -> bool:
    """Quick OS-level IPv6 connectivity check."""
    ops = operations_from_application(app) if app is not None else current_diagnostic_operations()
    return ops.ipv6_available()


def ensure_packages(pkgs: list[str], app: ApplicationService) -> bool:
    """Offer installation of missing diagnostic tools via the command port."""
    pkg_to_binary = {
        "dnsutils": "dig",
        "iputils-ping": "ping",
        "netcat-openbsd": "nc",
        "netcat": "nc",
        "bsdmainutils": "column",
    }
    ops = operations_from_application(app)
    missing = [pkg for pkg in pkgs if not ops.which(pkg_to_binary.get(pkg, pkg))]
    if not missing:
        return True
    warn(f"Для выполнения теста требуются утилиты: {', '.join(missing)}")
    if not confirm("Установить их сейчас?", default=True):
        return False
    info("Устанавливаю зависимости...")
    if app.admin.install_packages(missing):
        success("Зависимости установлены")
        return True
    error("Не удалось установить зависимости")
    prompt("Нажмите Enter для продолжения...")
    return False


def _command_argv(cmd: str | list[str] | tuple[str, ...]) -> list[str]:
    """Convert command strings to argv without invoking a shell."""
    argv = [str(item) for item in cmd] if isinstance(cmd, str) else shlex.split(cmd)
    if not argv:
        raise ValueError("Пустая системная команда")
    return argv


def run_with_spinner(
    title_text: str,
    cmd: str | list[str] | tuple[str, ...],
    app: ApplicationService,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> str:
    """Run a system command with a TUI spinner and return stdout."""
    operations = operations_from_application(app)
    process = app.admin.popen_command(
        _command_argv(cmd),
        stdout=operations.pipe,
        stderr=operations.devnull,
        text=True,
    )

    output_holder: list[str] = []
    error_holder: list[BaseException] = []

    def reader() -> None:
        try:
            stdout, _ = process.communicate()
            output_holder.append(stdout or "")
        except BaseException as exc:
            error_holder.append(exc)

    reader_thread = threading.Thread(target=reader, daemon=True)
    reader_thread.start()

    spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    idx = 0
    deadline = operations.monotonic() + timeout
    try:
        while reader_thread.is_alive() or process.poll() is None:
            if operations.monotonic() >= deadline:
                process.kill()
                process.wait()
                reader_thread.join(timeout=1.0)
                raise TimeoutError(f"Команда превысила таймаут {timeout:.0f} с")
            sys.stdout.write(f"\r  {CYAN}[{spinner[idx]}]{NC} {title_text}...")
            sys.stdout.flush()
            idx = (idx + 1) % len(spinner)
            reader_thread.join(timeout=0.1)
            if not reader_thread.is_alive() and process.poll() is not None:
                break
            if reader_thread.is_alive():
                operations.sleep(0.0)
    except KeyboardInterrupt:
        process.terminate()
        process.wait()
        reader_thread.join(timeout=1.0)
        sys.stdout.write(f"\r  {RED}✗{NC} {title_text}: прервано.\n")
        sys.stdout.flush()
        raise KeyboardInterrupt

    reader_thread.join(timeout=1.0)
    sys.stdout.write("\r" + " " * 80 + "\r")
    sys.stdout.flush()

    if error_holder:
        raise error_holder[0]
    if process.returncode != 0:
        raise RuntimeError(f"Команда завершилась с ошибкой ({process.returncode})")

    return output_holder[0] if output_holder else ""


def run_function_with_spinner(
    title_text: str,
    func,
    *args,
    timeout: float = 120.0,
    **kwargs,
):
    """Run a Python callable in a background thread with a TUI spinner and timeout."""
    operations = current_diagnostic_operations()
    result: list[object] = []
    error_container: list[BaseException] = []

    def target() -> None:
        try:
            result.append(func(*args, **kwargs))
        except BaseException as exc:
            error_container.append(exc)

    ctx = contextvars.copy_context()
    thread = threading.Thread(target=ctx.run, args=(target,), daemon=True)
    thread.start()

    spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    idx = 0
    deadline = operations.monotonic() + timeout
    try:
        while thread.is_alive():
            if operations.monotonic() >= deadline:
                sys.stdout.write(f"\r  {RED}✗{NC} {title_text}: таймаут ({timeout:.0f} с).\n")
                sys.stdout.flush()
                raise TimeoutError(f"Операция «{title_text}» превысила таймаут {timeout:.0f} с")
            sys.stdout.write(f"\r  {CYAN}[{spinner[idx]}]{NC} {title_text}...")
            sys.stdout.flush()
            idx = (idx + 1) % len(spinner)
            thread.join(timeout=0.1)
            if thread.is_alive():
                operations.sleep(0.0)
    except KeyboardInterrupt:
        sys.stdout.write(f"\r  {RED}✗{NC} {title_text}: прервано.\n")
        sys.stdout.flush()
        raise KeyboardInterrupt

    thread.join(timeout=1.0)
    sys.stdout.write("\r" + " " * 80 + "\r")
    sys.stdout.flush()

    if error_container:
        raise error_container[0]

    return result[0]


def run_direct_cmd(
    title_text: str,
    cmd: str | list[str] | tuple[str, ...],
    app: ApplicationService,
) -> None:
    """Run a command with direct terminal output."""
    clear()
    print(f"  {CYAN}▸ {title_text}{NC}\n  {DIM}{'─' * 70}{NC}\n")
    try:
        app.admin.run_command(_command_argv(cmd), timeout=DEFAULT_TIMEOUT, check=False)
    except KeyboardInterrupt:
        print(f"\n  {RED}✗ Прервано пользователем{NC}")
    except Exception as exc:
        error(f"Ошибка запуска: {exc}")
    prompt("\nНажмите Enter для возврата в меню...")
