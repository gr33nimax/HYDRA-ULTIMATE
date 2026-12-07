"""
hydra/core/singbox.py — Управление Sing-Box.

Установка, запуск, генерация конфига, проверка статуса.
Sing-Box — центральный оркестратор: все протоколы → inbound'ы,
WARP/DNS/GeoIP → outbound/route/rules.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Optional

from hydra.contracts import ConfigFragment
from hydra.core.kernel_release_channels import (
    KernelReleaseSelection,
    kernel_release_selection,
)
from hydra.core.state import load_state
from hydra.core.state_models import (
    DEFAULT_KERNEL_CHANNEL,
    KERNEL_HYDRACORE,
    AppState,
    PluginState,
)
from hydra.core.host import HOST, HostBackend
from hydra.core import singbox_config
from hydra.core.singbox_config import redacted_debug_config
from hydra.core.singbox_upgrade import (
    UpgradeOperations,
    migrate_runtime_dns_config,
    parse_version,
    upgrade_kernel,
    version_token,
)
from hydra.utils.commands import redact_text

SINGBOX_BIN = Path("/usr/local/bin/sing-box")
SINGBOX_CONFIG = Path("/etc/sing-box/config.json")
SINGBOX_SERVICE = Path("/etc/systemd/system/sing-box.service")
LOG_FILE = Path("/var/log/hydra/install.log")
_last_error = ""


def last_error() -> str:
    """Return the most recent user-facing configuration error."""
    return _last_error


def _set_error(message: str) -> None:
    global _last_error
    _last_error = message


def _find_singbox():
    """Ищет бинарник sing-box в известных путях."""
    for p in ("/usr/local/bin/sing-box", "/usr/bin/sing-box"):
        if Path(p).exists():
            return Path(p)
    w = shutil.which("sing-box")
    return Path(w) if w else None


def _log(level: str, msg: str) -> None:
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        ts = __import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(f"[{ts}] [{level}] {redact_text(msg)}\n")
    except Exception:
        pass


def log(level: str, message: str) -> None:
    """Write a redacted Sing-Box lifecycle event through the public boundary."""
    _log(level, message)


def _run(cmd: list, capture: bool = True, timeout: int = 30) -> subprocess.CompletedProcess:
    import os

    env = os.environ.copy()
    env["ENABLE_DEPRECATED_LEGACY_DNS_SERVERS"] = "true"
    env["ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER"] = "true"
    # Аргументы перечислены явно: у словаря выводится один тип значения, и он конфликтует.
    if capture:
        return HOST.run(cmd, timeout=timeout, env=env, text=True, encoding="utf-8", errors="replace")
    return HOST.run(cmd, timeout=timeout, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def generate_reality_keypair() -> tuple[str, str]:
    """Return a fresh Reality (private, public) X25519 pair from the kernel."""
    binary = _find_singbox()
    if not binary:
        raise RuntimeError(
            "sing-box не установлен: невозможно создать ключи Reality",
        )
    result = _run([str(binary), "generate", "reality-keypair"])
    if result.returncode != 0:
        raise RuntimeError("sing-box не смог создать пару ключей Reality")
    keys: dict[str, str] = {}
    for line in str(result.stdout or "").splitlines():
        name, separator, value = line.partition(":")
        if separator:
            keys[name.strip().lower()] = value.strip()
    private_key = keys.get("privatekey", "")
    public_key = keys.get("publickey", "")
    if not private_key or not public_key:
        raise RuntimeError("вывод sing-box не содержит пары ключей Reality")
    return private_key, public_key


def custom_kernel_selected(version: str | None, state_loader: Callable[[], Any]) -> bool:
    """Detect either an installed or desired custom core without mutating state."""
    if "hydracore" in (version or "").lower():
        return True
    try:
        return state_loader().kernel.provider == KERNEL_HYDRACORE
    except Exception:
        return False


def selected_kernel_release(state_loader: Callable[[], Any]) -> KernelReleaseSelection:
    """Resolve the persisted kernel channel to its release selection."""
    try:
        channel = state_loader().kernel.channel
    except Exception:
        channel = DEFAULT_KERNEL_CHANNEL
    return kernel_release_selection(KERNEL_HYDRACORE, channel)


def inspect_current_config(
    config_path: Path,
    find_binary: Callable[[], Path | None],
    run: Callable[..., Any],
) -> tuple[bool | None, str]:
    """Validate the installed config and redact the candidate's error detail."""
    if not config_path.exists():
        return None, ""
    binary = find_binary()
    if binary is None:
        return None, ""
    try:
        checked = run([str(binary), "check", "-c", str(config_path)])
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if checked.returncode == 0:
        return True, ""
    output = str(checked.stderr or checked.stdout or "unknown error").strip()
    return False, redact_text(output.splitlines()[-1] if output else "unknown error")


def configured_inbound_exists(config_path: Path, tag: str) -> bool:
    """Inspect the applied artifact for a single inbound tag."""
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError):
        return False
    return any(
        isinstance(inbound, dict) and inbound.get("tag") == tag
        for inbound in config.get("inbounds", [])
    )


def failure_detail(run: Callable[..., Any]) -> str:
    """Return a short systemd journal detail suitable for TUI and logs."""
    try:
        result = run(
            ["journalctl", "-u", "sing-box", "-n", "8", "--no-pager"],
            timeout=5,
        )
        output = result.stdout or result.stderr or ""
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if lines:
            return redact_text(lines[-1])
    except (OSError, subprocess.SubprocessError):
        pass
    return "служба не перешла в стабильное состояние"


def validate_current_config() -> tuple[bool | None, str]:
    return inspect_current_config(SINGBOX_CONFIG, _find_singbox, _run)


def preflight_conflicts(config: dict) -> list[str]:
    """Expose side-effect-free configuration conflict detection."""
    return _preflight_conflicts(config)


# ═════════════════════════════════════════════════════════════════════════════
#  Установка
# ═════════════════════════════════════════════════════════════════════════════


def is_installed() -> bool:
    """Проверяет, установлен ли Sing-Box."""
    return _find_singbox() is not None


def get_version() -> Optional[str]:
    """Возвращает версию установленного Sing-Box."""
    bin_path = _find_singbox()
    if not bin_path:
        return None
    r = _run([str(bin_path), "version"])
    if r.returncode == 0:
        first_line = r.stdout.strip().split("\n")[0]
        return version_token(first_line)
    return None


HYDRACORE_REPO = "gr33nimax/hydracore"


def _custom_kernel_selected() -> bool:
    """Keep legacy install/update entrypoints from replacing a custom core."""
    try:
        version = get_version()
    except Exception:
        version = None
    return custom_kernel_selected(version, load_state)


def install(force: bool = False) -> bool:
    """Install the newest Hydracore release the selected channel serves."""
    _set_error("")
    if not force and "hydracore" in (get_version() or "").lower():
        return True

    _log("INFO", "Installing Hydracore release for the selected channel...")

    from hydra.utils.net import detect_arch
    from hydra.utils.downloader import (
        download_github_asset_filtered,
        extract_tarball,
        verify_elf,
    )

    arch = detect_arch()  # "amd64" | "arm64"

    def _match(name: str) -> bool:
        return name == f"hydracore-vps-linux-{arch}.tar.gz"

    selection = selected_kernel_release(load_state)

    with tempfile.TemporaryDirectory(prefix="hydra-kernel-") as directory:
        dest = Path(directory)
        tarball = dest / "kernel.tar.gz"
        if not download_github_asset_filtered(
            HYDRACORE_REPO,
            _match,
            tarball,
            include_prerelease=selection.include_prerelease,
            prerelease_tag_markers=selection.prerelease_tag_markers,
            prerelease_exclude_markers=selection.prerelease_exclude_markers,
            require_unique=True,
            require_digest=True,
            on_error=_set_error,
        ):
            _log("ERROR", last_error() or "Failed to download Hydracore")
            return False

        extracted = dest / "extracted"
        extract_tarball(tarball, extracted)
        candidates = [
            path for path in extracted.rglob("sing-box") if path.is_file() and path.stat().st_size > 1_000_000
        ]
        if len(candidates) != 1 or not verify_elf(candidates[0]):
            _set_error("Hydracore release must contain exactly one ELF sing-box binary")
            _log("ERROR", last_error())
            return False
        candidates[0].chmod(0o755)
        probe = _run([str(candidates[0]), "version"])
        if probe.returncode != 0 or "hydracore" not in str(probe.stdout or "").lower():
            _set_error("Hydracore release identity check failed")
            _log("ERROR", last_error())
            return False
        was_running = is_running()
        if was_running:
            try:
                stopped = stop()
            except Exception as exc:
                _set_error(f"Failed to stop sing-box before Hydracore replacement: {exc}")
                _log("ERROR", last_error())
                return False
            if not stopped:
                _set_error("Failed to stop sing-box before Hydracore replacement")
                _log("ERROR", last_error())
                start()
                return False
        try:
            HOST.atomic_copy(candidates[0], SINGBOX_BIN, mode=0o755)
        except Exception as copy_error:
            if was_running:
                try:
                    start()
                except Exception as restart_error:
                    _log("CRITICAL", f"Failed to restore sing-box service: {restart_error}")
            raise copy_error

    _log("INFO", f"Hydracore installed: {get_version()}")
    return True


# ═════════════════════════════════════════════════════════════════════════════
#  Генерация конфига
# ═════════════════════════════════════════════════════════════════════════════


def generate_config(
    state: AppState,
    fragments: dict[str, ConfigFragment],
) -> dict:
    """Compatibility facade for the pure configuration assembler."""
    return singbox_config.generate_config(state, fragments)


def _preflight_conflicts(config: dict) -> list[str]:
    """Preserve released SNI semantics around the pure conflict validator.

    The pure validator owns generic tag, listener-overlap, and port checks.
    HYDRA 2.5.3 also permits one protocol's TCP/QUIC modes to share an SNI, so
    SNI ownership is evaluated here by normalized protocol scope.
    """
    import copy

    validation_config = copy.deepcopy(config)
    for item in validation_config.get("inbounds", []) or []:
        if not isinstance(item, dict):
            continue
        tls = item.get("tls")
        if isinstance(tls, dict):
            tls.pop("server_name", None)

    errors = singbox_config.preflight_conflicts(validation_config)
    snis: dict[str, tuple[str, str]] = {}

    for item in config.get("inbounds", []) or []:
        if not isinstance(item, dict):
            continue
        tag = item.get("tag")
        owner = str(tag or item.get("type", "inbound"))
        sni_scope = owner.lower()
        for suffix in ("-quic-in", "-tcp-in", "-udp-in", "-in"):
            if sni_scope.endswith(suffix):
                sni_scope = sni_scope.removesuffix(suffix)
                break

        tls = item.get("tls")
        if not isinstance(tls, dict):
            continue
        server_name = tls.get("server_name")
        names = server_name if isinstance(server_name, list) else [server_name]
        for name in names:
            normalized = str(name or "").strip().lower()
            if not normalized:
                continue
            existing = snis.get(normalized)
            if existing and existing[0] != sni_scope:
                errors.append(
                    f"SNI '{normalized}' назначен нескольким inbound ({existing[1]} и {owner})",
                )
            else:
                snis[normalized] = (sni_scope, owner)
    return errors


def write_config(config: dict) -> bool:
    """Записывает конфиг и проверяет валидность."""
    SINGBOX_CONFIG.parent.mkdir(parents=True, exist_ok=True)

    tmp = SINGBOX_CONFIG.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
    if os.name != "nt":
        try:
            tmp.chmod(0o600)
        except OSError:
            pass

    # Валидация
    conflicts = _preflight_conflicts(config)
    if conflicts:
        message = "Проверка конфигурации не пройдена: " + "; ".join(conflicts)
        _set_error(message)
        _log("ERROR", message)
        tmp.unlink(missing_ok=True)
        return False
    bin_path = _find_singbox()
    if not bin_path:
        tmp.unlink(missing_ok=True)
        message = "Проверка конфигурации Sing-Box невозможна: бинарник не найден"
        _set_error(message)
        _log("ERROR", message)
        return False
    r = _run([str(bin_path), "check", "-c", str(tmp)])
    if r.returncode != 0:
        # Сохраним невалидный конфиг для отладки
        debug_path = Path("/var/log/hydra/warp_debug_config.json")
        try:
            HOST.atomic_write(
                debug_path,
                json.dumps(redacted_debug_config(config), indent=2, ensure_ascii=False),
                mode=0o600,
            )
        except Exception:
            pass
        message = redact_text(
            f"Некорректная конфигурация Sing-Box: {r.stderr or r.stdout or 'неизвестная ошибка'}",
        )
        _set_error(message)
        _log("ERROR", message)
        tmp.unlink(missing_ok=True)
        return False
    tmp.replace(SINGBOX_CONFIG)
    _set_error("")
    if os.name != "nt":
        try:
            SINGBOX_CONFIG.chmod(0o600)
        except OSError:
            pass
    return True


# ═════════════════════════════════════════════════════════════════════════════
#  Управление службой
# ═════════════════════════════════════════════════════════════════════════════


def render_service_unit(binary_path: Path, config_path: Path) -> str:
    """Render the systemd unit expected by the current HYDRA release."""
    return f"""[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target

[Service]
Type=simple
User=root
WorkingDirectory=/var/lib/sing-box
Environment=LEGACY_DNS_SERVERS=true ENABLE_DEPRECATED_LEGACY_DNS_SERVERS=true ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true
ExecStart={binary_path} run -c {config_path}
# Перезагрузки конфига на ходу sing-box не умеет: SIGHUP он обрабатывает как остановку, и
# `systemctl reload` убивает ядро (а RestartSec=30 поднимает его только через полминуты).
# Поэтому хука нет: применять конфиг надо перезапуском, и это делает singbox.reload().
Restart=on-failure
RestartSec=30
LimitNPROC=500
LimitNOFILE=1000000
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_PTRACE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_PTRACE

[Install]
WantedBy=multi-user.target
"""


def service_unit_needs_update(
    service_path: Path,
    binary_path: Path,
    config_path: Path,
) -> bool:
    """Return whether the installed unit differs from HYDRA's current unit."""
    try:
        installed_unit = service_path.read_text(encoding="utf-8")
    except OSError:
        return True
    return installed_unit != render_service_unit(binary_path, config_path)


def install_service_unit(
    service_path: Path,
    binary_path: Path,
    config_path: Path,
    host: HostBackend,
) -> bool:
    """Write the managed unit and reload the systemd manager."""
    Path("/var/lib/sing-box").mkdir(parents=True, exist_ok=True)
    service_path.parent.mkdir(parents=True, exist_ok=True)
    service_path.write_text(
        render_service_unit(binary_path, config_path),
        encoding="utf-8",
    )
    result = host.run(["systemctl", "daemon-reload"])
    return result.returncode == 0


def _service_unit_needs_update() -> bool:
    """Compatibility wrapper for managed unit drift detection."""
    bin_path = _find_singbox()
    if not bin_path:
        return False
    return service_unit_needs_update(
        SINGBOX_SERVICE,
        bin_path,
        SINGBOX_CONFIG,
    )


def _install_service() -> bool:
    """Создаёт systemd-юнит для sing-box."""
    bin_path = _find_singbox()
    if not bin_path:
        return False

    # Создаём рабочую директорию (нужна для sing-box run)
    return install_service_unit(
        SINGBOX_SERVICE,
        bin_path,
        SINGBOX_CONFIG,
        HOST,
    )


def start() -> bool:
    """Запускает sing-box. Создаёт минимальный конфиг, если его нет."""
    # Сбрасываем предыдущее состояние (мог застрять в auto-restart)
    _run(["systemctl", "stop", "sing-box"], capture=False)

    if not SINGBOX_CONFIG.exists():
        _log("INFO", "No config found, creating minimal default...")
        minimal = {
            "log": {"level": "info"},
            "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
        }
        write_config(minimal)

    if not _install_service():
        message = "Не удалось установить systemd-unit Sing-Box"
        _set_error(message)
        _log("ERROR", message)
        return False
    r = _run(["systemctl", "start", "sing-box"], capture=False)
    if r.returncode != 0:
        _set_error("Не удалось запустить Sing-Box: ошибка systemd")
        return False
    if wait_until_stable():
        _set_error("")
        enable_autostart()
        return True
    message = f"Sing-Box завершился после запуска: {_service_failure_detail()}"
    _set_error(message)
    _log("ERROR", message)
    return False


def stop() -> bool:
    """Останавливает sing-box."""
    _run(["systemctl", "stop", "sing-box"], capture=False)
    return not is_running()


def _service_failure_detail() -> str:
    """Return a short systemd journal detail suitable for TUI and logs."""
    return failure_detail(_run)


def wait_until_stable(checks: int = 3, interval: float = 0.5) -> bool:
    """Require several consecutive active checks after start/reload."""
    for index in range(checks):
        if not is_running():
            return False
        if index + 1 < checks:
            time.sleep(interval)
    return True


def reload() -> bool:
    """Применить конфиг перезапуском: sing-box не умеет перечитывать его на ходу.

    `systemctl reload` — это `ExecReload=/bin/kill -HUP`, а SIGHUP sing-box обрабатывает
    как остановку: ядро умирает, `Restart=on-failure` поднимает его через `RestartSec`,
    пост-проверка видит мёртвый сервис и откатывает правку маршрута. Restart доводит до
    активного состояния сам.
    """
    if not is_running() or _service_unit_needs_update():
        return start()
    r = _run(["systemctl", "restart", "sing-box"])
    if r.returncode != 0:
        message = f"Не удалось перезапустить Sing-Box: {r.stderr or r.stdout or 'ошибка systemd'}"
        _set_error(message)
        _log("ERROR", message)
        return False
    if not wait_until_stable():
        message = f"Sing-Box завершился после применения: {_service_failure_detail()}"
        _set_error(message)
        _log("ERROR", message)
        return False
    _set_error("")
    return True


def restart() -> bool:
    """Полный перезапуск sing-box."""
    _run(["systemctl", "restart", "sing-box"], capture=False)
    time.sleep(1)
    return is_running()


def is_running() -> bool:
    """Проверяет, работает ли sing-box."""
    r = _run(["systemctl", "is-active", "--quiet", "sing-box"])
    return r.returncode == 0


def has_configured_inbound(tag: str) -> bool:
    return configured_inbound_exists(SINGBOX_CONFIG, tag)


def enable_autostart() -> None:
    """Включает автозапуск при загрузке."""
    _run(["systemctl", "enable", "sing-box"], capture=False)


def status_text() -> str:
    """Возвращает текстовый статус Sing-Box."""
    version = get_version()
    running = is_running()
    state = load_state()
    update_suffix = ""
    if state.install.get("singbox_update_available") and version:
        update_suffix = " (Доступно обновление)"
    return f"Sing-Box: {version or 'не установлен'}{update_suffix} | {'✓ запущен' if running else '✗ остановлен'}"


def update_kernel() -> tuple[bool, str]:
    """Update Sing-Box through the isolated transactional upgrade service."""
    return upgrade_kernel(
        target_binary=SINGBOX_BIN,
        config_path=SINGBOX_CONFIG,
        operations=UpgradeOperations(
            find_binary=_find_singbox,
            is_running=is_running,
            install=install,
            get_version=get_version,
            run=_run,
            start=start,
            stop=stop,
            log=_log,
            install_error=last_error,
            migrate_config=migrate_runtime_dns_config,
        ),
    )
