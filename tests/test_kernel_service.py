from __future__ import annotations

from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace

import pytest

from hydra.core.host import HostBackend
from hydra.core.state_kernel_models import KERNEL_HYDRACORE
from hydra.core.state_models import AppState
from hydra.services.kernel import KernelRuntimeStatus, KernelService
from hydra.services.kernel_infrastructure import KernelInfrastructure


class Prepared:
    def __init__(self, runtime: KernelRuntimeStatus) -> None:
        self.runtime = runtime
        self.committed = False
        self.rolled_back = False

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        self.rolled_back = True


class Runtime:
    def __init__(self) -> None:
        self.status = KernelRuntimeStatus(
            True,
            running=True,
            provider="legacy",
        )
        self.prepared: Prepared | None = None

    def inspect(self) -> KernelRuntimeStatus:
        return self.status

    def prepare_switch(self, provider: str, channel: str) -> Prepared:
        assert (provider, channel) == (KERNEL_HYDRACORE, "debug")
        self.status = KernelRuntimeStatus(
            True,
            running=True,
            provider=provider,
            capabilities=("hydracore", "call_vk_parasite"),
        )
        self.prepared = Prepared(self.status)
        return self.prepared


def test_kernel_service_persists_only_after_verified_runtime() -> None:
    runtime = Runtime()
    saved: list[str] = []
    state = AppState()
    state.install.update(
        {
            "singbox_last_update_check": "2026-08-10T00:00:00+00:00",
            "singbox_update_available": True,
            "singbox_latest_version": "v1.13.16-extended-hydracore.6",
        }
    )
    service = KernelService(runtime, save_state=lambda current: saved.append(current.kernel.provider))

    result = service.switch(state, KERNEL_HYDRACORE, channel="debug")

    assert result.ok and result.changed
    assert state.kernel.provider == KERNEL_HYDRACORE
    assert saved == [KERNEL_HYDRACORE]
    assert runtime.prepared is not None and runtime.prepared.committed is True
    assert "singbox_last_update_check" not in state.install
    assert "singbox_update_available" not in state.install
    assert "singbox_latest_version" not in state.install


def test_kernel_service_rolls_runtime_back_when_state_save_fails() -> None:
    runtime = Runtime()
    state = AppState()
    state.install["singbox_update_available"] = True

    def fail_save(_state: AppState) -> None:
        _state.revision += 1
        raise OSError("disk full")

    state.revision = 7
    service = KernelService(runtime, save_state=fail_save)
    with pytest.raises(OSError, match="disk full"):
        service.switch(state, KERNEL_HYDRACORE, channel="debug")

    assert state.kernel.provider == KERNEL_HYDRACORE
    assert state.revision == 7
    assert state.install["singbox_update_available"] is True
    assert runtime.prepared is not None and runtime.prepared.rolled_back is True


def test_hydracore_contract_is_exact_and_does_not_accept_aliases() -> None:
    valid = {
        "contract_version": 1,
        "core_id": "io.hydrabox.hydracore",
        "role": "vps",
        "calls_mode": "vk_parasite",
    }
    wrong_version = {**valid, "contract_version": 2}
    wrong_role = {**valid, "role": "client"}
    alias = {
        "contract_version": 1,
        "core_id": "io.hydrabox.hydracore",
        "role": "vps",
        "calls_mode": "multi_user",
    }

    assert KernelInfrastructure._has_hydracore_contract(valid) is True
    assert KernelInfrastructure._has_hydracore_contract(wrong_version) is False
    assert KernelInfrastructure._has_hydracore_contract(wrong_role) is False
    assert KernelInfrastructure._has_hydracore_contract(alias) is False


def test_kernel_service_rejects_removed_provider_before_mutating_calls() -> None:
    runtime = Runtime()
    state = AppState(
        protocols={
            "calls": SimpleNamespace(enabled=True),
        }
    )
    state.kernel.provider = KERNEL_HYDRACORE
    service = KernelService(runtime, save_state=lambda _state: None)

    with pytest.raises(ValueError, match="provider"):
        service.switch(state, "sing-box-extended")

    assert runtime.prepared is None
    assert state.kernel.provider == KERNEL_HYDRACORE


def test_kernel_probe_uses_runtime_legacy_dns_environment(tmp_path) -> None:
    calls = []

    def run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    runtime = KernelInfrastructure(
        SimpleNamespace(run=run),
        config_path=tmp_path / "config.json",
        lock_path=tmp_path / "kernel.lock",
    )

    runtime._run(tmp_path / "sing-box", "check", "-c", str(tmp_path / "config.json"))

    env = calls[0][1]["env"]
    assert env["LEGACY_DNS_SERVERS"] == "true"
    assert env["ENABLE_DEPRECATED_LEGACY_DNS_SERVERS"] == "true"
    assert env["ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER"] == "true"


def test_kernel_candidate_error_redacts_secret_detail(tmp_path) -> None:
    config = tmp_path / "config.json"
    config.write_text("{}", encoding="utf-8")
    runtime = KernelInfrastructure(
        HostBackend(),
        config_path=config,
        lock_path=tmp_path / "kernel.lock",
    )
    runtime._inspect_binary = lambda *_args, **_kwargs: KernelRuntimeStatus(
        True,
        provider=KERNEL_HYDRACORE,
    )
    runtime._contract_payload = lambda *_args: {
        "contract_version": 1,
        "core_id": "io.hydrabox.hydracore",
        "role": "vps",
        "calls_mode": "vk_parasite",
    }
    runtime._run = lambda *_args: SimpleNamespace(
        returncode=1,
        stdout="",
        stderr="invalid password=hunter2",
    )

    with pytest.raises(RuntimeError) as failure:
        runtime._validate_candidate(tmp_path / "sing-box", KERNEL_HYDRACORE)

    assert "hunter2" not in str(failure.value)
    assert str(failure.value) == "candidate rejected the active configuration"


def test_kernel_candidate_may_predate_the_contract(tmp_path) -> None:
    # Rolling back to the release that ran a minute ago must not be refused for the shape of a
    # document that release never printed.
    config = tmp_path / "config.json"
    config.write_text("{}", encoding="utf-8")
    runtime = KernelInfrastructure(
        HostBackend(),
        config_path=config,
        lock_path=tmp_path / "kernel.lock",
    )
    runtime._inspect_binary = lambda binary, *, running: KernelRuntimeStatus(
        True,
        provider=KERNEL_HYDRACORE,
    )
    runtime._contract_payload = lambda binary: {}
    runtime._legacy_capabilities_payload = lambda binary: {
        "api_version": 2,
        "identity": {"core_id": "io.hydrabox.hydracore", "role": "vps"},
        "features": {"call_vk_parasite": True},
        "protocols": {"call_modes": ["vk_parasite"]},
    }
    runtime._run = lambda binary, *arguments: CompletedProcess(binary, 0, stdout="", stderr="")

    status = runtime._validate_candidate(tmp_path / "sing-box", KERNEL_HYDRACORE)

    assert status.provider == KERNEL_HYDRACORE


class CopyFailHost(HostBackend):
    def __init__(self, candidate: Path, target: Path) -> None:
        super().__init__()
        self.candidate = candidate
        self.target = target

    def atomic_copy(self, source: Path, target: Path, *, mode=None) -> None:
        if source == self.candidate and target == self.target:
            raise OSError("replace failed")
        super().atomic_copy(source, target, mode=mode)


def test_kernel_replace_failure_restarts_previous_running_service(tmp_path) -> None:
    target = tmp_path / "sing-box"
    target.write_bytes(b"old")
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"new")
    host = CopyFailHost(candidate, target)
    events: list[str] = []
    singbox = SimpleNamespace(
        is_running=lambda: True,
        stop=lambda: events.append("stop") or True,
        start=lambda: events.append("start") or True,
        log=lambda *_args: None,
    )
    runtime = KernelInfrastructure(
        host,
        binary_path=target,
        config_path=tmp_path / "config.json",
        lock_path=tmp_path / "kernel.lock",
    )
    runtime._singbox = lambda: singbox
    runtime._download_candidate = lambda *_args: candidate
    runtime._validate_candidate = lambda *_args: KernelRuntimeStatus(
        True,
        provider=KERNEL_HYDRACORE,
        capabilities=("hydracore",),
    )

    with pytest.raises(OSError, match="replace failed"):
        runtime.prepare_switch(KERNEL_HYDRACORE, "stable")

    assert target.read_bytes() == b"old"
    assert events == ["stop", "start"]


def test_kernel_stop_failure_still_restarts_previous_running_service(tmp_path) -> None:
    target = tmp_path / "sing-box"
    target.write_bytes(b"old")
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"new")
    events: list[str] = []
    singbox = SimpleNamespace(
        is_running=lambda: True,
        stop=lambda: events.append("stop") or False,
        start=lambda: events.append("start") or True,
        log=lambda *_args: None,
    )
    runtime = KernelInfrastructure(
        HostBackend(),
        binary_path=target,
        config_path=tmp_path / "config.json",
        lock_path=tmp_path / "kernel.lock",
    )
    runtime._singbox = lambda: singbox
    runtime._download_candidate = lambda *_args: candidate
    runtime._validate_candidate = lambda *_args: KernelRuntimeStatus(
        True,
        provider=KERNEL_HYDRACORE,
        capabilities=("hydracore", "call_vk_parasite"),
    )

    with pytest.raises(RuntimeError, match="failed to stop"):
        runtime.prepare_switch(KERNEL_HYDRACORE, "stable")

    assert target.read_bytes() == b"old"
    assert events == ["stop", "start"]


def test_kernel_service_check_updates_persists_latest_release() -> None:
    runtime = Runtime()
    runtime.status = KernelRuntimeStatus(
        True,
        running=True,
        provider=KERNEL_HYDRACORE,
        version="hydracore-sbe-1.14.0-rc-1",
    )
    runtime.latest_release = lambda provider, channel: "hydracore-sbe-1.14.0"
    saved: list[dict] = []
    state = AppState()
    service = KernelService(runtime, save_state=lambda current: saved.append(dict(current.install)))

    result = service.check_updates(state)

    assert result.ok is True
    assert result.current_version == "hydracore-sbe-1.14.0-rc-1"
    assert result.latest_version == "hydracore-sbe-1.14.0"
    assert result.update_available is True
    assert state.install["singbox_latest_version"] == "hydracore-sbe-1.14.0"
    assert state.install["singbox_update_available"] is True
    assert saved


def test_kernel_inspect_binary_returns_clean_version_token(tmp_path) -> None:
    runtime = KernelInfrastructure(
        SimpleNamespace(
            run=lambda args, **_kwargs: (
                CompletedProcess(args, 0, stdout="sing-box version hydracore-sbe-1.14.0\n", stderr="")
                if args[1] == "version"
                else CompletedProcess(
                    args,
                    0,
                    stdout='{"contract_version": 1, "core_id": "io.hydrabox.hydracore", "role": "vps", "calls_mode": "vk_parasite"}',
                    stderr="",
                )
            ),
        ),
        lock_path=tmp_path / "kernel.lock",
    )

    status = runtime._inspect_binary(tmp_path / "sing-box", running=True)

    assert status.provider == KERNEL_HYDRACORE
    assert status.version == "hydracore-sbe-1.14.0"


def test_kernel_candidate_validation_checks_migrated_legacy_dns_without_mutating_disk(tmp_path) -> None:
    config = tmp_path / "config.json"
    legacy_payload = (
        '{"dns": {"servers": ['
        '{"tag": "dns-remote", "address": "https://dns.quad9.net/dns-query", '
        '"address_resolver": "dns-direct", "strategy": "ipv4_only", "detour": "direct"},'
        '{"tag": "dns-direct", "address": "1.1.1.1", "detour": "direct"}'
        '], "rules": []}}'
    )
    config.write_text(legacy_payload, encoding="utf-8")
    checked_paths: list[str] = []

    def fake_run(binary, *arguments):
        if arguments[0] == "check":
            checked_path = Path(arguments[2])
            checked_paths.append(str(checked_path))
            assert '"type": "https"' in checked_path.read_text(encoding="utf-8")
        return CompletedProcess(binary, 0, stdout="", stderr="")

    runtime = KernelInfrastructure(
        HostBackend(),
        config_path=config,
        lock_path=tmp_path / "kernel.lock",
    )
    runtime._inspect_binary = lambda binary, *, running: KernelRuntimeStatus(
        True,
        provider=KERNEL_HYDRACORE,
    )
    runtime._contract_payload = lambda binary: {
        "contract_version": 1,
        "core_id": "io.hydrabox.hydracore",
        "role": "vps",
        "calls_mode": "vk_parasite",
    }
    runtime._run = fake_run

    status = runtime._validate_candidate(tmp_path / "sing-box", KERNEL_HYDRACORE)

    assert status.provider == KERNEL_HYDRACORE
    assert len(checked_paths) == 1
    assert checked_paths[0] != str(config)
    assert config.read_text(encoding="utf-8") == legacy_payload
