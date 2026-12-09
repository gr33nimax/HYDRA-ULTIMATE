"""Host adapter for the standalone, provider-neutral headless creator and pool."""

from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from hydra.core.host import HostBackend
from hydra.core.state_models import (
    DEFAULT_QWDTT_ROOM_COUNT,
    MAX_QWDTT_ROOM_COUNT,
    normalize_qwdtt_room_count,
)
from hydra.services.creator_sessions import (
    CreatorEndpoint,
    CreatorProviderAvailability,
    CreatorSessionGroup,
    CreatorSessionRequest,
)
from hydra.services.headless_creator_pool_snapshot import (
    CreatorPoolRuntimeSnapshot,
    capture_creator_pool,
    managed_unit_actions,
    restore_creator_pool_snapshot,
)
from hydra.utils.downloader import download_github_asset_filtered, verify_elf


QWDTT_POOL_DIR = Path("/var/lib/hydra/headless-creator/vk/qwdtt")
QWDTT_POOL_STATE = QWDTT_POOL_DIR / "state.json"
CREATOR_BINARY = Path("/usr/local/bin/headless-vk-creator")
CREATOR_UNIT = Path("/etc/systemd/system/hydra-headless-creator-vk@.service")
CREATOR_REPO = "kulikov0/whitelist-bypass"
CREATOR_COUNT = DEFAULT_QWDTT_ROOM_COUNT
LEGACY_UNIT = Path("/etc/systemd/system/wdtt-headless-creator@.service")
LEGACY_POOL_DIR = Path("/etc/wdtt/headless")
LEGACY_COOKIES_FILE = Path("/etc/hydra/cookiesvk/cookies-vk.json")
INTERMEDIATE_UNIT = Path("/etc/systemd/system/hydra-vk-call-creator@.service")
INTERMEDIATE_POOL_DIR = Path("/var/lib/hydra/calls/vk/qwdtt")
LEGACY_LINK_FILE = Path("/etc/wdtt/qwdtt_link.txt")


@dataclass(frozen=True)
class LegacyCreatorSnapshot:
    files: dict[Path, tuple[bytes, int]]
    active_units: tuple[str, ...]
    enabled_units: tuple[str, ...]


@dataclass(frozen=True)
class CreatorPoolStage:
    generation: str
    previous_generation: str
    previous_metadata: dict[str, object]
    room_count: int
    previous_room_count: int


_HASH_RE = re.compile(r"(?:/join/|join/)([^/?#\s]+)")
_MAX_CREATOR_BINARY_SIZE = 128 * 1024 * 1024


def extract_call_hash(value: str) -> str:
    match = _HASH_RE.search(str(value or "").strip())
    if match is None:
        raise ValueError("creator returned an invalid VK call link")
    return match.group(1)


def release_layout(machine: str) -> tuple[str, str]:
    layouts = {
        "x86_64": ("x64", "headless-vk-creator"),
        "amd64": ("x64", "headless-vk-creator"),
        "i386": ("ia32", "headless-vk-creator"),
        "i686": ("ia32", "headless-vk-creator"),
        "x86": ("ia32", "headless-vk-creator"),
        "aarch64": ("arm", "arm64/headless-vk-creator"),
        "arm64": ("arm", "arm64/headless-vk-creator"),
        "armv7l": ("arm", "arm/headless-vk-creator"),
        "armv6l": ("arm", "arm/headless-vk-creator"),
        "mips": ("mips", "mips/headless-vk-creator"),
        "mipsle": ("mips", "mipsle/headless-vk-creator"),
        "mips64": ("mips", "mips64/headless-vk-creator"),
        "mips64le": ("mips", "mips64le/headless-vk-creator"),
    }
    normalized = str(machine or "").strip().lower()
    if normalized not in layouts:
        raise ValueError(
            f"unsupported headless creator architecture: {normalized or 'unknown'}",
        )
    return layouts[normalized]


def creator_payload(archive: Path, member_name: str) -> bytes:
    try:
        with zipfile.ZipFile(archive) as bundle:
            member = bundle.getinfo(member_name)
            if member.is_dir() or not 0 < member.file_size <= _MAX_CREATOR_BINARY_SIZE:
                raise ValueError("invalid headless creator binary size")
            with bundle.open(member) as source:
                payload = source.read(_MAX_CREATOR_BINARY_SIZE + 1)
    except (KeyError, OSError, zipfile.BadZipFile) as exc:
        raise ValueError("headless creator is missing from release archive") from exc
    if len(payload) != member.file_size or len(payload) > _MAX_CREATOR_BINARY_SIZE:
        raise ValueError("invalid headless creator binary size")
    return payload


CREATOR_CONFIG_DIR = Path("/etc/hydra/cookiesvk")
VK_COOKIES_FILE = CREATOR_CONFIG_DIR / "cookies-vk.json"
CREATOR_RUNTIME_DIR = Path("/var/lib/hydra/headless-creator")
_JOIN_CANDIDATE_RE = re.compile(r"https://[^\s\"'<>]+", re.IGNORECASE)
_JOIN_TOKEN_RE = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%-]+")
_VK_JOIN_HOSTS = frozenset({"vk.com", "vk.ru"})


@dataclass(frozen=True)
class CreatorBootstrap:
    process: Any
    directory: Path
    join_link: str


def normalize_vk_cookies(value: object) -> list[dict[str, str]]:
    """Return the minimal cookie shape consumed by both creator and Sing-Box."""
    if isinstance(value, dict):
        value = value.get("cookies", [value])
    if not isinstance(value, list) or not value:
        raise ValueError("VK cookies JSON must contain a non-empty list")
    cookies: list[dict[str, str]] = []
    for entry in value:
        if not isinstance(entry, dict):
            raise ValueError("invalid VK cookie entry")
        name = str(entry.get("name", "")).strip()
        cookie_value = str(entry.get("value", "")).strip()
        if not name or not cookie_value:
            raise ValueError("VK cookie name and value must be non-empty")
        cookies.append({"name": name, "value": cookie_value})
    return cookies


def validate_vk_join_link(value: str) -> str:
    link = str(value or "").strip()
    try:
        parsed = urlsplit(link)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("creator returned an invalid VK join link") from exc
    prefix = "/call/join/"
    token = parsed.path[len(prefix) :] if parsed.path.startswith(prefix) else ""
    valid = (
        parsed.scheme.lower() == "https"
        and parsed.hostname in _VK_JOIN_HOSTS
        and parsed.username is None
        and parsed.password is None
        and port is None
        and not parsed.query
        and not parsed.fragment
        and bool(token)
        and "/" not in token
        and _JOIN_TOKEN_RE.fullmatch(token) is not None
        and re.search(r"%(?![0-9A-Fa-f]{2})", token) is None
    )
    if not valid:
        raise ValueError("creator returned an invalid VK join link")
    return link


def extract_vk_join_link(value: str) -> str:
    """Extract one strict VK join URL from creator file output."""
    raw = str(value or "").strip()
    try:
        return validate_vk_join_link(raw)
    except ValueError:
        pass
    for match in reversed(list(_JOIN_CANDIDATE_RE.finditer(raw))):
        try:
            return validate_vk_join_link(match.group(0))
        except ValueError:
            continue
    raise ValueError("creator returned an invalid VK join link")


@dataclass


class HeadlessCreatorInfrastructure:
    """Protected files, binary lifecycle and VK room creation."""

    host: HostBackend
    cookies_file: Path = VK_COOKIES_FILE
    runtime_dir: Path = CREATOR_RUNTIME_DIR
    pool_dir: Path = QWDTT_POOL_DIR
    pool_state_file: Path = QWDTT_POOL_STATE
    creator_binary: Path = CREATOR_BINARY
    creator_unit: Path = CREATOR_UNIT
    creator_count: int = CREATOR_COUNT
    creator_repo: str = CREATOR_REPO
    managed_consumer: str = "qwdtt"
    managed_unit_prefix: str = "hydra-headless-creator-vk"
    _pool_stage: CreatorPoolStage | None = field(default=None, init=False, repr=False)

    def creator_installed(self) -> bool:
        return bool(self.host.which(str(self.creator_binary)))

    def creator_credentials_path(self) -> str:
        return str(self.cookies_file)

    def creator_credentials_ready(self) -> bool:
        return bool(self.load_vk_cookies())

    def load_vk_cookies(self) -> list[dict[str, str]]:
        try:
            raw = json.loads(self.cookies_file.read_text(encoding="utf-8"))
            return normalize_vk_cookies(raw)
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return []

    def validate_credentials(self) -> list[dict[str, str]]:
        if not self.cookies_file.is_file():
            raise ValueError(f"VK cookies file is missing: {self.cookies_file}")
        raw = json.loads(self.cookies_file.read_text(encoding="utf-8"))
        cookies = normalize_vk_cookies(raw)
        return self._write_vk_cookies(cookies)

    def import_vk_cookies(self, source_path: Path) -> list[dict[str, str]]:
        """Validate a local export before replacing the managed cookie file."""
        raw = json.loads(source_path.read_text(encoding="utf-8"))
        return self.import_vk_cookie_document(raw)

    def import_vk_cookie_document(self, raw: object) -> list[dict[str, str]]:
        """Import validated credentials only; never create or restart a room."""
        cookies = normalize_vk_cookies(raw)
        return self._write_vk_cookies(cookies)

    def _write_vk_cookies(self, cookies: list[dict[str, str]]) -> list[dict[str, str]]:
        self.host.ensure_directory(self.cookies_file.parent, mode=0o700)
        self.host.atomic_write(
            self.cookies_file,
            json.dumps(cookies, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )
        return cookies

    def forget_credentials(self) -> None:
        self.host.remove_file(self.cookies_file, missing_ok=True)

    def start_vk_room(self) -> CreatorBootstrap:
        self.validate_credentials()
        binary = self.host.which(str(self.creator_binary))
        if not binary:
            raise RuntimeError("headless VK creator is not installed")
        directory = Path(tempfile.mkdtemp(prefix="hydra-headless-creator-vk-"))
        self.host.ensure_directory(directory, mode=0o700)
        link_file = directory / "native.call.txt"
        process = self.host.popen(
            [
                binary,
                "--cookies",
                str(self.cookies_file),
                "--resources",
                "default",
                "--write-file",
                str(link_file),
            ],
            timeout=75,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            link = self._wait_for_join_file(process, link_file, timeout=60)
        except Exception:
            self._close_process(process)
            self._remove_bootstrap_dir(directory)
            raise
        return CreatorBootstrap(process, directory, link)

    def close_vk_room(self, bootstrap: CreatorBootstrap) -> None:
        self._close_process(bootstrap.process)
        self._remove_bootstrap_dir(bootstrap.directory)

    def create_sessions(
        self,
        request: CreatorSessionRequest,
    ) -> CreatorSessionGroup:
        """Implement the VK driver of the provider-neutral session contract."""
        if request.provider != "vk":
            raise ValueError(f"VK creator cannot serve provider {request.provider}")
        if request.lifetime == "managed":
            if request.consumer != self.managed_consumer:
                raise ValueError("managed VK creator sessions require a known consumer")
            hashes = self.refresh_creator_pool(
                previous=list(request.previous_tokens),
                count=request.count,
            )
            links = self.read_creator_links()
            if len(links) != len(hashes):
                self.rollback_creator_pool()
                raise RuntimeError("managed VK creator returned an incomplete link pool")
            endpoints = tuple(CreatorEndpoint(link, token) for link, token in zip(links, hashes, strict=True))
            return CreatorSessionGroup(request, endpoints)
        bootstrap = self.start_vk_room()
        endpoint = CreatorEndpoint(
            uri=bootstrap.join_link,
            token=extract_call_hash(bootstrap.join_link),
        )
        return CreatorSessionGroup(request, (endpoint,), handle=bootstrap)

    def creator_availability(self) -> CreatorProviderAvailability:
        return CreatorProviderAvailability(
            installed=self.creator_installed(),
            credentials_ready=bool(self.load_vk_cookies()),
        )

    def commit_sessions(self, group: CreatorSessionGroup) -> None:
        if group.request.lifetime == "managed":
            self.commit_pool(
                [endpoint.token for endpoint in group.endpoints],
                count=group.request.count,
            )

    def finalize_sessions(self, group: CreatorSessionGroup) -> None:
        if group.request.lifetime == "managed":
            self.finalize_creator_pool()

    def rollback_sessions(self, group: CreatorSessionGroup) -> None:
        if group.request.lifetime == "managed":
            self.rollback_creator_pool()
        elif isinstance(group.handle, CreatorBootstrap):
            self.close_vk_room(group.handle)

    def close_sessions(self, group: CreatorSessionGroup) -> None:
        if group.request.lifetime == "managed":
            ok, message = self.stop_creator_pool()
            if not ok:
                raise RuntimeError(message)
        elif isinstance(group.handle, CreatorBootstrap):
            self.close_vk_room(group.handle)

    def stop_managed_sessions(self, consumer: str) -> tuple[bool, str]:
        if consumer != self.managed_consumer:
            return False, f"VK creator does not know managed consumer {consumer}"
        return self.stop_creator_pool()

    def read_creator_links(self) -> list[str]:
        """Read strict full join links from the staged or committed generation."""
        metadata = self.pool_metadata()
        generation = (
            self._pool_stage.generation if self._pool_stage is not None else str(metadata.get("generation", ""))
        )
        count = (
            self._pool_stage.room_count if self._pool_stage is not None else self._room_count_from_metadata(metadata)
        )
        links: list[str] = []
        for path in self.call_files(generation=generation, count=count):
            try:
                lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
                links.append(extract_vk_join_link(lines[-1]))
            except (OSError, ValueError, IndexError):
                return []
        return links if len(links) == count and len(set(links)) == count else []

    @staticmethod
    def _wait_for_join_file(process: Any, path: Path, *, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        invalid_content_seen = False
        while time.monotonic() < deadline:
            try:
                lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
                for line in reversed(lines):
                    try:
                        return extract_vk_join_link(line)
                    except ValueError:
                        invalid_content_seen = True
            except OSError:
                pass
            if process.poll() is not None:
                break
            time.sleep(0.25)
        if invalid_content_seen:
            raise ValueError("creator returned an invalid VK join link")
        if process.poll() is not None:
            raise RuntimeError("headless creator exited before creating a VK room")
        raise TimeoutError("headless creator did not create a VK room within 60 seconds")

    @staticmethod
    def _close_process(process: Any) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    @staticmethod
    def _remove_bootstrap_dir(path: Path) -> None:
        resolved = path.resolve()
        temp_root = Path(tempfile.gettempdir()).resolve()
        try:
            resolved.relative_to(temp_root)
        except ValueError as exc:
            raise RuntimeError("refusing to remove creator directory outside temp") from exc
        if resolved.name.startswith("hydra-headless-creator-vk-"):
            shutil.rmtree(resolved, ignore_errors=True)

    def install_creator(self) -> tuple[bool, str]:
        existing = self.host.which(str(self.creator_binary))
        if existing and verify_elf(Path(existing)):
            return True, "headless creator is already installed"
        if existing:
            return False, "existing headless creator is not a valid ELF binary"
        asset_arch, member_name = release_layout(platform.machine())
        asset_name = f"whitelist-bypass-cli-linux-{asset_arch}.zip"
        with tempfile.TemporaryDirectory(prefix="hydra-headless-creator-") as work:
            archive = Path(work) / asset_name
            if not download_github_asset_filtered(
                self.creator_repo,
                lambda name: name == asset_name,
                archive,
            ):
                return False, f"failed to download verified release asset: {asset_name}"
            payload = creator_payload(archive, member_name)
            candidate = Path(work) / "headless-vk-creator"
            candidate.write_bytes(payload)
            if not verify_elf(candidate):
                return False, "downloaded headless creator is not an ELF binary"
            self.host.atomic_write(self.creator_binary, payload, mode=0o755)
        return True, "headless creator installed"

    def creator_units(
        self,
        *,
        generation: str | None = None,
        legacy: bool = False,
        count: int | None = None,
    ) -> list[str]:
        prefix = (
            "wdtt-headless-creator" if legacy else getattr(self, "managed_unit_prefix", "hydra-headless-creator-vk")
        )
        if legacy:
            generation = ""
        elif generation is None:
            slots = self._slots(self.pool_metadata())
            if slots:
                return [f"{prefix}@{slot['generation']}-{slot['index']}.service" for slot in slots]
            generation = str(self.pool_metadata().get("generation", ""))
        count = self._room_count(count)
        instances = [f"{generation}-{index}" if generation else str(index) for index in range(1, count + 1)]
        return [f"{prefix}@{instance}.service" for instance in instances]

    def call_files(
        self,
        *,
        generation: str | None = None,
        count: int | None = None,
    ) -> list[Path]:
        if generation is None:
            slots = self._slots(self.pool_metadata())
            if slots:
                return [self.pool_dir / f"{slot['generation']}-{slot['index']}.call.txt" for slot in slots]
            generation = str(self.pool_metadata().get("generation", ""))
        count = self._room_count(count)
        prefix = f"{generation}-" if generation else ""
        return [self.pool_dir / f"{prefix}{index}.call.txt" for index in range(1, count + 1)]

    def _room_count(self, count: int | None = None) -> int:
        if count is None:
            metadata = self.pool_metadata()
            count = metadata.get("room_count")
            if count is None and isinstance(metadata.get("hashes"), list):
                count = len(metadata["hashes"])
            if not count:
                count = self.creator_count
        return normalize_qwdtt_room_count(count)

    def _write_creator_unit(self) -> None:
        command = (
            f"{self.creator_binary} --cookies {self.cookies_file} "
            f"--resources default --write-file {self.pool_dir}/%i.call.txt"
        )
        content = (
            f"[Unit]\nDescription=HYDRA VK call creator ({getattr(self, 'managed_consumer', 'qwdtt')}) %i\n"
            "After=network-online.target\nWants=network-online.target\n\n"
            "[Service]\nType=simple\n"
            f"ExecStart={command}\nRestart=on-failure\nRestartSec=5\n"
            "NoNewPrivileges=true\nUMask=0077\n\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        self.host.atomic_write(self.creator_unit, content, mode=0o644)

    def refresh_creator_pool(
        self,
        *,
        previous: list[str] | None = None,
        count: int | None = None,
    ) -> list[str]:
        count = self._room_count(count)
        if self._pool_stage is not None:
            self.finalize_creator_pool()
        self.validate_credentials()
        self.host.ensure_directory(self.pool_dir, mode=0o700)
        self._write_creator_unit()
        if self.host.run(["systemctl", "daemon-reload"]).returncode != 0:
            raise RuntimeError("systemd daemon-reload failed")
        metadata = self.pool_metadata()
        active = str(metadata.get("generation", ""))
        previous_count = self._room_count_from_metadata(metadata)
        target = "b" if active == "a" else "a"
        self._stop_generation(target, count=MAX_QWDTT_ROOM_COUNT, probe=True)
        self._pool_stage = CreatorPoolStage(
            target,
            active,
            metadata,
            count,
            previous_count,
        )
        try:
            for unit in self.creator_units(generation=target, count=count):
                if self.host.run(["systemctl", "enable", unit]).returncode != 0:
                    raise RuntimeError(f"failed to enable {unit}")
                if self.host.run(["systemctl", "restart", unit]).returncode != 0:
                    raise RuntimeError(f"failed to restart {unit}")
            for _ in range(60):
                hashes = self._read_hashes_for(target, count=count)
                if hashes and (not previous or hashes != previous):
                    return hashes
                time.sleep(1)
            raise TimeoutError(
                f"headless creator did not return {count} unique VK call links",
            )
        except Exception:
            self.rollback_creator_pool()
            raise

    def read_creator_hashes(self) -> list[str]:
        metadata = self.pool_metadata()
        generation = str(metadata.get("generation", ""))
        return self._read_hashes_for(
            generation,
            count=self._room_count_from_metadata(metadata),
        )

    def count_valid_creator_rooms(self) -> int:
        """Count unique valid room files without exposing their hashes."""
        metadata = self.pool_metadata()
        generation = str(metadata.get("generation", ""))
        hashes: set[str] = set()
        for path in self.call_files(
            generation=generation,
            count=self._room_count_from_metadata(metadata),
        ):
            try:
                lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
                hashes.add(extract_call_hash(lines[-1]))
            except (OSError, ValueError, IndexError):
                continue
        return len(hashes)

    def _read_hashes_for(
        self,
        generation: str,
        *,
        count: int | None = None,
    ) -> list[str]:
        count = self._room_count(count)
        hashes: list[str] = []
        for path in self.call_files(generation=generation, count=count):
            try:
                lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
                hashes.append(extract_call_hash(lines[-1]))
            except (OSError, ValueError, IndexError):
                return []
        unique = len(set(hashes)) == len(hashes)
        return hashes if len(hashes) == count and unique else []

    def _room_count_from_metadata(self, metadata: dict[str, object]) -> int:
        count = metadata.get("room_count")
        if count is None and isinstance(metadata.get("hashes"), list):
            count = len(metadata["hashes"])
        return self._room_count(count if count else self.creator_count)

    def pool_metadata(self) -> dict[str, object]:
        try:
            value = json.loads(self.pool_state_file.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError, json.JSONDecodeError):
            return {}

    def _slots(self, metadata: dict[str, object]) -> list[dict[str, object]]:
        raw = metadata.get("slots")
        if isinstance(raw, list) and len(raw) == self._room_count_from_metadata(metadata):
            slots = [slot for slot in raw if isinstance(slot, dict)]
            if len(slots) == len(raw) and all(
                slot.get("generation") in {"a", "b"} and slot.get("index") == position
                for position, slot in enumerate(slots, start=1)
            ):
                return slots
        generation = str(metadata.get("generation", ""))
        if generation not in {"a", "b"}:
            return []
        return [
            {"generation": generation, "index": index}
            for index in range(1, self._room_count_from_metadata(metadata) + 1)
        ]

    def commit_pool(self, hashes: list[str], *, count: int | None = None) -> None:
        count = self._room_count(count)
        if len(hashes) != count or len(set(hashes)) != len(hashes):
            raise ValueError(f"exactly {count} unique VK call hashes are required")
        self.host.ensure_directory(self.pool_dir, mode=0o700)
        payload = {
            "hashes": hashes,
            "refreshed_at": datetime.now(timezone.utc).isoformat(),
            "generation": self._pool_stage.generation if self._pool_stage else "",
            "room_count": count,
            "slots": [
                {"generation": self._pool_stage.generation if self._pool_stage else "", "index": index}
                for index in range(1, count + 1)
            ],
        }
        self.host.atomic_write(
            self.pool_state_file,
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )

    def finalize_creator_pool(self) -> None:
        stage = self._pool_stage
        if stage is None:
            return
        if stage.previous_generation != stage.generation:
            failures = self._stop_generation(
                stage.previous_generation,
                count=stage.previous_room_count,
            )
            if failures:
                raise RuntimeError(
                    "failed to stop previous creator generation: " + ", ".join(failures),
                )
        self._pool_stage = None

    def rollback_creator_pool(self) -> None:
        stage = self._pool_stage
        if stage is None:
            return
        failures = self._stop_generation(stage.generation, count=stage.room_count)
        if stage.previous_metadata:
            self.host.atomic_write(
                self.pool_state_file,
                json.dumps(stage.previous_metadata, ensure_ascii=False, indent=2) + "\n",
                mode=0o600,
            )
        else:
            self.host.remove_file(self.pool_state_file, missing_ok=True)
        if failures:
            raise RuntimeError(
                "failed to roll back creator generation: " + ", ".join(failures),
            )
        self._pool_stage = None

    def _stop_generation(
        self,
        generation: str,
        *,
        count: int | None = None,
        probe: bool = False,
    ) -> list[str]:
        failures: list[str] = []
        for unit in self.creator_units(generation=generation, count=count):
            actions = managed_unit_actions(self.host, unit) if probe else ("stop", "disable")
            for action in actions:
                if self.host.run(["systemctl", action, unit]).returncode != 0:
                    failures.append(f"{action} {unit}")
        for path in self.call_files(generation=generation, count=count):
            self.host.remove_file(path, missing_ok=True)
        return failures

    def stop_creator_pool(self) -> tuple[bool, str]:
        failures: list[str] = []
        count = max(
            self._room_count_from_metadata(self.pool_metadata()),
            self._pool_stage.room_count if self._pool_stage else 0,
            self._pool_stage.previous_room_count if self._pool_stage else 0,
        )
        for generation in ("", "a", "b"):
            failures.extend(self._stop_generation(generation, count=count, probe=True))
        if not failures:
            self._pool_stage = None
        if failures:
            return False, "failed to stop all creator services: " + ", ".join(failures)
        return True, "all VK creator calls stopped"

    def snapshot_creator_pool(self) -> CreatorPoolRuntimeSnapshot:
        """Capture files and service state needed to roll back a stop."""
        metadata = self.pool_metadata()
        count = max(
            self._room_count_from_metadata(metadata),
            self._pool_stage.room_count if self._pool_stage else 0,
            self._pool_stage.previous_room_count if self._pool_stage else 0,
        )
        return capture_creator_pool(self, count=count)

    def restore_creator_pool(self, snapshot: CreatorPoolRuntimeSnapshot) -> None:
        metadata = self.pool_metadata()
        count = max(
            self._room_count_from_metadata(metadata),
            self._pool_stage.room_count if self._pool_stage else 0,
            self._pool_stage.previous_room_count if self._pool_stage else 0,
        )
        restore_creator_pool_snapshot(self, snapshot, count=count)

    def uninstall_creator_pool(self) -> tuple[bool, str]:
        ok, message = self.stop_creator_pool()
        if not ok:
            return ok, message
        self.host.remove_file(self.creator_unit, missing_ok=True)
        self.host.remove_file(self.pool_state_file, missing_ok=True)
        self.host.run(["systemctl", "daemon-reload"])
        return True, "VK creator pool uninstalled"

    def uninstall_creator(self) -> tuple[bool, str]:
        ok, message = self.uninstall_creator_pool()
        if not ok:
            return ok, message
        self.host.remove_file(self.creator_binary, missing_ok=True)
        return True, "headless creator uninstalled"

    def cleanup_legacy_creator(self) -> tuple[bool, str]:
        failures: list[str] = []
        for unit in self._legacy_units():
            known = self.host.run(["systemctl", "cat", unit]).returncode == 0
            if not known:
                continue
            for action in ("stop", "disable"):
                result = self.host.run(["systemctl", action, unit])
                if result.returncode != 0:
                    failures.append(f"{action} {unit}")
        if failures:
            return False, "failed to stop legacy creator: " + ", ".join(failures)
        self.host.remove_file(LEGACY_UNIT, missing_ok=True)
        self.host.remove_file(INTERMEDIATE_UNIT, missing_ok=True)
        for index in range(1, self.creator_count + 1):
            self.host.remove_file(LEGACY_POOL_DIR / f"{index}.call.txt", missing_ok=True)
            for generation in ("", "a", "b"):
                prefix = f"{generation}-" if generation else ""
                self.host.remove_file(
                    INTERMEDIATE_POOL_DIR / f"{prefix}{index}.call.txt",
                    missing_ok=True,
                )
        self.host.remove_file(LEGACY_POOL_DIR / "state.json", missing_ok=True)
        self.host.remove_file(INTERMEDIATE_POOL_DIR / "state.json", missing_ok=True)
        self.host.run(["systemctl", "daemon-reload"])
        return True, "legacy creator installations removed"

    def snapshot_legacy_creator(self) -> LegacyCreatorSnapshot:
        paths = [
            LEGACY_UNIT,
            INTERMEDIATE_UNIT,
            LEGACY_COOKIES_FILE,
            LEGACY_LINK_FILE,
            LEGACY_POOL_DIR / "state.json",
            INTERMEDIATE_POOL_DIR / "state.json",
            *(LEGACY_POOL_DIR / f"{index}.call.txt" for index in range(1, self.creator_count + 1)),
            *(
                INTERMEDIATE_POOL_DIR / f"{generation}-{index}.call.txt"
                for generation in ("a", "b")
                for index in range(1, self.creator_count + 1)
            ),
        ]
        files: dict[Path, tuple[bytes, int]] = {}
        for path in paths:
            try:
                files[path] = (path.read_bytes(), path.stat().st_mode & 0o777)
            except OSError:
                continue
        active: list[str] = []
        enabled: list[str] = []
        for unit in self._legacy_units():
            if not self.host.run(["systemctl", "is-active", "--quiet", unit]).returncode:
                active.append(unit)
            if not self.host.run(["systemctl", "is-enabled", "--quiet", unit]).returncode:
                enabled.append(unit)
        return LegacyCreatorSnapshot(files, tuple(active), tuple(enabled))

    def restore_legacy_creator(self, snapshot: LegacyCreatorSnapshot) -> None:
        for path, (content, mode) in snapshot.files.items():
            self.host.atomic_write(path, content, mode=mode)
        self.host.run(["systemctl", "daemon-reload"])
        for unit in snapshot.enabled_units:
            self.host.run(["systemctl", "enable", unit])
        for unit in snapshot.active_units:
            self.host.run(["systemctl", "start", unit])

    def _legacy_units(self) -> list[str]:
        units = self.creator_units(legacy=True)
        units.extend(
            f"hydra-vk-call-creator@{generation}-{index}.service"
            for generation in ("a", "b")
            for index in range(1, self.creator_count + 1)
        )
        return units


__all__ = [
    "CREATOR_BINARY",
    "CREATOR_CONFIG_DIR",
    "CREATOR_COUNT",
    "CREATOR_REPO",
    "CREATOR_RUNTIME_DIR",
    "CREATOR_UNIT",
    "CreatorBootstrap",
    "CreatorPoolRuntimeSnapshot",
    "CreatorPoolStage",
    "HeadlessCreatorInfrastructure",
    "LegacyCreatorSnapshot",
    "QWDTT_POOL_DIR",
    "QWDTT_POOL_STATE",
    "VK_COOKIES_FILE",
    "creator_payload",
    "extract_call_hash",
    "extract_vk_join_link",
    "normalize_vk_cookies",
    "release_layout",
    "validate_vk_join_link",
]
