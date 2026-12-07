"""
tests/test_utils.py — Тесты для hydra/utils (firewall, downloader, crypto, net).
"""

from __future__ import annotations

import string
import io
import os
import tarfile
import tempfile
import urllib.error
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from hydra.utils import crypto, net


# ══════════════════════════════════════════════════════════════════════════════
#  crypto
# ══════════════════════════════════════════════════════════════════════════════


class TestGenPassword:
    def test_gen_password_length(self):
        """Пароль имеет запрошенную длину."""
        for length in (8, 16, 32, 64):
            pw = crypto.gen_password(length)
            assert len(pw) == length, f"Ожидается длина {length}, получено {len(pw)}"

    def test_gen_password_chars(self):
        """Все символы из алфавита _PASSWORD_CHARS (без 0/O, 1/l/I)."""
        allowed = set(crypto._PASSWORD_CHARS)
        forbidden = set("0OlI1")
        for _ in range(100):
            pw = crypto.gen_password(32)
            assert set(pw).issubset(allowed), f"Недопустимые символы: {set(pw) - allowed}"
            assert not set(pw) & forbidden, f"Запрещённые символы найдены: {set(pw) & forbidden}"

    def test_gen_password_randomness(self):
        """Два подряд сгенерированных пароля с высокой вероятностью различаются."""
        assert crypto.gen_password(32) != crypto.gen_password(32)


class TestGenToken:
    def test_gen_token_length(self):
        """Токен имеет ожидаемую длину (base64-encoded nbytes)."""
        token = crypto.gen_token(24)
        # token_urlsafe(24) даёт 32 символа
        assert len(token) == 32

    def test_gen_token_urlsafe(self):
        """Токен содержит только URL-safe символы."""
        for _ in range(100):
            token = crypto.gen_token(16)
            allowed = set(string.ascii_letters + string.digits + "-_=")
            assert set(token).issubset(allowed)


class TestDeriveKey:
    def test_derive_key_deterministic(self):
        """Одинаковый purpose и seed → одинаковый ключ."""
        k1 = crypto.derive_key("test", "seed-123")
        k2 = crypto.derive_key("test", "seed-123")
        assert k1 == k2

    def test_derive_key_different_purpose(self):
        """Разный purpose → разный ключ при том же seed."""
        k1 = crypto.derive_key("test-a", "seed-123")
        k2 = crypto.derive_key("test-b", "seed-123")
        assert k1 != k2

    def test_derive_key_different_seed(self):
        """Разный seed → разный ключ при том же purpose."""
        k1 = crypto.derive_key("test", "seed-aaa")
        k2 = crypto.derive_key("test", "seed-bbb")
        assert k1 != k2

    def test_derive_key_is_base64(self):
        """Результат — корректная base64-строка."""
        key = crypto.derive_key("p", "s")
        decoded = __import__("base64").b64decode(key)
        assert len(decoded) == 32  # SHA-256


class TestDeriveHexKey:
    def test_derive_hex_key_deterministic(self):
        """Одинаковый purpose и seed → одинаковый ключ."""
        k1 = crypto.derive_hex_key("test", "seed-123")
        k2 = crypto.derive_hex_key("test", "seed-123")
        assert k1 == k2

    def test_derive_hex_key_different_purpose(self):
        """Разный purpose → разный ключ при том же seed."""
        k1 = crypto.derive_hex_key("test-a", "seed-123")
        k2 = crypto.derive_hex_key("test-b", "seed-123")
        assert k1 != k2

    def test_derive_hex_key_is_hex(self):
        """Результат — корректная шестнадцатеричная строка из 64 символов."""
        key = crypto.derive_hex_key("p", "s")
        assert len(key) == 64
        assert all(c in "0123456789abcdef" for c in key)

    def test_master_key_changes_derivation_without_affecting_legacy_default(self, tmp_path):
        master = tmp_path / "master.key"
        master.write_bytes(b"k" * 32)
        with patch.object(crypto, "MASTER_KEY_FILE", master):
            protected = crypto.derive_hex_key("test", "seed")
        with patch.object(crypto, "MASTER_KEY_FILE", tmp_path / "missing"):
            legacy = crypto.derive_hex_key("test", "seed")
        assert protected != legacy


# ══════════════════════════════════════════════════════════════════════════════
#  downloader — verify_elf
# ══════════════════════════════════════════════════════════════════════════════


class TestVerifyElf:
    def test_verify_elf_valid(self, tmp_path):
        """Файл с ELF-заголовком → True."""
        from hydra.utils import downloader

        elf_file = tmp_path / "test.bin"
        elf_file.write_bytes(b"\x7fELF" + b"\x00" * 100)
        assert downloader.verify_elf(elf_file) is True

    def test_verify_elf_invalid(self, tmp_path):
        """Файл без ELF-заголовка → False."""
        from hydra.utils import downloader

        non_elf = tmp_path / "text.txt"
        non_elf.write_bytes(b"xxxx")
        assert downloader.verify_elf(non_elf) is False

    def test_verify_elf_missing(self, tmp_path):
        """Несуществующий файл → False (не Exception)."""
        from hydra.utils import downloader

        assert downloader.verify_elf(tmp_path / "nope") is False


def test_verify_sha256_accepts_matching_file(tmp_path):
    import hashlib
    from hydra.utils import downloader

    artifact = tmp_path / "artifact"
    artifact.write_bytes(b"verified")
    assert downloader.verify_sha256(artifact, hashlib.sha256(b"verified").hexdigest())


def test_github_asset_fails_closed_without_digest(tmp_path):
    from hydra.utils import downloader

    response = MagicMock()
    response.__enter__.return_value.read.return_value = (
        b'{"assets":[{"name":"tool-linux","browser_download_url":"https://example.invalid/tool"}]}'
    )
    with (
        patch.object(downloader.urllib.request, "urlopen", return_value=response),
        patch.object(downloader, "_allow_unverified", return_value=False),
        patch.object(downloader, "download") as download,
    ):
        assert downloader.download_github_asset("owner/repo", "tool-linux", tmp_path / "tool") is False
    download.assert_not_called()


def test_github_asset_reports_http_failure(tmp_path):
    from hydra.utils import downloader

    errors = []
    failure = urllib.error.HTTPError(
        "https://api.github.com/repos/owner/repo/releases/latest",
        403,
        "rate limit exceeded",
        {},
        None,
    )
    with patch.object(downloader.urllib.request, "urlopen", side_effect=failure):
        ok = downloader.download_github_asset_filtered(
            "owner/repo",
            lambda name: name.endswith("linux-amd64.tar.gz"),
            tmp_path / "tool.tar.gz",
            on_error=errors.append,
        )

    assert ok is False
    assert errors == [
        "Не удалось получить последний релиз owner/repo: GitHub API вернул HTTP 403: rate limit exceeded",
    ]


def test_github_asset_reports_missing_matching_asset(tmp_path):
    from hydra.utils import downloader

    response = MagicMock()
    response.__enter__.return_value.read.return_value = b'{"assets":[]}'
    errors = []
    with patch.object(downloader.urllib.request, "urlopen", return_value=response):
        ok = downloader.download_github_asset_filtered(
            "owner/repo",
            lambda name: name.endswith("linux-amd64.tar.gz"),
            tmp_path / "tool.tar.gz",
            on_error=errors.append,
        )

    assert ok is False
    assert errors == [
        "В последнем релизе owner/repo не найден подходящий файл",
    ]


def test_trusted_asset_digest_cannot_be_bypassed_by_emergency_flag(tmp_path):
    from hydra.utils import downloader

    response = MagicMock()
    response.__enter__.return_value.read.return_value = (
        b'{"assets":[{"name":"hydracore-vps-linux-amd64.tar.gz",'
        b'"browser_download_url":"https://example.invalid/core"}]}'
    )
    with (
        patch.object(downloader.urllib.request, "urlopen", return_value=response),
        patch.object(downloader, "_allow_unverified", return_value=True),
        patch.object(downloader, "download") as download,
    ):
        ok = downloader.download_github_asset_filtered(
            "gr33nimax/hydracore",
            lambda name: name == "hydracore-vps-linux-amd64.tar.gz",
            tmp_path / "core.tar.gz",
            require_digest=True,
        )

    assert ok is False
    download.assert_not_called()


def test_preview_release_selection_skips_stable_and_draft_entries():
    from hydra.utils import downloader

    response = MagicMock()
    response.__enter__.return_value.read.return_value = (
        b'[{"tag_name":"v3","draft":true,"prerelease":true},'
        b'{"tag_name":"v2","draft":false,"prerelease":false},'
        b'{"tag_name":"v2-rc1","draft":false,"prerelease":true}]'
    )
    with patch.object(downloader.urllib.request, "urlopen", return_value=response):
        assert (
            downloader.latest_release(
                "gr33nimax/hydracore",
                include_prerelease=True,
            )
            == "v2-rc1"
        )


def test_prerelease_markers_select_the_debug_and_release_candidate_tags():
    from hydra.utils import downloader

    response = MagicMock()
    response.__enter__.return_value.read.return_value = (
        b'[{"tag_name":"v1.14.0-extended-2.7.1-hydracore.12-debug.11",'
        b'"draft":false,"prerelease":true,'
        b'"published_at":"2026-09-18T17:20:03Z"},'
        b'{"tag_name":"hydracore-sbe-1.14.0-debug-1","draft":false,'
        b'"prerelease":true,"published_at":"2026-09-18T18:59:20Z"},'
        b'{"tag_name":"hydracore-sbe-1.14.0-rc-1","draft":false,'
        b'"prerelease":true,"published_at":"2026-09-18T19:39:55Z"}]'
    )
    with patch.object(downloader.urllib.request, "urlopen", return_value=response):
        assert (
            downloader.latest_release(
                "gr33nimax/hydracore",
                include_prerelease=True,
                prerelease_tag_markers=("-debug-", "-rc-"),
                prerelease_exclude_markers=("-debug.",),
            )
            == "hydracore-sbe-1.14.0-rc-1"
        )

    with patch.object(downloader.urllib.request, "urlopen", return_value=response):
        assert (
            downloader.latest_release(
                "gr33nimax/hydracore",
                include_prerelease=True,
                prerelease_tag_markers=("-debug-",),
                prerelease_exclude_markers=("-debug.",),
            )
            == "hydracore-sbe-1.14.0-debug-1"
        )

    with patch.object(downloader.urllib.request, "urlopen", return_value=response):
        assert (
            downloader.latest_release(
                "gr33nimax/hydracore",
                include_prerelease=True,
                prerelease_exclude_markers=("-debug-", "-debug.", "-rc-"),
            )
            == "unknown"
        )


def test_prerelease_selection_uses_publication_time_not_api_order():
    from hydra.utils import downloader

    response = MagicMock()
    response.__enter__.return_value.read.return_value = (
        b'[{"tag_name":"v2-debug-9","draft":false,"prerelease":true,'
        b'"created_at":"2026-08-13T18:26:36Z",'
        b'"published_at":"2026-08-13T18:41:38Z"},'
        b'{"tag_name":"v2-debug-8","draft":false,"prerelease":true,'
        b'"created_at":"2026-08-13T16:40:51Z",'
        b'"published_at":"2026-08-13T16:56:34Z"},'
        b'{"tag_name":"v2-debug-10","draft":false,"prerelease":true,'
        b'"created_at":"2026-08-13T18:54:56Z",'
        b'"published_at":"2026-08-13T19:09:45Z"}]'
    )
    with patch.object(downloader.urllib.request, "urlopen", return_value=response):
        assert (
            downloader.latest_release(
                "gr33nimax/hydracore",
                include_prerelease=True,
                prerelease_tag_markers=("-debug-",),
            )
            == "v2-debug-10"
        )


def test_download_closes_mkstemp_descriptor(tmp_path):
    from hydra.utils import downloader

    descriptors = []
    real_mkstemp = tempfile.mkstemp

    def tracked_mkstemp(*args, **kwargs):
        fd, path = real_mkstemp(*args, **kwargs)
        descriptors.append(fd)
        return fd, path

    response = MagicMock()
    response.__enter__.return_value = io.BytesIO(b"downloaded binary")
    destination = tmp_path / "tool"
    with (
        patch.object(downloader.tempfile, "mkstemp", side_effect=tracked_mkstemp),
        patch.object(downloader.urllib.request, "urlopen", return_value=response),
        patch.object(downloader, "_allow_unverified", return_value=True),
    ):
        assert downloader.download("https://example.invalid/tool", destination) is True

    assert destination.read_bytes() == b"downloaded binary"
    assert len(descriptors) == 1
    with pytest.raises(OSError):
        os.fstat(descriptors[0])


def test_download_never_sends_github_token_to_generic_host(tmp_path):
    from hydra.utils import downloader

    requests = []
    response = MagicMock()
    response.__enter__.return_value = io.BytesIO(b"verified payload")

    def capture(request, **_kwargs):
        requests.append(request)
        return response

    with (
        patch.dict(os.environ, {"HYDRA_GITHUB_TOKEN": "do-not-leak"}),
        patch.object(downloader.urllib.request, "urlopen", side_effect=capture),
        patch.object(downloader, "_allow_unverified", return_value=True),
    ):
        assert (
            downloader.download(
                "https://go.dev/dl/toolchain.tar.gz",
                tmp_path / "toolchain.tar.gz",
            )
            is True
        )

    assert len(requests) == 1
    assert requests[0].get_header("Authorization") is None


def test_extract_tarball_rejects_parent_traversal(tmp_path):
    from hydra.utils import downloader

    archive = tmp_path / "unsafe.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo("../outside.txt")
        payload = b"unsafe"
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))

    with pytest.raises(ValueError, match="Unsafe path"):
        downloader.extract_tarball(archive, tmp_path / "extract")


def test_iptables_close_uses_owner_comment():
    from hydra.utils import firewall

    with patch.object(firewall, "_ipt_rule_exists", side_effect=[True, False]), patch.object(firewall, "_run") as run:
        firewall._ipt_close("tcp", 443, 443, "naive")

    delete = run.call_args_list[0].args[0]
    assert delete == [
        "iptables",
        "-t",
        "filter",
        "-D",
        "INPUT",
        "-p",
        "tcp",
        "--dport",
        "443",
        "-j",
        "ACCEPT",
        "-m",
        "comment",
        "--comment",
        "naive",
    ]


def test_ufw_close_matches_exact_port_and_raises_on_failure():
    from hydra.utils import firewall

    numbered = MagicMock(
        returncode=0,
        stdout=(
            "[ 1] 1443/tcp ALLOW IN Anywhere # hydra\n"
            "[ 2] 443/tcp ALLOW IN Anywhere # hydra\n"
        ),
    )
    ok = MagicMock(returncode=0)
    with patch.object(firewall, "_run", side_effect=[numbered, ok]) as run:
        firewall._ufw_close("tcp", 443, 443, "hydra")

    assert run.call_args_list[1].args[0] == ["ufw", "--force", "delete", "2"]

    failed = MagicMock(returncode=1, stderr="Permission denied", stdout="")
    with patch.object(firewall, "is_ufw_active", return_value=False), \
         patch.object(firewall, "_ipt_rule_exists", return_value=False), \
         patch.object(firewall, "_run", return_value=failed):
        with pytest.raises(RuntimeError, match="iptables open failed"):
            firewall.open_tcp(443, "hydra")



# ══════════════════════════════════════════════════════════════════════════════
#  net
# ══════════════════════════════════════════════════════════════════════════════


class TestDetectArch:
    @patch("hydra.utils.net.platform.machine")
    def test_detect_arch_amd64(self, mock_machine):
        mock_machine.return_value = "x86_64"
        assert net.detect_arch() == "amd64"

    @patch("hydra.utils.net.platform.machine")
    def test_detect_arch_amd64_upper(self, mock_machine):
        mock_machine.return_value = "AMD64"
        assert net.detect_arch() == "amd64"

    @patch("hydra.utils.net.platform.machine")
    def test_detect_arch_arm64(self, mock_machine):
        mock_machine.return_value = "aarch64"
        assert net.detect_arch() == "arm64"

    @patch("hydra.utils.net.platform.machine")
    def test_detect_arch_arm64_alt(self, mock_machine):
        mock_machine.return_value = "arm64"
        assert net.detect_arch() == "arm64"

    @patch("hydra.utils.net.platform.machine")
    def test_detect_arch_unknown(self, mock_machine):
        mock_machine.return_value = "mips"
        assert net.detect_arch() == "mips"


class TestLocalIp:
    @patch("hydra.utils.net.socket.socket")
    def test_local_ip_success(self, mock_socket_cls):
        """Успешное определение локального IP."""
        mock_sock = MagicMock()
        mock_sock.getsockname.return_value = ("192.168.1.100", 12345)
        mock_socket_cls.return_value.__enter__ = MagicMock(return_value=mock_sock)
        mock_socket_cls.return_value.__exit__ = MagicMock(return_value=False)
        assert net.local_ip() == "192.168.1.100"

    @patch("hydra.utils.net.socket.socket", side_effect=Exception("fail"))
    def test_local_ip_fallback(self, _mock):
        """При ошибке сокета → 127.0.0.1."""
        assert net.local_ip() == "127.0.0.1"


class TestPublicIp:
    @patch("hydra.utils.net.subprocess.run")
    def test_public_ip_success(self, mock_run):
        """Успешное получение публичного IP через curl."""
        mock_run.return_value = MagicMock(
            stdout="203.0.113.42\n",
            returncode=0,
        )
        assert net.public_ip() == "203.0.113.42"

    @patch("hydra.utils.net.subprocess.run", side_effect=Exception("fail"))
    def test_public_ip_fallback(self, _mock):
        """При ошибке → 127.0.0.1."""
        assert net.public_ip() == "127.0.0.1"
