"""Tests for static decoy materialization and on-demand HLS WebcamManager."""

from __future__ import annotations

import asyncio
from pathlib import Path

from hydra.decoy.static import list_themes, sync_static_decoys
from hydra.decoy.webcam import (
    WebcamManager,
    build_ffmpeg_command,
    playlist_is_fresh,
    playlist_is_playable,
    render_player_html,
)
from hydra.models import Inbound


def test_static_decoy_sync_and_prune(tmp_path: Path) -> None:
    themes = list_themes()
    assert len(themes) == 11
    root = tmp_path / "decoys"
    stale = root / "old-removed"
    stale.mkdir(parents=True)
    (stale / "index.html").write_text("stale", encoding="utf-8")

    ib1 = Inbound(id="ib1", node_id="local", tag="in-ib1", name="XHTTP", protocol="vless_xhttp", domain="x.example.com", settings={"decoy_theme": "docs"})
    ib2 = Inbound(id="ib2", node_id="local", tag="in-ib2", name="CDN", protocol="vless_cdn", domain="c.example.com", settings={"decoy_kind": "webcam", "webcam_source": "rtsp://cam/live"})
    active = sync_static_decoys([ib1, ib2], root)
    assert list(active.keys()) == ["ib1"]
    assert (root / "ib1" / "index.html").exists()
    assert not stale.exists()

    # Second run is idempotent (reuses existing site).
    mtime1 = (root / "ib1" / "index.html").stat().st_mtime_ns
    sync_static_decoys([ib1, ib2], root)
    assert (root / "ib1" / "index.html").stat().st_mtime_ns == mtime1


class _FakeProc:
    def __init__(self) -> None:
        self.returncode: int | None = None
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15

    def kill(self) -> None:
        self.terminated = True
        self.returncode = -9

    async def wait(self) -> int:
        return self.returncode or 0


def test_webcam_single_spawn_no_fork_storm_traversal_and_idle_reap(tmp_path: Path) -> None:
    now_val = [100.0]
    wall_val = [1_800_000_000.0]
    spawns: list[tuple[list[str], str | None]] = []
    procs: list[_FakeProc] = []

    ib = Inbound(
        id="cam1",
        node_id="local",
        tag="in-cam1",
        name="Cam",
        protocol="vless_cdn",
        domain="cam.example.com",
        settings={
            "decoy_kind": "webcam",
            "webcam_source": "rtsp://cam.local:554/stream",
            "hls_time": 4,
            "list_size": 5,
            "idle_timeout": 90,
            "weather_city": "Amsterdam",
        },
    )

    cmd = build_ffmpeg_command(
        "https://example.com/live.m3u8",
        playlist_path=tmp_path / "index.m3u8",
        segment_pattern=tmp_path / "seg_%06d.ts",
    )
    assert "HYDRA" not in " ".join(cmd).upper()
    assert "-user_agent" in cmd
    assert playlist_is_playable("#EXTM3U\n#EXTINF:4.0,\nseg/seg_000001.ts\n") is True
    assert playlist_is_playable("#EXTM3U\n") is False
    assert playlist_is_fresh(5.0, hls_time=4) is True
    assert playlist_is_fresh(20.0, hls_time=4) is False

    html_page = render_player_html(ib)
    assert "HYDRA" not in html_page.upper()
    assert "Amsterdam" in html_page

    async def _fake_spawn(cmd_args: list[str], user: str | None) -> _FakeProc:
        spawns.append((cmd_args, user))
        proc = _FakeProc()
        procs.append(proc)
        await asyncio.sleep(0.05)
        pl_path = Path(cmd_args[-1])
        pl_path.parent.mkdir(parents=True, exist_ok=True)
        pl_path.write_text("#EXTM3U\n#EXTINF:4.0,\nseg/seg_000001.ts\n", encoding="utf-8")
        seg_dir = pl_path.parent / "seg"
        seg_dir.mkdir(parents=True, exist_ok=True)
        (seg_dir / "seg_000001.ts").write_bytes(b"TSDATA")
        wall_val[0] = pl_path.stat().st_mtime + 1.0
        return proc

    mgr = WebcamManager(
        runtime_dir=tmp_path / "webcam",
        spawn_fn=_fake_spawn,
        clock=lambda: now_val[0],
        wall_clock=lambda: wall_val[0],
        poll_interval=0.01,
        startup_timeout=2.0,
    )

    async def _run() -> None:
        # 5 concurrent cold-start requests must spawn only ONE ffmpeg process.
        results = await asyncio.gather(*(mgr.get_playlist(ib) for _ in range(5)))
        assert len(spawns) == 1
        assert spawns[0][1] == "hydra-media"
        assert all(r is not None and b"#EXTM3U" in r for r in results)

        # Safe segment read vs traversal rejection.
        assert mgr.read_segment("cam1", "seg_000001.ts") == b"TSDATA"
        assert mgr.read_segment("cam1", "../index.m3u8") is None
        assert mgr.read_segment("cam1", "../../etc/passwd") is None

        # Not idle yet at +50s.
        now_val[0] += 50.0
        assert await mgr.reap_idle() == []
        assert procs[0].terminated is False

        # Idle after +90s -> terminated and cleaned up.
        now_val[0] += 50.0
        assert await mgr.reap_idle() == ["cam1"]
        assert procs[0].terminated is True
        assert not (tmp_path / "webcam" / "cam1").exists()

    asyncio.run(_run())
