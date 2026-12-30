"""On-demand HLS webcam decoy manager running inside hydrad (zero extra systemd units)."""

from __future__ import annotations

import asyncio
import html
import os
import pwd
import re
import shutil
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hydra.models import Inbound
from hydra.security import NEUTRAL_USER_AGENT

def resolve_ffmpeg_bin() -> str:
    """Locate ffmpeg binary on PATH, falling back to Debian/Ubuntu default."""
    return shutil.which("ffmpeg") or "/usr/bin/ffmpeg"


DEFAULT_FFMPEG_BIN = resolve_ffmpeg_bin()
DEFAULT_WEBCAM_RUNTIME_DIR = Path("/run/hydra/webcam")
DEFAULT_HLS_TIME = 4
DEFAULT_LIST_SIZE = 5
DEFAULT_IDLE_TIMEOUT = 90
MIN_SEGMENTS = 1
FRESHNESS_FACTOR = 3
RTSP_TIMEOUT_US = 10_000_000

_SEGMENT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.(?:ts|m4s|mp4)$")

__all__ = [
    "DEFAULT_FFMPEG_BIN",
    "DEFAULT_WEBCAM_RUNTIME_DIR",
    "NEUTRAL_USER_AGENT",
    "WebcamManager",
    "build_ffmpeg_command",
    "playlist_is_fresh",
    "playlist_is_playable",
    "render_player_html",
    "resolve_ffmpeg_bin",
]


def playlist_is_playable(text: str, *, min_segments: int = MIN_SEGMENTS) -> bool:
    if "#EXTM3U" not in text:
        return False
    return text.count("#EXTINF") >= min_segments


def playlist_is_fresh(age_sec: float | None, *, hls_time: int, factor: int = FRESHNESS_FACTOR) -> bool:
    if age_sec is None:
        return False
    return age_sec <= max(1.0, float(hls_time * factor))


def build_ffmpeg_command(
    source: str,
    *,
    playlist_path: Path,
    segment_pattern: Path,
    hls_time: int = DEFAULT_HLS_TIME,
    list_size: int = DEFAULT_LIST_SIZE,
    ffmpeg_bin: str = DEFAULT_FFMPEG_BIN,
) -> list[str]:
    """Build ffmpeg command remuxing RTSP/HTTP source into real tmpfs HLS segments."""
    url = str(source or "").strip()
    if not url:
        raise ValueError("webcam_source is required")
    if url.lower().startswith("rtsp://") or url.lower().startswith("rtsps://"):
        input_args = ["-rtsp_transport", "tcp", "-timeout", str(RTSP_TIMEOUT_US)]
    else:
        input_args = [
            "-user_agent",
            NEUTRAL_USER_AGENT,
            "-reconnect",
            "1",
            "-reconnect_streamed",
            "1",
            "-reconnect_delay_max",
            "5",
        ]
    return [
        ffmpeg_bin,
        "-nostdin",
        "-hide_banner",
        "-v",
        "warning",
        "-fflags",
        "+genpts+nobuffer",
        *input_args,
        "-i",
        url,
        "-an",
        "-c:v",
        "copy",
        "-f",
        "hls",
        "-hls_time",
        str(max(1, int(hls_time))),
        "-hls_list_size",
        str(max(2, int(list_size))),
        "-hls_delete_threshold",
        "3",
        "-hls_flags",
        "delete_segments+omit_endlist+temp_file",
        "-hls_start_number_source",
        "epoch",
        "-hls_segment_filename",
        segment_pattern.as_posix(),
        playlist_path.as_posix(),
    ]


def render_player_html(inbound: Inbound) -> str:
    """Neutral HTML5 HLS camera page with zero HYDRA branding."""
    label = str(inbound.settings.get("weather_city") or inbound.domain or "Live Camera").strip()
    safe_label = html.escape(label, quote=True)
    return (
        "<!doctype html>\n"
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{safe_label} — Live Feed</title>"
        "<style>"
        "*{box-sizing:border-box}body{margin:0;background:#111315;color:#e6e8eb;"
        "font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
        "display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px}"
        ".card{width:100%;max-width:960px;background:#181b1f;border:1px solid #262a30;border-radius:10px;overflow:hidden}"
        ".bar{display:flex;align-items:center;justify-content:space-between;padding:12px 16px;border-bottom:1px solid #262a30}"
        ".dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#34c759;margin-right:8px}"
        "video{display:block;width:100%;background:#000;aspect-ratio:16/9}"
        "</style></head><body><main class=\"card\">"
        f"<div class=\"bar\"><span><span class=\"dot\"></span>{safe_label}</span><span>HLS Live</span></div>"
        "<video id=\"v\" controls autoplay muted playsinline></video>"
        "</main><script>"
        "const v=document.getElementById('v'),src='./index.m3u8';"
        "if(v.canPlayType('application/vnd.apple.mpegurl')){v.src=src;}"
        "else{const s=document.createElement('script');"
        "s.src='https://cdn.jsdelivr.net/npm/hls.js@1/dist/hls.min.js';"
        "s.onload=()=>{if(window.Hls&&Hls.isSupported()){const h=new Hls();h.loadSource(src);h.attachMedia(v);}};"
        "document.head.appendChild(s);}"
        "</script></body></html>\n"
    )


@dataclass
class _StreamState:
    inbound_id: str
    hls_time: int
    idle_timeout: int
    stream_dir: Path
    playlist_path: Path
    seg_dir: Path
    last_access: float
    process: Any = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


SpawnFn = Callable[[list[str], str | None], Awaitable[Any]]


async def _default_spawn(cmd: list[str], media_user: str | None) -> Any:
    kwargs: dict[str, Any] = {
        "stdout": asyncio.subprocess.DEVNULL,
        "stderr": asyncio.subprocess.PIPE,
    }
    if media_user and os.geteuid() == 0:
        try:
            pw = pwd.getpwnam(media_user)
            kwargs["user"] = pw.pw_uid
            kwargs["group"] = pw.pw_gid
        except KeyError:
            pass
    return await asyncio.create_subprocess_exec(*cmd, **kwargs)


class WebcamManager:
    """Manages on-demand ffmpeg HLS streams in tmpfs with per-inbound locks."""

    def __init__(
        self,
        *,
        runtime_dir: Path = DEFAULT_WEBCAM_RUNTIME_DIR,
        ffmpeg_bin: str | None = None,
        media_user: str | None = "hydra-media",
        spawn_fn: SpawnFn | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        poll_interval: float = 0.25,
        startup_timeout: float = 25.0,
    ) -> None:
        self.runtime_dir = Path(runtime_dir)
        self.ffmpeg_bin = ffmpeg_bin or resolve_ffmpeg_bin()
        self.media_user = media_user
        self._spawn = spawn_fn or _default_spawn
        self._clock = clock
        self._wall_clock = wall_clock
        self.poll_interval = poll_interval
        self.startup_timeout = startup_timeout
        self._streams: dict[str, _StreamState] = {}

    def _get_state(self, inbound: Inbound) -> _StreamState:
        st = self._streams.get(inbound.id)
        hls_time = max(1, int(inbound.settings.get("hls_time") or DEFAULT_HLS_TIME))
        idle_timeout = int(inbound.settings.get("idle_timeout", DEFAULT_IDLE_TIMEOUT))
        if st is None:
            stream_dir = self.runtime_dir / inbound.id
            seg_dir = stream_dir / "seg"
            st = _StreamState(
                inbound_id=inbound.id,
                hls_time=hls_time,
                idle_timeout=idle_timeout,
                stream_dir=stream_dir,
                playlist_path=stream_dir / "index.m3u8",
                seg_dir=seg_dir,
                last_access=self._clock(),
            )
            self._streams[inbound.id] = st
        else:
            st.hls_time = hls_time
            st.idle_timeout = idle_timeout
        return st

    def _is_alive(self, st: _StreamState) -> bool:
        proc = st.process
        return proc is not None and proc.returncode is None

    def _read_ready_playlist(self, st: _StreamState) -> bytes | None:
        try:
            stat = st.playlist_path.stat()
            text = st.playlist_path.read_text(encoding="utf-8")
        except OSError:
            return None
        age = max(0.0, self._wall_clock() - stat.st_mtime)
        if not playlist_is_fresh(age, hls_time=st.hls_time):
            return None
        if not playlist_is_playable(text, min_segments=MIN_SEGMENTS):
            return None
        return text.encode("utf-8")

    async def get_playlist(self, inbound: Inbound) -> bytes | None:
        """Return fresh playable HLS playlist, spawning exactly one ffmpeg under per-inbound lock."""
        st = self._get_state(inbound)
        st.last_access = self._clock()
        ready = self._read_ready_playlist(st)
        if ready is not None and self._is_alive(st):
            return ready

        async with st.lock:
            st.last_access = self._clock()
            ready = self._read_ready_playlist(st)
            if ready is not None and self._is_alive(st):
                return ready
            if not self._is_alive(st):
                shutil.rmtree(st.seg_dir, ignore_errors=True)
                st.seg_dir.mkdir(parents=True, exist_ok=True)
                source = str(inbound.settings.get("webcam_source") or "")
                list_size = max(2, int(inbound.settings.get("list_size") or DEFAULT_LIST_SIZE))
                cmd = build_ffmpeg_command(
                    source,
                    playlist_path=st.playlist_path,
                    segment_pattern=st.seg_dir / "seg_%06d.ts",
                    hls_time=st.hls_time,
                    list_size=list_size,
                    ffmpeg_bin=self.ffmpeg_bin,
                )
                st.process = await self._spawn(cmd, self.media_user)

            deadline = self._clock() + self.startup_timeout
            while self._clock() < deadline:
                ready = self._read_ready_playlist(st)
                if ready is not None:
                    return ready
                if not self._is_alive(st):
                    break
                await asyncio.sleep(self.poll_interval)
            return self._read_ready_playlist(st)

    def read_segment(self, inbound_id: str, filename: str) -> bytes | None:
        """Safely read one HLS segment from tmpfs, rejecting path traversal."""
        if not _SEGMENT_NAME_RE.fullmatch(filename):
            return None
        st = self._streams.get(inbound_id)
        if st is not None:
            st.last_access = self._clock()
        seg_path = (self.runtime_dir / inbound_id / "seg" / filename).resolve()
        expected_root = (self.runtime_dir / inbound_id / "seg").resolve()
        if seg_path.parent != expected_root or not seg_path.is_file():
            return None
        try:
            return seg_path.read_bytes()
        except OSError:
            return None

    async def _terminate(self, st: _StreamState) -> bool:
        proc = st.process
        st.process = None
        if proc is None or proc.returncode is not None:
            return False
        try:
            proc.terminate()
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        shutil.rmtree(st.stream_dir, ignore_errors=True)
        return True

    async def stop_stream(self, inbound_id: str) -> bool:
        st = self._streams.get(inbound_id)
        if st is None:
            return False
        async with st.lock:
            return await self._terminate(st)

    async def reap_idle(self, *, now: float | None = None) -> list[str]:
        ts = self._clock() if now is None else now
        stopped: list[str] = []
        for inbound_id, st in list(self._streams.items()):
            if st.idle_timeout <= 0 or not self._is_alive(st):
                continue
            if ts - st.last_access >= st.idle_timeout:
                async with st.lock:
                    if ts - st.last_access >= st.idle_timeout and await self._terminate(st):
                        stopped.append(inbound_id)
        return stopped

    async def stop_all(self) -> None:
        for inbound_id in list(self._streams):
            await self.stop_stream(inbound_id)
