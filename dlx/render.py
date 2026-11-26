"""Human renderer. A view over the event stream, never a second logic path."""

from __future__ import annotations

import sys
import time

from . import events
from .util import format_bytes, format_duration, format_rate

_PHASE_LABEL = {
    events.QUEUED: "queued",
    events.RESOLVING: "resolving",
    events.SELECTING: "selecting",
    events.WAITING: "waiting",
    events.PROBING: "probing",
    events.PLANNED: "planned",
    events.DOWNLOADING: "downloading",
    events.RETRY: "retry",
    events.FALLBACK: "fallback",
    events.VERIFYING: "verifying",
    events.LINKING: "linking",
    events.CACHE_HIT: "cache hit",
    events.CACHE_MISS: "cache miss",
    events.DONE: "done",
    events.ERROR: "error",
}


class Renderer:
    def __init__(self, stream=None, quiet: bool = False):
        self.stream = stream or sys.stderr
        self.quiet = quiet
        self.tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self._line_len = 0
        self._last_progress = 0.0

    def __call__(self, event: events.Event) -> None:
        if self.quiet:
            return
        phase = event.get("phase", "")
        code = event.get("code", "")
        if phase == events.DOWNLOADING and not code:
            if self.tty:
                self._progress(event)
            else:
                now = time.monotonic()
                if now - self._last_progress >= 5:
                    self._last_progress = now
                    print(self._format_progress(event), file=self.stream)
            return
        self._finish_line()
        label = _PHASE_LABEL.get(phase, phase)
        detail = self._format_event(event)
        if code and code not in (events.OK_CODE,):
            print(f"[{label}] {detail} ({code})", file=self.stream)
        else:
            print(f"[{label}] {detail}", file=self.stream)

    def _progress(self, event: events.Event) -> None:
        line = self._format_progress(event)
        pad = max(0, self._line_len - len(line))
        self.stream.write("\r" + line + " " * pad)
        self.stream.flush()
        self._line_len = len(line)

    def _finish_line(self) -> None:
        if self._line_len:
            self.stream.write("\n")
            self.stream.flush()
            self._line_len = 0

    def _format_progress(self, event: events.Event) -> str:
        done = event.get("bytes_done") or 0
        total = event.get("bytes_total") or 0
        speed = event.get("speed_bps") or 0
        parts = ["downloading", f"{format_bytes(done)} / {format_bytes(total) if total else '?'}"]
        if speed:
            parts.append(format_rate(speed))
        eta = event.get("eta_s")
        if eta:
            parts.append("eta " + format_duration(eta))
        source = event.get("source")
        if source:
            parts.append("source=" + str(source))
        chunk = event.get("chunk_index")
        if chunk is not None:
            parts.append(f"chunk={chunk}")
        return "  ".join(parts)

    def _format_event(self, event: events.Event) -> str:
        bits = []
        total = event.get("bytes_total") or 0
        done = event.get("bytes_done") or 0
        if total:
            text = format_bytes(total)
            if done and done != total:
                text = f"{format_bytes(done)} / {text}"
            bits.append(text)
        source = event.get("source")
        if source:
            bits.append(f"source={source}")
        previous = event.get("fallback_from")
        if previous:
            bits.append(f"from={previous}")
        retry_in = event.get("retry_in_ms")
        if retry_in:
            bits.append(f"retry_in={retry_in}ms")
        attempt = event.get("attempt")
        if attempt and attempt > 1:
            bits.append(f"attempt={attempt}")
        return "  ".join(bits) if bits else str(event.get("phase", ""))


__all__ = ["Renderer"]
