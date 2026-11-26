"""Stable JSON event stream (F06).

Contract:

* 9 required fields, always present, names frozen:
  ``ts task_id phase bytes_done bytes_total speed_bps source attempt code``
* 4 optional fields: ``eta_s chunk_index retry_in_ms fallback_from``
* progress events are throttled to 1/s; any event with a code is always emitted
* human-readable output is a renderer over this stream, not another code path
"""

from __future__ import annotations

import json
import sys
import threading
import time
from typing import Any, Callable, IO

REQUIRED_FIELDS = (
    "ts",
    "task_id",
    "phase",
    "bytes_done",
    "bytes_total",
    "speed_bps",
    "source",
    "attempt",
    "code",
)

OPTIONAL_FIELDS = ("eta_s", "chunk_index", "retry_in_ms", "fallback_from")

# Phases (additive only).
QUEUED = "queued"
RESOLVING = "resolving"
SELECTING = "selecting"
WAITING = "waiting"
PROBING = "probing"
PLANNED = "planned"
DOWNLOADING = "downloading"
RETRY = "retry"
FALLBACK = "fallback"
VERIFYING = "verifying"
LINKING = "linking"
CACHE_HIT = "cache_hit"
CACHE_MISS = "cache_miss"
DONE = "done"
ERROR = "error"

# Codes (stable machine-readable outcomes).
OK_CODE = "OK"
HASH_MISMATCH = "HASH_MISMATCH"
HASH_MISSING = "HASH_MISSING"
NO_SOURCE = "NO_SOURCE"
NOT_FOUND = "NOT_FOUND"
POLICY_DENIED = "POLICY_DENIED"
RATE_LIMITED = "RATE_LIMITED"
TIMEOUT = "TIMEOUT"
HTTP_ERROR = "HTTP_ERROR"
NETWORK_ERROR = "NETWORK_ERROR"
DISK_FULL = "DISK_FULL"
PERMISSION_DENIED = "PERMISSION_DENIED"
LINK_FALLBACK = "LINK_FALLBACK"
CACHE_HIT_CODE = "CACHE_HIT"
CACHE_MISS_CODE = "CACHE_MISS"
EGRESS_BLOCKED = "EGRESS_BLOCKED"
FORMAT_VERSION_MISMATCH = "FORMAT_VERSION_MISMATCH"
CACHE_CORRUPT = "CACHE_CORRUPT"
UNVERIFIED = "UNVERIFIED"
CONFIG_ERROR = "CONFIG_ERROR"

TERMINAL_PHASES = {DONE, ERROR, CACHE_HIT}


class Event(dict):
    """An event dictionary whose required fields always exist."""

    def __init__(self, **kwargs: Any):
        super().__init__()
        for field in REQUIRED_FIELDS:
            self[field] = 0 if field in ("ts", "bytes_done", "bytes_total") else (0.0 if field == "speed_bps" else "")
        self["attempt"] = 1
        for key, value in kwargs.items():
            if value is not None:
                self[key] = value

    def terminal(self) -> bool:
        return self.get("phase") in TERMINAL_PHASES


Handler = Callable[[Event], None]


class Emitter:
    """Serialises events for one task."""

    def __init__(
        self,
        task_id: str | None = None,
        out: IO[str] | None = None,
        handler: Handler | None = None,
        throttle: float = 1.0,
    ):
        from .util import new_task_id

        self.task_id = task_id or new_task_id()
        self.out = out
        self.handler = handler
        self.throttle = throttle
        self._lock = threading.Lock()
        self._sinks: list[IO[str]] = []
        self._last_emit = 0.0
        self._last_bytes = 0
        self._last_bytes_at = time.monotonic()
        self._speed = 0.0
        self.dropped = 0

    def attach_sink(self, sink: IO[str]) -> None:
        """Add a writer that receives every line (single-flight event log)."""
        with self._lock:
            self._sinks.append(sink)

    def detach_sinks(self) -> None:
        with self._lock:
            self._sinks.clear()

    def emit(self, event: Event | dict | None = None, **kwargs: Any) -> None:
        if event is None:
            event = Event(**kwargs)
        elif not isinstance(event, Event):
            event = Event(**{**event, **kwargs})
        elif kwargs:
            event = Event(**{**event, **kwargs})

        now = time.time()
        if not event.get("ts"):
            event["ts"] = int(now * 1000)
        if not event.get("task_id"):
            event["task_id"] = self.task_id
        if not event.get("attempt"):
            event["attempt"] = 1

        with self._lock:
            if event.get("phase") == DOWNLOADING and not event.get("code"):
                elapsed = time.monotonic() - self._last_bytes_at
                if elapsed > 0.05:
                    instant = max(0.0, (event["bytes_done"] - self._last_bytes) / elapsed)
                    self._speed = instant if self._speed == 0 else 0.7 * self._speed + 0.3 * instant
                    self._last_bytes = event["bytes_done"]
                    self._last_bytes_at = time.monotonic()
                if not event.get("speed_bps"):
                    event["speed_bps"] = round(self._speed, 2)
                total = event.get("bytes_total") or 0
                done = event.get("bytes_done") or 0
                if total > done > -1 and self._speed > 1:
                    event["eta_s"] = round((total - done) / self._speed, 1)

            progress_only = not event.get("code") and event.get("phase") == DOWNLOADING
            if progress_only and (time.monotonic() - self._last_emit) < self.throttle:
                self.dropped += 1
                return
            self._last_emit = time.monotonic()
            sinks = list(self._sinks)
            handler = self.handler
            out = self.out

        line = None
        if out is not None or sinks:
            line = json.dumps(dict(event), ensure_ascii=False, separators=(",", ":")) + "\n"
            for target in [out, *sinks]:
                if target is None:
                    continue
                try:
                    target.write(line)
                    target.flush()
                except (ValueError, OSError):
                    pass
        if handler is not None:
            handler(event)

    def emit_join(self, event: Event) -> None:
        """Re-publish an event observed from another process under this task id."""
        copy = Event(**{k: v for k, v in event.items() if k not in ("ts", "task_id")})
        copy["task_id"] = self.task_id
        self.emit(copy)

    def child(self, prefix: str = "t") -> "Emitter":
        from .util import new_task_id

        return Emitter(task_id=new_task_id(prefix), out=self.out, handler=self.handler, throttle=self.throttle)


def make_emitter(json_mode: bool, handler: Handler | None = None, task_id: str | None = None) -> Emitter:
    out = sys.stdout if json_mode else None
    return Emitter(task_id=task_id, out=out, handler=handler)
