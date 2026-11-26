"""M4 — probing, chunk planning, bounded fetching and resume sidecars.

The gate is three-part and deliberate (F/3.9):

* chunk only when ``size >= chunk.threshold_bytes`` (64 MiB) **and** the server
  answers ``Accept-Ranges: bytes``
* chunks are 32 MiB, at most 8 in flight
* backpressure: in-flight chunks x chunk size <= ``net.max_buffer_bytes``
  (256 MiB), so peak buffer use is bounded
"""

from __future__ import annotations

import json
import os
import random
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from . import events
from .adapters import Source
from .config import Config
from .errors import (
    GONE,
    LOCAL,
    RATE_LIMIT,
    TRANSIENT,
    DlxError,
    StatusError,
    classify,
)
from .http_client import Client, retry_after_seconds
from .util import atomic_write
from .verify import Expect


@dataclass
class ProbeResult:
    url: str
    final_url: str
    size: int
    accept_ranges: bool
    etag: str = ""
    content_type: str = ""
    last_modified: str = ""


@dataclass
class Chunk:
    index: int
    offset: int
    length: int


@dataclass
class Plan:
    size: int
    chunk_size: int = 0
    chunks: list[Chunk] = field(default_factory=list)
    max_concurrent: int = 1
    single: bool = True
    accept_ranges: bool = False
    etag: str = ""
    reason: str = ""


def headers_for(source: Source) -> dict[str, str]:
    headers: dict[str, str] = {}
    if source.auth_scope == "hf-token":
        for key in ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"):
            value = (os.environ.get(key) or "").strip()
            if value:
                headers["Authorization"] = "Bearer " + value
                break
    return headers


def probe(client: Client, source: Source, timeout: float = 30.0) -> ProbeResult:
    """One-byte range request to learn size and Range support."""
    headers = headers_for(source)
    headers["Range"] = "bytes=0-0"
    try:
        response = client.open(source.url, headers=headers, timeout=timeout)
    except StatusError as exc:
        if exc.code == 416:
            return ProbeResult(source.url, source.url, 0, True)
        raise
    with response:
        status = response.status
        etag = response.header("ETag").strip('"')
        if status == 206:
            return ProbeResult(
                source.url,
                response.url,
                _total_from_content_range(response.header("Content-Range")),
                True,
                etag,
                response.header("Content-Type"),
                response.header("Last-Modified"),
            )
        if status == 200:
            accept = response.header("Accept-Ranges").strip().lower() == "bytes"
            length = response.header("Content-Length")
            size = int(length) if length.isdigit() else 0
            return ProbeResult(
                source.url,
                response.url,
                size,
                accept,
                etag,
                response.header("Content-Type"),
                response.header("Last-Modified"),
            )
        raise StatusError(status, str(status), response.header("Retry-After"), source.url)


def _total_from_content_range(value: str) -> int:
    match = re.search(r"(?i)bytes\s+(?:\d+-\d+|\*)/(\d+|\*)", value or "")
    if match and match.group(1) != "*":
        return int(match.group(1))
    return 0


def build_plan(size: int, accept_ranges: bool, etag: str, cfg: Config) -> Plan:
    """Apply the chunk gate plus the memory backpressure rule."""
    plan = Plan(size=size, accept_ranges=accept_ranges, etag=etag)
    if size <= 0:
        plan.single, plan.reason = True, "unknown size"
        return plan
    if size < cfg.chunk_threshold:
        plan.single, plan.reason = True, f"size {size} < threshold {cfg.chunk_threshold}"
        return plan
    if not accept_ranges:
        plan.single, plan.reason = True, "server does not advertise Accept-Ranges: bytes"
        return plan
    plan.single = False
    plan.chunk_size = cfg.chunk_size
    offset = 0
    index = 0
    while offset < size:
        length = min(plan.chunk_size, size - offset)
        plan.chunks.append(Chunk(index, offset, length))
        offset += length
        index += 1
    plan.max_concurrent = max(1, min(cfg.max_chunk_concurrency(), len(plan.chunks)))
    plan.reason = "chunked"
    return plan


CHUNK_PENDING = "pending"
CHUNK_INFLIGHT = "inflight"
CHUNK_DONE = "done"


@dataclass
class Sidecar:
    url: str
    size: int
    chunk_size: int
    etag: str
    chunks: list[dict]
    bytes_done: int = 0
    updated_at: float = 0.0

    @classmethod
    def new(cls, plan: Plan, url: str) -> "Sidecar":
        chunks = [
            {"index": c.index, "offset": c.offset, "length": c.length, "state": CHUNK_PENDING, "attempts": 0}
            for c in plan.chunks
        ]
        return cls(url=url, size=plan.size, chunk_size=plan.chunk_size, etag=plan.etag, chunks=chunks)

    @classmethod
    def load(cls, path: str | os.PathLike, plan: Plan, url: str) -> "Sidecar | None":
        if plan.single or not path:
            return None
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if (
            int(payload.get("size") or -1) != plan.size
            or int(payload.get("chunk_size") or -1) != plan.chunk_size
            or str(payload.get("etag") or "") != plan.etag
            or len(payload.get("chunks") or []) != len(plan.chunks)
        ):
            return None
        return cls(
            url=url,
            size=plan.size,
            chunk_size=plan.chunk_size,
            etag=plan.etag,
            chunks=payload["chunks"],
            bytes_done=int(payload.get("bytes_done") or 0),
        )

    def done_indexes(self) -> set[int]:
        return {int(c["index"]) for c in self.chunks if c.get("state") == CHUNK_DONE}

    def mark_done(self, index: int) -> None:
        for chunk in self.chunks:
            if int(chunk["index"]) == index:
                chunk["state"] = CHUNK_DONE
                break
        self.bytes_done = sum(int(c["length"]) for c in self.chunks if c.get("state") == CHUNK_DONE)

    def save(self, path: str | os.PathLike) -> None:
        self.updated_at = time.time()
        payload = {
            "url": self.url,
            "size": self.size,
            "chunk_size": self.chunk_size,
            "etag": self.etag,
            "bytes_done": self.bytes_done,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "chunks": self.chunks,
        }
        atomic_write(path, (json.dumps(payload, indent=2) + "\n").encode())


@dataclass
class Job:
    source: Source
    plan: Plan
    tmp_path: str
    sidecar_path: str = ""
    emitter: events.Emitter | None = None


@dataclass
class FetchResult:
    bytes: int
    resumed: int = 0
    chunks: int = 0
    attempts: int = 0
    duration: float = 0.0


class Cancelled(Exception):
    pass


class Semaphore:
    def __init__(self, capacity: int):
        self.capacity = max(1, capacity)
        self._sem = threading.BoundedSemaphore(self.capacity)

    def acquire(self, cancel: threading.Event | None = None) -> bool:
        while True:
            if self._sem.acquire(timeout=0.1):
                return True
            if cancel is not None and cancel.is_set():
                return False

    def release(self) -> None:
        try:
            self._sem.release()
        except ValueError:
            pass


class HostLimiter:
    """Per-source concurrency: default 2, hard cap 4, 1 after 429/503 (N02)."""

    def __init__(self, base: int, hard: int, polite: bool = False):
        self.base = 1 if polite else max(1, base)
        self.hard = max(self.base, hard)
        self._lock = threading.Lock()
        self._state: dict[str, dict] = {}

    def acquire(self, host: str, cancel: threading.Event | None = None, timeout: float = 120.0) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                state = self._state.setdefault(host, {"limit": self.base, "inflight": 0, "cooldown": 0.0})
                now = time.time()
                if now >= state["cooldown"] and state["inflight"] < state["limit"]:
                    state["inflight"] += 1
                    return True
                cooldown = max(0.0, state["cooldown"] - now)
            if cancel is not None and cancel.is_set():
                return False
            if time.monotonic() > deadline:
                return False
            time.sleep(min(0.05, cooldown) if cooldown > 0 else 0.02)

    def release(self, host: str) -> None:
        with self._lock:
            state = self._state.get(host)
            if state and state["inflight"] > 0:
                state["inflight"] -= 1

    def on_rate_limited(self, host: str, retry_after: float) -> None:
        with self._lock:
            state = self._state.setdefault(host, {"limit": self.base, "inflight": 0, "cooldown": 0.0})
            state["limit"] = 1
            state["cooldown"] = time.time() + max(0.05, min(retry_after, 300.0))

    def limit_of(self, host: str) -> int:
        with self._lock:
            return self._state.get(host, {}).get("limit", self.base)


class Bandwidth:
    def __init__(self, bytes_per_second: float):
        self.rate = bytes_per_second
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self, amount: int, cancel: threading.Event | None = None) -> bool:
        if self.rate <= 0 or amount <= 0:
            return True
        need = amount / self.rate
        with self._lock:
            now = time.monotonic()
            self._next = max(now, self._next) + need
            delay = self._next - now
        while delay > 0:
            if cancel is not None and cancel.is_set():
                return False
            step = min(delay, 0.05)
            time.sleep(step)
            delay -= step
        return True


class Downloader:
    """Fetches one object from one source, within the shared budget."""

    def __init__(self, cfg: Config, client: Client):
        self.cfg = cfg
        self.client = client
        self.hosts = HostLimiter(cfg.max_conn_per_host, 4, cfg.polite_mode)
        self.global_slots = Semaphore(cfg.max_conn_global)
        self.task_slots = Semaphore(cfg.max_conn_per_task)
        self.bandwidth = Bandwidth(cfg.bandwidth_bps())

    def run(self, job: Job, cancel: threading.Event | None = None) -> FetchResult:
        cancel = cancel or threading.Event()
        start = time.monotonic()
        Path(job.tmp_path).parent.mkdir(parents=True, exist_ok=True)
        if job.plan.single:
            result = self._run_single(job, cancel)
        else:
            result = self._run_chunked(job, cancel)
        result.duration = time.monotonic() - start
        return result

    # ------------------------------------------------------------------
    # Single stream
    # ------------------------------------------------------------------
    def _run_single(self, job: Job, cancel: threading.Event) -> FetchResult:
        counter = {"done": 0}
        stop = self._progress_thread(job, counter)
        written = 0
        try:
            self._acquire_slots(job.source.host, cancel)
            released = False
            try:
                response = self.client.open(job.source.url, headers=headers_for(job.source))
                with response:
                    with open(job.tmp_path, "wb", buffering=0) as handle:
                        while True:
                            if cancel.is_set():
                                raise Cancelled("cancelled")
                            block = response.read(1 << 20)
                            if not block:
                                break
                            if not self.bandwidth.wait(len(block), cancel):
                                raise Cancelled("cancelled")
                            handle.write(block)
                            written += len(block)
                            counter["done"] = written
                        handle.flush()
                        os.fsync(handle.fileno())
            finally:
                self._release_slots(job.source.host)
                released = True
            del released
        finally:
            stop()
        if job.plan.size and written != job.plan.size:
            raise DlxError(4, "NETWORK_ERROR", f"short body: {written} != {job.plan.size}")
        return FetchResult(bytes=written, chunks=1, attempts=1)

    # ------------------------------------------------------------------
    # Chunked
    # ------------------------------------------------------------------
    def _run_chunked(self, job: Job, cancel: threading.Event) -> FetchResult:
        plan = job.plan
        if plan.size:
            with open(job.tmp_path, "a+b") as handle:
                handle.seek(0, os.SEEK_END)
                if handle.tell() < plan.size:
                    handle.truncate(plan.size)

        sidecar = Sidecar.load(job.sidecar_path, plan, job.source.url) or Sidecar.new(plan, job.source.url)
        done = sidecar.done_indexes()
        counter = {"done": sidecar.bytes_done}

        queue_lock = threading.Lock()
        queue: list[Chunk] = [c for c in plan.chunks if c.index not in done]
        sidecar_lock = threading.Lock()
        errors: list[BaseException] = []
        stop_flag = threading.Event()
        attempts = {"count": 0}
        attempts_lock = threading.Lock()

        stop_progress = self._progress_thread(job, counter, total=plan.size)

        def worker() -> None:
            # Every worker owns its file handle so seeks never race.
            with open(job.tmp_path, "r+b", buffering=0) as handle:
                while True:
                    if stop_flag.is_set() or cancel.is_set():
                        return
                    with queue_lock:
                        if not queue:
                            return
                        chunk = queue.pop(0)
                    try:
                        used = self._fetch_chunk(handle, job, chunk, sidecar, sidecar_lock, counter, cancel)
                        with attempts_lock:
                            attempts["count"] += used
                    except Cancelled:
                        return
                    except BaseException as exc:  # noqa: BLE001 - re-raised by the parent
                        with queue_lock:
                            errors.append(exc)
                        stop_flag.set()
                        return

        threads = [
            threading.Thread(target=worker, daemon=True) for _ in range(max(1, min(plan.max_concurrent, len(queue) or 1)))
        ]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                while thread.is_alive():
                    thread.join(timeout=0.1)
        finally:
            stop_progress()

        if errors:
            raise errors[0]
        actual = os.stat(job.tmp_path).st_size
        if plan.size and actual != plan.size:
            raise DlxError(4, "NETWORK_ERROR", f"assembled size {actual} != expected {plan.size}")
        if job.sidecar_path:
            try:
                os.unlink(job.sidecar_path)
            except OSError:
                pass
        return FetchResult(
            bytes=actual,
            resumed=sidecar.bytes_done,
            chunks=len(plan.chunks),
            attempts=max(1, attempts["count"]),
        )

    def _fetch_chunk(
        self,
        handle: BinaryIO,
        job: Job,
        chunk: Chunk,
        sidecar: Sidecar,
        sidecar_lock: threading.Lock,
        counter: dict,
        cancel: threading.Event,
    ) -> int:
        max_attempts = self.cfg.max_attempts
        last_error: BaseException | None = None
        for attempt in range(1, max_attempts + 1):
            if cancel.is_set():
                raise Cancelled("cancelled")
            if not self.hosts.acquire(job.source.host, cancel):
                raise Cancelled("cancelled while waiting for a source slot")
            try:
                if not self.global_slots.acquire(cancel):
                    raise Cancelled("cancelled while waiting for a global slot")
                if not self.task_slots.acquire(cancel):
                    self.global_slots.release()
                    raise Cancelled("cancelled while waiting for a task slot")
            except BaseException:
                self.hosts.release(job.source.host)
                raise
            slots_held = True

            try:
                headers = headers_for(job.source)
                headers["Range"] = f"bytes={chunk.offset}-{chunk.offset + chunk.length - 1}"
                response = self.client.open(job.source.url, headers=headers)
            except StatusError as exc:
                self._release_slots(job.source.host)
                slots_held = False
                last_error = exc
                failure = classify(exc)
                if failure == RATE_LIMIT:
                    parsed = retry_after_seconds(exc.retry_after)
                    wait = 2.0 if parsed is None else max(0.05, parsed)
                    self.hosts.on_rate_limited(job.source.host, wait)
                    self._emit_retry(job, attempt, chunk, wait, events.RATE_LIMITED)
                    if not self._sleep(wait, cancel):
                        raise Cancelled("cancelled during rate-limit cooldown") from None
                    continue
                if failure != TRANSIENT or attempt == max_attempts:
                    raise
                wait = self._backoff(attempt)
                self._emit_retry(job, attempt, chunk, wait, events.NETWORK_ERROR)
                if not self._sleep(wait, cancel):
                    raise Cancelled("cancelled during backoff") from None
                continue
            except BaseException as exc:  # noqa: BLE001
                self._release_slots(job.source.host)
                slots_held = False
                last_error = exc
                if classify(exc) != TRANSIENT or attempt == max_attempts:
                    raise
                wait = self._backoff(attempt)
                self._emit_retry(job, attempt, chunk, wait, events.NETWORK_ERROR)
                if not self._sleep(wait, cancel):
                    raise Cancelled("cancelled during backoff") from None
                continue

            written = 0
            try:
                if response.status == 200:
                    response.close()
                    raise DlxError(4, "NETWORK_ERROR", "server ignored the Range request")
                with response:
                    while written < chunk.length:
                        if cancel.is_set():
                            raise Cancelled("cancelled")
                        block = response.read(min(1 << 20, chunk.length - written))
                        if not block:
                            break
                        if not self.bandwidth.wait(len(block), cancel):
                            raise Cancelled("cancelled")
                        handle.seek(chunk.offset + written)
                        handle.write(block)
                        written += len(block)
                        counter["done"] = counter.get("done", 0) + len(block)
                    os.fsync(handle.fileno())
            except BaseException as exc:  # noqa: BLE001
                if slots_held:
                    self._release_slots(job.source.host)
                    slots_held = False
                if isinstance(exc, Cancelled):
                    raise
                last_error = exc
                failure = classify(exc)
                if failure not in (TRANSIENT, RATE_LIMIT) or attempt == max_attempts:
                    raise
                wait = self._backoff(attempt)
                self._emit_retry(job, attempt, chunk, wait, events.NETWORK_ERROR)
                if not self._sleep(wait, cancel):
                    raise Cancelled("cancelled during backoff") from None
                continue
            finally:
                if slots_held:
                    self._release_slots(job.source.host)
                    slots_held = False

            if written != chunk.length:
                last_error = DlxError(4, "NETWORK_ERROR", f"chunk {chunk.index} short: {written}/{chunk.length}")
                if attempt == max_attempts:
                    raise last_error
                continue

            with sidecar_lock:
                sidecar.mark_done(chunk.index)
                if job.sidecar_path:
                    sidecar.save(job.sidecar_path)
            if job.emitter is not None:
                job.emitter.emit(
                    events.Event(
                        phase=events.DOWNLOADING,
                        bytes_done=counter.get("done", 0),
                        bytes_total=job.plan.size,
                        source=job.source.host,
                        attempt=attempt,
                        chunk_index=chunk.index,
                        code=events.OK_CODE,
                    )
                )
            return attempt
        if last_error is not None:
            raise last_error
        raise DlxError(4, "NETWORK_ERROR", f"chunk {chunk.index} failed")

    def _acquire_slots(self, host: str, cancel: threading.Event) -> None:
        if not self.hosts.acquire(host, cancel):
            raise Cancelled("cancelled while waiting for a source slot")
        try:
            if not self.global_slots.acquire(cancel):
                raise Cancelled("cancelled while waiting for a global slot")
        except BaseException:
            self.hosts.release(host)
            raise
        try:
            if not self.task_slots.acquire(cancel):
                raise Cancelled("cancelled while waiting for a task slot")
        except BaseException:
            self.global_slots.release()
            self.hosts.release(host)
            raise

    def _release_slots(self, host: str) -> None:
        self.task_slots.release()
        self.global_slots.release()
        self.hosts.release(host)

    def _sleep(self, seconds: float, cancel: threading.Event) -> bool:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if cancel.is_set():
                return False
            time.sleep(min(0.1, max(0.0, end - time.monotonic())))
        return True

    def _backoff(self, attempt: int) -> float:
        base, jitter = self.cfg.retry_backoff()
        wait = base * (2 ** (attempt - 1))
        if jitter:
            wait *= 1 + (random.random() * 2 - 1) * jitter
        return max(0.05, min(wait, 30.0))

    def _emit_retry(self, job: Job, attempt: int, chunk: Chunk, wait: float, code: str) -> None:
        if job.emitter is None:
            return
        job.emitter.emit(
            events.Event(
                phase=events.RETRY,
                bytes_total=job.plan.size,
                source=job.source.host,
                attempt=attempt + 1,
                code=code,
                retry_in_ms=int(wait * 1000),
                chunk_index=chunk.index,
            )
        )

    def _progress_thread(self, job: Job, counter: dict, total: int = 0):
        if job.emitter is None:
            return lambda: None
        stop = threading.Event()

        def loop() -> None:
            while not stop.wait(0.4):
                job.emitter.emit(
                    events.Event(
                        phase=events.DOWNLOADING,
                        bytes_done=counter.get("done", 0),
                        bytes_total=total or job.plan.size,
                        source=job.source.host,
                    )
                )

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()

        def stop_fn() -> None:
            stop.set()
            thread.join(timeout=1.0)

        return stop_fn


def expect_for(obj) -> Expect:
    return Expect(sha256=(obj.sha256 or "").lower(), sha512=(obj.sha512 or "").lower(), size=obj.size)


__all__ = [
    "ProbeResult",
    "Chunk",
    "Plan",
    "Sidecar",
    "Job",
    "FetchResult",
    "Downloader",
    "HostLimiter",
    "Bandwidth",
    "probe",
    "build_plan",
    "headers_for",
    "expect_for",
    "Cancelled",
    "GONE",
    "LOCAL",
]
