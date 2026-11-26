"""Cross-process file locks and single-flight coordination (M1).

Five agents installing the same wheel at once must produce exactly one outbound
download. In-process locks are not enough, so the lock lives in the shared cache
directory and waiters subscribe to the holder's event log.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Callable, IO

from . import events
from .errors import DlxError
from .util import atomic_write, new_task_id

if os.name == "nt":  # pragma: no cover - platform specific
    import msvcrt
else:  # pragma: no cover - platform specific
    import fcntl


class FileLock:
    """Advisory exclusive lock on a file, cross-process."""

    def __init__(self, path: str | os.PathLike, blocking: bool = True, timeout: float | None = None, create: bool = True):
        self.path = Path(path)
        self.blocking = blocking
        self.timeout = timeout
        self.create = create
        self._fd: int | None = None

    def acquire(self) -> bool:
        # A probe (create=False) must never recreate a deleted cache directory:
        # L0 reads stay read-only.
        if self.create:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o644)
        except OSError:
            return False
        deadline = None if self.timeout is None else time.monotonic() + self.timeout
        while True:
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    self._fd = fd
                    return True
                except OSError:
                    pass
            else:
                try:
                    flags = fcntl.LOCK_EX | (0 if self.blocking else fcntl.LOCK_NB)
                    fcntl.flock(fd, flags)
                    self._fd = fd
                    return True
                except OSError:
                    pass
            if not self.blocking or (deadline is not None and time.monotonic() >= deadline):
                os.close(fd)
                return False
            time.sleep(0.05)

    def release(self) -> None:
        if self._fd is None:
            return
        fd, self._fd = self._fd, None
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(fd)

    def __enter__(self) -> "FileLock":
        if not self.acquire():
            raise DlxError(5, "PERMISSION_DENIED", f"cannot lock {self.path}")
        return self

    def __exit__(self, *exc_info) -> None:
        self.release()


class Lease:
    """Result of a single-flight acquisition."""

    def __init__(self, holder: bool, lock_path: Path, events_path: Path, lock: FileLock | None = None):
        self.holder = holder
        self.lock_path = lock_path
        self.events_path = events_path
        self._lock = lock
        self._file: IO[str] | None = None
        self._offset = 0

    def attach(self, emitter: events.Emitter) -> None:
        if not self.holder or emitter is None:
            return
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self._file = open(self.events_path, "w", encoding="utf-8")
        emitter.attach_sink(self._file)

    def wait(self, on_event: Callable[[events.Event], None], poll: float = 0.15) -> None:
        """Tail the holder's events, then return once the lease is free."""
        if self.holder:
            return
        while True:
            self._offset = self._drain(self._offset, on_event)
            probe = FileLock(self.lock_path, blocking=False, create=False)
            if probe.acquire():
                probe.release()
                self._drain(self._offset, on_event)
                return
            time.sleep(poll)

    def _drain(self, offset: int, on_event: Callable[[events.Event], None]) -> int:
        try:
            with open(self.events_path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                if size < offset:
                    offset = 0
                handle.seek(offset)
                for raw in handle:
                    offset += len(raw)
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        payload = json.loads(line.decode("utf-8", "replace"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if on_event:
                        on_event(events.Event(**payload))
        except OSError:
            return offset
        return offset

    def release(self) -> None:
        if not self.holder:
            return
        if self._file is not None:
            try:
                self._file.close()
            except OSError:
                pass
            self._file = None
        if self._lock is not None:
            self._lock.release()
            self._lock = None
        # The event log is intentionally kept: a waiter may wake up right after
        # the lock is released and still needs to read the holder's final
        # events. Stale logs are pruned by SingleFlight._cleanup_stale.


class SingleFlight:
    """Coordinates one logical key across processes."""

    def __init__(self, cache_root: str):
        self.root = Path(cache_root)

    def _paths(self, key: str) -> tuple[Path, Path]:
        import hashlib

        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
        return self.root / "locks" / f"sf-{digest}.lock", self.root / "events" / f"{digest}.jsonl"

    def acquire(self, key: str) -> Lease:
        lock_path, events_path = self._paths(key)
        self._cleanup_stale()
        lock = FileLock(lock_path, blocking=False)
        if lock.acquire():
            return Lease(True, lock_path, events_path, lock)
        return Lease(False, lock_path, events_path)

    def _cleanup_stale(self) -> None:
        directory = self.root / "events"
        try:
            entries = list(directory.iterdir())
        except OSError:
            return
        cutoff = time.time() - 3600
        for entry in entries:
            try:
                if entry.is_file() and entry.stat().st_mtime < cutoff:
                    entry.unlink()
            except OSError:
                continue


__all__ = ["FileLock", "Lease", "SingleFlight", "new_task_id", "atomic_write"]
