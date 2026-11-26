import io
import tempfile
import threading
import time
import unittest
from pathlib import Path

from dlx import events
from dlx.locking import FileLock, SingleFlight


def temp_dir():
    """TemporaryDirectory that tolerates Windows file-handle cleanup races."""
    try:
        return tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    except TypeError:  # pragma: no cover - Python 3.9
        return tempfile.TemporaryDirectory()


class FileLockTests(unittest.TestCase):
    def test_non_blocking_lock_is_exclusive(self) -> None:
        with temp_dir() as tmp:
            path = Path(tmp) / "x.lock"
            first = FileLock(path, blocking=False)
            self.assertTrue(first.acquire())
            second = FileLock(path, blocking=False)
            self.assertFalse(second.acquire())
            first.release()
            third = FileLock(path, blocking=False)
            self.assertTrue(third.acquire())
            third.release()

    def test_blocking_lock_waits_for_release(self) -> None:
        with temp_dir() as tmp:
            path = Path(tmp) / "y.lock"
            holder = FileLock(path, blocking=False)
            self.assertTrue(holder.acquire())
            acquired = {"value": False}

            def contender() -> None:
                lock = FileLock(path, blocking=True, timeout=5.0)
                acquired["value"] = lock.acquire()
                lock.release()

            thread = threading.Thread(target=contender)
            thread.start()
            time.sleep(0.2)
            self.assertFalse(acquired["value"])
            holder.release()
            thread.join(timeout=5)
            self.assertTrue(acquired["value"])


class SingleFlightTests(unittest.TestCase):
    def test_one_holder_and_waiters_see_events(self) -> None:
        with temp_dir() as tmp:
            sf = SingleFlight(tmp)
            holder = sf.acquire("pip:torch==2.4.1")
            self.assertTrue(holder.holder)
            emitter = events.Emitter(out=io.StringIO())
            holder.attach(emitter)

            waiter = sf.acquire("pip:torch==2.4.1")
            self.assertFalse(waiter.holder)

            seen: list[events.Event] = []
            done = threading.Event()

            def wait() -> None:
                waiter.wait(lambda ev: seen.append(ev))
                done.set()

            thread = threading.Thread(target=wait, daemon=True)
            thread.start()
            time.sleep(0.2)
            emitter.emit(events.Event(phase=events.DOWNLOADING, bytes_done=10, bytes_total=100, source="h"))
            emitter.emit(events.Event(phase=events.DONE, bytes_done=100, bytes_total=100, source="h", code=events.OK_CODE))
            holder.release()
            self.assertTrue(done.wait(timeout=5), "waiter must finish once the holder releases")
            thread.join(timeout=5)
            self.assertTrue(any(ev.get("phase") == events.DONE for ev in seen), seen)

    def test_waiter_can_become_holder_after_release(self) -> None:
        with temp_dir() as tmp:
            sf = SingleFlight(tmp)
            holder = sf.acquire("key")
            holder.release()
            next_lease = sf.acquire("key")
            self.assertTrue(next_lease.holder)
            next_lease.release()


if __name__ == "__main__":
    unittest.main()
