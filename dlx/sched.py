"""Bounded task queue (small, dependency-free)."""

from __future__ import annotations

import threading
from typing import Callable


class Queue:
    def __init__(self, concurrency: int = 2):
        self.concurrency = max(1, concurrency)

    def run(self, count: int, fn: Callable[[int], None]) -> None:
        if count <= 0:
            return
        errors: list[BaseException] = []
        lock = threading.Lock()
        stop = threading.Event()
        next_index = {"value": 0}

        def worker() -> None:
            while not stop.is_set():
                with lock:
                    index = next_index["value"]
                    if index >= count:
                        return
                    next_index["value"] = index + 1
                try:
                    fn(index)
                except BaseException as exc:  # noqa: BLE001 - re-raised by the parent
                    with lock:
                        errors.append(exc)
                    stop.set()
                    return

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(min(self.concurrency, count))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        if errors:
            raise errors[0]


__all__ = ["Queue"]
