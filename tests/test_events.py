import io
import json
import time
import unittest

from dlx import events


class EventContractTests(unittest.TestCase):
    def test_required_fields_always_present(self) -> None:
        sink = io.StringIO()
        emitter = events.Emitter(task_id="task-1", out=sink)
        emitter.emit(events.Event(phase=events.DOWNLOADING, bytes_done=10, bytes_total=100, source="pypi.org"))
        payload = json.loads(sink.getvalue().strip())
        for field in events.REQUIRED_FIELDS:
            self.assertIn(field, payload, f"missing required field {field}")
        self.assertNotIn("chunk_index", payload)
        self.assertNotIn("fallback_from", payload)
        self.assertEqual(payload["task_id"], "task-1")
        self.assertEqual(payload["phase"], "downloading")

    def test_optional_fields_when_supplied(self) -> None:
        sink = io.StringIO()
        emitter = events.Emitter(out=sink)
        emitter.emit(
            events.Event(
                phase=events.RETRY,
                bytes_total=10,
                source="host",
                code=events.RATE_LIMITED,
                retry_in_ms=1500,
                chunk_index=2,
                fallback_from="other-host",
            )
        )
        payload = json.loads(sink.getvalue().strip())
        self.assertEqual(payload["retry_in_ms"], 1500)
        self.assertEqual(payload["chunk_index"], 2)
        self.assertEqual(payload["fallback_from"], "other-host")

    def test_progress_throttled_to_one_per_second(self) -> None:
        sink = io.StringIO()
        emitter = events.Emitter(out=sink, throttle=1.0)
        for done in range(5):
            emitter.emit(events.Event(phase=events.DOWNLOADING, bytes_done=done, bytes_total=100, source="h"))
        lines = [line for line in sink.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 1)
        self.assertGreaterEqual(emitter.dropped, 1)

    def test_events_with_code_are_never_throttled(self) -> None:
        sink = io.StringIO()
        emitter = events.Emitter(out=sink, throttle=10.0)
        emitter.emit(events.Event(phase=events.DOWNLOADING, bytes_done=1, bytes_total=10, source="h"))
        emitter.emit(events.Event(phase=events.LINKING, bytes_total=10, source="h", code=events.LINK_FALLBACK))
        emitter.emit(events.Event(phase=events.DONE, bytes_total=10, source="h", code=events.OK_CODE))
        lines = [line for line in sink.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 3)

    def test_speed_and_eta_are_derived(self) -> None:
        sink = io.StringIO()
        emitter = events.Emitter(out=sink, throttle=0.0)
        emitter.emit(events.Event(phase=events.DOWNLOADING, bytes_done=0, bytes_total=10_000_000, source="h"))
        time.sleep(0.12)
        emitter.emit(events.Event(phase=events.DOWNLOADING, bytes_done=1_000_000, bytes_total=10_000_000, source="h"))
        payload = json.loads(sink.getvalue().splitlines()[-1])
        self.assertGreater(payload["speed_bps"], 0)
        self.assertIn("eta_s", payload)
        self.assertGreater(payload["eta_s"], 0)

    def test_terminal_phases(self) -> None:
        for phase in (events.DONE, events.ERROR, events.CACHE_HIT):
            self.assertTrue(events.Event(phase=phase).terminal())
        self.assertFalse(events.Event(phase=events.DOWNLOADING).terminal())

    def test_emit_join_reidentifies_task(self) -> None:
        sink = io.StringIO()
        emitter = events.Emitter(task_id="mine", out=sink)
        foreign = events.Event(phase=events.DOWNLOADING, bytes_done=5, bytes_total=10, source="h", task_id="theirs")
        emitter.emit_join(foreign)
        payload = json.loads(sink.getvalue().strip())
        self.assertEqual(payload["task_id"], "mine")


if __name__ == "__main__":
    unittest.main()
