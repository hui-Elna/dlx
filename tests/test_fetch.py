import hashlib
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path

from dlx import events
from dlx.adapters import Source
from dlx.errors import DlxError
from dlx.fetch import Downloader, Job, build_plan, probe
from dlx.http_client import Client
from dlx.verify import Expect, check_file
from tests.helpers import LocalServer, make_cfg


class PlanTests(unittest.TestCase):
    def test_small_file_is_single_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(Path(tmp))
            plan = build_plan(63 << 20, True, "etag", cfg)
            self.assertTrue(plan.single)
            self.assertIn("threshold", plan.reason)

    def test_no_range_support_is_single_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(Path(tmp))
            plan = build_plan(100 << 20, False, "etag", cfg)
            self.assertTrue(plan.single)
            self.assertIn("Accept-Ranges", plan.reason)

    def test_large_file_is_chunked_at_32mib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(Path(tmp))
            size = 100 << 20
            plan = build_plan(size, True, "etag", cfg)
            self.assertFalse(plan.single)
            self.assertEqual(plan.chunk_size, 32 << 20)
            self.assertEqual(len(plan.chunks), 4)
            self.assertEqual(plan.max_concurrent, min(8, 4, cfg.max_conn_per_task))
            self.assertEqual(plan.chunks[0].offset, 0)
            self.assertEqual(plan.chunks[-1].offset + plan.chunks[-1].length, size)

    def test_backpressure_caps_concurrency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(Path(tmp), net__max_buffer_bytes="64MiB", chunk__size="32MiB")
            plan = build_plan(512 << 20, True, "etag", cfg)
            self.assertEqual(plan.max_concurrent, 2)

    def test_unknown_size_is_single(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(Path(tmp))
            self.assertTrue(build_plan(0, True, "", cfg).single)


class DownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = LocalServer()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.server.close()
        self.tmpdir.cleanup()

    def cfg(self, **overrides):
        base = {
            "chunk__threshold_bytes": "1MiB",
            "chunk__size": "1MiB",
            "chunk__max_per_file": "8",
            "net__max_conn_per_task": "4",
            "net__max_conn_per_host": "2",
            "net__retry__max_attempts": "2",
            "net__retry__backoff": "exp:10ms,jitter:0",
        }
        base.update(overrides)
        return make_cfg(self.root, **base)

    def test_chunked_download_and_hash(self) -> None:
        payload = bytes(range(256)) * (3 * 4096)  # 3 MiB
        url = self.server.add_file("/big.bin", payload)
        cfg = self.cfg()
        source = Source("test", url, "127.0.0.1", "official", explicit=True)
        probed = probe(Client(cfg), source)
        self.assertEqual(probed.size, len(payload))
        self.assertTrue(probed.accept_ranges)
        plan = build_plan(probed.size, probed.accept_ranges, probed.etag, cfg)
        self.assertFalse(plan.single)
        self.assertEqual(len(plan.chunks), 3)

        tmp = self.root / "tmp" / "big.part"
        sidecar = str(tmp) + ".state"
        emitter = events.Emitter(out=io.StringIO())
        result = Downloader(cfg, Client(cfg)).run(
            Job(source=source, plan=plan, tmp_path=str(tmp), sidecar_path=sidecar, emitter=emitter)
        )
        self.assertEqual(result.bytes, len(payload))
        self.assertEqual(tmp.read_bytes(), payload)
        digest = check_file(tmp, Expect(sha256=hashlib.sha256(payload).hexdigest(), size=len(payload)))
        self.assertEqual(digest.size, len(payload))
        self.assertFalse(Path(sidecar).exists())

    def test_single_stream_when_server_ignores_ranges(self) -> None:
        payload = b"z" * (3 << 20)
        url = self.server.add_file("/norange.bin", payload, ranges=False)
        cfg = self.cfg()
        source = Source("test", url, "127.0.0.1", "official", explicit=True)
        probed = probe(Client(cfg), source)
        self.assertFalse(probed.accept_ranges)
        plan = build_plan(probed.size, probed.accept_ranges, probed.etag, cfg)
        self.assertTrue(plan.single)
        tmp = self.root / "single.bin"
        Downloader(cfg, Client(cfg)).run(Job(source=source, plan=plan, tmp_path=str(tmp)))
        self.assertEqual(tmp.read_bytes(), payload)

    def test_resume_skips_done_chunks(self) -> None:
        payload = bytes(range(256)) * (4 * 4096)  # 4 MiB
        url = self.server.add_file("/resume.bin", payload)
        cfg = self.cfg()
        source = Source("test", url, "127.0.0.1", "official", explicit=True)
        probed = probe(Client(cfg), source)
        plan = build_plan(probed.size, probed.accept_ranges, probed.etag, cfg)

        tmp = self.root / "resume.part"
        sidecar_path = str(tmp) + ".state"
        # Pretend chunk 0 is already done.
        tmp.write_bytes(payload[: plan.chunk_size] + b"\x00" * (len(payload) - plan.chunk_size))
        from dlx.fetch import Sidecar

        sidecar = Sidecar.new(plan, url)
        sidecar.mark_done(0)
        sidecar.save(sidecar_path)

        result = Downloader(cfg, Client(cfg)).run(
            Job(source=source, plan=plan, tmp_path=str(tmp), sidecar_path=sidecar_path)
        )
        self.assertGreaterEqual(result.resumed, plan.chunk_size)
        self.assertEqual(tmp.read_bytes(), payload)
        # Chunk 0 was not re-requested: the first range asked for must start at offset 1MiB.
        ranges = [
            headers.get("Range")
            for path, headers in self.server.state.requests
            if path == "/resume.bin"
        ]
        self.assertNotIn("bytes=0-1048575", ranges)

    def test_rate_limit_downgrades_source_to_one(self) -> None:
        payload = bytes(range(256)) * (3 * 4096)
        url = self.server.add_file("/limited.bin", payload)
        cfg = self.cfg()
        source = Source("test", url, "127.0.0.1", "official", explicit=True)
        client = Client(cfg)
        probed = probe(client, source)
        plan = build_plan(probed.size, probed.accept_ranges, probed.etag, cfg)
        # Script a 429 for the first chunk request (the probe already ran).
        self.server.fail_next("/limited.bin", 429, {"Retry-After": "0"})
        sink = io.StringIO()
        downloader = Downloader(cfg, client)
        result = downloader.run(
            Job(source=source, plan=plan, tmp_path=str(self.root / "limited.bin"), emitter=events.Emitter(out=sink))
        )
        self.assertEqual(result.bytes, len(payload))
        self.assertEqual(downloader.hosts.limit_of("127.0.0.1"), 1, "429 must drop the source to one connection")
        emitted = [json.loads(line) for line in sink.getvalue().splitlines() if line]
        self.assertTrue(any(ev["code"] == events.RATE_LIMITED for ev in emitted), emitted)

    def test_hash_mismatch_is_detected(self) -> None:
        payload = b"not the expected bytes"
        url = self.server.add_file("/mismatch.bin", payload)
        cfg = self.cfg()
        source = Source("test", url, "127.0.0.1", "official", explicit=True)
        probed = probe(Client(cfg), source)
        plan = build_plan(probed.size, probed.accept_ranges, probed.etag, cfg)
        tmp = self.root / "mismatch.bin"
        Downloader(cfg, Client(cfg)).run(Job(source=source, plan=plan, tmp_path=str(tmp)))
        with self.assertRaises(DlxError) as ctx:
            check_file(tmp, Expect(sha256="0" * 64))
        self.assertEqual(ctx.exception.code, 3)
        self.assertEqual(ctx.exception.kind, "HASH_MISMATCH")


class ProbeTests(unittest.TestCase):
    def test_probe_reads_size_and_ranges(self) -> None:
        server = LocalServer()
        try:
            payload = b"x" * 1000
            url = server.add_file("/p.bin", payload, etag='"abc"')
            with tempfile.TemporaryDirectory() as tmp:
                cfg = make_cfg(Path(tmp))
                result = probe(Client(cfg), Source("t", url, "127.0.0.1", "official", explicit=True))
            self.assertEqual(result.size, 1000)
            self.assertTrue(result.accept_ranges)
            self.assertEqual(result.etag, "abc")
        finally:
            server.close()

    def test_probe_404_raises_status_error(self) -> None:
        server = LocalServer()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cfg = make_cfg(Path(tmp))
                with self.assertRaises(Exception) as ctx:
                    probe(Client(cfg), Source("t", server.base + "/missing", "127.0.0.1", "official", explicit=True))
                self.assertIn("404", str(ctx.exception))
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
