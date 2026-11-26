import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dlx import cli, events
from dlx.adapters import HFAdapter, Request
from dlx.cache import Pool
from dlx.config import load_config
from dlx.http_client import Client
from dlx.pipeline import FetchOptions, Service
from tests.helpers import LocalServer


class HFAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = LocalServer()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.payload = b"model-weights" * 1024
        self.sha = hashlib.sha256(self.payload).hexdigest()
        self.commit = "c0ffee123456"
        repo = "org/demo-model"
        self.server.add_json(
            f"/api/models/{repo}/revision/main",
            {"sha": self.commit, "id": repo},
        )
        self.server.add_json(
            f"/api/models/{repo}/tree/{self.commit}",
            [
                {"type": "file", "path": "config.json", "size": 12, "oid": "abc"},
                {"type": "file", "path": "weights.bin", "size": len(self.payload), "lfs": {"sha256": self.sha, "size": len(self.payload)}},
            ],
        )
        self.server.add_file(f"/{repo}/resolve/{self.commit}/weights.bin", self.payload)
        self.server.add_file(f"/{repo}/resolve/{self.commit}/config.json", b'{"a": 1}')

    def tearDown(self) -> None:
        self.server.close()
        self.tmpdir.cleanup()

    def cfg(self):
        env = {
            "LOCALAPPDATA": str(self.root / "local"),
            "HF_ENDPOINT": self.server.base,
        }
        return load_config(
            home=str(self.root / "home"),
            cwd=str(self.root),
            env=env,
            platform="win32",
            overrides={"cache.dir": str(self.root / "cache")},
            skip_files=True,
        )

    def test_resolve_uses_tree_and_marks_unverified(self) -> None:
        cfg = self.cfg()
        pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        adapter = HFAdapter(cfg, Client(cfg), pool)
        objects = adapter.resolve(Request(arg="org/demo-model"))
        by_name = {obj.filename: obj for obj in objects}
        self.assertEqual(by_name["weights.bin"].sha256, self.sha)
        self.assertEqual(by_name["weights.bin"].size, len(self.payload))
        self.assertFalse(by_name["weights.bin"].unverified)
        self.assertTrue(by_name["config.json"].unverified)
        self.assertEqual(by_name["weights.bin"].version, self.commit)
        self.assertTrue(by_name["weights.bin"].sources[0].url.endswith("/weights.bin"))

    def test_tree_manifest_is_cached(self) -> None:
        cfg = self.cfg()
        pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        adapter = HFAdapter(cfg, Client(cfg), pool)
        adapter.resolve(Request(arg="org/demo-model"))
        first = self.server.request_count(f"/api/models/org/demo-model/tree/{self.commit}")
        adapter.resolve(Request(arg="org/demo-model"))
        second = self.server.request_count(f"/api/models/org/demo-model/tree/{self.commit}")
        self.assertEqual(first, 1)
        self.assertEqual(second, 1, "trees/<commit> is immutable and must never be re-fetched")

    def test_paths_filter(self) -> None:
        cfg = self.cfg()
        pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        adapter = HFAdapter(cfg, Client(cfg), pool)
        objects = adapter.resolve(Request(arg="org/demo-model", paths=["config.json"]))
        self.assertEqual([obj.filename for obj in objects], ["config.json"])

    def test_download_and_verify_through_pipeline(self) -> None:
        cfg = self.cfg()
        service = Service(cfg)
        try:
            adapter = HFAdapter(cfg, service.client, service.pool)
            objects = adapter.resolve(Request(arg="org/demo-model", paths=["weights.bin"]))
            dest = self.root / "downloads" / "weights.bin"
            outcome = service.fetch_object(objects[0], str(dest), events.Emitter(out=io.StringIO()), FetchOptions())
            self.assertEqual(dest.read_bytes(), self.payload)
            self.assertEqual(outcome.size, len(self.payload))
            self.assertTrue(service.pool.has(self.sha, len(self.payload)))
        finally:
            service.close()


class PipCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = LocalServer()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.payload = b"wheel-bytes" * 512
        self.sha = hashlib.sha256(self.payload).hexdigest()
        self.server.add_file("/files/demo-1.0.0.whl", self.payload)
        self.server.add_index(
            "demo-pkg",
            [
                {
                    "filename": "demo_pkg-1.0.0-py3-none-any.whl",
                    "url": "/files/demo-1.0.0.whl",
                    "hashes": {"sha256": self.sha},
                    "size": len(self.payload),
                }
            ],
        )

    def tearDown(self) -> None:
        self.server.close()
        self.tmpdir.cleanup()

    def test_pip_fetch_end_to_end(self) -> None:
        dest = self.root / "wheels"
        cache = self.root / "cache"
        env = {
            "PIP_INDEX_URL": self.server.base + "/simple",
            "DLX_CACHE_DIR": str(cache),
        }
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=False):
            code = cli.run(["pip", "fetch", "demo-pkg", "--dest", str(dest), "--json"], stdout=stdout, stderr=stderr)
        self.assertEqual(code, 0, stderr.getvalue())
        wheel = dest / "demo_pkg-1.0.0-py3-none-any.whl"
        self.assertTrue(wheel.exists())
        self.assertEqual(wheel.read_bytes(), self.payload)
        codes = [json.loads(line)["code"] for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertIn(events.OK_CODE, codes)


if __name__ == "__main__":
    unittest.main()
