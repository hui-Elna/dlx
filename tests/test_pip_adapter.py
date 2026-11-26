import hashlib
import tempfile
import unittest
from pathlib import Path

from dlx.adapters import (
    PipAdapter,
    Request,
    compare_versions,
    parse_requirement,
    spec_matches,
    version_from_filename,
    wheel_score,
)
from dlx.cache import Pool
from dlx.http_client import Client
from tests.helpers import LocalServer, make_cfg


class RequirementTests(unittest.TestCase):
    def test_parse_name_spec_extras(self) -> None:
        name, spec, extras = parse_requirement("Torch[opt]==2.4.1+cu121")
        self.assertEqual(name, "torch")
        self.assertEqual(spec, "==2.4.1+cu121")
        self.assertEqual(extras, ["opt"])

    def test_parse_rejects_urls(self) -> None:
        with self.assertRaises(Exception):
            parse_requirement("pkg @ https://example.com/pkg.whl")

    def test_version_compare(self) -> None:
        self.assertGreater(compare_versions("2.4.1", "2.4.0"), 0)
        # PEP 440: 1.10.0 is newer than 1.9.9 (numeric, not string, ordering)
        self.assertGreater(compare_versions("1.10.0", "1.9.9"), 0)
        self.assertEqual(compare_versions("2.0.0", "2.0"), 0)
        self.assertLess(compare_versions("1.0rc1", "1.0"), 0)
        self.assertLess(compare_versions("1.0a1", "1.0b1"), 0)

    def test_spec_matching(self) -> None:
        self.assertTrue(spec_matches("2.4.1", "==2.4.1"))
        self.assertTrue(spec_matches("2.4.9", ">=2.4.1,<2.5"))
        self.assertFalse(spec_matches("2.5.0", ">=2.4.1,<2.5"))
        self.assertTrue(spec_matches("2.4.1", "~=2.4.0"))
        self.assertFalse(spec_matches("3.0", "~=2.4.0"))
        self.assertTrue(spec_matches("2.4.1", ""))

    def test_version_from_wheel_filename_handles_underscores(self) -> None:
        self.assertEqual(version_from_filename("demo-pkg", "demo_pkg-2.0.0-py3-none-any.whl"), "2.0.0")
        self.assertEqual(version_from_filename("torch", "torch-2.4.1-cp311-cp311-win_amd64.whl"), "2.4.1")
        self.assertIsNone(version_from_filename("torch", "numpy-2.0.0-py3-none-any.whl"))

    def test_wheel_scoring_prefers_universal(self) -> None:
        universal = wheel_score("demo-1.0.0-py3-none-any.whl")
        self.assertIsNotNone(universal)
        sdist = wheel_score("demo-1.0.0.tar.gz")
        self.assertIsNotNone(sdist)
        self.assertGreater(universal, sdist)
        self.assertIsNone(wheel_score("demo-1.0.0-py3-none-manylinux1_i686.whl"))


class IndexResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = LocalServer()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.server.close()
        self.tmpdir.cleanup()

    def cfg(self):
        env = {"LOCALAPPDATA": str(self.root / "local"), "PIP_INDEX_URL": self.server.base + "/simple"}
        from dlx.config import load_config

        return load_config(
            home=str(self.root / "home"),
            cwd=str(self.root),
            env=env,
            platform="win32",
            overrides={"cache.dir": str(self.root / "cache")},
            skip_files=True,
        )

    def test_resolves_newest_compatible_wheel(self) -> None:
        payload_old = b"old wheel"
        payload_new = b"new wheel"
        old_sha = hashlib.sha256(payload_old).hexdigest()
        new_sha = hashlib.sha256(payload_new).hexdigest()
        self.server.add_index(
            "demo-pkg",
            [
                {
                    "filename": "demo_pkg-1.0.0-py3-none-any.whl",
                    "url": "/files/demo-1.0.0.whl",
                    "hashes": {"sha256": old_sha},
                    "size": len(payload_old),
                },
                {
                    "filename": "demo_pkg-2.0.0-py3-none-any.whl",
                    "url": "/files/demo-2.0.0.whl",
                    "hashes": {"sha256": new_sha},
                    "size": len(payload_new),
                },
                {
                    "filename": "demo_pkg-3.0.0-py3-none-any.whl",
                    "url": "/files/demo-3.0.0.whl",
                    "hashes": {"sha256": "f" * 64},
                    "size": 1,
                    "yanked": True,
                },
            ],
        )
        cfg = self.cfg()
        pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        adapter = PipAdapter(cfg, Client(cfg), pool)
        objects = adapter.resolve(Request(arg="demo-pkg>=1.0"))
        obj = objects[0]
        self.assertEqual(obj.version, "2.0.0")
        self.assertEqual(obj.sha256, new_sha)  # yanked 3.0.0 is skipped
        self.assertTrue(obj.sources)
        self.assertTrue(obj.sources[0].url.startswith(self.server.base))
        self.assertEqual(obj.sources[0].tier, "partner")  # explicit env index

    def test_index_uses_etag_cache(self) -> None:
        self.server.add_index(
            "cachedpkg",
            [{"filename": "cachedpkg-1.0.0-py3-none-any.whl", "url": "/files/c.whl", "hashes": {"sha256": "a" * 64}, "size": 1}],
        )
        cfg = self.cfg()
        pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        adapter = PipAdapter(cfg, Client(cfg), pool)
        adapter.resolve(Request(arg="cachedpkg"))
        first = self.server.request_count("/simple/cachedpkg/")
        adapter.resolve(Request(arg="cachedpkg"))
        second = self.server.request_count("/simple/cachedpkg/")
        self.assertEqual(first, 1)
        self.assertEqual(second, 1, "index page must be reused inside the 10 minute TTL")

    def test_missing_package_reports_not_found(self) -> None:
        cfg = self.cfg()
        pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        adapter = PipAdapter(cfg, Client(cfg), pool)
        with self.assertRaises(Exception) as ctx:
            adapter.resolve(Request(arg="does-not-exist"))
        self.assertIn("no candidate", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
