import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from dlx.cache import CacheFormatError, Pool
from dlx.ecosystem import Finder, EcosystemRoot


class PoolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name) / "cache"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_marker_created_and_reused(self) -> None:
        pool = Pool.open(self.root, 1 << 30)
        marker = json.loads((self.root / "marker.json").read_text())
        self.assertEqual(marker["owner"], "dlx")
        self.assertEqual(marker["format_version"], 1)
        for name in ("blobs", "snapshots", "refs", "trees", "no_exist"):
            self.assertTrue((self.root / name).is_dir(), name)
        Pool.open(self.root, 1 << 30)  # reopening is fine

    def test_foreign_directory_refused(self) -> None:
        self.root.mkdir(parents=True)
        (self.root / "someone-elses.bin").write_bytes(b"x")
        with self.assertRaises(CacheFormatError) as ctx:
            Pool.open(self.root, 1 << 30)
        self.assertEqual(ctx.exception.code, 2)

    def test_unknown_format_version_refused(self) -> None:
        self.root.mkdir(parents=True)
        (self.root / "marker.json").write_text(json.dumps({"owner": "dlx", "format_version": 99}))
        with self.assertRaises(CacheFormatError):
            Pool.open(self.root, 1 << 30)

    def test_missing_marker_refused(self) -> None:
        self.root.mkdir(parents=True)
        (self.root / "marker.json").unlink(missing_ok=True)
        (self.root / "blobs").mkdir()
        with self.assertRaises(CacheFormatError):
            Pool.open(self.root, 1 << 30)

    def test_commit_has_and_verify(self) -> None:
        pool = Pool.open(self.root, 1 << 30)
        payload = b"hello dlx"
        sha = hashlib.sha256(payload).hexdigest()
        tmp = self.root / "tmp" / "part"
        tmp.write_bytes(payload)
        pool.commit(tmp, sha, len(payload))
        self.assertTrue(pool.has(sha, len(payload)))
        self.assertTrue(pool.has(sha))
        self.assertEqual(pool.stat_blob(sha), len(payload))
        pool.verify(sha)
        with pool.open_blob(sha) as handle:
            self.assertEqual(handle.read(), payload)

    def test_commit_rejects_wrong_size(self) -> None:
        pool = Pool.open(self.root, 1 << 30)
        tmp = self.root / "tmp" / "part"
        tmp.write_bytes(b"1234")
        with self.assertRaises(Exception):
            pool.commit(tmp, hashlib.sha256(b"1234").hexdigest(), 99)

    def test_verify_detects_corruption(self) -> None:
        pool = Pool.open(self.root, 1 << 30)
        payload = b"good"
        sha = hashlib.sha256(payload).hexdigest()
        (self.root / "blobs" / sha).write_bytes(b"bad")
        with self.assertRaises(Exception):
            pool.verify(sha)

    def test_refs_and_trees(self) -> None:
        pool = Pool.open(self.root, 1 << 30)
        pool.put_ref("pip:torch==2.4.1", "a" * 64, 100)
        refs = pool.list_refs()
        self.assertEqual(refs[0]["name"], "pip:torch==2.4.1")
        pool.put_tree("org/repo", "abc123", [{"path": "a.bin", "size": 1, "sha256": "b" * 64}])
        tree = pool.get_tree("org/repo", "abc123")
        self.assertEqual(tree["files"][0]["path"], "a.bin")
        # immutable: a second write with different content is ignored
        pool.put_tree("org/repo", "abc123", [{"path": "other", "size": 2}])
        self.assertEqual(pool.get_tree("org/repo", "abc123")["files"][0]["path"], "a.bin")

    def test_negative_cache_ttl(self) -> None:
        pool = Pool.open(self.root, 1 << 30)
        pool.mark_missing("hf:org/repo@main")
        self.assertTrue(pool.is_missing("hf:org/repo@main", 60))
        time.sleep(0.05)
        self.assertFalse(pool.is_missing("hf:org/repo@main", 0.01))
        pool.clear_missing("hf:org/repo@main")
        self.assertFalse(pool.is_missing("hf:org/repo@main", 60))

    def test_prune_respects_refs_and_lru(self) -> None:
        pool = Pool.open(self.root, 10)
        for index, payload in enumerate((b"a" * 6, b"b" * 6)):
            sha = hashlib.sha256(payload).hexdigest()
            tmp = self.root / "tmp" / f"p{index}"
            tmp.write_bytes(payload)
            pool.commit(tmp, sha, len(payload))
            os.utime(pool.blob_path(sha), (1000 + index, 1000 + index))
        pinned_sha = hashlib.sha256(b"a" * 6).hexdigest()
        pool.put_ref("pinned", pinned_sha, 6)
        result = pool.prune()
        self.assertEqual(result["removed"], 1)
        self.assertTrue(pool.has(pinned_sha))
        self.assertFalse(pool.has(hashlib.sha256(b"b" * 6).hexdigest()))

    def test_prune_dry_run_changes_nothing(self) -> None:
        pool = Pool.open(self.root, 1)
        payload = b"x" * 32
        sha = hashlib.sha256(payload).hexdigest()
        tmp = self.root / "tmp" / "p"
        tmp.write_bytes(payload)
        pool.commit(tmp, sha, len(payload))
        result = pool.prune(dry_run=True)
        self.assertEqual(result["removed"], 1)
        self.assertTrue(pool.has(sha))

    def test_links_record(self) -> None:
        pool = Pool.open(self.root, 1 << 30)
        pool.record_link("/cache/blobs/x", "/project/file", "hardlink", 12)
        links = pool.links()
        self.assertEqual(links[0]["mode"], "hardlink")
        self.assertEqual(links[0]["target"], "/project/file")


class EcosystemTests(unittest.TestCase):
    def test_hf_blob_is_found_and_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hub = Path(tmp) / "hub"
            blob_dir = hub / "models--org--repo" / "blobs"
            blob_dir.mkdir(parents=True)
            payload = b"weights"
            sha = hashlib.sha256(payload).hexdigest()
            (blob_dir / sha).write_bytes(payload)
            finder = Finder([EcosystemRoot("hf-hub", str(hub), "hf")])
            hit = finder.find(sha256=sha, size=len(payload))
            self.assertIsNotNone(hit)
            self.assertEqual(hit.source, "hf-hub")
            self.assertEqual(hit.sha256, sha)

    def test_ecosystem_copy_with_wrong_hash_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hub = Path(tmp) / "hub"
            blob_dir = hub / "models--org--repo" / "blobs"
            blob_dir.mkdir(parents=True)
            sha = hashlib.sha256(b"expected").hexdigest()
            (blob_dir / sha).write_bytes(b"tampered")
            finder = Finder([EcosystemRoot("hf-hub", str(hub), "hf")])
            self.assertIsNone(finder.find(sha256=sha, size=0))

    def test_finder_never_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hub = Path(tmp) / "hub"
            hub.mkdir()
            before = sorted(str(p) for p in Path(tmp).rglob("*"))
            finder = Finder([EcosystemRoot("hf-hub", str(hub), "hf")])
            finder.find(sha256="c" * 64, filename="missing.whl", size=1)
            after = sorted(str(p) for p in Path(tmp).rglob("*"))
            self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
