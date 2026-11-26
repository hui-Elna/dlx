import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dlx import cli, events
from tests.helpers import LocalServer


class CliGetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = LocalServer()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.cache = self.root / "cache"
        self.payload = bytes(range(256)) * 4096  # 1 MiB
        self.sha = hashlib.sha256(self.payload).hexdigest()
        self.url = self.server.add_file("/artifact.bin", self.payload)

    def tearDown(self) -> None:
        self.server.close()
        self.tmpdir.cleanup()

    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"DLX_CACHE_DIR": str(self.cache)}, clear=False):
            code = cli.run(argv, stdout=stdout, stderr=stderr)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_get_with_hash_writes_file_and_events(self) -> None:
        dest = self.root / "out" / "artifact.bin"
        code, stdout, stderr = self.run_cli(
            ["get", self.url, "--sha256", self.sha, "--output", str(dest), "--json", "--cache-dir", str(self.cache)]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(dest.read_bytes(), self.payload)
        lines = [json.loads(line) for line in stdout.splitlines() if line.strip()]
        self.assertTrue(lines)
        for line in lines:
            for field in events.REQUIRED_FIELDS:
                self.assertIn(field, line)
        codes = {line["code"] for line in lines}
        self.assertIn(events.OK_CODE, codes)
        self.assertIn(events.CACHE_MISS_CODE, codes)

    def test_second_run_is_a_cache_hit(self) -> None:
        dest1 = self.root / "a.bin"
        dest2 = self.root / "b.bin"
        code, _, _ = self.run_cli(["get", self.url, "--sha256", self.sha, "--output", str(dest1), "--json", "--cache-dir", str(self.cache)])
        self.assertEqual(code, 0)
        code, stdout, _ = self.run_cli(["get", self.url, "--sha256", self.sha, "--output", str(dest2), "--json", "--cache-dir", str(self.cache)])
        self.assertEqual(code, 0)
        codes = [json.loads(line)["code"] for line in stdout.splitlines() if line.strip()]
        self.assertIn(events.CACHE_HIT_CODE, codes)
        self.assertEqual(dest2.read_bytes(), self.payload)
        # Only the probe and the first download should have touched the network.
        self.assertLessEqual(self.server.request_count("/artifact.bin"), 3)

    def test_hash_mismatch_exits_three_and_quarantines(self) -> None:
        dest = self.root / "bad.bin"
        code, stdout, stderr = self.run_cli(
            ["get", self.url, "--sha256", "0" * 64, "--output", str(dest), "--json", "--cache-dir", str(self.cache)]
        )
        self.assertEqual(code, 3, stderr)
        self.assertFalse(dest.exists())
        quarantine = list((self.cache / "quarantine").glob("*"))
        self.assertTrue(quarantine, "mismatched object must be quarantined")
        codes = [json.loads(line)["code"] for line in stdout.splitlines() if line.strip()]
        self.assertIn(events.HASH_MISMATCH, codes)
        # No automatic retry: probe + exactly one download request.
        self.assertEqual(self.server.request_count("/artifact.bin"), 2)

    def test_missing_url_is_usage_error(self) -> None:
        code, _, stderr = self.run_cli(["get"])
        self.assertEqual(code, 2)
        self.assertIn("usage", stderr.lower())

    def test_unknown_flag_is_usage_error(self) -> None:
        code, _, _ = self.run_cli(["get", self.url, "--nonsense"])
        self.assertEqual(code, 2)

    def test_unverified_object_is_not_cached_by_default(self) -> None:
        dest = self.root / "unverified.bin"
        code, _, stderr = self.run_cli(["get", self.url, "--output", str(dest), "--json", "--cache-dir", str(self.cache)])
        self.assertEqual(code, 3, stderr)
        self.assertFalse(dest.exists())

    def test_allow_unverified_delivers_without_caching(self) -> None:
        dest = self.root / "unverified.bin"
        code, stdout, stderr = self.run_cli(
            [
                "get",
                self.url,
                "--output",
                str(dest),
                "--allow-unverified",
                "--json",
                "--cache-dir",
                str(self.cache),
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(dest.read_bytes(), self.payload)
        blob_count = len(list((self.cache / "blobs").glob("*")))
        self.assertEqual(blob_count, 0, "unverified objects must never enter the pool")


class CliConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_config_show_origin(self) -> None:
        stdout = io.StringIO()
        code = cli.run(["config", "show", "--origin"], stdout=stdout, stderr=io.StringIO())
        self.assertEqual(code, 0)
        self.assertIn("policy.mode", stdout.getvalue())
        self.assertIn("default", stdout.getvalue())

    def test_config_set_project_level(self) -> None:
        from dlx.config import load_config
        from dlx.cli import Parsed, _config_set

        cfg = load_config(
            home=str(self.root / "home"),
            cwd=str(self.root),
            env={"LOCALAPPDATA": str(self.root / "local")},
            platform="win32",
            skip_files=True,
        )
        parsed = Parsed(positional=[], values={}, flags={"project", "yes"})
        code = _config_set(cfg, parsed, "policy.mode", "official-only", io.StringIO(), io.StringIO())
        self.assertEqual(code, 0)
        text = Path(cfg.project_path).read_text()
        self.assertIn("official-only", text)
        # The manifest must record the change so rollback can undo it.
        manifest = cfg.cache_dir + os.sep + "state" + os.sep + "manifest.json"
        self.assertTrue(Path(manifest).exists())

    def test_config_set_rejects_invalid_enum(self) -> None:
        from dlx.config import load_config
        from dlx.cli import Parsed, _config_set

        cfg = load_config(
            home=str(self.root / "home"),
            cwd=str(self.root),
            env={"LOCALAPPDATA": str(self.root / "local")},
            platform="win32",
            skip_files=True,
        )
        parsed = Parsed(positional=[], values={}, flags={"project", "yes"})
        with self.assertRaises(Exception):
            _config_set(cfg, parsed, "policy.mode", "warp-speed", io.StringIO(), io.StringIO())

    def test_rollback_removes_created_project_config(self) -> None:
        from dlx.cli import Parsed, _config_set
        from dlx.config import load_config

        cfg = load_config(
            home=str(self.root / "home"),
            cwd=str(self.root),
            env={"LOCALAPPDATA": str(self.root / "local")},
            platform="win32",
            skip_files=True,
        )
        parsed = Parsed(positional=[], values={}, flags={"project", "yes"})
        _config_set(cfg, parsed, "policy.fallback", "availability", io.StringIO(), io.StringIO())
        target = Path(cfg.project_path)
        self.assertTrue(target.exists())

        stdout, stderr = io.StringIO(), io.StringIO()
        code = cli.run(["rollback", "--cache-dir", cfg.cache_dir], stdout=stdout, stderr=stderr)
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertFalse(target.exists(), "rollback must remove a file dlx created")
        self.assertIn("removed", stdout.getvalue())

    def test_rollback_restores_backed_up_user_config(self) -> None:
        from dlx.cli import Parsed, _config_set
        from dlx.config import load_config

        user_config = self.root / "home" / ".config" / "dlx" / "config.toml"
        user_config.parent.mkdir(parents=True)
        user_config.write_text('# original\n[policy]\nmode = "official-first"\n')
        cfg = load_config(
            home=str(self.root / "home"),
            cwd=str(self.root),
            env={"LOCALAPPDATA": str(self.root / "local")},
            platform="win32",
            skip_files=True,
        )
        parsed = Parsed(positional=[], values={}, flags={"yes"})
        code = _config_set(cfg, parsed, "policy.mode", "official-only", io.StringIO(), io.StringIO())
        self.assertEqual(code, 0)
        self.assertIn("official-only", user_config.read_text())

        code = cli.run(["rollback", "--cache-dir", cfg.cache_dir], stdout=io.StringIO(), stderr=io.StringIO())
        self.assertEqual(code, 0)
        self.assertIn("official-first", user_config.read_text())
        self.assertIn("# original", user_config.read_text())


if __name__ == "__main__":
    unittest.main()
