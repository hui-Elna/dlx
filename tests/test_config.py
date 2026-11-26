import tempfile
import unittest
from pathlib import Path

from dlx import toml_lite
from dlx.config import DEFAULTS, load_config
from dlx.errors import DlxError


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.home = self.root / "home"
        self.home.mkdir()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def load(self, **kwargs):
        params = dict(
            home=str(self.home),
            cwd=str(self.root),
            env={"LOCALAPPDATA": str(self.root / "local")},
            platform="win32",
        )
        params.update(kwargs)
        return load_config(**params)

    def test_defaults_match_design(self) -> None:
        cfg = self.load()
        self.assertEqual(cfg.mode, "official-first")
        self.assertEqual(cfg.fallback, "strict")
        self.assertTrue(cfg.require_hash)
        self.assertEqual(cfg.max_conn_global, 8)
        self.assertEqual(cfg.max_conn_per_task, 4)
        self.assertEqual(cfg.max_conn_per_host, 2)
        self.assertEqual(cfg.chunk_threshold, 64 << 20)
        self.assertEqual(cfg.chunk_size, 32 << 20)
        self.assertEqual(cfg.chunk_max_per_file, 8)
        self.assertEqual(cfg.max_buffer, 256 << 20)
        self.assertEqual(cfg.max_attempts, 4)
        self.assertEqual(cfg.cache_max_size, 20 * (1 << 30))
        self.assertFalse(cfg.telemetry)
        self.assertFalse(cfg.mirror_enabled)
        self.assertEqual(cfg.mirror_bind, "127.0.0.1")
        self.assertIn("pypi.org", cfg.allowed_hosts)

    def test_layering_order(self) -> None:
        user = self.home / ".config" / "dlx" / "config.toml"
        user.parent.mkdir(parents=True)
        user.write_text('[policy]\nmode = "official-only"\n')
        project = self.root / ".dlx.toml"
        project.write_text('[policy]\nfallback = "availability"\n')
        cfg = self.load(env={"LOCALAPPDATA": str(self.root / "local"), "DLX_POLICY_MODE": "allow-mirrors"})
        self.assertEqual(cfg.mode, "allow-mirrors")  # env beats files
        self.assertEqual(cfg.fallback, "availability")  # project beats user
        self.assertEqual(cfg.origins["policy.mode"][0], "env")
        self.assertEqual(cfg.origins["policy.fallback"][0], "project")

    def test_defaults_lose_to_project(self) -> None:
        (self.root / ".dlx.toml").write_text("[chunk]\nmax_per_file = 4\n")
        cfg = self.load()
        self.assertEqual(cfg.chunk_max_per_file, 4)
        self.assertEqual(cfg.origins["chunk.max_per_file"][0], "project")

    def test_unknown_key_is_an_error(self) -> None:
        (self.root / ".dlx.toml").write_text('[policy]\nmodee = "official"\n')
        with self.assertRaises(DlxError) as ctx:
            self.load()
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_mode_rejected(self) -> None:
        with self.assertRaises(DlxError) as ctx:
            self.load(overrides={"policy.mode": "fastest"})
        self.assertEqual(ctx.exception.code, 2)

    def test_per_host_hard_cap(self) -> None:
        with self.assertRaises(DlxError):
            self.load(overrides={"net.max_conn_per_host": "9"})
        self.assertEqual(self.load(overrides={"net.max_conn_per_host": "4"}).max_conn_per_host, 4)

    def test_chunk_max_per_file_cap(self) -> None:
        with self.assertRaises(DlxError):
            self.load(overrides={"chunk.max_per_file": "16"})

    def test_mirror_must_be_loopback(self) -> None:
        with self.assertRaises(DlxError) as ctx:
            self.load(overrides={"mirror.bind": "0.0.0.0"})
        self.assertIn("loopback", str(ctx.exception))

    def test_telemetry_must_stay_off(self) -> None:
        with self.assertRaises(DlxError):
            self.load(overrides={"ui.telemetry": "true"})

    def test_others_readonly_forced(self) -> None:
        with self.assertRaises(DlxError):
            self.load(overrides={"cache.others_readonly": "false"})

    def test_buffer_backpressure_limits_concurrency(self) -> None:
        cfg = self.load(overrides={"net.max_buffer_bytes": "64MiB", "chunk.size": "32MiB"})
        self.assertEqual(cfg.max_chunk_concurrency(), 2)

    def test_allowed_hosts_and_policy(self) -> None:
        cfg = self.load()
        self.assertTrue(cfg.host_allowed("pypi.org"))
        self.assertTrue(cfg.host_allowed("files.pythonhosted.org"))
        self.assertFalse(cfg.host_allowed("evil.example.com"))
        # partner tier is permitted in official-first, community is not
        self.assertTrue(cfg.source_allowed("partner", False, "mirrors.aliyun.com") is False)
        # explicit sources bypass the allowlist because the user named them
        self.assertTrue(cfg.source_allowed("partner", True, "mirrors.aliyun.com"))

    def test_allow_mirrors_still_needs_allowlist(self) -> None:
        cfg = self.load(
            overrides={
                "policy.mode": "allow-mirrors",
                "policy.allowed_hosts": "pypi.org, mirrors.aliyun.com",
            }
        )
        self.assertTrue(cfg.source_allowed("partner", False, "mirrors.aliyun.com"))
        self.assertFalse(cfg.source_allowed("community", False, "hf-mirror.com"))

    def test_pip_env_index_is_explicit_source(self) -> None:
        cfg = self.load(
            env={
                "LOCALAPPDATA": str(self.root / "local"),
                "PIP_INDEX_URL": "https://mirror.example/simple",
            }
        )
        urls = [source.url for source in cfg.pip_indexes()]
        self.assertIn("https://mirror.example/simple", urls)
        self.assertTrue(cfg.host_allowed("mirror.example"))


class TomlEditTests(unittest.TestCase):
    def test_edit_preserves_comments_and_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(
                "# my config\n"
                "[policy]\n"
                "mode = \"official-first\"  # keep me\n"
                "require_hash = true\n"
                "\n"
                "[net]\n"
                "max_conn_per_host = 2\n"
            )
            existed = toml_lite.edit_key(path, "policy.mode", "official-only")
            self.assertTrue(existed)
            text = path.read_text()
            self.assertIn("# my config", text)
            self.assertIn("# keep me", text)
            self.assertIn('mode = "official-only"', text)
            data = toml_lite.parse_toml(text)
            self.assertEqual(data["policy.mode"], '"official-only"')

    def test_edit_appends_new_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            toml_lite.edit_key(path, "cache.link_mode", "copy")
            data = toml_lite.parse_toml(path.read_text())
            self.assertEqual(data["cache.link_mode"], '"copy"')

    def test_parse_rejects_unknown_syntax(self) -> None:
        with self.assertRaises(ValueError):
            toml_lite.parse_toml("[[array.of.tables]]\n")
        with self.assertRaises(ValueError):
            toml_lite.parse_toml("key_without_value\n")


if __name__ == "__main__":
    unittest.main()
