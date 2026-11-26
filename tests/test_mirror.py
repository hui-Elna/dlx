import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

from dlx.errors import DlxError
from dlx.mirror import Mirror, _make_handler
from tests.helpers import make_cfg


class MirrorSafetyTests(unittest.TestCase):
    def test_non_loopback_bind_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(Path(tmp))
            # Bypass config validation to prove the mirror has its own guard (C01).
            cfg.values["mirror.bind"] = "0.0.0.0"
            with self.assertRaises(DlxError) as ctx:
                Mirror(cfg, out=lambda s: None)
            self.assertEqual(ctx.exception.code, 2)

    def test_token_required_and_connect_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(Path(tmp), mirror__token="secret-token")
            mirror = Mirror(cfg, out=lambda s: None)
            server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(mirror))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            host, port = server.server_address[:2]
            try:
                base = f"http://{host}:{port}"

                # 1. no token -> 401
                try:
                    urlopen(base + "/health", timeout=5)
                    self.fail("expected 401")
                except Exception as exc:  # noqa: BLE001
                    self.assertIn("401", str(exc))

                # 2. token as query parameter -> 200
                body = urlopen(base + "/health?token=secret-token", timeout=5).read()
                payload = json.loads(body)
                self.assertTrue(payload["ok"])
                self.assertFalse(payload["connect"])

                # 3. CONNECT must be rejected with 405
                conn = HTTPConnection(host, port, timeout=5)
                conn.request("CONNECT", "/", headers={"Authorization": "Bearer secret-token"})
                response = conn.getresponse()
                self.assertEqual(response.status, 405)
                conn.close()

                # 4. non-GET verbs are rejected
                request = Request(base + "/health?token=secret-token", method="POST")
                try:
                    urlopen(request, timeout=5)
                    self.fail("expected 405")
                except Exception as exc:  # noqa: BLE001
                    self.assertIn("405", str(exc))
            finally:
                server.shutdown()
                server.server_close()


class MirrorFunctionalTests(unittest.TestCase):
    """The mirror must rewrite index links and serve verified bytes from cache."""

    def test_simple_index_and_package_roundtrip(self) -> None:
        import hashlib

        from dlx.mirror import _make_handler
        from tests.helpers import LocalServer

        upstream = LocalServer()
        try:
            payload = b"wheel-through-mirror" * 128
            sha = hashlib.sha256(payload).hexdigest()
            upstream.add_file("/files/demo-1.0.0.whl", payload)
            upstream.add_index(
                "demo-pkg",
                [
                    {
                        "filename": "demo_pkg-1.0.0-py3-none-any.whl",
                        "url": "/files/demo-1.0.0.whl",
                        "hashes": {"sha256": sha},
                        "size": len(payload),
                    }
                ],
            )
            with tempfile.TemporaryDirectory() as tmp:
                cfg = make_cfg(Path(tmp), mirror__token="tok")
                cfg.pip_sources = []
                from dlx.config import IndexSource

                cfg.pip_sources = [IndexSource(upstream.base + "/simple", "partner", "PIP_INDEX_URL")]
                mirror = Mirror(cfg, out=lambda s: None)
                server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(mirror))
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                host, port = server.server_address[:2]
                try:
                    index_url = f"http://{host}:{port}/simple/demo-pkg/?token=tok"
                    page = json.loads(urlopen(index_url, timeout=10).read())
                    self.assertEqual(len(page["files"]), 1)
                    link = page["files"][0]["url"]
                    self.assertTrue(link.startswith("/packages/"))
                    blob = urlopen(f"http://{host}:{port}{link}", timeout=10).read()
                    self.assertEqual(blob, payload)
                    # Second request is served from the pool.
                    blob2 = urlopen(f"http://{host}:{port}{link}", timeout=10).read()
                    self.assertEqual(blob2, payload)
                    self.assertTrue(mirror.pool.has(sha, len(payload)))
                finally:
                    server.shutdown()
                    server.server_close()
        finally:
            upstream.close()


if __name__ == "__main__":
    unittest.main()
