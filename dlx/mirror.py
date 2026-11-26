"""Optional M8 loopback mirror.

Off by default, bound to 127.0.0.1 only, token required, upstream allowlist
enforced, and CONNECT is not implemented. Running `dlx cache mirror` is the
explicit opt-in.
"""

from __future__ import annotations

import base64
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from . import events
from .adapters import fetch_simple_index
from .cache import Pool
from .config import Config, host_of, is_loopback
from .errors import DlxError, StatusError, as_exit_error
from .http_client import Client
from .util import atomic_write
from .verify import Quarantine, check_file, Expect


class MirrorError(Exception):
    pass


class Mirror:
    def __init__(self, cfg: Config, client: Client | None = None, out=print):
        if not is_loopback(cfg.mirror_bind):
            raise DlxError(
                2,
                "CONFIG_ERROR",
                f"mirror.bind={cfg.mirror_bind!r} is not loopback",
                "dlx refuses to expose an open proxy",
            )
        self.cfg = cfg
        self.client = client or Client(cfg)
        self.pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        self.token = (cfg.mirror_token or "").strip() or self._load_or_create_token()
        self.out = out
        self._indexes = [
            index
            for index in cfg.pip_indexes()
            if cfg.source_allowed(index.tier, index.origin != "builtin", host_of(index.url))
        ]
        if not self._indexes:
            raise DlxError(4, "POLICY_DENIED", "no allowed pip index for the mirror")

    def _load_or_create_token(self) -> str:
        path = Path(self.cfg.cache_dir) / "state" / "mirror.token"
        try:
            existing = path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        except OSError:
            pass
        token = secrets.token_hex(24)
        atomic_write(path, (token + "\n").encode())
        return token

    # ------------------------------------------------------------------
    def serve_forever(self) -> int:
        handler = _make_handler(self)
        try:
            server = ThreadingHTTPServer((self.cfg.mirror_bind, self.cfg.mirror_port), handler)
        except OSError as exc:
            raise DlxError(5, "PERMISSION_DENIED", f"cannot bind {self.cfg.mirror_bind}:{self.cfg.mirror_port}: {exc}") from exc
        host, port = server.server_address[0], server.server_address[1]
        if not is_loopback(host):
            server.server_close()
            raise DlxError(2, "CONFIG_ERROR", f"listener is not loopback ({host}); refusing to serve")
        self.out(f"dlx mirror listening on http://{host}:{port}")
        self.out(f"token: {self.token}")
        self.out(f"pip: --index-url http://{host}:{port}/simple/ --trusted-host {host}")
        self.out("press Ctrl+C to stop (CONNECT is not implemented; upstream allowlist enforced)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            self.out("mirror stopped")
        finally:
            server.server_close()
        return 0

    # ------------------------------------------------------------------
    def authorized(self, headers, query: dict) -> bool:
        auth = headers.get("Authorization", "")
        if auth.startswith("Bearer ") and auth[7:] == self.token:
            return True
        return query.get("token", [""])[0] == self.token

    def upstream_allowed(self, host: str) -> bool:
        if self.cfg.host_allowed(host):
            return True
        return any(host.lower() == h.lower() for h in self.cfg.mirror_upstream_allowlist)


def _make_handler(mirror: Mirror):
    class Handler(BaseHTTPRequestHandler):
        server_version = "dlx-mirror"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args) -> None:  # silence default stderr spam
            return

        # -- helpers ---------------------------------------------------
        def _query(self) -> dict:
            return parse_qs(urlsplit(self.path).query, keep_blank_values=True)

        def _deny(self, code: int, message: str, extra: dict | None = None) -> None:
            body = json.dumps({"error": message}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _authorize(self) -> bool:
            if mirror.authorized(self.headers, self._query()):
                return True
            self._deny(401, "missing or invalid token", {"WWW-Authenticate": 'Bearer realm="dlx"'})
            return False

        # -- verbs -----------------------------------------------------
        def do_CONNECT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            self._deny(405, "CONNECT is not supported by dlx and never will be")

        def do_POST(self) -> None:  # noqa: N802
            self._deny(405, "method not allowed", {"Allow": "GET, HEAD"})

        do_PUT = do_POST
        do_DELETE = do_POST
        do_PATCH = do_POST

        def do_HEAD(self) -> None:  # noqa: N802
            self._route(head=True)

        def do_GET(self) -> None:  # noqa: N802
            self._route(head=False)

        def _route(self, head: bool) -> None:
            if not self._authorize():
                return
            path = urlsplit(self.path).path
            if path == "/health":
                payload = {
                    "ok": True,
                    "bind": mirror.cfg.mirror_bind,
                    "connect": False,
                    "cache_dir": mirror.cfg.cache_dir,
                }
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head:
                    self.wfile.write(body)
                return
            if path.startswith("/simple/"):
                self._simple(path, head)
                return
            if path.startswith("/packages/"):
                self._package(path, head)
                return
            self._deny(404, "not found")

        # -- routes ----------------------------------------------------
        def _simple(self, path: str, head: bool) -> None:
            name = path[len("/simple/") :].strip("/")
            if not name:
                self._deny(400, "package name required")
                return
            token = self._query().get("token", [mirror.token])[0]
            try:
                page = fetch_simple_index(mirror.client, mirror.cfg, mirror.pool, mirror._indexes[0].url, name)
            except Exception as exc:  # noqa: BLE001 - reported to the client
                self._deny(502, f"upstream index error: {exc}")
                return
            files = []
            for filename, file in page.files.items():
                if file.yanked:
                    continue
                payload = base64.urlsafe_b64encode(
                    json.dumps({"u": file.url, "h": file.sha256, "f": filename}).encode()
                ).decode().rstrip("=")
                files.append(
                    {
                        "filename": filename,
                        "url": f"/packages/{payload}?token={quote(token)}",
                        "hashes": {"sha256": file.sha256},
                        "size": file.size,
                    }
                )
            body = json.dumps(
                {"meta": {"api-version": "1.0"}, "name": name, "files": files}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.pypi.simple.v1+json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _package(self, path: str, head: bool) -> None:
            encoded = path[len("/packages/") :]
            padding = "=" * (-len(encoded) % 4)
            try:
                payload = json.loads(base64.urlsafe_b64decode(encoded + padding))
            except Exception:  # noqa: BLE001
                self._deny(400, "bad link")
                return
            url = payload.get("u") or ""
            expected = (payload.get("h") or "").lower()
            filename = payload.get("f") or ""
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https"):
                self._deny(400, "bad upstream url")
                return
            if not mirror.upstream_allowed((parts.hostname or "").lower()):
                self._deny(403, "upstream host not allowlisted")
                return

            if expected and mirror.pool.has(expected, 0):
                mirror.pool.touch(expected)
                self._serve_file(str(mirror.pool.blob_path(expected)), head, None)
                return

            try:
                response = mirror.client.open(url)
            except StatusError as exc:
                self._deny(exc.code if 400 <= exc.code < 600 else 502, f"upstream error: {exc}")
                return
            except Exception as exc:  # noqa: BLE001
                self._deny(502, f"upstream error: {exc}")
                return

            tmp = Path(mirror.cfg.cache_dir) / "tmp" / f"mirror-{secrets.token_hex(6)}.part"
            try:
                with response, open(tmp, "wb") as handle:
                    for block in iter(lambda: response.read(1 << 20), b""):
                        handle.write(block)
                    handle.flush()
                if expected:
                    try:
                        digest = check_file(tmp, Expect(sha256=expected))
                    except DlxError as exc:
                        try:
                            Quarantine(str(Path(mirror.cfg.cache_dir) / "quarantine")).put(str(tmp), filename)
                        except OSError:
                            pass
                        self._deny(502, f"upstream artifact failed verification: {exc.message}")
                        return
                    mirror.pool.commit(tmp, digest.sha256, digest.size)
                    self._serve_file(str(mirror.pool.blob_path(digest.sha256)), head, None)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(tmp.stat().st_size))
                self.send_header("X-Dlx-Unverified", "1")
                self.end_headers()
                if not head:
                    with open(tmp, "rb") as handle:
                        for block in iter(lambda: handle.read(1 << 20), b""):
                            self.wfile.write(block)
            finally:
                try:
                    tmp.unlink()
                except OSError:
                    pass

        def _serve_file(self, path: str, head: bool, extra: dict | None) -> None:
            file_path = Path(path)
            try:
                size = file_path.stat().st_size
            except OSError:
                self._deny(404, "not found")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if head:
                return
            with open(file_path, "rb") as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    self.wfile.write(block)

    return Handler


__all__ = ["Mirror", "MirrorError"]
