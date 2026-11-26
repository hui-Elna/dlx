"""Offline helpers: a local Range-capable HTTP server and config factory."""

from __future__ import annotations

import hashlib
import json
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from dlx.config import load_config


class State:
    def __init__(self) -> None:
        self.payloads: dict[str, bytes] = {}
        self.ranges: dict[str, bool] = {}
        self.etags: dict[str, str] = {}
        self.failures: dict[str, list[tuple[int, dict[str, str]]]] = {}
        self.indexes: dict[str, list[dict]] = {}
        self.index_etags: dict[str, str] = {}
        self.json_responses: dict[str, object] = {}
        self.requests: list[tuple[str, dict[str, str]]] = []
        self.lock = threading.Lock()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    @property
    def state(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):  # silence
        return

    def do_GET(self):  # noqa: N802
        self._serve(False)

    def do_HEAD(self):  # noqa: N802
        self._serve(True)

    def do_CONNECT(self):  # noqa: N802
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _serve(self, head: bool) -> None:
        state = self.state
        path = urlsplit(self.path).path
        with state.lock:
            state.requests.append((path, dict(self.headers)))
            script = state.failures.get(path)
            failure = script.pop(0) if script else None

        if failure:
            status, headers = failure
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path in state.json_responses:
            body = json.dumps(state.json_responses[path]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)
            return

        if path.startswith("/simple/"):
            name = path[len("/simple/") :].strip("/")
            files = state.indexes.get(name)
            if files is None:
                self._not_found()
                return
            etag = state.index_etags.get(name, '"idx-1"')
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = json.dumps({"meta": {"api-version": "1.0"}, "name": name, "files": files}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.pypi.simple.v1+json")
            self.send_header("ETag", etag)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)
            return

        payload = state.payloads.get(path)
        if payload is None:
            self._not_found()
            return
        etag = state.etags.get(path) or '"' + hashlib.sha256(payload).hexdigest()[:16] + '"'
        support = state.ranges.get(path, True)
        range_header = self.headers.get("Range") or ""
        match = re.fullmatch(r"bytes=(\d+)-(\d*)", range_header.strip())
        if match and support:
            start = int(match.group(1))
            end = int(match.group(2)) if match.group(2) else len(payload) - 1
            end = min(end, len(payload) - 1)
            if start > end:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{len(payload)}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            chunk = payload[start : end + 1]
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", etag)
            self.send_header("Content-Length", str(len(chunk)))
            self.end_headers()
            if not head:
                self.wfile.write(chunk)
            return

        self.send_response(200)
        if support:
            self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("ETag", etag)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if not head:
            self.wfile.write(payload)

    def _not_found(self) -> None:
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class _TestServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request, client_address):  # silence expected resets
        return


class LocalServer:
    def __init__(self) -> None:
        self.state = State()
        self.httpd = _TestServer(("127.0.0.1", 0), _Handler)
        self.httpd.state = self.state  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}"

    def add_file(self, path: str, payload: bytes, *, ranges: bool = True, etag: str | None = None) -> str:
        if not path.startswith("/"):
            path = "/" + path
        self.state.payloads[path] = payload
        self.state.ranges[path] = ranges
        if etag:
            self.state.etags[path] = etag
        return self.base + path

    def add_index(self, name: str, files: list[dict], *, etag: str = '"idx-1"') -> None:
        self.state.indexes[name] = files
        self.state.index_etags[name] = etag

    def add_json(self, path: str, payload) -> None:
        if not path.startswith("/"):
            path = "/" + path
        self.state.json_responses[path] = payload

    def fail_next(self, path: str, status: int, headers: dict[str, str] | None = None) -> None:
        if not path.startswith("/"):
            path = "/" + path
        self.state.failures.setdefault(path, []).append((status, headers or {}))

    def request_count(self, path: str) -> int:
        return sum(1 for request_path, _ in self.state.requests if request_path == path)

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def make_cfg(tmp_path: Path, **overrides: str):
    values = {
        "cache.dir": str(tmp_path / "cache"),
        "policy.require_hash": "true",
    }
    values.update({key.replace("__", "."): value for key, value in overrides.items()})
    return load_config(
        home=str(tmp_path / "home"),
        cwd=str(tmp_path),
        env={"LOCALAPPDATA": str(tmp_path / "localappdata")},
        platform="win32",
        overrides=values,
        skip_files=True,
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
