"""HTTP client built on urllib (standard library only).

TLS verification is always on; there is deliberately no insecure switch (R3).
System proxies are honoured only when ``net.respect_system_proxy`` is true, and
PAC scripts are never executed.
"""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from email.utils import parsedate_to_datetime
from typing import IO, Mapping

from .errors import StatusError
from .version import USER_AGENT

DEFAULT_TIMEOUT = 60.0
MAX_METADATA_BYTES = 64 << 20


class Response:
    """A streaming HTTP response."""

    def __init__(self, raw, url: str, status: int | None = None):
        self.raw = raw
        self.url = url
        self.status = status if status is not None else getattr(raw, "status", None) or raw.getcode()
        self.headers = raw.headers

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name, default) or default

    def read(self, amount: int = -1) -> bytes:
        return self.raw.read(amount)

    def read_all(self, limit: int = MAX_METADATA_BYTES) -> bytes:
        data = self.raw.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"response body exceeds {limit} bytes")
        return data

    def close(self) -> None:
        try:
            self.raw.close()
        except Exception:
            pass

    def __enter__(self) -> "Response":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


class Client:
    def __init__(self, cfg=None, timeout: float = DEFAULT_TIMEOUT):
        handlers: list[urllib.request.BaseHandler] = []
        if cfg is not None and not cfg.respect_system_proxy:
            handlers.append(urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)
        self.timeout = timeout

    def open(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        method: str = "GET",
        timeout: float | None = None,
    ) -> Response:
        request = urllib.request.Request(url, method=method)
        request.add_header("User-Agent", USER_AGENT)
        request.add_header("Accept-Encoding", "identity")
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            raw = self.opener.open(request, timeout=timeout or self.timeout)
            return Response(raw, url)
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return Response(exc, url, status=304)
            retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
            try:
                exc.read()
            except Exception:
                pass
            raise StatusError(exc.code, exc.reason or str(exc.code), retry_after, url) from None
        except urllib.error.URLError as exc:
            raise exc
        except (socket.timeout, TimeoutError):
            raise
        except ssl.SSLError:
            raise

    def get_json(self, url: str, headers: Mapping[str, str] | None = None, limit: int = MAX_METADATA_BYTES) -> bytes:
        with self.open(url, headers=headers) as response:
            return response.read_all(limit)


def retry_after_seconds(value: str) -> float | None:
    """Parse Retry-After in seconds or HTTP-date form."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        return max(0.0, float(int(value)))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    import time as _time

    return max(0.0, when.timestamp() - _time.time())


__all__ = ["Client", "Response", "retry_after_seconds", "MAX_METADATA_BYTES", "DEFAULT_TIMEOUT"]
