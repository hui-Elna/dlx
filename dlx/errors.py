"""Exit codes, coded errors, and the failure taxonomy of flow C (3.8).

The six exit codes are frozen:

    0 success / 2 argument or config error / 3 verification failure /
    4 no usable source or blocked egress / 5 permission denied / 6 disk full
"""

from __future__ import annotations

import errno
import socket
import ssl
from urllib.error import URLError

OK = 0
USAGE = 2
VERIFY = 3
NO_SOURCE = 4
PERMISSION = 5
DISK_FULL = 6

EXIT_DOC = {
    OK: "success",
    USAGE: "argument or config error",
    VERIFY: "verification failure",
    NO_SOURCE: "no usable source or blocked egress",
    PERMISSION: "permission denied",
    DISK_FULL: "disk full",
}


class DlxError(Exception):
    """An error carrying a stable exit code and a machine-readable kind."""

    def __init__(self, code: int, kind: str, message: str, hint: str = "", cause: BaseException | None = None):
        super().__init__(message)
        self.code = code
        self.kind = kind
        self.message = message
        self.hint = hint
        self.cause = cause

    def __str__(self) -> str:  # human renderer only
        if self.hint:
            return f"{self.kind}: {self.message} ({self.hint})"
        return f"{self.kind}: {self.message}"


def usage(message: str, hint: str = "", kind: str = "USAGE") -> DlxError:
    return DlxError(USAGE, kind, message, hint)


def config_error(message: str, hint: str = "") -> DlxError:
    return DlxError(USAGE, "CONFIG_ERROR", message, hint)


def verify_error(message: str, hint: str = "", kind: str = "HASH_MISMATCH") -> DlxError:
    return DlxError(VERIFY, kind, message, hint)


def no_source(message: str, hint: str = "", kind: str = "NO_SOURCE") -> DlxError:
    return DlxError(NO_SOURCE, kind, message, hint)


def permission_error(message: str, hint: str = "") -> DlxError:
    return DlxError(PERMISSION, "PERMISSION_DENIED", message, hint)


def disk_full_error(message: str, hint: str = "") -> DlxError:
    return DlxError(DISK_FULL, "DISK_FULL", message, hint)


def of(exc: BaseException | None) -> int:
    """Resolve an exception to the process exit code."""
    if exc is None:
        return OK
    if isinstance(exc, DlxError):
        return exc.code
    return NO_SOURCE


def kind_of(exc: BaseException | None) -> str:
    if exc is None:
        return ""
    if isinstance(exc, DlxError):
        return exc.kind
    return "ERROR"


def hint_of(exc: BaseException | None) -> str:
    if isinstance(exc, DlxError):
        return exc.hint
    return ""


# ---------------------------------------------------------------------------
# Failure classes. These decide retry and source switching, and they are the
# reason a 5xx never looks like "this mirror is stale".
# ---------------------------------------------------------------------------

TRANSIENT = "transient"
RATE_LIMIT = "rate_limited"
GONE = "gone"
FATAL = "fatal"
VERIFICATION = "verification"
LOCAL = "local"
POLICY = "policy"

RETRYABLE = {TRANSIENT, RATE_LIMIT}


class StatusError(Exception):
    """A non-success HTTP status."""

    def __init__(self, code: int, status: str = "", retry_after: str = "", url: str = ""):
        self.code = code
        self.status = status or str(code)
        self.retry_after = retry_after
        self.url = url
        super().__init__(f"HTTP {code} {self.status}" if str(code) not in self.status else f"HTTP {self.status}")


def status_class(code: int) -> str:
    """Classify an HTTP status. 429/503 are rate-limit signals (N02)."""
    if code in (429, 503):
        return RATE_LIMIT
    if code in (404, 410):
        return GONE
    if code >= 500 or code in (408, 425):
        return TRANSIENT
    return FATAL


def classify(exc: BaseException | None) -> str:
    """Map any exception to a failure class."""
    if exc is None:
        return TRANSIENT
    if isinstance(exc, DlxError):
        return {
            "HASH_MISMATCH": VERIFICATION,
            "HASH_MISSING": VERIFICATION,
            "DISK_FULL": LOCAL,
            "PERMISSION_DENIED": LOCAL,
            "EGRESS_BLOCKED": POLICY,
            "NOT_FOUND": GONE,
            "RATE_LIMITED": RATE_LIMIT,
        }.get(exc.kind, TRANSIENT)
    if isinstance(exc, StatusError):
        return status_class(exc.code)
    if isinstance(exc, ssl.SSLError):
        return POLICY
    if isinstance(exc, socket.gaierror):
        # Name resolution failure usually means egress is filtered.
        return POLICY
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return TRANSIENT
    if isinstance(exc, ConnectionError):
        return TRANSIENT
    if isinstance(exc, URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (ssl.SSLError, socket.gaierror)):
            return POLICY if isinstance(reason, socket.gaierror) else POLICY
        if isinstance(reason, (socket.timeout, TimeoutError, ConnectionError)):
            return TRANSIENT
        text = str(reason or exc).lower()
        if "certificate" in text or "tls" in text:
            return POLICY
        if "timed out" in text or "reset" in text or "refused" in text:
            return TRANSIENT
        return TRANSIENT
    if isinstance(exc, PermissionError):
        return LOCAL
    if isinstance(exc, OSError):
        if exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)):
            return LOCAL
        if exc.errno in (errno.EACCES, errno.EPERM):
            return LOCAL
        if exc.errno in (errno.ECONNRESET, errno.ECONNREFUSED, errno.EPIPE, errno.ECONNABORTED):
            return TRANSIENT
    text = str(exc).lower()
    if "no space" in text or "disk full" in text:
        return LOCAL
    if "certificate" in text or "ssl" in text:
        return POLICY
    return TRANSIENT


def is_disk_full(exc: BaseException) -> bool:
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return True
    text = str(exc).lower()
    return "no space" in text or "disk full" in text or "not enough space" in text


def as_exit_error(exc: BaseException, *, hint: str = "") -> DlxError:
    """Convert a raw network/local failure into a coded error."""
    if isinstance(exc, DlxError):
        return exc
    cls = classify(exc)
    if cls == LOCAL:
        if is_disk_full(exc):
            return disk_full_error(str(exc), hint or "free space or run `dlx cache prune`")
        return permission_error(str(exc), hint or "check the permissions of the target path")
    if cls == POLICY:
        return no_source(
            str(exc),
            hint or "network egress is blocked; contact your network administrator (dlx never bypasses it)",
            kind="EGRESS_BLOCKED",
        )
    if cls == GONE:
        return no_source(str(exc), hint or "artifact not present at this source", kind="NOT_FOUND")
    if cls == RATE_LIMIT:
        return no_source(str(exc), hint or "source asked us to slow down; retry later", kind="RATE_LIMITED")
    if cls == VERIFICATION:
        return verify_error(str(exc), hint)
    return no_source(str(exc), hint or "network failure after retries", kind="NETWORK_ERROR")
