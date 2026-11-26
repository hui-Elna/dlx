"""Units, redaction, task ids and small filesystem helpers."""

from __future__ import annotations

import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

KiB = 1024
MiB = 1024 * KiB
GiB = 1024 * MiB

_UNIT_MULTIPLIERS = (
    ("gib", GiB),
    ("mib", MiB),
    ("kib", KiB),
    ("gb", 1000**3),
    ("mb", 1000**2),
    ("kb", 1000),
)


def parse_bytes(text: str) -> int:
    """Parse "64MiB", "20GiB", "1500MB", "1024" into bytes."""
    if text is None:
        raise ValueError("empty size")
    t = str(text).strip().lower().replace("_", "")
    if not t:
        raise ValueError("empty size")
    mult = 1
    for suffix, factor in _UNIT_MULTIPLIERS:
        if t.endswith(suffix):
            mult = factor
            t = t[: -len(suffix)].strip()
            break
    if t.endswith("b"):
        t = t[:-1].strip()
    if not t:
        raise ValueError(f"invalid size {text!r}")
    value = float(t)
    if value < 0:
        raise ValueError(f"negative size {text!r}")
    return int(value * mult)


def parse_rate_bytes(text: str) -> float:
    """Parse "80Mbps" / "10MiB/s" / "0" into bytes per second."""
    if text is None:
        return 0.0
    t = str(text).strip().lower().replace(" ", "")
    if t in ("", "0", "unlimited", "none"):
        return 0.0
    if t.endswith("/s"):
        return float(parse_bytes(t[:-2]))
    for suffix, factor in (("gbps", 1e9 / 8), ("mbps", 1e6 / 8), ("kbps", 1e3 / 8)):
        if t.endswith(suffix):
            return float(t[: -len(suffix)]) * factor
    return float(t)


def parse_duration(text: str) -> float:
    """Parse "10m", "10 min", "1s", "24h" into seconds."""
    if text is None:
        raise ValueError("empty duration")
    t = str(text).strip().lower().replace(" ", "")
    if not t:
        raise ValueError("empty duration")
    replacements = (
        ("minutes", "m"),
        ("minute", "m"),
        ("mins", "m"),
        ("min", "m"),
        ("hours", "h"),
        ("hour", "h"),
        ("hrs", "h"),
        ("hr", "h"),
        ("seconds", "s"),
        ("secs", "s"),
        ("sec", "s"),
    )
    for suffix, short in replacements:
        if t.endswith(suffix):
            t = t[: -len(suffix)] + short
            break
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h|d)", t)
    if not match:
        raise ValueError(f"invalid duration {text!r}")
    value = float(match.group(1))
    unit = match.group(2)
    scale = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return value * scale


def format_bytes(n: int) -> str:
    if n is None:
        return "?"
    if n >= GiB:
        return f"{n / GiB:.2f} GiB"
    if n >= MiB:
        return f"{n / MiB:.1f} MiB"
    if n >= KiB:
        return f"{n / KiB:.1f} KiB"
    return f"{n} B"


def format_rate(bps: float) -> str:
    if not bps or bps <= 0:
        return "0 B/s"
    if bps >= GiB:
        return f"{bps / GiB:.2f} GiB/s"
    if bps >= MiB:
        return f"{bps / MiB:.1f} MiB/s"
    if bps >= KiB:
        return f"{bps / KiB:.1f} KiB/s"
    return f"{bps:.0f} B/s"


def format_duration(seconds: float) -> str:
    if seconds is None or seconds < 0:
        return "?"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, sec = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m{sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


_SENSITIVE_KEYS = {
    "token",
    "access_token",
    "auth",
    "authorization",
    "api_key",
    "apikey",
    "key",
    "sig",
    "signature",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "session",
    "sessionid",
    "cookie",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
}

REDACTED = "REDACTED"


def redact_url(raw: str) -> str:
    """Remove credentials from URLs before they reach logs or events (C04)."""
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    query = parse_qsl(parts.query, keep_blank_values=True)
    query = [(k, REDACTED if k.lower() in _SENSITIVE_KEYS else v) for k, v in query]
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user = userinfo.split(":", 1)[0]
            netloc = f"{user}:{REDACTED}@{host}"
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), parts.fragment))


_HEADER_RE = re.compile(
    r"(?i)\b(authorization|cookie|set-cookie|x-auth-token|x-api-key|proxy-authorization)\s*:\s*[^\r\n]+"
)
_ASSIGN_RE = re.compile(
    r"(?i)\b(token|access_token|api[_-]?key|secret|password|authorization|cookie|sig|signature)=([^&\s\"']+)"
)


def redact(text: str) -> str:
    """Free-text redaction for headers and query-like assignments."""
    if not text:
        return text
    text = _HEADER_RE.sub(lambda m: f"{m.group(1)}: {REDACTED}", text)
    return _ASSIGN_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", text)


def redact_header(name: str, value: str) -> str:
    if name.lower() in {"authorization", "cookie", "set-cookie", "x-auth-token", "x-api-key", "proxy-authorization"}:
        return REDACTED
    return redact(value)


def new_task_id(prefix: str = "t") -> str:
    return f"{prefix}{int(time.time() * 1000):013d}{secrets.token_hex(4)}"


def sanitize_name(name: str, limit: int = 96) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", name or "object")
    return cleaned[:limit] or "object"


def atomic_write(path: str | os.PathLike, data: bytes, mode: int = 0o644) -> None:
    """Write a file atomically with fsync (used for sidecars and manifests)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def same_volume(a: str | os.PathLike, b: str | os.PathLike) -> bool:
    """Best-effort same-volume check. Hardlinks are only legal within one volume."""
    try:
        return os.stat(a).st_dev == os.stat(b).st_dev
    except OSError:
        return False


def default_cache_dir(platform: str, home: str, env: dict[str, str]) -> str:
    if platform == "win32":
        local = env.get("LOCALAPPDATA")
        if local:
            return str(Path(local) / "dlx" / "cache")
        return str(Path(home) / "AppData" / "Local" / "dlx" / "cache")
    if platform == "darwin":
        return str(Path(home) / "Library" / "Caches" / "dlx")
    xdg = env.get("XDG_CACHE_HOME")
    if xdg:
        return str(Path(xdg) / "dlx")
    return str(Path(home) / ".cache" / "dlx")


def user_config_path(home: str) -> str:
    # The design pins this path for all platforms.
    return str(Path(home) / ".config" / "dlx" / "config.toml")
