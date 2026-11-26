"""Minimal TOML reader/editor for dlx config files.

Supports tables, dotted table headers, comments, quoted strings, integers,
floats, booleans and arrays of strings. Anything outside that subset is a hard
error: a config typo must fail loudly, never be silently ignored.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_KEY_KINDS: dict[str, str] = {}


def _register_kinds() -> None:
    strings = (
        "policy.mode",
        "policy.fallback",
        "policy.pin",
        "net.bandwidth_limit",
        "net.max_buffer_bytes",
        "net.retry.backoff",
        "chunk.threshold_bytes",
        "chunk.size",
        "cache.dir",
        "cache.max_size",
        "cache.metadata_ttl",
        "cache.link_mode",
        "ui.progress",
        "mirror.bind",
        "mirror.token",
    )
    bools = (
        "policy.require_hash",
        "net.respect_system_proxy",
        "net.polite_mode",
        "cache.refuse_on_hash_mismatch",
        "cache.others_readonly",
        "ui.telemetry",
        "mirror.enabled",
    )
    ints = (
        "net.max_conn_global",
        "net.max_conn_per_task",
        "net.max_conn_per_host",
        "net.retry.max_attempts",
        "chunk.max_per_file",
        "mirror.port",
    )
    arrays = ("policy.allowed_hosts", "mirror.upstream_allowlist")
    for key in strings:
        _KEY_KINDS[key] = "string"
    for key in bools:
        _KEY_KINDS[key] = "bool"
    for key in ints:
        _KEY_KINDS[key] = "int"
    for key in arrays:
        _KEY_KINDS[key] = "array"


_register_kinds()


def key_kind(key: str) -> str | None:
    return _KEY_KINDS.get(key)


def known_key(key: str) -> bool:
    return key in _KEY_KINDS


def _strip_comment(line: str) -> str:
    quote = ""
    i = 0
    while i < len(line):
        char = line[i]
        if quote:
            if char == "\\" and quote == '"':
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#":
            return line[:i]
        i += 1
    return line


def _index_outside_quotes(text: str, target: str) -> int:
    quote = ""
    i = 0
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\" and quote == '"':
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == target:
            return i
        i += 1
    return -1


def _array_balanced(text: str) -> bool:
    depth = 0
    quote = ""
    i = 0
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\" and quote == '"':
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
        i += 1
    return depth == 0


def parse_toml(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    section = ""
    lines = text.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        line = _strip_comment(lines[i]).strip()
        i += 1
        if not line:
            continue
        if line.startswith("["):
            if not line.endswith("]") or line.startswith("[["):
                raise ValueError(f"line {i}: unsupported table syntax")
            name = line[1:-1].strip()
            if not name:
                raise ValueError(f"line {i}: empty table name")
            section = name.strip("\"'")
            continue
        eq = _index_outside_quotes(line, "=")
        if eq < 0:
            raise ValueError(f"line {i}: expected key = value")
        key = line[:eq].strip().strip("\"'")
        if not key:
            raise ValueError(f"line {i}: empty key")
        value = line[eq + 1 :].strip()
        while value.startswith("[") and not _array_balanced(value) and i < len(lines):
            value = value + " " + _strip_comment(lines[i]).strip()
            i += 1
        full = f"{section}.{key}" if section else key
        if full in out:
            raise ValueError(f"line {i}: duplicate key {full!r}")
        out[full] = value
    return out


def parse_string(value: str) -> str:
    v = value.strip()
    if len(v) < 2:
        raise ValueError(f"expected quoted string, got {value!r}")
    if v[0] == "'" and v[-1] == "'":
        return v[1:-1]
    if v[0] != '"' or v[-1] != '"':
        raise ValueError(f"expected quoted string, got {value!r}")
    body = v[1:-1]
    out = []
    i = 0
    while i < len(body):
        char = body[i]
        if char != "\\":
            out.append(char)
            i += 1
            continue
        i += 1
        if i >= len(body):
            raise ValueError(f"trailing escape in {value!r}")
        esc = body[i]
        out.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(esc, ""))
        if esc not in 'ntr"\\':
            raise ValueError(f"unsupported escape \\{esc}")
        i += 1
    return "".join(out)


def parse_bool(value: str) -> bool:
    v = value.strip().lower()
    if v in ("true", "1", "yes", "on"):
        return True
    if v in ("false", "0", "no", "off"):
        return False
    raise ValueError(f"expected true/false, got {value!r}")


def parse_int(value: str) -> int:
    return int(str(value).strip().replace("_", ""))


def parse_array(value: str) -> list[str]:
    v = value.strip()
    if not (v.startswith("[") and v.endswith("]")):
        raise ValueError(f"expected array, got {value!r}")
    body = v[1:-1].strip()
    if not body:
        return []
    parts: list[str] = []
    quote = ""
    start = 0
    i = 0
    while i < len(body):
        char = body[i]
        if quote:
            if char == "\\" and quote == '"':
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == ",":
            parts.append(body[start:i])
            start = i + 1
        i += 1
    parts.append(body[start:])
    return [parse_string(p.strip()) for p in parts if p.strip()]


def coerce(key: str, raw: str) -> str:
    """Validate a raw value for key and return its canonical string form."""
    kind = key_kind(key)
    if kind is None:
        raise KeyError(f"unknown config key {key!r}")
    raw = str(raw).strip()
    if kind == "bool":
        return "true" if parse_bool(raw) else "false"
    if kind == "int":
        return str(parse_int(raw))
    if kind == "array":
        return ",".join(parse_array(raw) if raw.startswith("[") else split_list(raw))
    if raw.startswith('"') or raw.startswith("'"):
        return parse_string(raw)
    return raw


def split_list(text: str) -> list[str]:
    out = []
    for part in str(text).split(","):
        part = part.strip().strip("\"'")
        if part:
            out.append(part)
    return out


def encode_value(key: str, raw: str) -> str:
    kind = key_kind(key)
    if kind is None:
        raise KeyError(f"unknown config key {key!r}")
    raw = str(raw).strip()
    if kind == "bool":
        return "true" if parse_bool(raw) else "false"
    if kind == "int":
        return str(parse_int(raw))
    if kind == "array":
        items = parse_array(raw) if raw.startswith("[") else split_list(raw)
        return "[" + ", ".join(quote(s) for s in items) + "]"
    return quote(raw.strip("\"'"))


def quote(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def edit_key(path: str | os.PathLike, key: str, raw: str) -> bool:
    """Set key = value in a TOML file, preserving unrelated lines/comments.

    Returns True when the file already existed. The caller records the change in
    the environment manifest and takes a backup first (L2).
    """
    key = key.strip().lower()
    encoded = encode_value(key, raw)
    section, leaf = "", key
    if "." in key:
        section, leaf = key.rsplit(".", 1)

    path = Path(path)
    existed = path.exists()
    raw_text = path.read_text(encoding="utf-8") if existed else ""
    newline = "\r\n" if "\r\n" in raw_text else "\n"
    lines = raw_text.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    new_line = f"{leaf} = {encoded}"
    current = ""
    replaced = False
    for index, line in enumerate(lines):
        stripped = _strip_comment(line).strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1].strip().strip("\"'")
            continue
        if current != section:
            continue
        eq = _index_outside_quotes(stripped, "=")
        if eq < 0:
            continue
        if stripped[:eq].strip().strip("\"'") == leaf:
            # Preserve a trailing inline comment on the edited line.
            original = line
            code_part = _strip_comment(original)
            comment = original[len(code_part) :].strip()
            lines[index] = new_line + (("  " + comment) if comment.startswith("#") else "")
            replaced = True
            break

    if not replaced:
        while lines and not lines[-1].strip():
            lines.pop()
        if section:
            if lines:
                lines.append("")
            lines.append(f"[{section}]")
        lines.append(new_line)

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".dlx-toml-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(newline.join(lines) + newline)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return existed
