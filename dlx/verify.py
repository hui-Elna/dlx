"""M6 — verification and quarantine.

A mismatch never retries and never enters the cache (F04). Unverified objects
(no digest available) are delivered at most, never cached.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from .errors import DlxError

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
SHA512_RE = re.compile(r"^[a-fA-F0-9]{128}$")


def valid_sha256(value: str) -> bool:
    return bool(SHA256_RE.match(value or ""))


def valid_sha512(value: str) -> bool:
    return bool(SHA512_RE.match(value or ""))


@dataclass
class Expect:
    sha256: str = ""
    sha512: str = ""
    size: int = 0

    @property
    def empty(self) -> bool:
        return not self.sha256 and not self.sha512

    def describe(self) -> str:
        if self.sha256:
            return "sha256:" + self.sha256
        if self.sha512:
            return "sha512:" + self.sha512
        return "none"


@dataclass
class Digest:
    sha256: str
    sha512: str
    size: int


def hash_file(path: str | os.PathLike) -> Digest:
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    size = 0
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha256.update(block)
            sha512.update(block)
            size += len(block)
    return Digest(sha256.hexdigest(), sha512.hexdigest(), size)


def check_file(path: str | os.PathLike, expect: Expect) -> Digest:
    if expect.empty:
        raise DlxError(3, "HASH_MISSING", "no expected digest is available")
    digest = hash_file(path)
    if expect.size and digest.size != expect.size:
        raise DlxError(
            3,
            "HASH_MISMATCH",
            f"size mismatch for {Path(path).name}: got {digest.size} bytes, expected {expect.size}",
            "the object was moved to quarantine and will not be retried",
        )
    if expect.sha256 and digest.sha256.lower() != expect.sha256.lower():
        raise DlxError(
            3,
            "HASH_MISMATCH",
            f"sha256 mismatch for {Path(path).name}: {digest.sha256} != {expect.sha256}",
            "the object was moved to quarantine and will not be retried",
        )
    if expect.sha512 and digest.sha512.lower() != expect.sha512.lower():
        raise DlxError(
            3,
            "HASH_MISMATCH",
            f"sha512 mismatch for {Path(path).name}",
            "the object was moved to quarantine and will not be retried",
        )
    return digest


class Quarantine:
    def __init__(self, directory: str):
        self.directory = directory

    def put(self, path: str | os.PathLike, label: str = "") -> str:
        directory = Path(self.directory)
        directory.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", label or "object")[:64] or "object"
        stamp = time.strftime("%Y%m%dT%H%M%S")
        target = directory / f"{stamp}-{safe}-{Path(path).name}"
        source = Path(path)
        try:
            os.replace(source, target)
        except OSError:
            shutil.copy2(source, target)
            try:
                source.unlink()
            except OSError:
                pass
        return str(target)


__all__ = ["Expect", "Digest", "hash_file", "check_file", "Quarantine", "valid_sha256", "valid_sha512"]
