"""Delivery: reflink > hardlink > copy, same volume only.

Every degradation is reported so the caller can emit ``LINK_FALLBACK`` (N04/R8).
Silent copies are forbidden because they double disk usage on Windows and the
user must be told.
"""

from __future__ import annotations

import errno
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from .util import same_volume

MODE_REFLINK = "reflink"
MODE_HARDLINK = "hardlink"
MODE_COPY = "copy"


@dataclass
class LinkResult:
    mode: str
    fallback: bool
    reason: str = ""


def _reflink(src: Path, dst: Path) -> bool:
    """Try a copy-on-write clone. Only Linux exposes it through stdlib syscalls."""
    if os.name != "posix":
        return False
    try:
        import fcntl
        import struct
    except ImportError:
        return False
    ficlone = 0x40049409  # _IOW(0x94, 9, int)
    try:
        with open(src, "rb") as source, open(dst, "wb") as target:
            fcntl.ioctl(target.fileno(), ficlone, struct.pack("i", source.fileno()))
        return True
    except (OSError, ValueError):
        try:
            dst.unlink()
        except OSError:
            pass
        return False


def _copy(src: Path, dst: Path) -> None:
    with open(src, "rb") as source, open(dst, "wb") as target:
        for block in iter(lambda: source.read(1 << 20), b""):
            target.write(block)
        target.flush()
        os.fsync(target.fileno())


def deliver(blob_path: str | os.PathLike, target: str | os.PathLike, requested: str = "auto") -> LinkResult:
    src = Path(blob_path)
    dst = Path(target)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        try:
            dst.unlink()
        except OSError as exc:
            raise OSError(exc.errno, f"cannot replace {dst}: {exc.strerror}") from exc

    if requested == MODE_COPY:
        _copy(src, dst)
        return LinkResult(MODE_COPY, False)

    if requested == MODE_REFLINK:
        if _reflink(src, dst):
            return LinkResult(MODE_REFLINK, False)
        raise OSError(errno.EOPNOTSUPP, "reflink is not supported on this filesystem")

    if requested == MODE_HARDLINK:
        os.link(src, dst)
        return LinkResult(MODE_HARDLINK, False)

    # auto
    same = same_volume(src, dst)
    reason = ""
    if same:
        if _reflink(src, dst):
            return LinkResult(MODE_REFLINK, False)
        try:
            os.link(src, dst)
            return LinkResult(MODE_HARDLINK, True, "reflink unavailable on this filesystem")
        except OSError as exc:
            reason = f"hardlink failed: {exc.strerror or exc}"
    else:
        reason = "cross-volume delivery requires a copy"
    _copy(src, dst)
    return LinkResult(MODE_COPY, True, reason)


def content_sha256(path: str | os.PathLike) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


__all__ = ["deliver", "LinkResult", "MODE_REFLINK", "MODE_HARDLINK", "MODE_COPY", "content_sha256"]
