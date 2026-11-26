"""M5a — read-only reuse of other tools' caches.

dlx never writes into the HuggingFace hub cache, the uv cache or the pnpm store
(N01/R9). Every open here is read-only, and a candidate is only reused after its
digest has been verified.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class EcosystemRoot:
    name: str
    path: str
    kind: str  # hf | uv | pnpm


@dataclass
class RootStatus:
    name: str
    path: str
    exists: bool
    entries: int


@dataclass
class Hit:
    path: str
    sha256: str
    size: int
    source: str


def _add(roots: list[EcosystemRoot], name: str, kind: str, path: str) -> None:
    if not path:
        return
    if not os.path.isdir(path):
        return
    resolved = os.path.abspath(path)
    for root in roots:
        if os.path.normcase(root.path) == os.path.normcase(resolved):
            return
    roots.append(EcosystemRoot(name, path, kind))


def default_roots(env: dict[str, str], home: str, platform: str) -> list[EcosystemRoot]:
    roots: list[EcosystemRoot] = []
    # HuggingFace hub cache
    if env.get("HF_HUB_CACHE"):
        _add(roots, "hf-hub", "hf", env["HF_HUB_CACHE"])
    elif env.get("HF_HOME"):
        _add(roots, "hf-hub", "hf", os.path.join(env["HF_HOME"], "hub"))
    else:
        _add(roots, "hf-hub", "hf", os.path.join(home, ".cache", "huggingface", "hub"))

    # uv cache
    if env.get("UV_CACHE_DIR"):
        _add(roots, "uv", "uv", env["UV_CACHE_DIR"])
    elif platform == "win32" and env.get("LOCALAPPDATA"):
        _add(roots, "uv", "uv", os.path.join(env["LOCALAPPDATA"], "uv", "cache"))
    elif env.get("XDG_CACHE_HOME"):
        _add(roots, "uv", "uv", os.path.join(env["XDG_CACHE_HOME"], "uv"))
    else:
        _add(roots, "uv", "uv", os.path.join(home, ".cache", "uv"))

    # pnpm content-addressable store
    if env.get("npm_config_store_dir"):
        _add(roots, "pnpm", "pnpm", env["npm_config_store_dir"])
    if env.get("PNPM_STORE_DIR"):
        _add(roots, "pnpm", "pnpm", env["PNPM_STORE_DIR"])
    if platform == "win32" and env.get("LOCALAPPDATA"):
        _add(roots, "pnpm", "pnpm", os.path.join(env["LOCALAPPDATA"], "pnpm", "store"))
    _add(roots, "pnpm", "pnpm", os.path.join(home, ".local", "share", "pnpm", "store"))
    _add(roots, "pnpm", "pnpm", os.path.join(home, ".pnpm-store"))
    return roots


class Finder:
    """Searches ecosystem caches read-only."""

    def __init__(self, roots: list[EcosystemRoot]):
        self.roots = roots
        self._walk_cache: dict[tuple[str, str], list[str]] = {}

    def statuses(self) -> list[RootStatus]:
        out = []
        for root in self.roots:
            exists = os.path.isdir(root.path)
            count = 0
            if exists:
                try:
                    count = len(os.listdir(root.path))
                except OSError:
                    count = 0
            out.append(RootStatus(root.name, root.path, exists, count))
        return out

    def find(self, sha256: str = "", sha512: str = "", filename: str = "", size: int = 0) -> Hit | None:
        if not sha256 and not sha512:
            return None
        for root in self.roots:
            if root.kind == "hf":
                hit = self._find_hf(root, sha256, size)
                if hit:
                    return hit
            elif root.kind == "pnpm":
                hit = self._find_hash_named(root, sha256, sha512, size)
                if hit:
                    return hit
        if filename:
            for root in self.roots:
                if root.kind not in ("uv", "pnpm"):
                    continue
                for candidate in self._scan_by_name(root, filename):
                    hit = _verify_candidate(candidate, sha256, sha512, size, root.name)
                    if hit:
                        return hit
        return None

    def _find_hf(self, root: EcosystemRoot, sha256: str, size: int) -> Hit | None:
        if not sha256:
            return None
        base = Path(root.path)
        candidates: list[Path] = []
        for prefix in ("models--*--*", "datasets--*--*"):
            candidates.extend(base.glob(os.path.join(prefix, "blobs", sha256)))
        candidates.append(base / "blobs" / sha256)
        for path in candidates:
            hit = _verify_candidate(str(path), sha256, "", size, root.name)
            if hit:
                return hit
        return None

    def _find_hash_named(self, root: EcosystemRoot, sha256: str, sha512: str, size: int) -> Hit | None:
        digest = (sha512 or sha256 or "").lower()
        if len(digest) < 4:
            return None
        base = Path(root.path)
        patterns = [
            base / "v*" / "files" / digest[:2] / digest[2:],
            base / "files" / digest[:2] / digest[2:],
        ]
        for pattern in patterns:
            for path in base.glob(str(pattern.relative_to(base))):
                hit = _verify_candidate(str(path), sha256, sha512, size, root.name)
                if hit:
                    return hit
        hit = _verify_candidate(str(base / digest), sha256, sha512, size, root.name)
        return hit

    def _scan_by_name(self, root: EcosystemRoot, filename: str) -> list[str]:
        key = (root.path, filename)
        if key in self._walk_cache:
            return self._walk_cache[key]
        found: list[str] = []
        budget = 200_000
        base_depth = len(Path(root.path).parts)
        for dirpath, dirnames, filenames in os.walk(root.path):
            budget -= len(filenames) + len(dirnames)
            if budget <= 0:
                break
            depth = len(Path(dirpath).parts) - base_depth
            if depth >= 6:
                dirnames[:] = []
            if filename in filenames:
                found.append(os.path.join(dirpath, filename))
        self._walk_cache[key] = found
        return found


def _hash_file(path: str) -> tuple[str, str]:
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    with open(path, "rb") as handle:  # read-only by construction
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha256.update(block)
            sha512.update(block)
    return sha256.hexdigest(), sha512.hexdigest()


def _verify_candidate(path: str, sha256: str, sha512: str, size: int, source: str) -> Hit | None:
    try:
        stat = os.stat(path)
    except OSError:
        return None
    if not os.path.isfile(path):
        return None
    if size and stat.st_size != size:
        return None
    try:
        got256, got512 = _hash_file(path)
    except OSError:
        return None
    if sha256 and got256.lower() != sha256.lower():
        return None
    if sha512 and got512.lower() != sha512.lower():
        return None
    return Hit(path=path, sha256=got256, size=stat.st_size, source=source)


__all__ = ["EcosystemRoot", "RootStatus", "Hit", "Finder", "default_roots"]
