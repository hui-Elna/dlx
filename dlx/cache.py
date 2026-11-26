"""M5b — the private content-addressed pool.

Layout (mirrors the HuggingFace hub cache, so humans can reason about it):

    blobs/<sha256>          content-addressed physical objects
    snapshots/              logical views (reserved)
    refs/                   named references that pin blobs against GC
    trees/<repo>@<rev>.json immutable tree manifests
    no_exist/               negative cache with a shorter TTL than metadata

The pool owns its directory. A missing owner marker or an unknown
``format_version`` is a hard refusal, never a best-effort parse (N03/R10).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from .errors import DlxError
from .locking import FileLock
from .util import atomic_write

FORMAT_VERSION = 1
OWNER = "dlx"

DIRECTORIES = (
    "blobs",
    "snapshots",
    "refs",
    "trees",
    "no_exist",
    "tmp",
    "quarantine",
    "state",
    "index",
    "locks",
    "events",
)


class CacheFormatError(DlxError):
    def __init__(self, message: str):
        super().__init__(
            2,
            "FORMAT_VERSION_MISMATCH",
            message,
            "point cache.dir elsewhere or move the directory; dlx never guesses at an unknown cache format",
        )


@dataclass
class BlobEntry:
    sha: str
    size: int
    mtime: float


class Pool:
    def __init__(self, root: str | os.PathLike, max_size: int):
        self.root = Path(root)
        self.max_size = max_size

    # ------------------------------------------------------------------
    # Layout / marker
    # ------------------------------------------------------------------
    @classmethod
    def open(cls, root: str | os.PathLike, max_size: int) -> "Pool":
        pool = cls(root, max_size)
        pool.ensure()
        return pool

    @property
    def marker_path(self) -> Path:
        return self.root / "marker.json"

    def ensure(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        if self.marker_path.exists():
            try:
                marker = json.loads(self.marker_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise CacheFormatError(f"unreadable marker in {self.root}") from exc
            if marker.get("owner") != OWNER or marker.get("format_version") != FORMAT_VERSION:
                raise CacheFormatError(
                    f"unsupported cache format in {self.root}: "
                    f"owner={marker.get('owner')!r} format_version={marker.get('format_version')!r}"
                )
            self._ensure_dirs()
            return
        existing = [p for p in self.root.iterdir() if p.name != "marker.json"]
        if existing:
            raise CacheFormatError(
                f"{self.root} already contains data but has no dlx marker; refusing to reuse it"
            )
        self._ensure_dirs()
        payload = {
            "owner": OWNER,
            "format_version": FORMAT_VERSION,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        atomic_write(self.marker_path, (json.dumps(payload, indent=2) + "\n").encode())

    def _ensure_dirs(self) -> None:
        for name in DIRECTORIES:
            (self.root / name).mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Blobs
    # ------------------------------------------------------------------
    def blob_path(self, sha: str) -> Path:
        return self.root / "blobs" / sha.lower()

    def has(self, sha: str, size: int | None = None) -> bool:
        if not sha:
            return False
        path = self.blob_path(sha)
        try:
            stat = path.stat()
        except OSError:
            return False
        if not path.is_file():
            return False
        return not size or stat.st_size == size

    def stat_blob(self, sha: str) -> int | None:
        try:
            return self.blob_path(sha).stat().st_size
        except OSError:
            return None

    def open_blob(self, sha: str):
        return open(self.blob_path(sha), "rb")

    def touch(self, sha: str) -> None:
        try:
            os.utime(self.blob_path(sha), None)
        except OSError:
            pass

    def commit(self, tmp_path: str | os.PathLike, sha: str, size: int) -> Path:
        tmp = Path(tmp_path)
        dst = self.blob_path(sha)
        if size:
            actual = tmp.stat().st_size
            if actual != size:
                raise DlxError(3, "HASH_MISMATCH", f"refusing to commit {tmp.name}: {actual} != {size}")
        if dst.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
            self.touch(sha)
            return dst
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.replace(tmp, dst)
        return dst

    def replace(self, tmp_path: str | os.PathLike, sha: str, size: int) -> Path:
        tmp = Path(tmp_path)
        dst = self.blob_path(sha)
        if size:
            actual = tmp.stat().st_size
            if actual != size:
                raise DlxError(3, "HASH_MISMATCH", f"refusing to replace {tmp.name}: {actual} != {size}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            dst.unlink()
        except OSError:
            pass
        os.replace(tmp, dst)
        return dst

    def verify(self, sha: str) -> None:
        digest = hashlib.sha256()
        with open(self.blob_path(sha), "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
        if digest.hexdigest().lower() != sha.lower():
            raise DlxError(3, "CACHE_CORRUPT", f"blob {sha} hashes to {digest.hexdigest()}")

    def blobs(self) -> list[BlobEntry]:
        directory = self.root / "blobs"
        out: list[BlobEntry] = []
        try:
            entries = list(directory.iterdir())
        except OSError:
            return out
        for entry in entries:
            try:
                if entry.is_file():
                    stat = entry.stat()
                    out.append(BlobEntry(entry.name, stat.st_size, stat.st_mtime))
            except OSError:
                continue
        return out

    def usage(self) -> tuple[int, int]:
        blobs = self.blobs()
        return sum(b.size for b in blobs), len(blobs)

    # ------------------------------------------------------------------
    # Refs / links
    # ------------------------------------------------------------------
    def _ref_path(self, name: str) -> Path:
        digest = hashlib.sha256(name.encode()).hexdigest()
        return self.root / "refs" / f"{digest}.json"

    def put_ref(self, name: str, sha: str, size: int) -> None:
        payload = {
            "name": name,
            "sha256": sha.lower(),
            "size": size,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        atomic_write(self._ref_path(name), (json.dumps(payload) + "\n").encode())

    def list_refs(self) -> list[dict]:
        out = []
        try:
            entries = list((self.root / "refs").glob("*.json"))
        except OSError:
            return out
        for path in entries:
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if payload.get("sha256"):
                out.append(payload)
        out.sort(key=lambda r: r.get("name", ""))
        return out

    def remove_refs(self, pattern: str) -> list[dict]:
        removed = []
        for ref in self.list_refs():
            name = ref.get("name", "")
            if name == pattern or name.startswith(pattern):
                try:
                    self._ref_path(name).unlink()
                except OSError:
                    continue
                removed.append(ref)
        return removed

    def record_link(self, blob: str, target: str, mode: str, size: int) -> None:
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "blob": blob,
            "target": target,
            "mode": mode,
            "size": size,
        }
        path = self.root / "state" / "links.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload) + "\n")

    def links(self) -> list[dict]:
        path = self.root / "state" / "links.jsonl"
        if not path.exists():
            return []
        out = []
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out

    # ------------------------------------------------------------------
    # Trees (immutable per revision)
    # ------------------------------------------------------------------
    def _tree_path(self, repo: str, revision: str) -> Path:
        safe_repo = repo.replace("/", "__").replace("\\", "__").replace(":", "_")
        safe_rev = revision.replace("/", "_").replace("\\", "_").replace(":", "_")
        return self.root / "trees" / f"{safe_repo}@{safe_rev}.json"

    def put_tree(self, repo: str, revision: str, files: list[dict]) -> None:
        path = self._tree_path(repo, revision)
        if path.exists():
            return  # immutable: revisions never change
        payload = {
            "repo": repo,
            "revision": revision,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "files": files,
        }
        atomic_write(path, (json.dumps(payload, indent=2) + "\n").encode())

    def get_tree(self, repo: str, revision: str) -> dict | None:
        path = self._tree_path(repo, revision)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def trees(self) -> list[dict]:
        out = []
        for path in (self.root / "trees").glob("*.json"):
            try:
                out.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
        return out

    # ------------------------------------------------------------------
    # Negative cache
    # ------------------------------------------------------------------
    @property
    def _negative_path(self) -> Path:
        return self.root / "no_exist" / "missing.json"

    def _load_negative(self) -> dict[str, float]:
        try:
            payload = json.loads(self._negative_path.read_text(encoding="utf-8"))
            return {str(k): float(v) for k, v in payload.get("entries", {}).items()}
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            return {}

    def _save_negative(self, entries: dict[str, float]) -> None:
        atomic_write(self._negative_path, (json.dumps({"entries": entries}, indent=2) + "\n").encode())

    def mark_missing(self, key: str) -> None:
        entries = self._load_negative()
        entries[key] = time.time()
        self._save_negative(entries)

    def is_missing(self, key: str, ttl: float) -> bool:
        stamp = self._load_negative().get(key)
        return stamp is not None and (time.time() - stamp) < ttl

    def clear_missing(self, key: str) -> None:
        entries = self._load_negative()
        if key in entries:
            entries.pop(key)
            self._save_negative(entries)

    # ------------------------------------------------------------------
    # GC
    # ------------------------------------------------------------------
    def _with_gc_lock(self, func):
        lock = FileLock(self.root / "locks" / "gc.lock", blocking=True, timeout=10.0)
        if not lock.acquire():
            raise DlxError(5, "PERMISSION_DENIED", "another dlx process is running cache GC; try again")
        try:
            return func()
        finally:
            lock.release()

    def _pinned(self) -> set[str]:
        return {ref["sha256"] for ref in self.list_refs() if ref.get("sha256")}

    def prune(self, keep: set[str] | None = None, dry_run: bool = False) -> dict:
        keep = keep or set()

        def run() -> dict:
            blobs = self.blobs()
            total = sum(b.size for b in blobs)
            result = {"scanned": len(blobs), "removed": 0, "freed": 0, "total": total, "remaining": total}
            if self.max_size <= 0:
                return result
            pinned = self._pinned()
            for blob in sorted(blobs, key=lambda b: b.mtime):
                if total <= self.max_size:
                    break
                if blob.sha in pinned or blob.sha in keep:
                    continue
                if not dry_run:
                    try:
                        self.blob_path(blob.sha).unlink()
                    except OSError:
                        continue
                total -= blob.size
                result["removed"] += 1
                result["freed"] += blob.size
            result["remaining"] = total
            return result

        return self._with_gc_lock(run)

    def collect_unreferenced(self, keep: set[str] | None = None, dry_run: bool = False) -> dict:
        keep = keep or set()

        def run() -> dict:
            blobs = self.blobs()
            total = sum(b.size for b in blobs)
            result = {"scanned": len(blobs), "removed": 0, "freed": 0, "total": total, "remaining": total}
            pinned = self._pinned()
            for blob in blobs:
                if blob.sha in pinned or blob.sha in keep:
                    continue
                if not dry_run:
                    try:
                        self.blob_path(blob.sha).unlink()
                    except OSError:
                        continue
                total -= blob.size
                result["removed"] += 1
                result["freed"] += blob.size
            result["remaining"] = total
            return result

        return self._with_gc_lock(run)

    def wipe(self) -> None:
        """Remove the whole cache directory (used by tests only)."""
        shutil.rmtree(self.root, ignore_errors=True)


__all__ = ["Pool", "CacheFormatError", "BlobEntry", "FORMAT_VERSION"]
