"""Flow A orchestration (3.8).

The only place that knows the order of operations:

    private cache -> ecosystem read-only reuse -> single-flight ->
    policy selection -> probe -> download -> verify -> link -> audit
"""

from __future__ import annotations

import os
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import events, link
from .adapters import Object, Source
from .cache import Pool
from .config import Config
from .ecosystem import Finder, default_roots
from .errors import (
    LOCAL,
    VERIFICATION,
    DlxError,
    as_exit_error,
    classify,
    no_source,
)
from .fetch import Downloader, Job, build_plan, expect_for, probe
from .http_client import Client
from .locking import SingleFlight
from .observability import Audit, Manifest
from .selector import Selector
from .util import new_task_id, sanitize_name
from .verify import Quarantine, check_file


@dataclass
class FetchOptions:
    refresh: bool = False
    allow_unverified: bool = False
    link_mode: str = ""
    dest_dir: str = ""
    keep_only: bool = False


@dataclass
class Outcome:
    obj: Object
    blob_path: str = ""
    delivered: str = ""
    link_mode: str = ""
    size: int = 0
    hit: str = ""  # cache | ecosystem | network
    source: str = ""
    duration: float = 0.0
    unverified: bool = False


class Service:
    """Wires the modules together for one CLI invocation."""

    def __init__(self, cfg: Config, client: Client | None = None):
        self.cfg = cfg
        self.client = client or Client(cfg)
        self.pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        self.finder = Finder(default_roots(cfg.env, cfg.home, cfg.platform))
        self.selector = Selector(cfg, cfg.state_dir)
        self.downloader = Downloader(cfg, self.client)
        self.singleflight = SingleFlight(cfg.cache_dir)
        self.audit = Audit(cfg.cache_dir)
        self.manifest = Manifest(cfg.cache_dir)
        self.quarantine = Quarantine(str(Path(cfg.cache_dir) / "quarantine"))

    def close(self) -> None:
        self.selector.save()

    # ------------------------------------------------------------------
    def fetch_object(
        self,
        obj: Object,
        dest: str = "",
        emitter: events.Emitter | None = None,
        opts: FetchOptions | None = None,
    ) -> Outcome:
        opts = opts or FetchOptions()
        emitter = emitter or events.Emitter()
        link_mode = opts.link_mode or self.cfg.link_mode
        sha = (obj.sha256 or "").lower()
        size = obj.size

        # 1. Private pool.
        if sha and not opts.refresh and self.pool.has(sha, size):
            self.pool.touch(sha)
            outcome = Outcome(obj=obj, blob_path=str(self.pool.blob_path(sha)), size=size, hit="cache", source="cache")
            emitter.emit(events.Event(phase=events.CACHE_HIT, bytes_total=size, source="cache", code=events.CACHE_HIT_CODE))
            self._deliver(obj, outcome.blob_path, dest, link_mode, emitter, outcome, opts)
            self.audit.write("cache_hit", obj=obj.key(), source="cache", size=size, hit="cache")
            return outcome

        # 2. Ecosystem read-only reuse.
        if sha and not opts.refresh:
            hit = self.finder.find(sha256=obj.sha256, sha512=obj.sha512, filename=Path(obj.filename).name if obj.filename else "", size=size)
            if hit:
                emitter.emit(events.Event(phase=events.CACHE_HIT, bytes_total=hit.size, source=hit.source, code=events.CACHE_HIT_CODE))
                outcome = Outcome(obj=obj, blob_path=hit.path, size=hit.size, hit="ecosystem", source=hit.source)
                if not dest or opts.keep_only:
                    self._import_blob(hit.path, hit.sha256, hit.size, obj)
                self._deliver(obj, hit.path, dest, link_mode, emitter, outcome, opts)
                self.audit.write("ecosystem_reuse", obj=obj.key(), source=hit.source, size=hit.size, hit="ecosystem")
                return outcome

        # 3. Cross-process single flight.
        lease = self.singleflight.acquire(obj.key())
        try:
            if not lease.holder:
                emitter.emit(events.Event(phase=events.WAITING, bytes_total=size, source="singleflight"))
                lease.wait(lambda ev: emitter.emit_join(ev))
                if sha and self.pool.has(sha, size):
                    self.pool.touch(sha)
                    outcome = Outcome(obj=obj, blob_path=str(self.pool.blob_path(sha)), size=size, hit="cache", source="cache")
                    emitter.emit(events.Event(phase=events.CACHE_HIT, bytes_total=size, source="cache", code=events.CACHE_HIT_CODE))
                    self._deliver(obj, outcome.blob_path, dest, link_mode, emitter, outcome, opts)
                    return outcome
                raise no_source(
                    f"another dlx process finished without producing {obj.key()}",
                    "retry, or inspect `dlx cache verify`",
                )

            lease.attach(emitter)
            emitter.emit(events.Event(phase=events.CACHE_MISS, bytes_total=size, code=events.CACHE_MISS_CODE))
            outcome = self._fetch_from_sources(obj, dest, emitter, opts, link_mode)
            emitter.emit(
                events.Event(
                    phase=events.DONE,
                    bytes_done=outcome.size,
                    bytes_total=outcome.size,
                    source=outcome.source,
                    code=events.OK_CODE,
                )
            )
            return outcome
        except BaseException as exc:
            code = exc.kind if isinstance(exc, DlxError) else "ERROR"
            emitter.emit(events.Event(phase=events.ERROR, bytes_total=size, source="", code=code))
            raise
        finally:
            lease.release()

    # ------------------------------------------------------------------
    def _fetch_from_sources(
        self,
        obj: Object,
        dest: str,
        emitter: events.Emitter,
        opts: FetchOptions,
        link_mode: str,
    ) -> Outcome:
        ordered = self.selector.ordered(obj.sources)
        previous = ""
        first_error: BaseException | None = None
        for index, source in enumerate(ordered):
            if index > 0 and first_error is not None:
                emitter.emit(
                    events.Event(
                        phase=events.FALLBACK,
                        bytes_total=obj.size,
                        source=source.host,
                        code=_error_kind(first_error),
                        fallback_from=previous,
                    )
                )
                # N05: switching source must leave a trace in the audit log too.
                self.audit.write(
                    "source_fallback",
                    obj=obj.key(),
                    source=source.host,
                    code=_error_kind(first_error),
                    detail=f"fallback_from={previous}; reason={first_error}",
                )
            previous = source.host
            try:
                outcome = self._fetch_one(obj, source, dest, emitter, opts, link_mode)
            except BaseException as exc:  # noqa: BLE001 - classified below
                first_error = exc
                if not self.selector.allow_fallback(classify(exc)) or index == len(ordered) - 1:
                    raise
                continue
            if outcome.duration > 0:
                self.selector.record_transfer(source, outcome.size / outcome.duration)
            return outcome
        raise first_error if first_error else no_source(f"no source produced {obj.key()}")

    def _fetch_one(
        self,
        obj: Object,
        source: Source,
        dest: str,
        emitter: events.Emitter,
        opts: FetchOptions,
        link_mode: str,
    ) -> Outcome:
        emitter.emit(events.Event(phase=events.PROBING, bytes_total=obj.size, source=source.host))
        started = time.monotonic()
        try:
            probed = probe(self.client, source)
        except BaseException as exc:  # noqa: BLE001
            self.selector.record_probe(source, 0.0, False)
            raise as_exit_error(exc)
        self.selector.record_probe(source, time.monotonic() - started, True)
        if obj.size <= 0 and probed.size > 0:
            obj.size = probed.size
        plan = build_plan(probed.size, probed.accept_ranges, probed.etag, self.cfg)
        emitter.emit(events.Event(phase=events.PLANNED, bytes_total=probed.size, source=source.host))

        tmp_name = sanitize_name(Path(obj.filename).name if obj.filename else "object")
        tmp_path = str(Path(self.cfg.cache_dir) / "tmp" / f"{tmp_name}-{new_task_id('')}.part")
        sidecar_path = tmp_path + ".dlx-state"

        try:
            result = self.downloader.run(
                Job(source=source, plan=plan, tmp_path=tmp_path, sidecar_path=sidecar_path, emitter=emitter)
            )
        except BaseException as exc:  # noqa: BLE001
            _cleanup(tmp_path, sidecar_path)
            if "ignored the Range request" in str(exc) and not plan.single:
                plan = build_plan(probed.size, False, probed.etag, self.cfg)
                try:
                    result = self.downloader.run(
                        Job(source=source, plan=plan, tmp_path=tmp_path, sidecar_path=sidecar_path, emitter=emitter)
                    )
                except BaseException as retry_exc:  # noqa: BLE001
                    _cleanup(tmp_path, sidecar_path)
                    raise as_exit_error(retry_exc)
            else:
                raise as_exit_error(exc)

        emitter.emit(events.Event(phase=events.VERIFYING, bytes_done=result.bytes, bytes_total=probed.size, source=source.host))
        expect = expect_for(obj)
        try:
            digest = check_file(tmp_path, expect)
        except DlxError as exc:
            if exc.kind == "HASH_MISSING":
                if opts.allow_unverified and dest:
                    Path(dest).parent.mkdir(parents=True, exist_ok=True)
                    os.replace(tmp_path, dest)
                    emitter.emit(events.Event(phase=events.LINKING, bytes_total=result.bytes, source=source.host, code=events.UNVERIFIED))
                    return Outcome(
                        obj=obj,
                        delivered=dest,
                        size=result.bytes,
                        hit="network",
                        source=source.host,
                        duration=time.monotonic() - started,
                        unverified=True,
                    )
                _cleanup(tmp_path, sidecar_path)
                raise DlxError(
                    3,
                    "HASH_MISSING",
                    f"{obj.key()}: no expected digest is available",
                    "add --sha256, or allow unverified delivery for this object",
                ) from exc
            quarantined = ""
            try:
                quarantined = self.quarantine.put(tmp_path, Path(obj.filename).name if obj.filename else obj.key())
            except OSError:
                pass
            _cleanup(sidecar_path)
            hint = "the object was moved to quarantine and will not be retried (hash mismatch)"
            if quarantined:
                hint = f"quarantined at {quarantined}; downloads are never retried on hash mismatch"
            raise DlxError(3, "HASH_MISMATCH", exc.message, hint) from exc
        except OSError as exc:
            _cleanup(tmp_path, sidecar_path)
            raise as_exit_error(exc)

        try:
            if opts.refresh:
                self.pool.replace(tmp_path, digest.sha256, digest.size)
            else:
                self.pool.commit(tmp_path, digest.sha256, digest.size)
        except DlxError:
            _cleanup(tmp_path, sidecar_path)
            raise
        except OSError as exc:
            _cleanup(tmp_path, sidecar_path)
            raise as_exit_error(exc)

        self.pool.put_ref(obj.ref_name(), digest.sha256, digest.size)
        outcome = Outcome(
            obj=obj,
            blob_path=str(self.pool.blob_path(digest.sha256)),
            size=digest.size,
            hit="network",
            source=source.host,
            duration=time.monotonic() - started,
        )
        self._deliver(obj, outcome.blob_path, dest, link_mode, emitter, outcome, opts)
        self.audit.write(
            "download",
            obj=obj.key(),
            source=source.host,
            size=digest.size,
            duration_ms=int(outcome.duration * 1000),
            hit="network",
            link_mode=outcome.link_mode,
            level="L1",
        )
        return outcome

    # ------------------------------------------------------------------
    def _deliver(
        self,
        obj: Object,
        blob_path: str,
        dest: str,
        link_mode: str,
        emitter: events.Emitter,
        outcome: Outcome,
        opts: FetchOptions,
    ) -> None:
        if not dest or opts.keep_only:
            return
        emitter.emit(events.Event(phase=events.LINKING, bytes_total=outcome.size, source=outcome.source))
        try:
            result = link.deliver(blob_path, dest, link_mode)
        except OSError as exc:
            if link_mode in (link.MODE_REFLINK, link.MODE_HARDLINK):
                raise DlxError(
                    2,
                    "CONFIG_ERROR",
                    f"cache.link_mode={link_mode} cannot be satisfied for {dest}",
                    "use cache.link_mode=auto so dlx can degrade to hardlink/copy and emit LINK_FALLBACK",
                ) from exc
            raise as_exit_error(exc) from exc
        outcome.delivered = dest
        outcome.link_mode = result.mode
        if result.fallback:
            emitter.emit(
                events.Event(
                    phase=events.LINKING,
                    bytes_total=outcome.size,
                    source=outcome.source,
                    code=events.LINK_FALLBACK,
                    fallback_from=link_mode,
                )
            )
            self.audit.write(
                "link_fallback",
                obj=obj.key(),
                detail=result.reason,
                link_mode=result.mode,
                size=outcome.size,
            )
        self.pool.record_link(blob_path, dest, result.mode, outcome.size)
        # Delivered artifacts are tracked in the link table, not the environment
        # manifest: `dlx rollback` must never delete a user's downloaded files.

    def invalidate(self, name_prefix: str) -> int:
        """Escape valve for `--refresh-package`: drop refs and unreferenced blobs."""
        removed = self.pool.remove_refs(name_prefix)
        self.pool.collect_unreferenced()
        return len(removed)

    def _import_blob(self, path: str, sha: str, size: int, obj: Object) -> None:
        if not sha or self.pool.has(sha, size):
            return
        tmp = Path(self.cfg.cache_dir) / "tmp" / f"import-{new_task_id('')}.part"
        shutil.copyfile(path, tmp)
        try:
            digest = check_file(tmp, expect_for(obj))
            self.pool.commit(tmp, digest.sha256, digest.size)
            self.pool.put_ref(obj.ref_name(), digest.sha256, digest.size)
        finally:
            _cleanup(str(tmp))


def _error_kind(exc: BaseException) -> str:
    if isinstance(exc, DlxError):
        return exc.kind
    return "ERROR"


def _cleanup(*paths: str) -> None:
    for path in paths:
        if not path:
            continue
        try:
            os.unlink(path)
        except OSError:
            pass


__all__ = ["Service", "FetchOptions", "Outcome", "LOCAL", "VERIFICATION"]
