"""M2 — adapters.

Exactly three adapters exist in the MVP (F01): ``http``, ``pip`` and ``hf``.
Adapters only resolve logical objects into candidate URLs plus the expected
digest; they never download.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import quote, urljoin, urlsplit

from . import events
from .cache import Pool
from .config import Config, TIER_OFFICIAL, TIER_PARTNER, host_of
from .errors import DlxError, as_exit_error, no_source, usage
from .http_client import Client
from .verify import valid_sha256, valid_sha512


@dataclass
class Source:
    id: str
    url: str
    host: str
    tier: str
    index: str = ""
    explicit: bool = False
    auth_scope: str = ""


@dataclass
class Object:
    kind: str
    name: str
    version: str = ""
    digest: str = ""
    filename: str = ""
    size: int = 0
    sha256: str = ""
    sha512: str = ""
    unverified: bool = False
    sources: list[Source] = field(default_factory=list)
    media_type: str = ""

    def key(self) -> str:
        if self.kind == "pip":
            name = _normalize_pip_name(self.name)
            return f"pip:{name}=={self.version}" if self.version else f"pip:{name}"
        if self.kind == "hf":
            return f"hf:{self.name}@{self.version}/{self.filename}"
        if self.kind == "http":
            if self.sha256:
                return "http:sha256:" + self.sha256.lower()
            seed = self.sources[0].url if self.sources else self.name
            return "http:url:" + hashlib.sha256(seed.encode()).hexdigest()[:32]
        return f"{self.kind}:{self.name}"

    def ref_name(self) -> str:
        if self.kind == "http" and self.sha256:
            return f"http:{self.filename}"
        return self.key()


@dataclass
class Request:
    arg: str
    version: str = ""
    sha256: str = ""
    sha512: str = ""
    paths: list[str] = field(default_factory=list)
    allow_unverified: bool = False
    dest_dir: str = ""


# ---------------------------------------------------------------------------
# http adapter
# ---------------------------------------------------------------------------


class HTTPAdapter:
    kind = "http"

    def __init__(self, cfg: Config, client: Client, pool: Pool):
        self.cfg = cfg
        self.client = client
        self.pool = pool

    def resolve(self, req: Request) -> list[Object]:
        raw = (req.arg or "").strip()
        if not raw:
            raise usage("missing URL", "usage: dlx get <url> [--sha256 HEX] [--output FILE]")
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise usage(f"invalid URL {raw!r}", "only http(s) URLs are supported")
        if req.sha256 and not valid_sha256(req.sha256):
            raise usage("--sha256 expects 64 hex characters")
        if req.sha512 and not valid_sha512(req.sha512):
            raise usage("--sha512 expects 128 hex characters")
        filename = Path(parts.path).name or "download"
        obj = Object(
            kind="http",
            name=raw,
            filename=filename,
            sha256=(req.sha256 or "").lower(),
            sha512=(req.sha512 or "").lower(),
            unverified=not (req.sha256 or req.sha512),
            sources=[
                Source(
                    id=f"http/{host_of(raw) or 'unknown'}",
                    url=raw,
                    host=host_of(raw),
                    tier=TIER_OFFICIAL,
                    explicit=True,
                    auth_scope="user-url",
                )
            ],
        )
        return [obj]


# ---------------------------------------------------------------------------
# pip adapter
# ---------------------------------------------------------------------------

_ANCHOR_RE = re.compile(r'(?is)<a\s+[^>]*href\s*=\s*"([^"]+)"[^>]*>(.*?)</a>')
_TAG_RE = re.compile(r"<[^>]+>")
_SHA256_FRAG = re.compile(r"(?i)#sha256=([a-f0-9]{64})")


@dataclass
class SimpleFile:
    filename: str
    url: str
    sha256: str = ""
    size: int = 0
    yanked: bool = False


@dataclass
class SimplePage:
    files: dict[str, SimpleFile]


def parse_requirement(raw: str) -> tuple[str, str, list[str]]:
    """Return (normalized name, specifier, extras)."""
    raw = (raw or "").strip()
    if not raw:
        raise usage("empty requirement", "usage: dlx pip install <requirement>")
    if "://" in raw:
        raise usage(f"unsupported requirement {raw!r}", "use `dlx get` for direct URLs")
    spec = ""
    name_part = raw
    match = re.search(r"[<>=!~]", name_part)
    if match:
        spec = name_part[match.start() :].strip()
        name_part = name_part[: match.start()]
    extras: list[str] = []
    if "[" in name_part:
        start = name_part.index("[")
        end = name_part.find("]", start)
        if end < 0:
            raise usage(f"malformed extras in {raw!r}")
        extras = [e.strip() for e in name_part[start + 1 : end].split(",") if e.strip()]
        name_part = name_part[:start]
    name = _normalize_pip_name(name_part)
    if not name:
        raise usage(f"malformed requirement {raw!r}")
    return name, spec, extras


def _normalize_pip_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip().lower()).strip("-")


def _version_parts(version: str) -> tuple[list[int], int]:
    v = (version or "").strip().lower().lstrip("v")
    v = v.split("+", 1)[0]
    rank = 4
    numbers: list[int] = []
    current = ""
    i = 0
    while i < len(v):
        char = v[i]
        if char.isdigit():
            current += char
            i += 1
            continue
        if current:
            numbers.append(int(current))
            current = ""
        rest = v[i:]
        if rest.startswith("dev"):
            rank = 0
            break
        if rest.startswith("a") or rest.startswith("alpha"):
            rank = 1
            break
        if rest.startswith("b") or rest.startswith("beta"):
            rank = 2
            break
        if rest.startswith("rc") or rest.startswith("c"):
            rank = 3
            break
        i += 1
    if current:
        numbers.append(int(current))
    while len(numbers) < 4:
        numbers.append(0)
    return numbers, rank


def compare_versions(a: str, b: str) -> int:
    na, ra = _version_parts(a)
    nb, rb = _version_parts(b)
    for x, y in zip(na, nb):
        if x != y:
            return -1 if x < y else 1
    if ra != rb:
        return -1 if ra < rb else 1
    return 0


def spec_matches(version: str, spec: str) -> bool:
    spec = (spec or "").strip()
    if not spec:
        return True
    for clause in spec.split(","):
        clause = clause.strip()
        if not clause:
            continue
        op = ""
        for candidate in ("===", "==", "!=", ">=", "<=", "~=", ">", "<"):
            if clause.startswith(candidate):
                op = candidate
                break
        if not op:
            continue
        want = clause[len(op) :].strip().strip("*").strip()
        cmp = compare_versions(version, want)
        if op in ("==", "==="):
            ok = cmp == 0 or version.startswith(want)
        elif op == "!=":
            ok = cmp != 0
        elif op == ">=":
            ok = cmp >= 0
        elif op == "<=":
            ok = cmp <= 0
        elif op == ">":
            ok = cmp > 0
        elif op == "<":
            ok = cmp < 0
        else:  # ~=
            ok = cmp >= 0
            parts = want.split(".")
            if ok and len(parts) > 1:
                prefix = ".".join(parts[:-1])
                ok = version.startswith(prefix + ".") or version == prefix
        if not ok:
            return False
    return True


def version_from_filename(name: str, filename: str) -> str | None:
    # PyPI filenames use '-' and '_' interchangeably in the distribution name.
    normalized = filename.lower().translate({ord("_"): "-", ord("."): "-"})
    prefix = name + "-"
    if not normalized.startswith(prefix):
        return None
    rest = filename[len(prefix) :]
    if "-" in rest:
        return rest.split("-", 1)[0]
    for ext in (".tar.gz", ".zip", ".tar.bz2"):
        if rest.lower().endswith(ext):
            return rest[: -len(ext)]
    return None


def wheel_score(filename: str) -> int | None:
    lower = filename.lower()
    if lower.endswith(".whl"):
        parts = filename[:-4].split("-")
        if len(parts) < 5:
            return None
        python_tag, abi_tag, platform_tag = parts[-3], parts[-2], parts[-1]
        score = 100
        if platform_tag == "any":
            score += 40
        elif not _platform_matches(platform_tag):
            return None
        if _abi_matches(abi_tag):
            score += 20
        if _python_matches(python_tag):
            score += 30
        else:
            return None
        return score
    if lower.endswith((".tar.gz", ".zip")):
        return 10
    return None


def _platform_matches(tag: str) -> bool:
    tag = tag.lower()
    platform = sys.platform
    if platform == "win32":
        return any(t in tag for t in ("win_amd64", "win32", "win_arm64"))
    if platform == "darwin":
        return "macosx" in tag or "universal2" in tag
    if platform.startswith("linux"):
        return any(t in tag for t in ("linux", "manylinux", "musllinux"))
    return tag == "any"


def _abi_matches(tag: str) -> bool:
    tag = tag.lower()
    if tag in ("none", "abi3") or tag.startswith("abi"):
        return True
    return tag.startswith("cp3") or tag.startswith("py3")


def _python_matches(tag: str) -> bool:
    tag = tag.lower()
    minor = sys.version_info[1]
    compact = f"cp3{minor}"
    for part in tag.split("."):
        if part.startswith("py3") or part.startswith("py2"):
            return True
        if part == compact:
            return True
    return False


class PipAdapter:
    kind = "pip"

    def __init__(self, cfg: Config, client: Client, pool: Pool):
        self.cfg = cfg
        self.client = client
        self.pool = pool

    def resolve(self, req: Request) -> list[Object]:
        name, spec, _extras = parse_requirement(req.arg)
        best: dict[str, dict] = {}
        errors: list[str] = []
        for index in self.cfg.pip_indexes():
            if not self.cfg.source_allowed(index.tier, index.origin != "builtin", host_of(index.url)):
                continue
            try:
                page = fetch_simple_index(self.client, self.cfg, self.pool, index.url, name)
            except DlxError as exc:
                errors.append(f"{index.url}: {exc.message}")
                continue
            except Exception as exc:  # noqa: BLE001 - reported, never fatal here
                errors.append(f"{index.url}: {exc}")
                continue
            matched = False
            for filename, file in page.files.items():
                if file.yanked:
                    continue
                version = version_from_filename(name, filename)
                if not version or not spec_matches(version, spec):
                    continue
                score = wheel_score(filename)
                if score is None:
                    continue
                matched = True
                source = Source(
                    id=f"pip/{host_of(index.url) or 'unknown'}",
                    url=file.url,
                    host=host_of(file.url),
                    tier=index.tier,
                    index=index.url,
                    explicit=index.origin != "builtin",
                )
                entry = best.setdefault(
                    filename,
                    {"file": file, "version": version, "score": score, "sources": []},
                )
                entry["sources"].append(source)
            if matched:
                # Stop at the first index that can serve this requirement. Querying
                # every mirror for metadata is both slow and impolite (R4); a later
                # index is only consulted when earlier ones have nothing to offer.
                break
        if not best:
            hint = "index errors: " + "; ".join(errors) if errors else "no distribution matched"
            raise no_source(
                f"no candidate for {req.arg!r} in {len(self.cfg.pip_indexes())} index(es)",
                hint,
                kind=events.NOT_FOUND,
            )
        chosen = sorted(
            best.values(),
            key=lambda item: (_version_sort_key(item["version"]), item["score"], item["file"].filename),
            reverse=True,
        )[0]
        obj = Object(
            kind="pip",
            name=name,
            version=chosen["version"],
            filename=chosen["file"].filename,
            size=chosen["file"].size,
            sha256=chosen["file"].sha256.lower(),
            unverified=not chosen["file"].sha256,
            sources=chosen["sources"],
            digest=chosen["sources"][0].url if chosen["sources"] else "",
        )
        return [obj]


def _version_sort_key(version: str) -> tuple[list[int], int]:
    parts, rank = _version_parts(version)
    return parts, rank


def _index_cache_paths(pool: Pool, url: str) -> tuple[Path, Path]:
    digest = hashlib.sha256(url.encode()).hexdigest()[:32]
    directory = Path(pool.root) / "index"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"{digest}.meta.json", directory / f"{digest}.body"


def fetch_simple_index(
    client: Client, cfg: Config, pool: Pool, index_url: str, name: str, timeout: float = 20.0
) -> SimplePage:
    """Fetch `<index>/<name>/` with the 10-minute TTL and ETag conditional GET."""
    page_url = index_url.rstrip("/") + "/" + name + "/"
    meta_path, body_path = _index_cache_paths(pool, page_url)
    meta: dict = {}
    cached_body = b""
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {}
        if body_path.exists():
            try:
                cached_body = body_path.read_bytes()
            except OSError:
                cached_body = b""
        fetched_at = float(meta.get("fetched_at", 0))
        if cached_body and (__import__("time").time() - fetched_at) < cfg.metadata_ttl:
            return _parse_index(cached_body, meta.get("content_type", ""), page_url)

    headers = {"Accept": "application/vnd.pypi.simple.v1+json, text/html;q=0.5"}
    if meta.get("etag"):
        headers["If-None-Match"] = meta["etag"]
    if meta.get("last_modified"):
        headers["If-Modified-Since"] = meta["last_modified"]
    try:
        response = client.open(page_url, headers=headers, timeout=timeout)
    except Exception:
        if cached_body:
            return _parse_index(cached_body, meta.get("content_type", ""), page_url)
        raise
    try:
        if response.status == 304:
            meta["fetched_at"] = __import__("time").time()
            _write_json(meta_path, meta)
            if not cached_body:
                raise DlxError(4, "NO_SOURCE", f"304 without a cached body for {page_url}")
            return _parse_index(cached_body, meta.get("content_type", ""), page_url)
        body = response.read_all()
        content_type = response.header("Content-Type")
        new_meta = {
            "url": page_url,
            "etag": response.header("ETag"),
            "last_modified": response.header("Last-Modified"),
            "fetched_at": __import__("time").time(),
            "content_type": content_type,
        }
        _write_json(meta_path, new_meta)
        _write_json(body_path, body, raw=True)
        return _parse_index(body, content_type, page_url)
    finally:
        response.close()


def _write_json(path: Path, payload, raw: bool = False) -> None:
    from .util import atomic_write

    if raw:
        atomic_write(path, payload)
    else:
        atomic_write(path, (json.dumps(payload) + "\n").encode())


def _parse_index(body: bytes, content_type: str, page_url: str) -> SimplePage:
    if "json" in (content_type or "") or body.lstrip().startswith(b"{"):
        return _parse_index_json(body, page_url)
    return _parse_index_html(body, page_url)


def _parse_index_json(body: bytes, page_url: str) -> SimplePage:
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise DlxError(4, "NO_SOURCE", f"invalid simple index JSON: {exc}") from exc
    files: dict[str, SimpleFile] = {}
    for entry in payload.get("files", []):
        filename = entry.get("filename") or ""
        if not filename:
            continue
        url = urljoin(page_url, entry.get("url") or "")
        hashes = entry.get("hashes") or {}
        files[filename] = SimpleFile(
            filename=filename,
            url=url,
            sha256=(hashes.get("sha256") or "").lower(),
            size=int(entry.get("size") or 0),
            yanked=bool(entry.get("yanked")),
        )
    if not files:
        raise DlxError(4, "NO_SOURCE", f"no distributions found at {page_url}")
    return SimplePage(files)


def _parse_index_html(body: bytes, page_url: str) -> SimplePage:
    text = body.decode("utf-8", "replace")
    files: dict[str, SimpleFile] = {}
    for match in _ANCHOR_RE.finditer(text):
        href = match.group(1)
        filename = _TAG_RE.sub("", match.group(2)).strip()
        if not filename:
            continue
        sha = ""
        frag = _SHA256_FRAG.search(href)
        if frag:
            sha = frag.group(1).lower()
        clean = href.split("#", 1)[0]
        files[filename] = SimpleFile(filename=filename, url=urljoin(page_url, clean), sha256=sha)
    if not files:
        raise DlxError(4, "NO_SOURCE", f"no distributions found at {page_url}")
    return SimplePage(files)


# ---------------------------------------------------------------------------
# hf adapter
# ---------------------------------------------------------------------------


def split_repo_rev(arg: str) -> tuple[str, str]:
    arg = (arg or "").strip()
    if not arg:
        raise usage("missing repository", "usage: dlx hf get <repo>[@revision] [paths...]")
    rev = "main"
    if "@" in arg:
        repo_part, rev_part = arg.rsplit("@", 1)
        if repo_part and rev_part:
            arg, rev = repo_part, rev_part
    arg = arg.strip("/")
    if "://" in arg:
        arg = urlsplit(arg).path.strip("/")
    if arg.count("/") < 1:
        raise usage(f"invalid repository {arg!r}", "expected org/name")
    return arg, rev


def hf_token() -> str:
    import os

    for key in ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"):
        value = (os.environ.get(key) or "").strip()
        if value:
            return value
    return ""


class HFAdapter:
    kind = "hf"

    def __init__(self, cfg: Config, client: Client, pool: Pool):
        self.cfg = cfg
        self.client = client
        self.pool = pool

    def resolve(self, req: Request) -> list[Object]:
        repo, rev = split_repo_rev(req.arg)
        endpoints = [
            ep
            for ep in self.cfg.hf_endpoints()
            if self.cfg.source_allowed(ep.tier, ep.origin != "builtin", host_of(ep.url))
        ]
        if not endpoints:
            raise no_source(
                f"no allowed HuggingFace endpoint for {repo}",
                "add the mirror host to policy.allowed_hosts, or use policy.mode=allow-mirrors",
                kind="POLICY_DENIED",
            )
        missing_key = f"hf:{repo}@{rev}"
        if self.pool.is_missing(missing_key, 300):
            raise no_source(f"{repo}@{rev} was confirmed missing recently", "negative cache (5m TTL)", kind=events.NOT_FOUND)

        commit, entries = self._load_tree(endpoints, repo, rev)
        selected = _filter_paths(entries, req.paths)
        if not selected:
            raise no_source(f"{repo}@{rev} has no matching files", "no files matched the requested paths", kind=events.NOT_FOUND)

        sources: list[Source] = []
        for endpoint in endpoints:
            sources.append(
                Source(
                    id=f"hf/{host_of(endpoint.url) or 'unknown'}",
                    url=f"{endpoint.url}/{repo}/resolve/{commit}/",
                    host=host_of(endpoint.url),
                    tier=endpoint.tier,
                    index=endpoint.url,
                    explicit=endpoint.origin != "builtin",
                    auth_scope="hf-token",
                )
            )

        out = []
        for entry in selected:
            lfs = entry.get("lfs") or {}
            size = int(lfs.get("size") or entry.get("size") or 0)
            sha = (lfs.get("sha256") or "").lower()
            sources_for_file = [
                Source(
                    id=source.id,
                    url=source.url + quote(entry["path"], safe="/"),
                    host=source.host,
                    tier=source.tier,
                    index=source.index,
                    explicit=source.explicit,
                    auth_scope=source.auth_scope,
                )
                for source in sources
            ]
            out.append(
                Object(
                    kind="hf",
                    name=repo,
                    version=commit,
                    filename=entry["path"],
                    size=size,
                    sha256=sha,
                    unverified=not sha,
                    sources=sources_for_file,
                )
            )
        return out

    def _load_tree(self, endpoints, repo: str, rev: str) -> tuple[str, list[dict]]:
        commit = rev
        try:
            info = json.loads(self._get_json(f"{endpoints[0].url}/api/models/{repo}/revision/{rev}"))
            if info.get("sha"):
                commit = info["sha"]
        except Exception:  # noqa: BLE001 - falling back to the requested revision
            pass

        cached = self.pool.get_tree(repo, commit)
        if cached:
            entries = []
            for item in cached.get("files", []):
                entry = {"type": "file", "path": item["path"], "size": int(item.get("size") or 0)}
                if item.get("sha256"):
                    entry["lfs"] = {"sha256": item["sha256"], "size": int(item.get("size") or 0)}
                entries.append(entry)
            return commit, entries

        last_error: Exception | None = None
        for endpoint in endpoints:
            url = f"{endpoint.url}/api/models/{repo}/tree/{commit}?recursive=true"
            try:
                entries = json.loads(self._get_json(url))
            except DlxError as exc:
                last_error = exc
                if exc.kind == events.NOT_FOUND:
                    continue
                raise
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                raise as_exit_error(exc)
            files = []
            for entry in entries:
                if entry.get("type") not in (None, "file"):
                    continue
                lfs = entry.get("lfs") or {}
                item = {"path": entry["path"], "size": int(lfs.get("size") or entry.get("size") or 0)}
                if lfs.get("sha256"):
                    item["sha256"] = lfs["sha256"].lower()
                else:
                    item["unverified"] = True
                files.append(item)
            self.pool.put_tree(repo, commit, files)
            return commit, entries

        if last_error is not None:
            if isinstance(last_error, DlxError):
                raise last_error
            raise as_exit_error(last_error)
        raise no_source(f"{repo}@{rev} not found", "check the repository name and revision", kind=events.NOT_FOUND)

    def _get_json(self, url: str) -> str:
        headers = {"Accept": "application/json"}
        token = hf_token()
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            data = self.client.get_json(url, headers=headers)
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, DlxError):
                raise
            raise as_exit_error(exc)
        return data.decode("utf-8", "replace")


def _filter_paths(entries: Iterable[dict], patterns: list[str]) -> list[dict]:
    out = []
    for entry in entries:
        if entry.get("type") not in (None, "file"):
            continue
        path = entry.get("path") or ""
        if not patterns or _match_any(patterns, path):
            out.append(entry)
    return out


def _match_any(patterns: list[str], path: str) -> bool:
    import fnmatch

    for pattern in patterns:
        pattern = pattern.strip().lstrip("./")
        if not pattern:
            continue
        if path == pattern or path.startswith(pattern.rstrip("/") + "/"):
            return True
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(Path(path).name, pattern):
            return True
    return False


def make_adapter(kind: str, cfg: Config, client: Client, pool: Pool):
    if kind == "http":
        return HTTPAdapter(cfg, client, pool)
    if kind == "pip":
        return PipAdapter(cfg, client, pool)
    if kind == "hf":
        return HFAdapter(cfg, client, pool)
    raise usage(f"unknown adapter {kind!r}", "supported adapters: http, pip, hf (npm is P2; apt/brew are out of scope)")


__all__ = [
    "Object",
    "Source",
    "Request",
    "HTTPAdapter",
    "PipAdapter",
    "HFAdapter",
    "make_adapter",
    "fetch_simple_index",
    "parse_requirement",
    "compare_versions",
    "spec_matches",
    "wheel_score",
]
