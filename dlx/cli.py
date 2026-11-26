"""Command line interface: seven commands, stable exit codes (F06)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import events
from .adapters import Request, make_adapter
from .cache import CacheFormatError, Pool
from .config import Config, load_config
from .doctor import run_doctor
from .errors import DlxError, of, usage
from .mirror import Mirror
from .pipeline import FetchOptions, Service
from .render import Renderer
from .util import format_bytes, new_task_id, parse_bytes
from .version import VERSION

VALUE_FLAGS = {
    "sha256",
    "sha512",
    "output",
    "dest",
    "python",
    "cache-dir",
    "policy-mode",
    "policy-fallback",
    "policy-pin",
    "max-conn-per-host",
    "progress",
    "limit",
    "port",
    "bind",
    "refresh-package",
}

BOOL_FLAGS = {
    "json",
    "refresh",
    "allow-unverified",
    "audit",
    "net",
    "dry-run",
    "list",
    "origin",
    "project",
    "yes",
    "quiet",
    "help",
    "version",
}

USAGE_TEXT = """dlx {version} — cross-ecosystem fetch and policy layer

usage:
  dlx get <url> [--sha256 HEX] [--sha512 HEX] [--output FILE]
  dlx pip install <requirement>... [--python EXE]
  dlx pip fetch <requirement> [--dest DIR]
  dlx hf get <repo>[@revision] [paths...] [--dest DIR]
  dlx hf ls  <repo>[@revision]
  dlx cache <ls|verify|clean|prune|mirror> [args]
  dlx config <show|get|set|path> [args] [--origin] [--project] [--yes]
  dlx doctor [--audit] [--net]
  dlx rollback [--list] [--dry-run]

global flags:
  --json                 emit the stable JSON event stream on stdout
  --progress auto|plain|json
  --cache-dir DIR        override cache.dir
  --policy-mode MODE     official-only | official-first | allow-mirrors
  --policy-fallback MODE strict | availability
  --policy-pin HOST      force one source, never fall through
  --max-conn-per-host N  per-source connections (1..4)
  --refresh              force re-download and re-verification

exit codes:
  0 success / 2 argument or config error / 3 verification failure /
  4 no usable source or blocked egress / 5 permission denied / 6 disk full
""".format(version=VERSION)


@dataclass
class Parsed:
    positional: list[str]
    values: dict[str, str]
    flags: set[str]

    @property
    def command(self) -> str:
        return self.positional[0] if self.positional else ""

    @property
    def rest(self) -> list[str]:
        return self.positional[1:]


def parse_args(argv: list[str]) -> Parsed:
    positional: list[str] = []
    values: dict[str, str] = {}
    flags: set[str] = set()
    index = 0
    while index < len(argv):
        token = argv[index]
        if token in ("-h", "-help"):
            flags.add("help")
            index += 1
            continue
        if token == "-v":
            flags.add("version")
            index += 1
            continue
        if token.startswith("--"):
            body = token[2:]
            if "=" in body:
                key, value = body.split("=", 1)
                key = key.strip()
                if key not in VALUE_FLAGS:
                    raise usage(f"unknown flag --{key}")
                values[key] = value
                index += 1
                continue
            key = body.strip()
            if key in BOOL_FLAGS:
                flags.add(key)
                index += 1
                continue
            if key in VALUE_FLAGS:
                if index + 1 >= len(argv):
                    raise usage(f"flag --{key} needs a value")
                values[key] = argv[index + 1]
                index += 2
                continue
            raise usage(f"unknown flag --{key}", "run `dlx --help` for supported flags")
        positional.append(token)
        index += 1
    return Parsed(positional, values, flags)


def config_overrides(parsed: Parsed) -> dict[str, str]:
    overrides: dict[str, str] = {}
    if "cache-dir" in parsed.values:
        overrides["cache.dir"] = parsed.values["cache-dir"]
    if "policy-mode" in parsed.values:
        overrides["policy.mode"] = parsed.values["policy-mode"]
    if "policy-fallback" in parsed.values:
        overrides["policy.fallback"] = parsed.values["policy-fallback"]
    if "policy-pin" in parsed.values:
        overrides["policy.pin"] = parsed.values["policy-pin"]
    if "max-conn-per-host" in parsed.values:
        overrides["net.max_conn_per_host"] = parsed.values["max-conn-per-host"]
    if "progress" in parsed.values:
        overrides["ui.progress"] = parsed.values["progress"]
    return overrides


def build_emitter(cfg: Config, parsed: Parsed, stdout, stderr) -> events.Emitter:
    mode = parsed.values.get("progress") or cfg.progress
    if "json" in parsed.flags:
        mode = "json"
    if mode == "auto":
        mode = "plain" if getattr(stdout, "isatty", lambda: False)() else "json"
    quiet = "quiet" in parsed.flags
    if mode == "json":
        return events.Emitter(out=stdout, handler=None)
    return events.Emitter(out=None, handler=Renderer(stderr, quiet=quiet))


def run(argv: list[str] | None = None, stdout=None, stderr=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr

    try:
        parsed = parse_args(argv)
    except DlxError as exc:
        print(str(exc), file=stderr)
        return exc.code

    if "version" in parsed.flags:
        print(VERSION)
        return 0
    if "help" in parsed.flags or not parsed.command:
        print(USAGE_TEXT, file=stdout)
        return 0

    try:
        cfg = load_config(overrides=config_overrides(parsed))
    except DlxError as exc:
        print(str(exc), file=stderr)
        return exc.code

    emitter = build_emitter(cfg, parsed, stdout, stderr)
    command = parsed.command
    try:
        if command == "get":
            return cmd_get(cfg, parsed, emitter, stdout, stderr)
        if command == "pip":
            return cmd_pip(cfg, parsed, emitter, stdout, stderr)
        if command == "hf":
            return cmd_hf(cfg, parsed, emitter, stdout, stderr)
        if command == "cache":
            return cmd_cache(cfg, parsed, emitter, stdout, stderr)
        if command == "config":
            return cmd_config(cfg, parsed, stdout, stderr)
        if command == "doctor":
            return run_doctor(cfg, audit="audit" in parsed.flags, net="net" in parsed.flags, out=lambda s="": print(s, file=stdout))
        if command == "rollback":
            return cmd_rollback(cfg, parsed, stdout, stderr)
        raise usage(f"unknown command {command!r}", "commands: get, pip, hf, cache, config, doctor, rollback")
    except DlxError as exc:
        print(str(exc), file=stderr)
        return exc.code
    except KeyboardInterrupt:
        print("interrupted", file=stderr)
        return 4
    except BrokenPipeError:
        return 0
    except Exception as exc:  # noqa: BLE001 - last resort, keep exit codes stable
        print(f"ERROR: {exc}", file=stderr)
        return 4


# ---------------------------------------------------------------------------
# get
# ---------------------------------------------------------------------------


def cmd_get(cfg: Config, parsed: Parsed, emitter: events.Emitter, stdout, stderr) -> int:
    args = parsed.rest
    if not args:
        raise usage("missing URL", "usage: dlx get <url> [--sha256 HEX] [--output FILE]")
    service = _service(cfg)
    try:
        adapter = make_adapter("http", cfg, service.client, service.pool)
        request = Request(
            arg=args[0],
            sha256=parsed.values.get("sha256", ""),
            sha512=parsed.values.get("sha512", ""),
        )
        obj = adapter.resolve(request)[0]
        _apply_refresh_package(service, parsed)
        dest = parsed.values.get("output") or str(Path.cwd() / obj.filename)
        opts = FetchOptions(
            refresh="refresh" in parsed.flags,
            allow_unverified="allow-unverified" in parsed.flags,
        )
        outcome = service.fetch_object(obj, dest, emitter, opts)
        if emitter.out is None and "quiet" not in parsed.flags:
            print(f"saved {outcome.delivered} ({format_bytes(outcome.size)}) from {outcome.source}", file=stderr)
        return 0
    finally:
        service.close()


# ---------------------------------------------------------------------------
# pip
# ---------------------------------------------------------------------------


def cmd_pip(cfg: Config, parsed: Parsed, emitter: events.Emitter, stdout, stderr) -> int:
    args = parsed.rest
    if not args:
        raise usage("missing pip subcommand", "usage: dlx pip install <req> | dlx pip fetch <req>")
    sub, rest = args[0], args[1:]
    if sub == "install":
        return _pip_install(cfg, parsed, rest, emitter, stderr)
    if sub == "fetch":
        return _pip_fetch(cfg, parsed, rest, emitter, stderr)
    raise usage(f"unknown pip subcommand {sub!r}", "supported: install, fetch")


def _pip_install(cfg: Config, parsed: Parsed, requirements: list[str], emitter, stderr) -> int:
    if not requirements:
        raise usage("missing requirement", "usage: dlx pip install <requirement>...")
    service = _service(cfg)
    links_dir = Path(cfg.cache_dir) / "tmp" / f"links-{new_task_id('')}"
    links_dir.mkdir(parents=True, exist_ok=True)
    index_url = ""
    try:
        adapter = make_adapter("pip", cfg, service.client, service.pool)
        for requirement in requirements[:3]:
            try:
                obj = adapter.resolve(Request(arg=requirement))[0]
                if obj.sources:
                    index_url = obj.sources[0].index or index_url
                service.fetch_object(
                    obj,
                    str(links_dir / obj.filename),
                    emitter.child("pip"),
                    FetchOptions(refresh="refresh" in parsed.flags),
                )
            except DlxError as exc:
                # Prefetch is an optimisation; pip still performs resolution.
                print(f"warning: prefetch skipped for {requirement}: {exc}", file=stderr)
        python = parsed.values.get("python") or sys.executable
        command = [
            python,
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--find-links",
            str(links_dir),
            *requirements,
        ]
        env = dict(os.environ)
        if index_url:
            env["PIP_INDEX_URL"] = index_url
        result = subprocess.run(command, env=env)
        if result.returncode != 0:
            raise DlxError(2, "PIP_FAILED", f"pip exited with {result.returncode}", "pip performs dependency resolution; dlx never replaces it")
        return 0
    finally:
        service.close()
        shutil.rmtree(links_dir, ignore_errors=True)


def _pip_fetch(cfg: Config, parsed: Parsed, requirements: list[str], emitter, stderr) -> int:
    if not requirements:
        raise usage("missing requirement", "usage: dlx pip fetch <requirement>")
    service = _service(cfg)
    dest_dir = Path(parsed.values.get("dest") or Path.cwd())
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        adapter = make_adapter("pip", cfg, service.client, service.pool)
        for requirement in requirements:
            obj = adapter.resolve(Request(arg=requirement))[0]
            outcome = service.fetch_object(
                obj,
                str(dest_dir / obj.filename),
                emitter.child("pip"),
                FetchOptions(refresh="refresh" in parsed.flags),
            )
            if emitter.out is None and "quiet" not in parsed.flags:
                print(f"saved {outcome.delivered} ({format_bytes(outcome.size)})", file=stderr)
        return 0
    finally:
        service.close()


# ---------------------------------------------------------------------------
# hf
# ---------------------------------------------------------------------------


def cmd_hf(cfg: Config, parsed: Parsed, emitter: events.Emitter, stdout, stderr) -> int:
    args = parsed.rest
    if not args:
        raise usage("missing hf subcommand", "usage: dlx hf get <repo>[@rev] [paths...] | dlx hf ls <repo>")
    sub, rest = args[0], args[1:]
    if sub not in ("get", "ls"):
        # tolerate `dlx hf <repo>` as `get`
        rest = args
        sub = "get"
    if not rest:
        raise usage("missing repository", "usage: dlx hf get <repo>[@revision] [paths...]")

    service = _service(cfg)
    try:
        adapter = make_adapter("hf", cfg, service.client, service.pool)
        objects = adapter.resolve(Request(arg=rest[0], paths=rest[1:]))
    except BaseException:
        service.close()
        raise

    try:
        if sub == "ls":
            for obj in sorted(objects, key=lambda o: o.filename):
                digest = obj.sha256[:12] if obj.sha256 else "unverified"
                print(f"{obj.filename:60s} {format_bytes(obj.size):>12s} {digest}", file=stdout)
            return 0

        destination = Path(parsed.values.get("dest") or Path.cwd() / Path(objects[0].name).name)
        destination.mkdir(parents=True, exist_ok=True)
        objects.sort(key=lambda o: (o.size if o.size > 0 else 1 << 62))
        _apply_refresh_package(service, parsed)

        import threading

        from .sched import Queue

        failures: list[DlxError] = []
        failure_lock = threading.Lock()

        def work(index: int) -> None:
            obj = objects[index]
            try:
                outcome = service.fetch_object(
                    obj,
                    str(destination / obj.filename),
                    emitter.child("hf"),
                    FetchOptions(refresh="refresh" in parsed.flags, allow_unverified=True),
                )
                if emitter.out is None and "quiet" not in parsed.flags:
                    print(f"saved {outcome.delivered} ({format_bytes(outcome.size)})", file=stderr)
            except DlxError as exc:
                with failure_lock:
                    failures.append(exc)
                print(f"failed {obj.filename}: {exc}", file=stderr)

        Queue(min(3, len(objects))).run(len(objects), work)
        if failures:
            raise failures[0]
        return 0
    finally:
        service.close()


# ---------------------------------------------------------------------------
# cache
# ---------------------------------------------------------------------------


def cmd_cache(cfg: Config, parsed: Parsed, emitter: events.Emitter, stdout, stderr) -> int:
    args = parsed.rest
    sub = args[0] if args else "ls"
    rest = args[1:]
    if sub == "mirror":
        from .config import with_overrides

        mirror_cfg = cfg
        overrides: dict[str, str] = {}
        if "bind" in parsed.values:
            overrides["mirror.bind"] = parsed.values["bind"]
        if "port" in parsed.values:
            overrides["mirror.port"] = parsed.values["port"]
        if overrides:
            mirror_cfg = with_overrides(cfg, overrides)
        return Mirror(mirror_cfg, out=lambda s: print(s, file=stdout)).serve_forever()

    pool = _pool(cfg)
    if sub == "ls":
        used, count = pool.usage()
        print(f"cache {cfg.cache_dir}  blobs={count} used={used} limit={cfg.cache_max_size}", file=stdout)
        for ref in pool.list_refs():
            exists = pool.has(ref["sha256"])
            print(f"  {ref['name']:48s} {ref['sha256'][:16]} {format_bytes(ref.get('size', 0))} {'ok' if exists else 'MISSING'}", file=stdout)
        return 0

    if sub == "verify":
        patterns = rest
        failures = 0
        checked = 0
        for ref in pool.list_refs():
            if patterns and not any(ref["name"].startswith(p) or ref["name"] == p for p in patterns):
                continue
            checked += 1
            sha = ref["sha256"]
            if not pool.has(sha):
                failures += 1
                print(f"missing  {ref['name']} ({sha})", file=stdout)
                continue
            try:
                pool.verify(sha)
                print(f"ok       {ref['name']} ({sha[:16]})", file=stdout)
            except DlxError as exc:
                failures += 1
                print(f"corrupt  {ref['name']}: {exc.message}", file=stdout)
        print(f"verified {checked} blob(s), {failures} problem(s)", file=stdout)
        return 3 if failures else 0

    if sub == "clean":
        if not rest:
            raise usage("cache clean needs a name", "usage: dlx cache clean <pkg>")
        removed_refs = []
        for pattern in rest:
            removed_refs.extend(pool.remove_refs(pattern))
        result = pool.collect_unreferenced(dry_run="dry-run" in parsed.flags)
        print(
            f"removed {len(removed_refs)} ref(s), {result['removed']} blob(s), freed {format_bytes(result['freed'])}",
            file=stdout,
        )
        return 0

    if sub == "prune":
        result = pool.prune(dry_run="dry-run" in parsed.flags)
        verb = "would remove" if "dry-run" in parsed.flags else "removed"
        print(
            f"{verb} {result['removed']} blob(s), freed {format_bytes(result['freed'])}, "
            f"remaining {format_bytes(result['remaining'])} of {format_bytes(result['total'])}",
            file=stdout,
        )
        return 0

    raise usage(f"unknown cache subcommand {sub!r}", "supported: ls, verify, clean, prune, mirror")


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------


def cmd_config(cfg: Config, parsed: Parsed, stdout, stderr) -> int:
    args = parsed.rest
    sub = args[0] if args else "show"
    rest = args[1:]

    if sub == "path":
        print(f"user:    {cfg.user_path}", file=stdout)
        print(f"project: {cfg.project_path}", file=stdout)
        print(f"cache:   {cfg.cache_dir}", file=stdout)
        return 0

    if sub == "show":
        show_origin = "origin" in parsed.flags
        for row in cfg.effective():
            if show_origin:
                print(f"{row['key']:32s} = {row['value']!s:28s} [{row['origin']}: {row['source']}]", file=stdout)
            else:
                print(f"{row['key']:32s} = {row['value']}", file=stdout)
        return 0

    if sub == "get":
        if not rest:
            raise usage("config get needs a key")
        value = cfg.get(rest[0])
        if value is None:
            raise usage(f"unknown config key {rest[0]!r}")
        print(value, file=stdout)
        return 0

    if sub == "set":
        if len(rest) < 2:
            raise usage("config set needs a key and a value", "usage: dlx config set <key> <value> [--project] [--yes]")
        return _config_set(cfg, parsed, rest[0], rest[1], stdout, stderr)

    raise usage(f"unknown config subcommand {sub!r}", "supported: show, get, set, path")


def _config_set(cfg: Config, parsed: Parsed, key: str, value: str, stdout, stderr) -> int:
    from . import toml_lite
    from .observability import LEVEL_ENV_CHANGE, LEVEL_USER_WRITE, Manifest

    if not toml_lite.known_key(key):
        raise usage(f"unknown config key {key!r}")
    try:
        normalized = toml_lite.coerce(key, value)
    except (ValueError, KeyError) as exc:
        raise usage(f"{key}: {exc}") from exc

    # Validate the resulting configuration before touching any file.
    try:
        load_config(
            home=cfg.home,
            cwd=cfg.cwd,
            env=cfg.env,
            platform=cfg.platform,
            overrides={key: normalized},
            user_path=cfg.user_path,
            project_path=cfg.project_path,
        )
    except DlxError as exc:
        raise usage(f"rejected value for {key}: {exc.message}") from exc

    project_level = "project" in parsed.flags
    target = Path(cfg.project_path if project_level else cfg.user_path)
    level = LEVEL_USER_WRITE if project_level else LEVEL_ENV_CHANGE

    if not project_level and "yes" not in parsed.flags:
        if not getattr(sys.stdin, "isatty", lambda: False)():
            raise usage(
                "writing the user config is an L2 change and needs confirmation",
                "re-run with --yes, or use --project for a project-local .dlx.toml",
            )
        print(f"about to set {key} = {normalized} in {target}", file=stderr)
        answer = input("apply? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("aborted", file=stderr)
            return 2

    manifest = Manifest(cfg.cache_dir)
    backup = manifest.backup(str(target)) if target.exists() else ""
    existed = target.exists()
    toml_lite.edit_key(target, key, normalized)
    manifest.record(
        action="config.set",
        target=str(target),
        level=level,
        backup=backup,
        created=not existed,
        detail=f"{key}={normalized}",
    )
    print(f"set {key} = {normalized} in {target} (level {level})", file=stdout)
    print("rollback with: dlx rollback", file=stdout)
    return 0


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------


def cmd_rollback(cfg: Config, parsed: Parsed, stdout, stderr) -> int:
    from .observability import Manifest

    manifest = Manifest(cfg.cache_dir)
    if "list" in parsed.flags:
        changes = manifest.list_changes()
        if not changes:
            print("no recorded environment changes", file=stdout)
            return 0
        for change in changes:
            state = "restored" if change.get("restored") else "pending"
            print(
                f"{change['ts']}  {change['level']}  {change['action']:12s} {change['target']}  [{state}]",
                file=stdout,
            )
        return 0
    handled = manifest.rollback(dry_run="dry-run" in parsed.flags, out=lambda s: print(s, file=stdout))
    print(f"{'would handle' if 'dry-run' in parsed.flags else 'reverted'} {handled} change(s)", file=stdout)
    return 0


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _pool(cfg: Config) -> Pool:
    try:
        return Pool.open(cfg.cache_dir, cfg.cache_max_size)
    except CacheFormatError as exc:
        raise exc
    except OSError as exc:
        raise DlxError(5, "PERMISSION_DENIED", f"cannot open cache {cfg.cache_dir}: {exc}", "check directory permissions") from exc


def _service(cfg: Config) -> Service:
    try:
        return Service(cfg)
    except CacheFormatError:
        raise
    except OSError as exc:
        raise DlxError(5, "PERMISSION_DENIED", f"cannot open cache {cfg.cache_dir}: {exc}", "check directory permissions") from exc


def _apply_refresh_package(service: Service, parsed: Parsed) -> None:
    """Escape valve: `--refresh-package <name>` drops that package's refs first."""
    name = parsed.values.get("refresh-package")
    if name:
        removed = service.invalidate(name)
        print(f"invalidated {removed} cache ref(s) for {name}", file=sys.stderr)


def main() -> None:
    sys.exit(run())


__all__ = ["run", "main", "parse_args", "USAGE_TEXT"]
