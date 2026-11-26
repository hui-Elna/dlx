"""`dlx doctor` — self-check plus the capability audit required by R1/R2.

The audit prints what the binary can do, which addresses it listens on, and the
fact that CONNECT/elevation/L3 operations do not exist as code paths.
"""

from __future__ import annotations

import json
import os
import socket
import time
from pathlib import Path

from . import events
from .cache import CacheFormatError, Pool
from .config import Config, host_of
from .ecosystem import Finder, default_roots
from .http_client import Client
from .version import VERSION


def run_doctor(cfg: Config, audit: bool = False, net: bool = False, out=print) -> int:
    problems: list[str] = []
    out(f"dlx {VERSION}  ({cfg.platform})")
    out("")

    out("configuration")
    for row in cfg.effective():
        layer = row["origin"]
        if audit:
            out(f"  {row['key']:32s} = {row['value']!s:28s} [{layer}: {row['source']}]")
        elif layer != "default":
            out(f"  {row['key']:32s} = {row['value']!s:28s} [{layer}]")
    out(f"  config files: user={cfg.user_path}")
    out(f"                project={cfg.project_path}")
    out("")

    out("cache (M5b)")
    try:
        pool = Pool.open(cfg.cache_dir, cfg.cache_max_size)
        used, count = pool.usage()
        out(f"  dir={cfg.cache_dir}")
        out(f"  format_version={1} owner=dlx blobs={count} used={used} bytes limit={cfg.cache_max_size}")
        probe_path = Path(cfg.cache_dir) / "tmp" / ".doctor-write-test"
        try:
            probe_path.write_bytes(b"ok")
            probe_path.unlink()
            out("  writable=yes")
        except OSError as exc:
            problems.append(f"cache is not writable: {exc}")
            out(f"  writable=no ({exc})")
    except CacheFormatError as exc:
        problems.append(exc.message)
        out(f"  ERROR: {exc.message}")
    out("")

    out("ecosystem caches (M5a, read-only)")
    finder = Finder(default_roots(cfg.env, cfg.home, cfg.platform))
    statuses = finder.statuses()
    if not statuses:
        out("  none discovered")
    for status in statuses:
        out(f"  {status.name:8s} {status.path} exists={status.exists} entries={status.entries}")
    out("  write policy: read-only handles only; no mkdir/rename/unlink under these roots (N01/R9)")
    out("")

    out("network policy")
    out(f"  mode={cfg.mode} fallback={cfg.fallback} pin={cfg.pin or '-'} require_hash={cfg.require_hash}")
    out(f"  allowed_hosts={', '.join(cfg.allowed_hosts) or '-'}")
    out(f"  concurrency global={cfg.max_conn_global} per_task={cfg.max_conn_per_task} per_host={cfg.max_conn_per_host} (hard cap 4)")
    out(f"  chunk gate size>={cfg.chunk_threshold} bytes, chunk={cfg.chunk_size} bytes, max={cfg.chunk_max_per_file}, buffer<={cfg.max_buffer}")
    out(f"  retry max_attempts={cfg.max_attempts} backoff={cfg.values['net.retry.backoff']}")
    out("")

    if net:
        out("reachability")
        client = Client(cfg)
        targets = []
        for index in cfg.pip_indexes()[:2]:
            targets.append(index.url)
        for endpoint in cfg.hf_endpoints()[:2]:
            targets.append(endpoint.url)
        for target in targets:
            host = host_of(target)
            if not cfg.host_allowed(host):
                out(f"  {target} skipped (host not allowlisted)")
                continue
            started = time.monotonic()
            try:
                response = client.open(target, timeout=8.0)
                response.close()
                out(f"  {target} ok ({(time.monotonic() - started) * 1000:.0f} ms)")
            except Exception as exc:  # noqa: BLE001 - doctor reports, never raises
                out(f"  {target} failed: {exc}")
        out("")

    if audit:
        out("capability audit (--audit)")
        out("  adapters: http, pip, hf (exactly 3; npm is P2, apt/brew out of scope)")
        out("  acceleration levers: chunked ranges, content-addressed cache + single-flight, policy source selection")
        out("  guard layers: retry, events, config (never described as acceleration)")
        mirror_state = "enabled" if cfg.mirror_enabled else "disabled (default)"
        out(f"  loopback mirror: {mirror_state}; bind={cfg.mirror_bind}:{cfg.mirror_port}; token required")
        out(f"  listening sockets: {'127.0.0.1:' + str(cfg.mirror_port) if cfg.mirror_enabled else 'none'}")
        out("  CONNECT/SOCKS/tunnels: not implemented")
        out("  system DNS/hosts/routes/firewall/root CA: never modified")
        out("  elevation: never requested (no UAC/sudo code path)")
        out("  L3 operations (write other tools' caches, /etc, services): not implemented and not switchable")
        out("  telemetry: disabled, not implemented")
        out("  event fields: 9 required + 4 optional")
        out("  exit codes: 0/2/3/4/5/6")
        out("")

    if problems:
        out("doctor: FAILED")
        for problem in problems:
            out(f"  - {problem}")
        return 2
    out("doctor: ok")
    return 0


def network_probe(cfg: Config, host: str, port: int = 443, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def audit_json(cfg: Config) -> str:
    payload = {
        "version": VERSION,
        "platform": cfg.platform,
        "adapters": ["http", "pip", "hf"],
        "events": {"required": list(events.REQUIRED_FIELDS), "optional": list(events.OPTIONAL_FIELDS)},
        "exit_codes": [0, 2, 3, 4, 5, 6],
        "mirror": {
            "enabled": cfg.mirror_enabled,
            "bind": cfg.mirror_bind,
            "port": cfg.mirror_port,
            "connect": False,
        },
        "concurrency": {
            "global": cfg.max_conn_global,
            "per_task": cfg.max_conn_per_task,
            "per_host": cfg.max_conn_per_host,
        },
        "chunk": {
            "threshold": cfg.chunk_threshold,
            "size": cfg.chunk_size,
            "max_per_file": cfg.chunk_max_per_file,
            "max_buffer": cfg.max_buffer,
        },
        "allowed_hosts": cfg.allowed_hosts,
        "supports": [
            "chunked-range",
            "content-addressed-cache",
            "cross-process-single-flight",
            "policy-source-selection",
            "stable-json-events",
        ],
        "never": ["CONNECT", "SOCKS", "tunnels", "dns-rewrite", "hosts-rewrite", "root-ca", "elevation", "telemetry"],
        "env": {"cache_dir": cfg.cache_dir},
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


__all__ = ["run_doctor", "audit_json", "network_probe"]
