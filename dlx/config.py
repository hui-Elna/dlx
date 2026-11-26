"""Layered configuration (3.9).

Resolution order, later wins:

    built-in defaults -> ~/.config/dlx/config.toml -> ./.dlx.toml ->
    DLX_* environment variables -> CLI flags

Every value remembers which layer supplied it so `dlx config show --origin`
can answer "why is this still slow".
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from . import toml_lite
from .errors import DlxError, config_error
from .util import default_cache_dir, parse_bytes, parse_duration, parse_rate_bytes, user_config_path

MODE_OFFICIAL_ONLY = "official-only"
MODE_OFFICIAL_FIRST = "official-first"
MODE_ALLOW_MIRRORS = "allow-mirrors"
MODES = (MODE_OFFICIAL_ONLY, MODE_OFFICIAL_FIRST, MODE_ALLOW_MIRRORS)

FALLBACK_STRICT = "strict"
FALLBACK_AVAILABILITY = "availability"
FALLBACKS = (FALLBACK_STRICT, FALLBACK_AVAILABILITY)

TIER_OFFICIAL = "official"
TIER_PARTNER = "partner"
TIER_COMMUNITY = "community"

LAYER_DEFAULT = "default"
LAYER_USER = "user"
LAYER_PROJECT = "project"
LAYER_ENV = "env"
LAYER_CLI = "cli"

# The built-in allowlist contains official hosts only. Mirrors are never
# implicitly trusted: a mirror must be added to policy.allowed_hosts, which keeps
# the list auditable offline.
OFFICIAL_HOSTS = (
    "pypi.org",
    "files.pythonhosted.org",
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs.hf.co",
    "cas-bridge.xethub.hf.co",
    "xethub.hf.co",
)

PIP_INDEX_CATALOG = (
    ("https://pypi.org/simple", TIER_OFFICIAL),
    ("https://pypi.tuna.tsinghua.edu.cn/simple", TIER_PARTNER),
    ("https://mirrors.aliyun.com/pypi/simple", TIER_PARTNER),
    ("https://mirrors.ustc.edu.cn/pypi/simple", TIER_PARTNER),
    ("https://mirrors.cloud.tencent.com/pypi/simple", TIER_PARTNER),
)

HF_ENDPOINT_CATALOG = (
    ("https://huggingface.co", TIER_OFFICIAL),
    ("https://hf-mirror.com", TIER_COMMUNITY),
)

DEFAULTS: dict[str, str] = {
    "policy.mode": MODE_OFFICIAL_FIRST,
    "policy.fallback": FALLBACK_STRICT,
    "policy.allowed_hosts": ",".join(OFFICIAL_HOSTS),
    "policy.require_hash": "true",
    "policy.pin": "",
    "net.respect_system_proxy": "true",
    "net.max_conn_global": "8",
    "net.max_conn_per_task": "4",
    "net.max_conn_per_host": "2",
    "net.bandwidth_limit": "",
    "net.max_buffer_bytes": "256MiB",
    "net.polite_mode": "false",
    "net.retry.max_attempts": "4",
    "net.retry.backoff": "exp:1s,jitter:0.3",
    "chunk.threshold_bytes": "64MiB",
    "chunk.size": "32MiB",
    "chunk.max_per_file": "8",
    "cache.dir": "",
    "cache.max_size": "20GiB",
    "cache.metadata_ttl": "10m",
    "cache.link_mode": "auto",
    "cache.refuse_on_hash_mismatch": "true",
    "cache.others_readonly": "true",
    "ui.progress": "auto",
    "ui.telemetry": "false",
    "mirror.enabled": "false",
    "mirror.bind": "127.0.0.1",
    "mirror.port": "8787",
    "mirror.token": "",
    "mirror.upstream_allowlist": "",
}

ENV_KEYS = {
    "POLICY_MODE": "policy.mode",
    "POLICY_FALLBACK": "policy.fallback",
    "POLICY_ALLOWED_HOSTS": "policy.allowed_hosts",
    "POLICY_REQUIRE_HASH": "policy.require_hash",
    "POLICY_PIN": "policy.pin",
    "NET_RESPECT_SYSTEM_PROXY": "net.respect_system_proxy",
    "NET_MAX_CONN_GLOBAL": "net.max_conn_global",
    "NET_MAX_CONN_PER_TASK": "net.max_conn_per_task",
    "NET_MAX_CONN_PER_HOST": "net.max_conn_per_host",
    "NET_BANDWIDTH_LIMIT": "net.bandwidth_limit",
    "NET_MAX_BUFFER_BYTES": "net.max_buffer_bytes",
    "NET_POLITE_MODE": "net.polite_mode",
    "NET_RETRY_MAX_ATTEMPTS": "net.retry.max_attempts",
    "NET_RETRY_BACKOFF": "net.retry.backoff",
    "CHUNK_THRESHOLD_BYTES": "chunk.threshold_bytes",
    "CHUNK_SIZE": "chunk.size",
    "CHUNK_MAX_PER_FILE": "chunk.max_per_file",
    "CACHE_DIR": "cache.dir",
    "CACHE_MAX_SIZE": "cache.max_size",
    "CACHE_METADATA_TTL": "cache.metadata_ttl",
    "CACHE_LINK_MODE": "cache.link_mode",
    "CACHE_REFUSE_ON_HASH_MISMATCH": "cache.refuse_on_hash_mismatch",
    "UI_PROGRESS": "ui.progress",
    "UI_TELEMETRY": "ui.telemetry",
    "MIRROR_ENABLED": "mirror.enabled",
    "MIRROR_BIND": "mirror.bind",
    "MIRROR_PORT": "mirror.port",
    "MIRROR_TOKEN": "mirror.token",
    "MIRROR_UPSTREAM_ALLOWLIST": "mirror.upstream_allowlist",
}


@dataclass(frozen=True)
class IndexSource:
    url: str
    tier: str
    origin: str


@dataclass
class Config:
    values: dict[str, str]
    origins: dict[str, tuple[str, str]]
    home: str
    cwd: str
    env: dict[str, str]
    platform: str
    user_path: str
    project_path: str
    pip_sources: list[IndexSource]
    hf_sources: list[IndexSource]

    # ------------------------------------------------------------------
    # Typed accessors
    # ------------------------------------------------------------------
    @property
    def mode(self) -> str:
        return self.values["policy.mode"]

    @property
    def fallback(self) -> str:
        return self.values["policy.fallback"]

    @property
    def require_hash(self) -> bool:
        return self.values["policy.require_hash"] == "true"

    @property
    def pin(self) -> str:
        return self.values["policy.pin"]

    @property
    def allowed_hosts(self) -> list[str]:
        return [h for h in self.values["policy.allowed_hosts"].split(",") if h]

    @property
    def respect_system_proxy(self) -> bool:
        return self.values["net.respect_system_proxy"] == "true"

    @property
    def max_conn_global(self) -> int:
        return int(self.values["net.max_conn_global"])

    @property
    def max_conn_per_task(self) -> int:
        return int(self.values["net.max_conn_per_task"])

    @property
    def max_conn_per_host(self) -> int:
        return int(self.values["net.max_conn_per_host"])

    @property
    def polite_mode(self) -> bool:
        return self.values["net.polite_mode"] == "true"

    @property
    def max_attempts(self) -> int:
        return int(self.values["net.retry.max_attempts"])

    @property
    def bandwidth_limit(self) -> str:
        return self.values["net.bandwidth_limit"]

    @property
    def chunk_threshold(self) -> int:
        return parse_bytes(self.values["chunk.threshold_bytes"])

    @property
    def chunk_size(self) -> int:
        return parse_bytes(self.values["chunk.size"])

    @property
    def chunk_max_per_file(self) -> int:
        return int(self.values["chunk.max_per_file"])

    @property
    def max_buffer(self) -> int:
        return parse_bytes(self.values["net.max_buffer_bytes"])

    @property
    def cache_dir(self) -> str:
        return self.values["cache.dir"]

    @property
    def cache_max_size(self) -> int:
        return parse_bytes(self.values["cache.max_size"])

    @property
    def metadata_ttl(self) -> float:
        return parse_duration(self.values["cache.metadata_ttl"])

    @property
    def link_mode(self) -> str:
        return self.values["cache.link_mode"]

    @property
    def refuse_on_hash_mismatch(self) -> bool:
        return self.values["cache.refuse_on_hash_mismatch"] == "true"

    @property
    def others_readonly(self) -> bool:
        return self.values["cache.others_readonly"] == "true"

    @property
    def progress(self) -> str:
        return self.values["ui.progress"]

    @property
    def telemetry(self) -> bool:
        return self.values["ui.telemetry"] == "true"

    @property
    def mirror_enabled(self) -> bool:
        return self.values["mirror.enabled"] == "true"

    @property
    def mirror_bind(self) -> str:
        return self.values["mirror.bind"]

    @property
    def mirror_port(self) -> int:
        return int(self.values["mirror.port"])

    @property
    def mirror_token(self) -> str:
        return self.values["mirror.token"]

    @property
    def mirror_upstream_allowlist(self) -> list[str]:
        return [h for h in self.values["mirror.upstream_allowlist"].split(",") if h]

    @property
    def state_dir(self) -> str:
        return str(Path(self.cache_dir) / "state")

    def max_chunk_concurrency(self) -> int:
        """Backpressure: concurrent chunks x chunk size <= net.max_buffer_bytes."""
        by_buffer = max(1, self.max_buffer // max(1, self.chunk_size))
        return max(1, min(by_buffer, self.chunk_max_per_file, self.max_conn_per_task))

    def retry_backoff(self) -> tuple[float, float]:
        base, jitter = 1.0, 0.3
        for part in self.values["net.retry.backoff"].split(","):
            part = part.strip()
            if not part:
                continue
            if part.startswith("exp:"):
                base = parse_duration(part[4:])
            elif part.startswith("jitter:"):
                jitter = float(part[7:])
            else:
                raise config_error(f"unsupported backoff directive {part!r}")
        return base, jitter

    def bandwidth_bps(self) -> float:
        return parse_rate_bytes(self.bandwidth_limit)

    # ------------------------------------------------------------------
    # Source policy
    # ------------------------------------------------------------------
    def explicit_hosts(self) -> list[str]:
        hosts = []
        for source in self.pip_sources + self.hf_sources:
            if source.origin == "builtin":
                continue
            host = host_of(source.url)
            if host:
                hosts.append(host)
        return hosts

    def host_allowed(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        for pattern in self.allowed_hosts + self.explicit_hosts():
            if _host_matches(host, pattern):
                return True
        return False

    def policy_allows(self, tier: str, explicit: bool) -> bool:
        if explicit:
            return True
        if self.mode == MODE_OFFICIAL_ONLY:
            return tier == TIER_OFFICIAL
        if self.mode == MODE_OFFICIAL_FIRST:
            return tier in (TIER_OFFICIAL, TIER_PARTNER)
        return True

    def source_allowed(self, tier: str, explicit: bool, host: str) -> bool:
        if explicit:
            return True
        if not self.host_allowed(host):
            return False
        return self.policy_allows(tier, explicit)

    def pip_indexes(self) -> list[IndexSource]:
        out: list[IndexSource] = []
        seen = set()
        for source in self.pip_sources:
            url = source.url.rstrip("/")
            if url and url not in seen:
                seen.add(url)
                out.append(IndexSource(url, source.tier, source.origin))
        for url, tier in PIP_INDEX_CATALOG:
            url = url.rstrip("/")
            if url not in seen:
                seen.add(url)
                out.append(IndexSource(url, tier, "builtin"))
        return out

    def hf_endpoints(self) -> list[IndexSource]:
        out: list[IndexSource] = []
        seen = set()
        for source in self.hf_sources:
            url = source.url.rstrip("/")
            if url and url not in seen:
                seen.add(url)
                out.append(IndexSource(url, source.tier, source.origin))
        for url, tier in HF_ENDPOINT_CATALOG:
            url = url.rstrip("/")
            if url not in seen:
                seen.add(url)
                out.append(IndexSource(url, tier, "builtin"))
        return out

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------
    def effective(self) -> list[dict[str, str]]:
        rows = []
        for key in sorted(DEFAULTS):
            layer, source = self.origins.get(key, (LAYER_DEFAULT, "builtin"))
            rows.append({"key": key, "value": self.values[key], "origin": layer, "source": source})
        for source in self.pip_sources:
            if source.origin != "builtin":
                rows.append(
                    {"key": "sources.pip_index", "value": source.url, "origin": "env", "source": source.origin}
                )
        for source in self.hf_sources:
            if source.origin != "builtin":
                rows.append(
                    {"key": "sources.hf_endpoint", "value": source.url, "origin": "env", "source": source.origin}
                )
        return rows

    def get(self, key: str) -> str | None:
        return self.values.get(key)


def _host_matches(host: str, pattern: str) -> bool:
    pattern = (pattern or "").strip().lower()
    if not pattern:
        return False
    if pattern == host:
        return True
    if pattern.startswith("."):
        bare = pattern[1:]
        return host == bare or host.endswith(pattern)
    return host.endswith("." + pattern)


def host_of(url: str) -> str:
    try:
        from urllib.parse import urlsplit

        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _env_sources(env: dict[str, str]) -> tuple[list[IndexSource], list[IndexSource]]:
    pip: list[IndexSource] = []
    hf: list[IndexSource] = []
    if env.get("DLX_PIP_INDEX"):
        for url in env["DLX_PIP_INDEX"].split(","):
            if url.strip():
                pip.append(IndexSource(url.strip(), TIER_PARTNER, "DLX_PIP_INDEX"))
    elif env.get("PIP_INDEX_URL"):
        pip.append(IndexSource(env["PIP_INDEX_URL"].strip(), TIER_PARTNER, "PIP_INDEX_URL"))
    if env.get("PIP_EXTRA_INDEX_URL"):
        for url in env["PIP_EXTRA_INDEX_URL"].split(" "):
            if url.strip():
                pip.append(IndexSource(url.strip(), TIER_PARTNER, "PIP_EXTRA_INDEX_URL"))
    if env.get("DLX_HF_ENDPOINT"):
        hf.append(IndexSource(env["DLX_HF_ENDPOINT"].strip(), TIER_PARTNER, "DLX_HF_ENDPOINT"))
    elif env.get("HF_ENDPOINT"):
        hf.append(IndexSource(env["HF_ENDPOINT"].strip(), TIER_PARTNER, "HF_ENDPOINT"))
    return pip, hf


def load_config(
    *,
    home: str | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    platform: str | None = None,
    overrides: dict[str, str] | None = None,
    user_path: str | None = None,
    project_path: str | None = None,
    skip_files: bool = False,
) -> Config:
    env = dict(os.environ if env is None else env)
    home = home or str(Path.home())
    cwd = cwd or os.getcwd()
    platform = platform or sys.platform

    values = dict(DEFAULTS)
    origins: dict[str, tuple[str, str]] = {key: (LAYER_DEFAULT, "builtin") for key in DEFAULTS}
    values["cache.dir"] = default_cache_dir(platform, home, env)
    origins["cache.dir"] = (LAYER_DEFAULT, "platform default")

    user_path = user_path or user_config_path(home)
    project_path = project_path or str(Path(cwd) / ".dlx.toml")

    def apply_layer(path: str, layer: str) -> None:
        if skip_files:
            return
        file_path = Path(path)
        if not file_path.exists():
            return
        try:
            flat = toml_lite.parse_toml(file_path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise config_error(f"cannot parse {path}: {exc}") from exc
        for key in sorted(flat):
            assign(key, flat[key], layer, path)

    def assign(key: str, raw: str, layer: str, source: str) -> None:
        key = key.strip().lower()
        if not toml_lite.known_key(key):
            raise config_error(f"unknown config key {key!r}", f"from {source}")
        try:
            normalized = toml_lite.coerce(key, raw)
        except (ValueError, KeyError) as exc:
            raise config_error(f"{key}: {exc}", f"from {source}") from exc
        values[key] = normalized
        origins[key] = (layer, source)

    apply_layer(user_path, LAYER_USER)
    apply_layer(project_path, LAYER_PROJECT)

    for name in sorted(env):
        if not name.startswith("DLX_"):
            continue
        key = ENV_KEYS.get(name[4:])
        if key is None:
            continue
        assign(key, env[name], LAYER_ENV, name)

    for key in sorted(overrides or {}):
        assign(key, overrides[key], LAYER_CLI, "flag")

    pip_sources, hf_sources = _env_sources(env)
    cfg = Config(
        values=values,
        origins=origins,
        home=home,
        cwd=cwd,
        env=env,
        platform=platform,
        user_path=user_path,
        project_path=project_path,
        pip_sources=pip_sources,
        hf_sources=hf_sources,
    )
    validate(cfg)
    return cfg


def validate(cfg: Config) -> None:
    if cfg.mode not in MODES:
        raise config_error(f"policy.mode must be one of {', '.join(MODES)}")
    if cfg.fallback not in FALLBACKS:
        raise config_error(f"policy.fallback must be {FALLBACK_STRICT!r} or {FALLBACK_AVAILABILITY!r}")
    if cfg.link_mode not in ("auto", "reflink", "hardlink", "copy"):
        raise config_error("cache.link_mode must be auto/reflink/hardlink/copy")
    if cfg.progress not in ("auto", "plain", "json"):
        raise config_error("ui.progress must be auto/plain/json")
    if not 1 <= cfg.max_conn_global <= 64:
        raise config_error("net.max_conn_global must be 1..64")
    if not 1 <= cfg.max_conn_per_task <= 16:
        raise config_error("net.max_conn_per_task must be 1..16")
    if not 1 <= cfg.max_conn_per_host <= 4:
        raise config_error("net.max_conn_per_host must be within 1..4 (hard cap 4)")
    if not 1 <= cfg.chunk_max_per_file <= 8:
        raise config_error("chunk.max_per_file must be within 1..8")
    if not 1 <= cfg.max_attempts <= 4:
        raise config_error("net.retry.max_attempts must be within 1..4 (design cap 4)")
    if cfg.chunk_threshold <= 0 or cfg.chunk_size <= 0:
        raise config_error("chunk sizes must be positive")
    if cfg.chunk_size < 1 << 20:
        raise config_error("chunk.size must be >= 1MiB")
    if not 1 <= cfg.mirror_port <= 65535:
        raise config_error("mirror.port must be 1..65535")
    if not is_loopback(cfg.mirror_bind):
        raise config_error(
            f"mirror.bind={cfg.mirror_bind!r} is not loopback",
            "dlx refuses to start a mirror on a non-loopback address (C01)",
        )
    if not cfg.others_readonly:
        raise config_error("cache.others_readonly is a forced setting and cannot be disabled (N01)")
    if not cfg.refuse_on_hash_mismatch and cfg.env.get("DLX_ENTERPRISE") != "1":
        raise config_error("cache.refuse_on_hash_mismatch can only be relaxed by enterprise builds")
    if cfg.telemetry:
        raise config_error("ui.telemetry=true is not supported; C04 requires no telemetry")


def is_loopback(host: str) -> bool:
    if not host:
        return False
    if host == "localhost":
        return True
    import ipaddress

    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def with_overrides(cfg: Config, overrides: dict[str, str]) -> Config:
    """Derive a new Config with extra CLI-layer values (used by doctor/tests)."""
    merged = dict(cfg.values)
    origins = dict(cfg.origins)
    for key, raw in overrides.items():
        if not toml_lite.known_key(key):
            raise config_error(f"unknown config key {key!r}")
        merged[key] = toml_lite.coerce(key, raw)
        origins[key] = (LAYER_CLI, "flag")
    new = Config(
        values=merged,
        origins=origins,
        home=cfg.home,
        cwd=cfg.cwd,
        env=cfg.env,
        platform=cfg.platform,
        user_path=cfg.user_path,
        project_path=cfg.project_path,
        pip_sources=cfg.pip_sources,
        hf_sources=cfg.hf_sources,
    )
    validate(new)
    return new


__all__ = [
    "Config",
    "IndexSource",
    "DEFAULTS",
    "MODE_OFFICIAL_ONLY",
    "MODE_OFFICIAL_FIRST",
    "MODE_ALLOW_MIRRORS",
    "FALLBACK_STRICT",
    "FALLBACK_AVAILABILITY",
    "TIER_OFFICIAL",
    "TIER_PARTNER",
    "TIER_COMMUNITY",
    "load_config",
    "validate",
    "is_loopback",
    "host_of",
    "DlxError",
]
