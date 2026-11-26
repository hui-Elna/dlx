"""M3 — policy filtering, scoring and the two fallback semantics.

A policy pin always wins over any measured score (F05). Scoring can reorder
candidates but can never admit a source that policy rejected.
"""

from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path

from .adapters import Source
from .config import FALLBACK_AVAILABILITY, Config
from .errors import DlxError, no_source
from .errors import GONE, LOCAL, POLICY, RATE_LIMIT, TRANSIENT, FATAL, VERIFICATION

HYSTERESIS = 1.15  # switch only when a competitor is 15% better


class Selector:
    def __init__(self, cfg: Config, state_dir: str):
        self.cfg = cfg
        self.path = Path(state_dir) / "selector_scores.json"
        self.scores: dict[str, dict] = {}
        self.last_chosen = ""
        self.dirty = False
        self._load()

    def _load(self) -> None:
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            self.scores = payload.get("scores", {}) or {}
        except (OSError, json.JSONDecodeError):
            self.scores = {}

    def ordered(self, sources: list[Source]) -> list[Source]:
        if not sources:
            raise no_source("the adapter produced no candidate source")
        allowed: list[Source] = []
        rejected: list[Source] = []
        seen: set[str] = set()
        for source in sources:
            if not source.url or source.url in seen:
                continue
            seen.add(source.url)
            if self.cfg.source_allowed(source.tier, source.explicit, source.host):
                allowed.append(source)
            else:
                rejected.append(source)
        if not allowed:
            detail = ", ".join(f"{s.host}({s.tier})" for s in rejected)
            raise no_source(
                f"all {len(rejected)} candidate source(s) rejected by policy: {detail}",
                f"policy.mode={self.cfg.mode}; add the host to policy.allowed_hosts or relax the mode",
                kind="POLICY_DENIED",
            )

        pin = (self.cfg.pin or "").strip()
        if pin:
            for source in allowed:
                if source.host.lower() == pin.lower() or source.id.lower() == pin.lower():
                    return [source]
            raise no_source(
                f"pinned source {pin!r} is not among the candidates",
                "policy.pin forces a source and never falls through to another",
                kind="POLICY_DENIED",
            )

        values = {source.url: self._value(source) for source in allowed}
        allowed.sort(key=lambda s: values[s.url], reverse=True)
        previous = self.last_chosen
        if previous and allowed[0].url != previous:
            for index, source in enumerate(allowed):
                if source.url != previous:
                    continue
                best = values[allowed[0].url]
                current = values[previous]
                if current <= 0 or best <= current * HYSTERESIS:
                    allowed[0], allowed[index] = allowed[index], allowed[0]
                break
        self.last_chosen = allowed[0].url
        return allowed

    def allow_fallback(self, failure_class: str) -> bool:
        if failure_class in (VERIFICATION, LOCAL):
            return False
        if self.cfg.fallback == FALLBACK_AVAILABILITY:
            return True
        # strict mirrors Go's comma GOPROXY: only 404/410 may switch source.
        return failure_class == GONE

    def record_probe(self, source: Source, ttfb: float, ok: bool) -> None:
        score = self._ensure(source)
        hit = 1.0 if ok else 0.0
        score["availability"] = hit if not score.get("availability") else 0.8 * score["availability"] + 0.2 * hit
        if ok and ttfb > 0:
            ms = ttfb * 1000
            score["latency_ms"] = ms if not score.get("latency_ms") else 0.7 * score["latency_ms"] + 0.3 * ms
        score["updated_at"] = time.time()
        self.dirty = True

    def record_transfer(self, source: Source, bps: float) -> None:
        if bps <= 0:
            return
        score = self._ensure(source)
        score["throughput_bps"] = bps if not score.get("throughput_bps") else 0.7 * score["throughput_bps"] + 0.3 * bps
        score["availability"] = 0.9 * score.get("availability", 0.8) + 0.1
        score["updated_at"] = time.time()
        self.dirty = True

    def _ensure(self, source: Source) -> dict:
        score = self.scores.get(source.url)
        if score is None:
            score = {"id": source.id, "host": source.host, "availability": 0.8, "latency_ms": 0.0, "throughput_bps": 0.0}
            self.scores[source.url] = score
        return score

    def _value(self, source: Source) -> float:
        score = self.scores.get(source.url)
        if not score:
            return 0.5  # neutral prior: unknown sources keep tier order
        updated = float(score.get("updated_at") or 0)
        if updated and (time.time() - updated) > self.cfg.metadata_ttl * 6:
            return 0.5
        availability = min(1.0, max(0.0, float(score.get("availability") or 0)))
        latency = 0.5
        if score.get("latency_ms"):
            latency = 1.0 / (1.0 + float(score["latency_ms"]) / 500.0)
        throughput = 0.5
        if score.get("throughput_bps"):
            throughput = min(1.0, float(score["throughput_bps"]) / (50 * 1024 * 1024))
        freshness = 0.5
        if updated:
            freshness = math.exp(-(time.time() - updated) / 86400.0)
        return 0.4 * availability + 0.3 * latency + 0.2 * throughput + 0.1 * freshness

    def save(self) -> None:
        if not self.dirty:
            return
        try:
            from .util import atomic_write

            payload = {"scores": self.scores}
            atomic_write(self.path, (json.dumps(payload, indent=2) + "\n").encode())
            self.dirty = False
        except OSError:
            pass


__all__ = ["Selector", "HYSTERESIS"]
