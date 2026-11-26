"""M7 — audit log, environment manifest and rollback (C03, 3.10).

Every write outside the dlx cache is registered, so `dlx rollback` can undo it.
Audit records are redacted before they touch disk.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

from .errors import DlxError
from .util import atomic_write, redact

LEVEL_READ = "L0"
LEVEL_USER_WRITE = "L1"
LEVEL_ENV_CHANGE = "L2"
LEVEL_FORBIDDEN = "L3"


class Audit:
    def __init__(self, cache_root: str):
        self.path = Path(cache_root) / "state" / "audit.jsonl"

    def write(
        self,
        action: str,
        *,
        level: str = LEVEL_READ,
        task_id: str = "",
        obj: str = "",
        source: str = "",
        size: int = 0,
        duration_ms: int = 0,
        hit: str = "",
        link_mode: str = "",
        code: str = "",
        detail: str = "",
    ) -> None:
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "action": action,
            "level": level,
        }
        if task_id:
            entry["task_id"] = task_id
        if obj:
            entry["object"] = redact(obj)
        if source:
            entry["source"] = redact(source)
        if size:
            entry["bytes"] = size
        if duration_ms:
            entry["duration_ms"] = duration_ms
        if hit:
            entry["hit"] = hit
        if link_mode:
            entry["link_mode"] = link_mode
        if code:
            entry["code"] = code
        if detail:
            entry["detail"] = redact(detail)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def tail(self, count: int = 20) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        with open(self.path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out[-count:]


class Manifest:
    def __init__(self, cache_root: str):
        self.root = Path(cache_root)
        self.path = self.root / "state" / "manifest.json"
        self.backup_dir = self.root / "state" / "backups"

    def _load(self) -> list[dict]:
        if not self.path.exists():
            return []
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DlxError(2, "CONFIG_ERROR", f"manifest is corrupt: {exc}") from exc

    def _save(self, changes: list[dict]) -> None:
        atomic_write(self.path, (json.dumps(changes, indent=2) + "\n").encode())

    def record(self, *, action: str, target: str, level: str, backup: str = "", created: bool = False, detail: str = "") -> dict:
        changes = self._load()
        change = {
            "id": f"chg-{int(time.time() * 1_000_000)}",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "level": level,
            "action": action,
            "target": target,
            "restored": False,
        }
        if backup:
            change["backup"] = backup
        if created:
            change["created"] = True
        if detail:
            change["detail"] = detail
        changes.append(change)
        self._save(changes)
        return change

    def backup(self, target: str) -> str:
        path = Path(target)
        if not path.exists():
            return ""
        if not path.is_file():
            raise DlxError(2, "CONFIG_ERROR", f"refusing to back up non-regular file {target}")
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        dst = self.backup_dir / f"{int(time.time() * 1_000_000)}-{path.name}"
        shutil.copy2(path, dst)
        return str(dst)

    def list_changes(self) -> list[dict]:
        return self._load()

    def rollback(self, dry_run: bool = False, out=print) -> int:
        changes = self._load()
        handled = 0
        for change in reversed(changes):
            if change.get("restored"):
                continue
            target = change["target"]
            if change.get("created"):
                if dry_run:
                    out(f"would remove {target} (created by {change['action']})")
                else:
                    try:
                        Path(target).unlink()
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        raise DlxError(5, "PERMISSION_DENIED", f"cannot remove {target}: {exc}") from exc
                    out(f"removed {target}")
            elif change.get("backup"):
                backup = change["backup"]
                if dry_run:
                    out(f"would restore {target} from {backup}")
                else:
                    shutil.copy2(backup, target)
                    out(f"restored {target}")
            else:
                out(f"skip {target} ({change['action']}): no backup and not created by dlx")
                continue
            handled += 1
            if not dry_run:
                change["restored"] = True
        if not dry_run:
            self._save(changes)
        return handled


def write_env_change(manifest: Manifest, config_path: str, key: str, old_text: str | None, new_text: str) -> None:
    """Register an L2 edit of a user config file, with backup."""
    created = old_text is None
    backup = "" if created else manifest.backup(config_path)
    manifest.record(
        action="config.set",
        target=config_path,
        level=LEVEL_ENV_CHANGE,
        backup=backup,
        created=created,
        detail=f"{key} changed; diff lines: {len(new_text.splitlines())}",
    )


__all__ = [
    "Audit",
    "Manifest",
    "write_env_change",
    "LEVEL_READ",
    "LEVEL_USER_WRITE",
    "LEVEL_ENV_CHANGE",
    "LEVEL_FORBIDDEN",
]
