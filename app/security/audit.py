"""Append-only JSON-lines security audit log for outbound decisions."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Mapping

AUDIT_LOG_ENV = "OPS_AUDIT_LOG_PATH"
DEFAULT_AUDIT_LOG = "var/audit/ops-outbound.log"
_WRITE_LOCK = threading.Lock()


def audit_log_path() -> Path:
    raw = os.environ.get(AUDIT_LOG_ENV, DEFAULT_AUDIT_LOG).strip() or DEFAULT_AUDIT_LOG
    return Path(raw).expanduser()


def record_event(
    event: str,
    *,
    client: str,
    host: str,
    path: str,
    decision: str,
    reason: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one audit record. Never raises for a logging failure."""
    entry: dict[str, Any] = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "event": event,
        "client": client,
        "host": host,
        "path": path,
        "decision": decision,
    }
    if reason:
        entry["reason"] = reason
    if extra:
        entry.update(dict(extra))
    line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
    target = audit_log_path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _WRITE_LOCK:
            with target.open("a", encoding="utf-8") as handle:
                handle.write(line + chr(10))
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except OSError as exc:
        print("[ops-audit] WARNING: could not write audit log: " + str(exc), file=sys.stderr)
    return entry


def read_entries(limit: int = 200) -> list[dict[str, Any]]:
    """Read the newest audit entries (used by tests and operators)."""
    target = audit_log_path()
    if not target.exists():
        return []
    entries: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8").splitlines()[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            entries.append(parsed)
    return entries
