"""Structured JSONL security and query audit logger."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.sql_engine.dialect import mask_database_url

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_AUDIT_LOG_PATH = PROJECT_ROOT / "logs" / "security_audit.jsonl"
_LOCK = threading.Lock()


def get_audit_log_path(log_path: str | Path | None = None) -> Path:
    if log_path is not None:
        return Path(log_path)
    env_path = os.getenv("AUDIT_LOG_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_AUDIT_LOG_PATH


def log_audit_event(
    event_type: str,
    decision: str,
    *,
    actor: str = "system",
    role: str = "reader",
    sql: str | None = None,
    database_url: str | None = None,
    dialect: str | None = None,
    reason: str | None = None,
    row_count: int | None = None,
    elapsed_ms: float | None = None,
    masked_columns: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
    log_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append a structured audit record without storing credentials or raw PII."""

    sql_text = (sql or "").strip()
    event = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "decision": decision,
        "actor": actor,
        "role": role,
        "dialect": dialect,
        "database_url": mask_database_url(database_url) if database_url else None,
        "sql_sha256": hashlib.sha256(sql_text.encode("utf-8")).hexdigest() if sql_text else None,
        "sql_preview": sql_text[:300] if sql_text else None,
        "reason": reason,
        "row_count": row_count,
        "elapsed_ms": elapsed_ms,
        "masked_columns": list(masked_columns or []),
        "metadata": dict(metadata or {}),
    }

    target = get_audit_log_path(log_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event, default=str) + "\n"
    with _LOCK:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(line)
    return event


def read_audit_events(
    log_path: str | Path | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    target = get_audit_log_path(log_path)
    if not target.exists():
        return []
    events = []
    with open(target, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            events.append(json.loads(line))
    if limit is not None and limit > 0:
        return events[-limit:]
    return events
