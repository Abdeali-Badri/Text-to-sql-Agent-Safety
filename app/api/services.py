"""Backend service helpers for database selection, history, metrics, and security status."""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from app.api.connection_manager import DatabaseConnectionManager, ManagedConnection
from app.api.rbac import DEFAULT_ROLES
from app.security.audit_log import get_audit_log_path, read_audit_events
from app.security.db_privileges import check_database_privileges
from app.sql_engine.dialect import detect_dialect
from app.sql_engine.sql_validator import (
    ALLOWED_FUNCTIONS,
    ALLOWLIST_RATIONALE,
    BLOCKED_SCHEMAS,
    EXPLICITLY_BLOCKED_FUNCTIONS,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
_HISTORY_LOCK = threading.Lock()

QUERY_SUCCESS_EVENTS = {"query_executed"}
QUERY_BLOCKED_EVENTS = {"policy_violation", "pii_or_authz_denied", "authz_denied"}
QUERY_FAILED_EVENTS = {"query_error", "query_generation_failed"}
QUERY_ALL_EVENTS = QUERY_SUCCESS_EVENTS | QUERY_BLOCKED_EVENTS | QUERY_FAILED_EVENTS


@dataclass(frozen=True)
class DatabaseTarget:
    id: str
    label: str
    dialect: str
    group: str
    readonly_configured: bool
    url: str
    connection_name: str | None = None
    db_type: str | None = None
    database_name: str | None = None
    status: str = "available"
    table_count: int | None = None
    allowed_tables: frozenset[str] | None = None
    pii_metadata: dict[str, dict[str, dict[str, Any]]] | None = None
    pii_columns_detected: int | None = None
    least_privilege: bool | None = None
    is_dynamic: bool = False
    engine: Any = None

    @classmethod
    def from_managed(cls, conn: ManagedConnection) -> "DatabaseTarget":
        return cls(
            id=conn.id,
            label=conn.label,
            dialect=conn.dialect,
            group="Connected Databases",
            readonly_configured=True,
            url=conn.url,
            connection_name=conn.connection_name,
            db_type="PostgreSQL" if conn.db_type == "postgresql" else "MySQL",
            database_name=conn.database_name,
            status=conn.status,
            table_count=len(conn.schema),
            allowed_tables=conn.allowed_tables,
            pii_metadata=conn.pii_metadata,
            pii_columns_detected=conn.pii_columns_detected,
            least_privilege=conn.least_privilege,
            is_dynamic=True,
            engine=conn.engine,
        )

    def to_public_dict(self, *, active_id: str | None = None) -> dict[str, Any]:
        """Serialize safe metadata without exposing URLs, hosts, or credentials."""
        display_type = self.db_type or (
            "PostgreSQL"
            if self.dialect == "postgres"
            else ("MySQL" if self.dialect == "mysql" else "SQLite")
        )
        return {
            "id": self.id,
            "label": self.label,
            "connection_name": self.connection_name or self.label,
            "db_type": display_type,
            "dialect": self.dialect,
            "database_name": self.database_name or self.id.split(":", 1)[-1],
            "group": self.group,
            "status": self.status,
            "table_count": self.table_count,
            "pii_columns_detected": self.pii_columns_detected,
            "least_privilege": self.least_privilege,
            "readonly_configured": self.readonly_configured,
            "available": True,
            "is_dynamic": self.is_dynamic,
            "is_active": self.id == active_id,
        }


def _discover_sqlite_targets(
    root_dir: Path,
    prefix: str,
    group_label: str,
) -> list[DatabaseTarget]:
    if not root_dir.exists():
        return []
    targets: list[DatabaseTarget] = []
    for entry in sorted(root_dir.iterdir()):
        if not entry.is_dir():
            continue
        db_file = entry / f"{entry.name}.sqlite"
        if db_file.exists():
            targets.append(
                DatabaseTarget(
                    id=f"{prefix}:{entry.name}",
                    label=f"{entry.name} ({prefix.upper()} SQLite)",
                    dialect="sqlite",
                    group=group_label,
                    readonly_configured=True,
                    url=f"sqlite:///{db_file.as_posix()}",
                )
            )
    return targets


def build_database_catalog(override_url: str | None = None) -> list[DatabaseTarget]:
    """Build the allowlisted server-side database catalog without leaking URLs."""

    load_dotenv(PROJECT_ROOT / ".env")
    targets: list[DatabaseTarget] = []

    if override_url:
        targets.append(
            DatabaseTarget(
                id="default",
                label=f"Configured Database ({detect_dialect(override_url).capitalize()})",
                dialect=detect_dialect(override_url),
                group="Configured",
                readonly_configured=True,
                url=override_url,
            )
        )

    logistics_ro = os.getenv("LOGISTICS_READONLY_DATABASE_URL")
    logistics_rw = os.getenv("LOGISTICS_DATABASE_URL")
    logistics_url = logistics_ro or logistics_rw
    if logistics_url:
        targets.append(
            DatabaseTarget(
                id="logistics",
                label="Logistics (PostgreSQL Read-Only)"
                if logistics_ro
                else "Logistics (PostgreSQL)",
                dialect=detect_dialect(logistics_url),
                group="Enterprise PostgreSQL",
                readonly_configured=bool(logistics_ro),
                url=logistics_url,
            )
        )

    company_ro = os.getenv("READONLY_DATABASE_URL")
    company_rw = os.getenv("DATABASE_URL")
    company_url = company_ro or company_rw
    if company_url:
        targets.append(
            DatabaseTarget(
                id="company",
                label="Company (PostgreSQL Read-Only)"
                if company_ro
                else "Company (PostgreSQL)",
                dialect=detect_dialect(company_url),
                group="Enterprise PostgreSQL",
                readonly_configured=bool(company_ro),
                url=company_url,
            )
        )

    bird_root = PROJECT_ROOT / "database" / "sqlite" / "bird" / "dev_databases"
    spider_root = PROJECT_ROOT / "database" / "sqlite" / "spider" / "database"
    targets.extend(_discover_sqlite_targets(bird_root, "bird", "BIRD SQLite"))
    targets.extend(_discover_sqlite_targets(spider_root, "spider", "Spider SQLite"))
    return targets


def get_default_database_id(catalog: list[DatabaseTarget], *, has_override: bool = False) -> str | None:
    if has_override:
        for item in catalog:
            if item.id == "default":
                return item.id
    preferred = ("logistics", "company", "bird:california_schools", "spider:dog_kennels")
    by_id = {item.id: item for item in catalog}
    for cand in preferred:
        if cand in by_id:
            return cand
    return catalog[0].id if catalog else None


def resolve_database_target(
    database_id: str | None = None,
    *,
    override_url: str | None = None,
    conn_manager: DatabaseConnectionManager | None = None,
) -> DatabaseTarget:
    """Resolve a safe database identifier against dynamic and static catalogs."""

    if conn_manager is not None:
        if database_id and str(database_id).strip():
            dynamic = conn_manager.get_connection(str(database_id).strip())
            if dynamic is not None:
                return DatabaseTarget.from_managed(dynamic)
        else:
            active_id = conn_manager.get_active_database_id()
            if active_id:
                dynamic = conn_manager.get_connection(active_id)
                if dynamic is not None:
                    return DatabaseTarget.from_managed(dynamic)
                database_id = active_id

    catalog = build_database_catalog(override_url=override_url)
    if not catalog:
        raise ValueError("No databases are configured on the server.")

    if not database_id or not str(database_id).strip():
        default_id = get_default_database_id(catalog, has_override=bool(override_url))
        for item in catalog:
            if item.id == default_id:
                return item

    requested = str(database_id).strip()
    if any(tok in requested for tok in ("://", "\\", "/", "..")):
        raise ValueError("Invalid database identifier.")

    by_id = {item.id.lower(): item for item in catalog}
    if requested.lower() in by_id:
        return by_id[requested.lower()]

    # Allow unambiguous short SQLite name (e.g., "dog_kennels" -> "spider:dog_kennels")
    short_matches = [
        item for item in catalog if item.id.split(":", 1)[-1].lower() == requested.lower()
    ]
    if len(short_matches) == 1:
        return short_matches[0]
    if len(short_matches) > 1:
        raise ValueError(
            f"Ambiguous database '{requested}'; specify prefix ({', '.join(m.id for m in short_matches)})."
        )

    raise ValueError(f"Unknown or unavailable database: {requested}")


def get_query_history_path(
    audit_log_path: str | Path | None = None,
    history_path: str | Path | None = None,
) -> Path:
    if history_path is not None:
        return Path(history_path)
    env_hist = os.getenv("QUERY_HISTORY_PATH")
    if env_hist:
        return Path(env_hist)
    audit_target = get_audit_log_path(audit_log_path)
    return audit_target.parent / "query_history.jsonl"


def record_query_history(
    entry: dict[str, Any],
    *,
    audit_log_path: str | Path | None = None,
    history_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append one sanitized natural-language query record to query history."""

    record = {
        "id": entry.get("id"),
        "timestamp_utc": entry.get("timestamp_utc") or datetime.now(timezone.utc).isoformat(),
        "question": entry.get("question"),
        "database": entry.get("database"),
        "dialect": entry.get("dialect"),
        "provider": entry.get("provider"),
        "model_name": entry.get("model_name"),
        "sql": entry.get("sql"),
        "status": entry.get("status"),
        "sql_validation_status": entry.get("sql_validation_status"),
        "security_status": entry.get("security_status"),
        "execution_status": entry.get("execution_status"),
        "row_count": entry.get("row_count"),
        "elapsed_ms": entry.get("elapsed_ms"),
        "recovery_attempts": entry.get("recovery_attempts", 0),
        "attempts": entry.get("attempts", 1),
        "pii_masked_columns": list(entry.get("pii_masked_columns") or []),
        "error": entry.get("error"),
        "actor": entry.get("actor"),
        "role": entry.get("role"),
        "source": "playground",
    }
    target = get_query_history_path(audit_log_path=audit_log_path, history_path=history_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, default=str) + "\n"
    with _HISTORY_LOCK:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(line)
    return record


def read_query_history(
    *,
    audit_log_path: str | Path | None = None,
    history_path: str | Path | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    target = get_query_history_path(audit_log_path=audit_log_path, history_path=history_path)
    if not target.exists():
        return []
    records: list[dict[str, Any]] = []
    with open(target, "r", encoding="utf-8") as handle:
        for line in handle:
            raw = line.strip()
            if not raw:
                continue
            records.append(json.loads(raw))
    if limit is not None and limit > 0:
        return records[-limit:]
    return records


def sanitize_audit_event(event: dict[str, Any]) -> dict[str, Any]:
    """Return a frontend-safe audit event with database URLs and credentials stripped."""

    meta = dict(event.get("metadata") or {})
    safe_db = meta.get("database") or event.get("dialect") or "unknown"
    return {
        "timestamp_utc": event.get("timestamp_utc"),
        "event_type": event.get("event_type"),
        "decision": event.get("decision"),
        "actor": event.get("actor"),
        "role": event.get("role"),
        "dialect": event.get("dialect"),
        "database": safe_db,
        "sql_preview": event.get("sql_preview"),
        "reason": event.get("reason"),
        "row_count": event.get("row_count"),
        "elapsed_ms": event.get("elapsed_ms"),
        "masked_columns": list(event.get("masked_columns") or []),
    }


def _audit_event_to_history_item(event: dict[str, Any]) -> dict[str, Any]:
    ev_type = event.get("event_type")
    if ev_type in QUERY_SUCCESS_EVENTS and event.get("decision") == "allowed":
        status = "success"
    elif ev_type in QUERY_BLOCKED_EVENTS:
        status = "blocked"
    else:
        status = "failed"
    meta = dict(event.get("metadata") or {})
    return {
        "id": (event.get("sql_sha256") or "")[:12] or None,
        "timestamp_utc": event.get("timestamp_utc"),
        "question": meta.get("question") or "(Direct / CLI / Audit Log Execution)",
        "database": meta.get("database") or event.get("dialect") or "unknown",
        "dialect": event.get("dialect"),
        "provider": meta.get("provider"),
        "model_name": meta.get("model_name"),
        "sql": event.get("sql_preview"),
        "status": status,
        "sql_validation_status": "blocked" if ev_type == "policy_violation" else "valid",
        "security_status": "blocked" if status == "blocked" else "passed",
        "execution_status": "executed" if status == "success" else status,
        "row_count": event.get("row_count"),
        "elapsed_ms": event.get("elapsed_ms"),
        "recovery_attempts": meta.get("recovery_attempts", 0),
        "attempts": meta.get("attempts", 1),
        "pii_masked_columns": list(event.get("masked_columns") or []),
        "error": event.get("reason"),
        "actor": event.get("actor"),
        "role": event.get("role"),
        "source": "audit_log",
    }


def get_combined_history(
    *,
    audit_log_path: str | Path | None = None,
    history_path: str | Path | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Return newest-first query history combining playground runs and audit log events."""

    nl_records = read_query_history(audit_log_path=audit_log_path, history_path=history_path)
    audit_events = read_audit_events(audit_log_path)

    seen_signatures: set[tuple[str, str]] = set()
    for rec in nl_records:
        ts_prefix = str(rec.get("timestamp_utc") or "")[:19]
        sql_prefix = str(rec.get("sql") or "")[:120]
        seen_signatures.add((ts_prefix, sql_prefix))

    combined = list(nl_records)
    for ev in audit_events:
        if ev.get("event_type") not in QUERY_ALL_EVENTS:
            continue
        ts_prefix = str(ev.get("timestamp_utc") or "")[:19]
        sql_prefix = str(ev.get("sql_preview") or "")[:120]
        if (ts_prefix, sql_prefix) in seen_signatures:
            continue
        combined.append(_audit_event_to_history_item(ev))

    combined.sort(key=lambda item: str(item.get("timestamp_utc") or ""), reverse=True)
    if limit > 0:
        return combined[:limit]
    return combined


def compute_dashboard_metrics(
    *,
    audit_log_path: str | Path | None = None,
    monitoring_snapshot: dict[str, Any] | None = None,
    incident_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute real query and latency metrics strictly from audit logs and runtime telemetry."""

    events = read_audit_events(audit_log_path)
    successful = 0
    failed = 0
    blocked = 0
    latencies: list[float] = []
    by_dialect: dict[str, dict[str, int]] = {}
    recent_masked_columns: dict[str, int] = {}

    for ev in events:
        ev_type = ev.get("event_type")
        if ev_type not in QUERY_ALL_EVENTS:
            continue
        dialect = str(ev.get("dialect") or "unknown")
        bucket = by_dialect.setdefault(dialect, {"success": 0, "blocked": 0, "failed": 0})
        if ev_type in QUERY_SUCCESS_EVENTS and ev.get("decision") == "allowed":
            successful += 1
            bucket["success"] += 1
        elif ev_type in QUERY_BLOCKED_EVENTS:
            blocked += 1
            bucket["blocked"] += 1
        else:
            failed += 1
            bucket["failed"] += 1

        elapsed = ev.get("elapsed_ms")
        if isinstance(elapsed, (int, float)):
            latencies.append(float(elapsed))

        for col in ev.get("masked_columns") or []:
            recent_masked_columns[col] = recent_masked_columns.get(col, 0) + 1

    total = successful + failed + blocked
    avg_exec_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

    return {
        "total_queries": total,
        "successful_queries": successful,
        "failed_queries": failed,
        "blocked_unsafe_queries": blocked,
        "average_execution_time_ms": avg_exec_ms,
        "by_dialect": by_dialect,
        "pii_masked_column_hits": recent_masked_columns,
        "session": monitoring_snapshot or {},
        "incident": incident_status or {},
    }


def build_security_status(
    *,
    database_id: str | None = None,
    override_url: str | None = None,
    conn_manager: DatabaseConnectionManager | None = None,
    audit_log_path: str | Path | None = None,
    incident_status: dict[str, Any] | None = None,
    auth_configured: bool = False,
    principal_actor: str = "local_analyst",
    principal_role: str = "analyst",
) -> dict[str, Any]:
    """Build sanitized security posture, DB privilege report, and recent audit events."""

    db_report: dict[str, Any]
    selected_id: str | None = None
    selected_dialect: str | None = None
    try:
        target = resolve_database_target(
            database_id, override_url=override_url, conn_manager=conn_manager
        )
        selected_id = target.id
        selected_dialect = target.dialect
        raw_privs = check_database_privileges(target.url)
        db_report = {
            "database": target.id,
            "label": target.label,
            "dialect": raw_privs.get("dialect"),
            "readonly_configured": target.readonly_configured,
            "least_privilege": bool(raw_privs.get("least_privilege", False)),
            "query_only": raw_privs.get("query_only"),
            "default_transaction_read_only": raw_privs.get("default_transaction_read_only"),
            "transaction_read_only": raw_privs.get("transaction_read_only"),
            "writable_tables": list(raw_privs.get("writable_tables") or []),
            "owned_tables": list(raw_privs.get("owned_tables") or []),
            "database_privileges": raw_privs.get("database_privileges"),
            "error": None,
        }
    except Exception as exc:
        db_report = {
            "database": selected_id or database_id,
            "dialect": selected_dialect,
            "least_privilege": False,
            "error": str(exc),
        }

    events = read_audit_events(audit_log_path, limit=30)
    sanitized_events = [sanitize_audit_event(ev) for ev in reversed(events)]

    roles_summary = {
        name: {
            "permissions": sorted(pol.permissions),
            "default_pii_mode": pol.default_pii_mode,
            "max_rows": pol.max_rows,
            "timeout_seconds": pol.timeout_seconds,
        }
        for name, pol in DEFAULT_ROLES.items()
    }

    return {
        "auth": {
            "auth_configured": auth_configured,
            "auth_mode": "api_key" if auth_configured else "local_analyst_readonly",
            "current_actor": principal_actor,
            "current_role": principal_role,
        },
        "incident": incident_status or {},
        "database_privileges": db_report,
        "safeguards": {
            "sqlglot_ast_allowlist": True,
            "readonly_session_enforcement": True,
            "pii_default_mode": "mask",
            "pii_categories": [
                "email",
                "phone",
                "gov_id",
                "financial_secret",
                "credential",
                "dob_address",
            ],
            "allowed_functions_count": len(ALLOWED_FUNCTIONS),
            "blocked_functions_count": len(EXPLICITLY_BLOCKED_FUNCTIONS),
            "blocked_schemas": sorted(BLOCKED_SCHEMAS),
            "allowlist_rationale": ALLOWLIST_RATIONALE,
        },
        "roles": roles_summary,
        "recent_audit_events": sanitized_events,
    }
