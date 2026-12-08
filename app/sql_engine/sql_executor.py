"""Read-only SQL execution with allowlist validation, timeouts, PII policy, and audit logging."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, inspect, text

from app.security.audit_log import log_audit_event
from app.security.errors import AuthorizationError, PolicyError
from app.security.pii import PiiMode, enforce_pii_policy
from app.sql_engine.dialect import detect_dialect, get_database_url
from app.sql_engine.sql_validator import validate_sql


def _sqlite_engine(database_url: str, timeout: int):
    db_path = database_url.replace("sqlite:///", "", 1)
    if db_path == ":memory:" or db_path.startswith("file::memory:"):
        return create_engine(database_url, connect_args={"timeout": timeout})
    if db_path.startswith("file:"):
        uri_path = db_path
        if "mode=ro" not in uri_path:
            sep = "&" if "?" in uri_path else "?"
            uri_path = f"{uri_path}{sep}mode=ro&uri=true"
        return create_engine(f"sqlite:///{uri_path}", connect_args={"timeout": timeout})
    return create_engine(
        f"sqlite:///file:{db_path}?mode=ro&uri=true",
        connect_args={"timeout": timeout},
    )


def _create_readonly_engine(database_url: str, dialect: str, timeout: int):
    if dialect == "sqlite":
        return _sqlite_engine(database_url, timeout)
    if dialect == "postgres":
        return create_engine(
            database_url,
            connect_args={"connect_timeout": min(max(timeout, 1), 15)},
        )
    if dialect == "mysql":
        return create_engine(
            database_url,
            connect_args={
                "connect_timeout": min(max(timeout, 1), 15),
                "read_timeout": max(timeout, 5),
                "write_timeout": max(timeout, 5),
            },
        )
    return create_engine(database_url)


def _referenced_table_columns(engine, sql: str, dialect: str) -> dict[str, list[str]]:
    """Inspect columns for tables referenced by SELECT * when needed for PII denial."""

    if "*" not in sql:
        return {}
    inspector = inspect(engine)
    available = {t.lower(): t for t in inspector.get_table_names()}
    table_cols: dict[str, list[str]] = {}
    for lower_name, real_name in available.items():
        if lower_name in sql.lower():
            table_cols[lower_name] = [c["name"] for c in inspector.get_columns(real_name)]
    return table_cols


def execute_sql(
    sql: str,
    database_url: str | None = None,
    max_rows: int = 100,
    timeout: int = 10,
    *,
    pii_mode: PiiMode = "mask",
    extra_pii_columns: dict[str, str] | set[str] | list[str] | None = None,
    allowed_schemas: set[str] | list[str] | None = None,
    allowed_tables: set[str] | list[str] | None = None,
    actor: str = "system",
    role: str = "reader",
    audit_log_path: str | Path | None = None,
    engine: Any = None,
) -> dict[str, Any]:
    """Validate and execute one read-only SQL query safely."""

    database_url = database_url or get_database_url(prefer_readonly=True)
    if max_rows < 1:
        raise ValueError("max_rows must be positive")
    if timeout < 1:
        raise ValueError("timeout must be positive")

    dialect = detect_dialect(database_url)
    started = time.perf_counter()

    try:
        validation = validate_sql(
            sql,
            dialect=dialect,
            allowed_schemas=allowed_schemas,
            allowed_tables=allowed_tables,
        )
    except PolicyError as error:
        log_audit_event(
            "policy_violation",
            "denied",
            actor=actor,
            role=role,
            sql=sql,
            database_url=database_url,
            dialect=dialect,
            reason=str(error),
            elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
            log_path=audit_log_path,
        )
        raise

    validated_sql = validation["sql"]
    owns_engine = engine is None
    if engine is None:
        engine = _create_readonly_engine(database_url, dialect, timeout)

    progress_handler = None
    raw_connection = None

    try:
        if pii_mode == "deny":
            table_cols = _referenced_table_columns(engine, validated_sql, dialect)
            enforce_pii_policy(
                validated_sql,
                dialect=dialect,
                pii_mode="deny",
                extra_pii_columns=extra_pii_columns,
                table_columns=table_cols,
            )

        with engine.connect() as connection:
            if dialect == "postgres":
                connection.execute(text("SET TRANSACTION READ ONLY"))
                ms = int(timeout * 1000)
                connection.execute(text(f"SET LOCAL statement_timeout = {ms}"))
                connection.execute(text(f"SET LOCAL lock_timeout = {min(ms, 5000)}"))
                connection.execute(
                    text(f"SET LOCAL idle_in_transaction_session_timeout = {max(ms, 15000)}")
                )
            elif dialect == "mysql":
                connection.execute(text("SET SESSION TRANSACTION READ ONLY"))
                ms = int(timeout * 1000)
                try:
                    connection.execute(text(f"SET SESSION max_execution_time = {ms}"))
                except Exception:
                    try:
                        connection.execute(text(f"SET SESSION max_statement_time = {float(timeout)}"))
                    except Exception:
                        pass
            else:
                connection.exec_driver_sql("PRAGMA query_only = ON")
                connection.exec_driver_sql(f"PRAGMA busy_timeout = {int(timeout * 1000)}")
                raw_connection = connection.connection
                if hasattr(raw_connection, "set_progress_handler"):
                    deadline = time.monotonic() + timeout
                    progress_handler = lambda: 1 if time.monotonic() > deadline else 0
                    raw_connection.set_progress_handler(progress_handler, 1000)

            result = connection.execute(text(validated_sql))
            fetched = result.fetchmany(max_rows + 1)
            columns = list(result.keys())
            truncated = len(fetched) > max_rows
            raw_rows = [list(row) for row in fetched[:max_rows]]

        pii_outcome = enforce_pii_policy(
            validated_sql,
            dialect=dialect,
            columns=columns,
            rows=raw_rows,
            pii_mode=pii_mode,
            extra_pii_columns=extra_pii_columns,
        )
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

        log_audit_event(
            "query_executed",
            "allowed",
            actor=actor,
            role=role,
            sql=validated_sql,
            database_url=database_url,
            dialect=dialect,
            row_count=len(pii_outcome["rows"]),
            elapsed_ms=elapsed_ms,
            masked_columns=pii_outcome["masked_columns"],
            log_path=audit_log_path,
        )

        return {
            "columns": columns,
            "rows": pii_outcome["rows"],
            "row_count": len(pii_outcome["rows"]),
            "truncated": truncated,
            "dialect": dialect,
            "warnings": validation.get("warnings", []),
            "pii_masked_columns": pii_outcome["masked_columns"],
            "elapsed_ms": elapsed_ms,
        }

    except AuthorizationError as error:
        log_audit_event(
            "pii_or_authz_denied",
            "denied",
            actor=actor,
            role=role,
            sql=validated_sql,
            database_url=database_url,
            dialect=dialect,
            reason=str(error),
            elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
            log_path=audit_log_path,
        )
        raise

    except Exception as error:
        log_audit_event(
            "query_error",
            "error",
            actor=actor,
            role=role,
            sql=validated_sql,
            database_url=database_url,
            dialect=dialect,
            reason=f"{type(error).__name__}: {error}",
            elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
            log_path=audit_log_path,
        )
        raise

    finally:
        if progress_handler is not None and raw_connection is not None:
            try:
                raw_connection.set_progress_handler(None, 0)
            except Exception:
                pass
        if owns_engine:
            engine.dispose()
