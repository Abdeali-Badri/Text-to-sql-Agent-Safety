"""Privacy-aware read-only database profiler."""

from __future__ import annotations

import json
import re
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, inspect, text

from app.security.pii import assess_pii_column, classify_pii_column, mask_pii_value
from app.sql_engine.dialect import detect_dialect, get_database_url

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def serialize_value(value):
    """Convert database values into JSON-friendly values."""

    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def detect_pattern(values):
    """Detect common patterns from sampled values."""

    if not values:
        return None
    string_values = [str(value) for value in values if value is not None]
    if not string_values:
        return None

    if all(re.fullmatch(r"\d{6}", value) for value in string_values):
        return "YYYYMM"
    if all(re.fullmatch(r"\d{8}", value) for value in string_values):
        return "YYYYMMDD"
    if all(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) for value in string_values):
        return "YYYY-MM-DD"
    if all(re.fullmatch(r"\d{4}-\d{2}-\d{2}.*", value) for value in string_values):
        return "DATETIME_LIKE"
    return None


def _quote_ident(name: str, dialect: str) -> str:
    if dialect == "mysql":
        escaped = name.replace("`", "``")
        return f"`{escaped}`"
    escaped = name.replace('"', '""')
    return f'"{escaped}"'


def profile_table(engine, table_name, schema=None, sample_rows=100, timeout=10, columns_meta=None):
    """Profile a table read-only using a limited sample and PII masking."""

    dialect = engine.dialect.name
    if columns_meta is None:
        columns_meta = inspect(engine).get_columns(table_name, schema=schema)

    q_table = _quote_ident(table_name, dialect)
    if schema:
        q_table = f"{_quote_ident(schema, dialect)}.{q_table}"

    with engine.connect() as connection:
        if dialect == "postgresql":
            connection.execute(text("SET TRANSACTION READ ONLY"))
            connection.execute(text(f"SET LOCAL statement_timeout = {int(timeout * 1000)}"))
        elif dialect == "mysql":
            connection.execute(text("SET SESSION TRANSACTION READ ONLY"))
        elif dialect == "sqlite":
            connection.exec_driver_sql("PRAGMA query_only = ON")
        result = connection.execute(
            text(f"SELECT * FROM {q_table} LIMIT :limit"),
            {"limit": int(sample_rows)},
        )
        rows = result.mappings().all()

    columns = {}
    for column in columns_meta:
        col_name = column["name"]
        data_type_str = str(column["type"])
        values = [row[col_name] for row in rows]
        non_null_values = [value for value in values if value is not None]
        assessment = assess_pii_column(
            col_name,
            data_type=data_type_str,
            sample_values=non_null_values,
        )
        pii_category = assessment["pii_category"]
        # Conservatively mask samples whenever PII is confirmed or a candidate signal exists.
        mask_category = pii_category or (
            assessment["candidate_category"] if assessment["confidence_level"] != "none" else None
        )

        if mask_category:
            sample_values = [
                mask_pii_value(serialize_value(value), mask_category)
                for value in list(dict.fromkeys(non_null_values))[:5]
            ]
        else:
            sample_values = list(
                dict.fromkeys(serialize_value(value) for value in non_null_values)
            )[:5]

        columns[col_name] = {
            "data_type": data_type_str,
            "sample_count": len(values),
            "null_count": sum(value is None for value in values),
            "distinct_count_in_sample": len(set(repr(value) for value in non_null_values)),
            "pii_category": pii_category,
            "pii_detection_method": assessment["detection_method"],
            "pii_confidence": assessment["confidence_level"],
            "pii_reason": assessment["reason"],
            "sample_values": sample_values,
            "detected_pattern": None if mask_category else detect_pattern(non_null_values),
        }

    return {
        "table": table_name,
        "sample_rows": len(rows),
        "columns": columns,
    }


def profile_database(
    database_url=None,
    sample_rows=100,
    table_names=None,
    timeout=10,
):
    """Profile SQLite or PostgreSQL databases read-only."""

    database_url = database_url or get_database_url(prefer_readonly=True)
    if sample_rows < 1:
        raise ValueError("sample_rows must be positive.")

    dialect = detect_dialect(database_url)
    if dialect == "sqlite":
        db_path = database_url.replace("sqlite:///", "", 1)
        if db_path != ":memory:" and not db_path.startswith("file:"):
            engine = create_engine(
                f"sqlite:///file:{db_path}?mode=ro&uri=true",
                connect_args={"timeout": timeout},
            )
        else:
            engine = create_engine(database_url)
    else:
        engine = create_engine(database_url)

    try:
        inspector = inspect(engine)
        available_tables = sorted(inspector.get_table_names())
        if table_names is None:
            selected_tables = available_tables
        else:
            unknown_tables = set(table_names) - set(available_tables)
            if unknown_tables:
                raise ValueError(f"Unknown tables: {sorted(unknown_tables)}")
            selected_tables = list(table_names)

        profiles = {
            table_name: profile_table(
                engine=engine,
                table_name=table_name,
                sample_rows=sample_rows,
                timeout=timeout,
                columns_meta=inspector.get_columns(table_name),
            )
            for table_name in selected_tables
        }

        return {
            "database_dialect": engine.dialect.name,
            "tables": profiles,
        }
    finally:
        engine.dispose()


if __name__ == "__main__":
    print("\nM4 Database Profiler")
    print("====================")
    result = profile_database(sample_rows=50)
    print(json.dumps(result, indent=4, default=str))
