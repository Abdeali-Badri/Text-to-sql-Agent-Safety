"""Read-only database schema extraction."""

from __future__ import annotations

from sqlalchemy import create_engine, inspect, text

from app.sql_engine.dialect import detect_dialect, get_database_url


def _open_readonly_engine(database_url: str, timeout: int = 10):
    dialect = detect_dialect(database_url)
    if dialect == "sqlite":
        db_path = database_url.replace("sqlite:///", "", 1)
        if db_path != ":memory:" and not db_path.startswith("file:"):
            return create_engine(
                f"sqlite:///file:{db_path}?mode=ro&uri=true",
                connect_args={"timeout": timeout},
            )
    return create_engine(database_url)


def extract_schema(database_url: str | None = None, timeout: int = 10) -> dict:
    """Extract tables, columns, primary keys, and foreign keys read-only."""

    database_url = database_url or get_database_url(prefer_readonly=True)
    dialect = detect_dialect(database_url)
    engine = _open_readonly_engine(database_url, timeout=timeout)
    try:
        with engine.connect() as conn:
            if dialect == "postgres":
                conn.execute(text("SET TRANSACTION READ ONLY"))
                conn.execute(text(f"SET LOCAL statement_timeout = {int(timeout * 1000)}"))
            elif dialect == "mysql":
                conn.execute(text("SET SESSION TRANSACTION READ ONLY"))
            else:
                conn.exec_driver_sql("PRAGMA query_only = ON")

        inspector = inspect(engine)
        schema = {}
        tables = sorted(inspector.get_table_names())
        for table in tables:
            columns = inspector.get_columns(table)
            pk_cols = set(inspector.get_pk_constraint(table).get("constrained_columns") or [])
            column_details = [
                {
                    "name": col["name"],
                    "type": str(col["type"]),
                    "nullable": col["nullable"],
                    "primary_key": bool(col.get("primary_key", False) or col["name"] in pk_cols),
                }
                for col in columns
            ]
            foreign_keys = inspector.get_foreign_keys(table)
            unique_constraints: list[list[str]] = []
            seen_unique: set[tuple[str, ...]] = set()
            try:
                for uc in inspector.get_unique_constraints(table) or []:
                    cols = tuple(uc.get("column_names") or [])
                    if cols and cols not in seen_unique:
                        seen_unique.add(cols)
                        unique_constraints.append(list(cols))
            except Exception:
                pass
            try:
                for idx in inspector.get_indexes(table) or []:
                    if idx.get("unique"):
                        cols = tuple(idx.get("column_names") or [])
                        if cols and cols not in seen_unique:
                            seen_unique.add(cols)
                            unique_constraints.append(list(cols))
            except Exception:
                pass
            schema[table] = {
                "columns": column_details,
                "foreign_keys": foreign_keys,
                "unique_constraints": unique_constraints,
            }
        return schema
    finally:
        engine.dispose()


if __name__ == "__main__":
    database_schema = extract_schema()
    for table, details in database_schema.items():
        print(f"\nTABLE: {table}")
        print("COLUMNS:")
        for column in details["columns"]:
            print(f"  {column['name']} ({column['type']})")
        print("FOREIGN KEYS:")
        for fk in details["foreign_keys"]:
            print(
                f"  {fk['constrained_columns']} "
                f"-> {fk['referred_table']} "
                f"{fk['referred_columns']}"
            )
