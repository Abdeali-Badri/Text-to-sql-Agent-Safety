"""Generic read-only inspection of database privileges.

This module never modifies roles or grants. It inspects all tables,
sequences, schema/database privileges, and read-only defaults generically
with zero hardcoded table names.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, text

from app.sql_engine.dialect import detect_dialect, get_database_url, mask_database_url

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def _rows(connection, sql: str, **params):
    return [list(row) for row in connection.execute(text(sql), params)]


def check_database_privileges(database_url: str | None = None) -> dict:
    """Return a generic least-privilege report for the configured database."""

    database_url = database_url or get_database_url(prefer_readonly=True)
    dialect = detect_dialect(database_url)

    engine = create_engine(database_url)
    try:
        with engine.connect() as connection:
            if dialect == "sqlite":
                rows = _rows(connection, "PRAGMA query_only")
                query_only = bool(rows and rows[0][0])
                return {
                    "database_url": mask_database_url(database_url),
                    "dialect": dialect,
                    "query_only": query_only,
                    "least_privilege": query_only,
                    "checks": {"query_only": rows},
                }

            if dialect == "mysql":
                connection.execute(text("SET SESSION TRANSACTION READ ONLY"))
                cur = _rows(
                    connection,
                    "SELECT CURRENT_USER(), DATABASE(), @@SESSION.transaction_read_only, @@GLOBAL.read_only",
                )
                priv_rows = _rows(
                    connection,
                    """
                    SELECT PRIVILEGE_TYPE
                    FROM information_schema.USER_PRIVILEGES
                    WHERE PRIVILEGE_TYPE IN ('INSERT', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'ALTER', 'SUPER')
                    """,
                )
                schema_privs = _rows(
                    connection,
                    """
                    SELECT TABLE_SCHEMA, PRIVILEGE_TYPE
                    FROM information_schema.SCHEMA_PRIVILEGES
                    WHERE TABLE_SCHEMA = DATABASE()
                      AND PRIVILEGE_TYPE IN ('INSERT', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'ALTER')
                    """,
                )
                cur_row = cur[0] if cur else [None, None, 0, 0]
                writable_privs = sorted(
                    {str(r[0]) for r in priv_rows} | {f"{r[0]}:{r[1]}" for r in schema_privs}
                )
                tx_ro_val = bool(cur_row[2])
                global_ro_val = bool(cur_row[3])
                return {
                    "database_url": mask_database_url(database_url),
                    "dialect": dialect,
                    "current_user": cur_row[0],
                    "default_transaction_read_only": "on" if global_ro_val else "off",
                    "transaction_read_only": "on" if tx_ro_val else "off",
                    "writable_tables": writable_privs,
                    "owned_tables": [],
                    "database_privileges": {
                        "global_read_only": global_ro_val,
                        "session_read_only": tx_ro_val,
                    },
                    "least_privilege": tx_ro_val and not writable_privs,
                    "checks": {"current": cur, "writable_privileges": writable_privs},
                }

            connection.execute(text("SET TRANSACTION READ ONLY"))
            current = _rows(
                connection,
                """
                SELECT current_user,
                       current_setting('default_transaction_read_only'),
                       current_setting('transaction_read_only')
                """,
            )
            role = _rows(
                connection,
                """
                SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls
                FROM pg_roles
                WHERE rolname = current_user
                """,
            )
            owners = _rows(
                connection,
                """
                SELECT tablename, tableowner
                FROM pg_tables
                WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
                ORDER BY schemaname, tablename
                """,
            )
            table_privs = _rows(
                connection,
                """
                SELECT
                    schemaname || '.' || tablename AS qualified_table,
                    has_table_privilege(current_user, quote_ident(schemaname) || '.' || quote_ident(tablename), 'SELECT') AS can_select,
                    has_table_privilege(current_user, quote_ident(schemaname) || '.' || quote_ident(tablename), 'INSERT') AS can_insert,
                    has_table_privilege(current_user, quote_ident(schemaname) || '.' || quote_ident(tablename), 'UPDATE') AS can_update,
                    has_table_privilege(current_user, quote_ident(schemaname) || '.' || quote_ident(tablename), 'DELETE') AS can_delete,
                    has_table_privilege(current_user, quote_ident(schemaname) || '.' || quote_ident(tablename), 'TRUNCATE') AS can_truncate
                FROM pg_tables
                WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
                ORDER BY schemaname, tablename
                """,
            )
            db_privs = _rows(
                connection,
                """
                SELECT
                    has_database_privilege(current_user, current_database(), 'CREATE') AS can_create_db,
                    has_database_privilege(current_user, current_database(), 'TEMP') AS can_temp_db,
                    has_schema_privilege(current_user, 'public', 'CREATE') AS can_create_public
                """,
            )
            sequences = _rows(
                connection,
                """
                SELECT
                    n.nspname || '.' || c.relname AS seq_name,
                    pg_get_userbyid(c.relowner) AS seq_owner,
                    has_sequence_privilege(current_user, quote_ident(n.nspname) || '.' || quote_ident(c.relname), 'USAGE') AS can_usage,
                    has_sequence_privilege(current_user, quote_ident(n.nspname) || '.' || quote_ident(c.relname), 'UPDATE') AS can_update
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE c.relkind = 'S'
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                ORDER BY n.nspname, c.relname
                """,
            )
    finally:
        engine.dispose()

    current_user = current[0][0] if current and current[0] else None
    default_ro = current[0][1] if current and current[0] else "off"
    tx_ro = current[0][2] if current and current[0] else "off"
    role_row = role[0] if role else [None, True, True, True, True]
    db_row = db_privs[0] if db_privs else [True, True, True]

    owned_tables = [table for table, owner in owners if owner == current_user]
    owned_sequences = [seq for seq, owner, _, _ in sequences if owner == current_user]
    writable_tables = [
        tname
        for tname, _, ins, upd, dele, trunc in table_privs
        if any(bool(v) for v in (ins, upd, dele, trunc))
    ]
    writable_sequences = [
        seq for seq, _, usage, upd in sequences if bool(usage) or bool(upd)
    ]

    can_create_db = bool(db_row[0])
    can_temp_db = bool(db_row[1])
    can_create_public = bool(db_row[2])

    least_privilege = (
        not bool(role_row[1])
        and not bool(role_row[2])
        and not bool(role_row[3])
        and not bool(role_row[4])
        and not owned_tables
        and not owned_sequences
        and not writable_tables
        and not writable_sequences
        and not can_create_db
        and not can_temp_db
        and not can_create_public
        and str(default_ro).lower() == "on"
    )

    return {
        "database_url": mask_database_url(database_url),
        "dialect": dialect,
        "current_user": current_user,
        "default_transaction_read_only": default_ro,
        "transaction_read_only": tx_ro,
        "role": {
            "superuser": bool(role_row[1]),
            "createdb": bool(role_row[2]),
            "createrole": bool(role_row[3]),
            "bypassrls": bool(role_row[4]),
        },
        "owned_tables": owned_tables,
        "owned_sequences": owned_sequences,
        "writable_tables": writable_tables,
        "writable_sequences": writable_sequences,
        "database_privileges": {
            "create_database_objects": can_create_db,
            "create_temp_objects": can_temp_db,
            "create_in_public_schema": can_create_public,
        },
        "sequence_count": len(sequences),
        "least_privilege": least_privilege,
        "checks": {
            "current": current,
            "role": role,
            "owners": owners,
            "table_privileges": table_privs,
            "database_privileges": db_privs,
            "sequences": sequences,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Check database least privilege.")
    parser.add_argument("--url", default=None)
    args = parser.parse_args()
    print(json.dumps(check_database_privileges(args.url), indent=2))


if __name__ == "__main__":
    main()
