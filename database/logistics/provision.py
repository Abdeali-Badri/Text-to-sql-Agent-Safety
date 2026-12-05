"""End-to-end PostgreSQL provisioner for m4_logistics_test.

Requires PostgreSQL admin/superuser credentials solely for database and role
creation; application queries use only the non-superuser m4_logistics_readonly role.
"""

from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
from urllib.parse import quote_plus, unquote, urlsplit, urlunsplit

import psycopg
from sqlalchemy import text

from app.security.db_privileges import check_database_privileges
from app.sql_engine.dialect import mask_database_url
from database.logistics.generate_data import (
    DEFAULT_SEED,
    generate_logistics_data,
    verify_logistics_edge_cases,
)
from database.logistics.models import LogisticsBase

DB_NAME = "m4_logistics_test"
READONLY_ROLE = "m4_logistics_readonly"
OWNER_ROLE = "m4_schema_owner"
SECURITY_SQL_PATH = Path(__file__).resolve().parent / "setup_readonly_role.sql"


def _swap_db_in_url(url: str, db_name: str, user: str | None = None, password: str | None = None) -> str:
    parts = urlsplit(url)
    host_part = parts.hostname or "localhost"
    if parts.port:
        host_part = f"{host_part}:{parts.port}"
    eff_user = user if user is not None else (unquote(parts.username) if parts.username else "")
    eff_pass = password if password is not None else (unquote(parts.password) if parts.password else "")
    if eff_user:
        auth = f"{quote_plus(eff_user)}:{quote_plus(eff_pass)}@" if eff_pass else f"{quote_plus(eff_user)}@"
    else:
        auth = ""
    return urlunsplit((parts.scheme, f"{auth}{host_part}", f"/{db_name}", parts.query, parts.fragment))


def _to_psycopg_dsn(sqlalchemy_url: str) -> str:
    return sqlalchemy_url.replace("postgresql+psycopg://", "postgresql://", 1)


def provision_logistics_database(
    admin_url: str,
    readonly_password: str,
    *,
    seed: int = DEFAULT_SEED,
    force_reset: bool = False,
) -> dict:
    """Create m4_logistics_test, schema, synthetic data, and read-only role."""

    admin_postgres_url = _swap_db_in_url(admin_url, "postgres")
    admin_target_url = _swap_db_in_url(admin_url, DB_NAME)
    readonly_target_url = _swap_db_in_url(
        admin_url, DB_NAME, user=READONLY_ROLE, password=readonly_password
    )

    with psycopg.connect(_to_psycopg_dsn(admin_postgres_url), autocommit=True) as conn:
        exists = conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (DB_NAME,)
        ).fetchone()
        if not exists:
            conn.execute(f"CREATE DATABASE {DB_NAME}")

    # Create schema + seed synthetic data cleanly inside a read-write session
    # (handles idempotent reruns even after default_transaction_read_only = on).
    from sqlalchemy import create_engine

    engine = create_engine(admin_target_url)
    try:
        with engine.begin() as sa_conn:
            sa_conn.execute(text("SET TRANSACTION READ WRITE"))
            LogisticsBase.metadata.create_all(sa_conn)
    finally:
        engine.dispose()

    # Ensure generate_logistics_data sees a read-write transaction even if DB default is read-only
    with psycopg.connect(_to_psycopg_dsn(admin_target_url), autocommit=True) as conn:
        conn.execute("SET default_transaction_read_only = off")
        conn.execute(f"ALTER DATABASE {DB_NAME} SET default_transaction_read_only = off")
    counts = generate_logistics_data(
        admin_target_url, seed=seed, force_reset=force_reset
    )

    sql_script = SECURITY_SQL_PATH.read_text(encoding="utf-8")
    with psycopg.connect(_to_psycopg_dsn(admin_target_url), autocommit=True) as conn:
        conn.execute(
            "SELECT set_config('m4.logistics_readonly_password', %s, false)",
            (readonly_password,),
        )
        conn.execute(sql_script)

    priv_report = check_database_privileges(readonly_target_url)
    edge_summary = verify_logistics_edge_cases(readonly_target_url)

    return {
        "database_name": DB_NAME,
        "readonly_url_masked": mask_database_url(readonly_target_url),
        "owner_role": OWNER_ROLE,
        "readonly_role": READONLY_ROLE,
        "least_privilege": priv_report.get("least_privilege", False),
        "privilege_report": priv_report,
        "counts": counts,
        "edge_cases": edge_summary["edge_cases"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Provision m4_logistics_test in PostgreSQL with read-only role isolation."
    )
    parser.add_argument(
        "--admin-url",
        default=None,
        help="PostgreSQL superuser URL (e.g. postgresql+psycopg://postgres@localhost:5432/postgres)",
    )
    parser.add_argument("--readonly-password", default=None)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--force-reset", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url
    if not admin_url:
        pg_user = input("PostgreSQL admin user [postgres]: ").strip() or "postgres"
        pg_pass = getpass.getpass(f"Password for {pg_user}: ")
        pg_host = input("Host [localhost]: ").strip() or "localhost"
        pg_port = input("Port [5432]: ").strip() or "5432"
        admin_url = (
            f"postgresql+psycopg://{quote_plus(pg_user)}:{quote_plus(pg_pass)}"
            f"@{pg_host}:{pg_port}/postgres"
        )

    ro_pass = args.readonly_password
    if not ro_pass:
        ro_pass = getpass.getpass(f"Password to set for read-only role {READONLY_ROLE}: ")
        if not ro_pass:
            raise SystemExit("Read-only role password cannot be empty.")

    result = provision_logistics_database(
        admin_url, ro_pass, seed=args.seed, force_reset=args.force_reset
    )
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
