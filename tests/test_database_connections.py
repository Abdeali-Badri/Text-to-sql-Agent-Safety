"""Tests for dynamic PostgreSQL and MySQL database connections, security, and Playground integration."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event

from app.api.connection_manager import (
    ConnectionProbeError,
    ConnectionValidationError,
    DatabaseConnectionManager,
    default_port_for_type,
    normalize_db_type,
    validate_target_host,
)
from app.api.main import create_app
from app.security.audit_log import read_audit_events
from app.security.errors import PolicyError
from app.sql_engine.dialect import detect_dialect, mask_database_url
from app.sql_engine.sql_executor import execute_sql
from app.sql_engine.sql_validator import validate_sql


def _create_temp_sqlite_backed_engine(db_path: Path, init_sql: str):
    """Create a real SQLAlchemy engine over an isolated SQLite DB for cross-schema testing."""
    conn = sqlite3.connect(db_path)
    conn.executescript(init_sql)
    conn.commit()
    conn.close()
    return create_engine(f"sqlite:///{db_path.as_posix()}")


def test_dialect_mysql_support_and_host_security_validation(monkeypatch: pytest.MonkeyPatch):
    assert detect_dialect("mysql+pymysql://reader:secret@db.internal:3306/sales") == "mysql"
    assert detect_dialect("postgresql+psycopg://reader:secret@db.internal:5432/sales") == "postgres"
    assert mask_database_url("mysql+pymysql://reader:supersecret@db.internal:3306/sales") == (
        "mysql+pymysql://reader:***@db.internal:3306/sales"
    )

    assert normalize_db_type("PostgreSQL") == "postgresql"
    assert normalize_db_type("postgres") == "postgresql"
    assert normalize_db_type("MySQL") == "mysql"
    assert default_port_for_type("postgresql") == 5432
    assert default_port_for_type("mysql") == 3306

    for unsupported in ("sqlite", "csv", "oracle", "mssql"):
        with pytest.raises(ConnectionValidationError):
            normalize_db_type(unsupported)

    # Reject metadata/link-local hosts and DSN injection characters
    for bad_host in (
        "169.254.169.254",
        "0.0.0.0",
        "metadata.google.internal",
        "evil.com@127.0.0.1",
        "postgresql://evil.com/db",
        "host;drop table",
    ):
        with pytest.raises(ConnectionValidationError):
            validate_target_host(bad_host)

    # Enforce M4_ALLOWED_DB_HOSTS when configured
    monkeypatch.setenv("M4_ALLOWED_DB_HOSTS", "127.0.0.1,db.internal")
    assert validate_target_host("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ConnectionValidationError):
        validate_target_host("untrusted.example.com")


def test_mysql_sqlglot_allowlist_blocks_unsafe_constructs():
    for unsafe_sql in (
        "SELECT SLEEP(5)",
        "SELECT BENCHMARK(1000000, SHA1('x'))",
        "SELECT LOAD_FILE('/etc/passwd')",
        "SELECT * FROM mysql.user",
        "SELECT * FROM performance_schema.threads",
        "SELECT * FROM sys.schema_table_statistics",
        "DELETE FROM orders",
        "SELECT 1; DROP TABLE orders",
    ):
        with pytest.raises(PolicyError):
            validate_sql(unsafe_sql, dialect="mysql")

    ok = validate_sql(
        "SELECT DATE_FORMAT(created_at, '%Y-%m-01') AS order_month, COUNT(*) AS order_count "
        "FROM orders GROUP BY 1",
        dialect="mysql",
    )
    assert ok["valid"] is True


def test_mysql_execute_sql_enforces_session_readonly_and_pii_masking():
    executed_statements: list[str] = []

    class FakeResult:
        def __init__(self, cols: list[str], rows: list[tuple]):
            self._cols = cols
            self._rows = rows

        def keys(self):
            return self._cols

        def fetchmany(self, n):
            return self._rows[:n]

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, stmt, *args, **kwargs):
            sql_text = str(stmt)
            executed_statements.append(sql_text)
            if "SELECT" in sql_text.upper() and "FROM customers" in sql_text:
                return FakeResult(
                    ["customer_id", "email", "company_name"],
                    [(1, "alice@mysql-test.example", "Northstar Corp")],
                )
            return FakeResult([], [])

    fake_engine = MagicMock()
    fake_engine.connect.return_value = FakeConn()

    res = execute_sql(
        "SELECT customer_id, email, company_name FROM customers",
        database_url="mysql+pymysql://readonly:secretpass@127.0.0.1:3306/app_db",
        engine=fake_engine,
        allowed_tables={"customers"},
    )
    assert any("SET SESSION TRANSACTION READ ONLY" in s for s in executed_statements)
    assert any("SET SESSION max_execution_time" in s for s in executed_statements)
    assert res["dialect"] == "mysql"
    assert "email" in res["pii_masked_columns"]
    assert "alice@mysql-test.example" not in json.dumps(res["rows"])
    assert res["rows"][0][1].startswith("[MASKED_EMAIL:")


def test_connection_manager_invalid_credentials_and_unreachable_host(tmp_path: Path):
    audit_file = tmp_path / "conn_audit.jsonl"
    mgr = DatabaseConnectionManager(audit_log_path=audit_file)

    # Pick an unused local port to verify unreachable host handling without hanging
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()

    with pytest.raises(ConnectionProbeError) as exc_unreach:
        mgr.test_connection(
            db_type="mysql",
            host="127.0.0.1",
            port=closed_port,
            database_name="testdb",
            username="reader",
            password="SuperSecretPassword123!",
        )
    assert exc_unreach.value.status_code in (400, 503)
    assert "SuperSecretPassword123!" not in str(exc_unreach.value)

    # Simulated authentication failure must sanitize password and return 401
    with patch(
        "app.api.connection_manager._probe_readonly_connection",
        side_effect=RuntimeError(
            "password authentication failed for user 'baduser' with mysql+pymysql://baduser:TopSecretPW!@127.0.0.1:3306/db"
        ),
    ):
        with pytest.raises(ConnectionProbeError) as exc_auth:
            mgr.connect_database(
                connection_name="Bad Auth DB",
                db_type="postgresql",
                host="127.0.0.1",
                port=5432,
                database_name="db",
                username="baduser",
                password="TopSecretPW!",
            )
    assert exc_auth.value.status_code == 401
    assert "TopSecretPW!" not in str(exc_auth.value)
    assert mgr.list_connections() == []


def test_dynamic_postgres_and_mysql_lifecycle_and_playground_query_switching(tmp_path: Path):
    default_db = tmp_path / "default.sqlite"
    pg_sim_db = tmp_path / "pg_sim.sqlite"
    mysql_sim_db = tmp_path / "mysql_sim.sqlite"
    audit_file = tmp_path / "audit.jsonl"
    history_file = tmp_path / "history.jsonl"

    _create_temp_sqlite_backed_engine(
        default_db,
        "CREATE TABLE base_items (id INTEGER PRIMARY KEY, item_name TEXT);",
    ).dispose()

    pg_engine = _create_temp_sqlite_backed_engine(
        pg_sim_db,
        """
        CREATE TABLE orders (order_id INTEGER PRIMARY KEY, customer_email TEXT, total_amount REAL);
        INSERT INTO orders VALUES (1, 'buyer@pgtest.io', 420.50);
        """,
    )
    mysql_engine = _create_temp_sqlite_backed_engine(
        mysql_sim_db,
        """
        CREATE TABLE invoices (invoice_id INTEGER PRIMARY KEY, vendor_name TEXT, vendor_phone TEXT, amount REAL);
        INSERT INTO invoices VALUES (10, 'Acme Supply', '555-8811', 990.00);
        """,
    )

    mgr = DatabaseConnectionManager(audit_log_path=audit_file)
    app = create_app(
        database_url=f"sqlite:///{default_db.as_posix()}",
        audit_log_path=audit_file,
        history_path=history_file,
        connection_manager=mgr,
    )
    client = TestClient(app)

    # Helper creating managed engines backed by our two isolated test DBs
    def fake_create_engine(url, dialect, timeout_sec=5):
        return pg_engine if dialect == "postgres" else mysql_engine

    def fake_probe(engine, expected_dialect):
        return ["orders"] if expected_dialect == "postgres" else ["invoices"]

    def fake_extract(raw_url):
        if raw_url.startswith("postgresql"):
            return {
                "orders": {
                    "columns": [
                        {"name": "order_id", "type": "INTEGER", "nullable": False, "primary_key": True},
                        {"name": "customer_email", "type": "TEXT", "nullable": True, "primary_key": False},
                        {"name": "total_amount", "type": "REAL", "nullable": True, "primary_key": False},
                    ],
                    "foreign_keys": [],
                    "unique_constraints": [],
                }
            }
        return {
            "invoices": {
                "columns": [
                    {"name": "invoice_id", "type": "INTEGER", "nullable": False, "primary_key": True},
                    {"name": "vendor_name", "type": "TEXT", "nullable": True, "primary_key": False},
                    {"name": "vendor_phone", "type": "TEXT", "nullable": True, "primary_key": False},
                    {"name": "amount", "type": "REAL", "nullable": True, "primary_key": False},
                ],
                "foreign_keys": [],
                "unique_constraints": [],
            }
        }

    def fake_profile(database_url=None, sample_rows=50):
        if str(database_url).startswith("postgresql"):
            return {
                "database_dialect": "postgres",
                "tables": {
                    "orders": {
                        "sample_rows": 1,
                        "columns": {
                            "customer_email": {
                                "pii_category": "email",
                                "pii_detection_method": "hybrid",
                                "pii_confidence": "high",
                            }
                        },
                    }
                },
            }
        return {
            "database_dialect": "mysql",
            "tables": {
                "invoices": {
                    "sample_rows": 1,
                    "columns": {
                        "vendor_phone": {
                            "pii_category": "phone",
                            "pii_detection_method": "hybrid",
                            "pii_confidence": "high",
                        }
                    },
                }
            },
        }

    with (
        patch("app.api.connection_manager._create_managed_engine", side_effect=fake_create_engine),
        patch("app.api.connection_manager._probe_readonly_connection", side_effect=fake_probe),
        patch("app.api.connection_manager.extract_schema", side_effect=fake_extract),
        patch("app.api.connection_manager.profile_database", side_effect=fake_profile),
        patch("app.api.connection_manager.check_database_privileges", return_value={"least_privilege": True}),
    ):
        # 1. Test PostgreSQL endpoint
        t_pg = client.post(
            "/api/databases/test",
            json={
                "db_type": "postgresql",
                "host": "127.0.0.1",
                "port": 5432,
                "database_name": "sales_pg",
                "username": "ro_user",
                "password": "PgSecretPassword!",
            },
        )
        assert t_pg.status_code == 200
        assert t_pg.json()["ok"] is True
        assert "PgSecretPassword!" not in t_pg.text

        # 2. Connect PostgreSQL & MySQL databases
        c_pg = client.post(
            "/api/databases/connect",
            json={
                "connection_name": "Sales PG",
                "db_type": "postgresql",
                "host": "127.0.0.1",
                "port": 5432,
                "database_name": "sales_pg",
                "username": "ro_user",
                "password": "PgSecretPassword!",
            },
        )
        assert c_pg.status_code == 201
        pg_id = c_pg.json()["database"]["id"]
        assert c_pg.json()["database"]["table_count"] == 1
        assert "PgSecretPassword!" not in c_pg.text
        assert "ro_user" not in c_pg.text

        c_my = client.post(
            "/api/databases/connect",
            json={
                "connection_name": "Billing MySQL",
                "db_type": "mysql",
                "host": "127.0.0.1",
                "port": 3306,
                "database_name": "billing_my",
                "username": "my_ro",
                "password": "MySecretPassword!",
            },
        )
        assert c_my.status_code == 201
        my_id = c_my.json()["database"]["id"]
        assert c_my.json()["database"]["db_type"] == "MySQL"
        assert "MySecretPassword!" not in c_my.text

    # 3. Verify GET /api/databases & schema endpoints never expose passwords or URLs
    list_resp = client.get("/api/databases")
    assert list_resp.status_code == 200
    list_text = list_resp.text
    assert "PgSecretPassword!" not in list_text
    assert "MySecretPassword!" not in list_text
    assert "postgresql+psycopg://" not in list_text
    assert "mysql+pymysql://" not in list_text

    pg_schema = client.get(f"/api/databases/{pg_id}/schema")
    assert pg_schema.status_code == 200
    assert pg_schema.json()["allowed_tables"] == ["orders"]
    email_col = next(c for c in pg_schema.json()["schema"]["orders"]["columns"] if c["name"] == "customer_email")
    assert email_col["pii_category"] == "email"

    # 4. Select MySQL DB as active and verify Playground queries hit selected DB schema + PII masking + allowlist
    sel = client.post(f"/api/databases/{my_id}/select")
    assert sel.status_code == 200
    assert sel.json()["active_database"] == my_id

    # Patch execute_sql's dialect connection commands cleanly over sqlite-backed engine so we test full /api/query pipeline
    def _exec_using_sqlite_engine(sql, **kwargs):
        # Reuse real validate_sql + PII enforcement against sqlite_sim DB
        validate_sql(sql, dialect="mysql", allowed_tables=kwargs.get("allowed_tables"))
        with mysql_engine.connect() as conn:
            res = conn.exec_driver_sql(sql)
            cols = list(res.keys())
            rows = [list(r) for r in res.fetchall()]
        from app.security.pii import enforce_pii_policy

        pii_res = enforce_pii_policy(sql, dialect="mysql", columns=cols, rows=rows, pii_mode="mask")
        return {
            "columns": cols,
            "rows": pii_res["rows"],
            "row_count": len(pii_res["rows"]),
            "truncated": False,
            "dialect": "mysql",
            "warnings": [],
            "pii_masked_columns": pii_res["masked_columns"],
            "elapsed_ms": 2.1,
        }

    with (
        patch(
            "app.agent.agent.generate_sql_with_metadata",
            return_value={
                "sql": "SELECT invoice_id, vendor_name, vendor_phone, amount FROM invoices",
                "usage": {"total_tokens": 55},
                "provider": "deepseek",
                "model_name": "deepseek-flash",
                "contract_check": {"valid": True, "warnings": [], "issues": [], "verified": True},
            },
        ),
        patch("app.api.main.execute_sql", side_effect=_exec_using_sqlite_engine),
    ):
        q_res = client.post("/api/query", json={"question": "Show invoices with vendor phone"})
    assert q_res.status_code == 200
    q_body = q_res.json()
    assert q_body["database"] == my_id
    assert "vendor_phone" in q_body["result"]["pii_masked_columns"]
    assert "555-8811" not in json.dumps(q_body["result"]["rows"])

    # Table outside dynamic DB allowlist is blocked immediately with 403
    with patch(
        "app.agent.agent.generate_sql_with_metadata",
        return_value={
            "sql": "SELECT * FROM secret_other_table",
            "usage": {"total_tokens": 25},
            "provider": "deepseek",
            "model_name": "deepseek-flash",
            "contract_check": {"valid": True, "warnings": [], "issues": [], "verified": True},
        },
    ):
        q_blocked = client.post(
            "/api/query",
            json={"question": "Show secret_other_table", "database": pg_id},
        )
    assert q_blocked.status_code == 403
    assert q_blocked.json()["status"] == "blocked"
    assert q_blocked.json()["recovery_attempts"] == 0

    # 5. Built-in database cannot be removed; dynamic connections dispose cleanly on DELETE
    del_builtin = client.delete("/api/databases/default")
    assert del_builtin.status_code == 400

    del_my = client.delete(f"/api/databases/{my_id}")
    assert del_my.status_code == 200
    assert client.get(f"/api/databases/{my_id}/schema").status_code == 404

    del_pg = client.delete(f"/api/databases/{pg_id}")
    assert del_pg.status_code == 200

    # 6. Verify audit log recorded connections without exposing plaintext passwords
    events = read_audit_events(audit_file)
    raw_audit = json.dumps(events)
    assert "PgSecretPassword!" not in raw_audit
    assert "MySecretPassword!" not in raw_audit
    assert any(e["event_type"] == "db_connected" for e in events)
    assert any(e["event_type"] == "db_disconnected" for e in events)


def test_live_local_postgres_connection_manager_when_available(tmp_path: Path):
    """Test real PostgreSQL connection lifecycle against local Postgres if configured and reachable."""
    from dotenv import dotenv_values
    from sqlalchemy.engine import make_url

    vals = dotenv_values(".env")
    ro_url = vals.get("LOGISTICS_READONLY_DATABASE_URL") or vals.get("DATABASE_URL")
    if not ro_url:
        pytest.skip("No PostgreSQL URL in .env")

    parsed = make_url(ro_url)
    mgr = DatabaseConnectionManager(audit_log_path=tmp_path / "pg_live_audit.jsonl")

    try:
        probe = mgr.test_connection(
            connection_name="Live PG Test",
            db_type="postgresql",
            host=parsed.host or "127.0.0.1",
            port=parsed.port or 5432,
            database_name=parsed.database or "postgres",
            username=parsed.username or "postgres",
            password=parsed.password or "",
        )
    except ConnectionProbeError:
        pytest.skip("Local PostgreSQL port blocked or unreachable in this environment")

    assert probe["ok"] is True
    assert probe["dialect"] == "postgres"
    assert probe["table_count"] >= 1

    conn = mgr.connect_database(
        connection_name="Live PG Connected",
        db_type="postgresql",
        host=parsed.host or "127.0.0.1",
        port=parsed.port or 5432,
        database_name=parsed.database or "postgres",
        username=parsed.username or "postgres",
        password=parsed.password or "",
    )
    try:
        assert len(conn.allowed_tables) >= 1
        # Verify real read-only SQL execution through the managed engine
        first_table = sorted(conn.allowed_tables)[0]
        res = execute_sql(
            f'SELECT COUNT(*) AS cnt FROM "{first_table}"',
            database_url=conn.url,
            engine=conn.engine,
            allowed_tables=conn.allowed_tables,
            audit_log_path=tmp_path / "pg_live_audit.jsonl",
        )
        assert res["row_count"] == 1
        # Verify write attempt is rejected by SQLGlot allowlist and read-only session
        with pytest.raises(PolicyError):
            execute_sql(
                f'DELETE FROM "{first_table}"',
                database_url=conn.url,
                engine=conn.engine,
                allowed_tables=conn.allowed_tables,
                audit_log_path=tmp_path / "pg_live_audit.jsonl",
            )
    finally:
        mgr.remove_connection(conn.id)
