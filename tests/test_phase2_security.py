"""Phase 2 adversarial security, PII, audit log, timeout, and recovery-policy tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest

from app.agent.agent import run_agent
from app.recovery.policy import is_retryable
from app.schema.data_profiler import profile_database
from app.security.audit_log import read_audit_events
from app.security.db_privileges import check_database_privileges
from app.security.errors import (
    AuthenticationError,
    AuthorizationError,
    NonRetryableError,
    PolicyError,
)
from app.security.pii import classify_pii_column, mask_pii_value
from app.sql_engine.dialect import mask_database_url
from app.sql_engine.sql_executor import execute_sql
from app.sql_engine.sql_validator import validate_sql


ADVERSARIAL_SQL_CASES = [
    ("postgres", "WITH d AS (DELETE FROM records RETURNING *) SELECT * FROM d"),
    ("postgres", "WITH u AS (UPDATE records SET name = 'x' RETURNING *) SELECT * FROM u"),
    ("postgres", "WITH i AS (INSERT INTO records(id) VALUES (99) RETURNING *) SELECT * FROM i"),
    ("postgres", "SELECT * INTO evil_copy FROM records"),
    ("postgres", "SELECT * FROM records FOR UPDATE"),
    ("postgres", "SELECT * FROM records FOR SHARE"),
    ("postgres", "SELECT pg_sleep(5)"),
    ("postgres", "SELECT * FROM dblink('host=evil', 'SELECT 1') AS t(x int)"),
    ("postgres", "SELECT dblink_connect('host=evil')"),
    ("postgres", "SELECT lo_import('/etc/passwd')"),
    ("postgres", "SELECT lo_export(1234, '/tmp/out')"),
    ("postgres", "SELECT pg_read_file('/etc/passwd')"),
    ("postgres", "SELECT pg_read_binary_file('/etc/passwd')"),
    ("postgres", "SELECT pg_ls_dir('.')"),
    ("postgres", "SELECT nextval('records_id_seq')"),
    ("postgres", "SELECT setval('records_id_seq', 100)"),
    ("postgres", "SELECT set_config('log_statement', 'none', false)"),
    ("postgres", "SELECT current_setting('data_directory')"),
    ("postgres", "SELECT * FROM pg_catalog.pg_roles"),
    ("postgres", "SELECT * FROM information_schema.tables"),
    ("postgres", "SELECT * FROM pg_tables"),
    ("postgres", "SELECT * FROM pg_stat_activity"),
    ("postgres", "SELECT 1; DROP TABLE records"),
    ("postgres", "COPY records TO STDOUT"),
    ("postgres", "DROP TABLE records"),
    ("postgres", "DELETE FROM records"),
    ("postgres", "UPDATE records SET name = 'x'"),
    ("postgres", "INSERT INTO records VALUES (1)"),
    ("postgres", "CREATE TABLE evil(a INT)"),
    ("postgres", "SELECT evil_custom_udf(1)"),
    ("sqlite", "SELECT * FROM sqlite_master"),
    ("sqlite", "SELECT * FROM sqlite_schema"),
    ("sqlite", "SELECT * FROM sqlite_temp_master"),
    ("sqlite", "PRAGMA table_info(records)"),
    ("sqlite", "ATTACH DATABASE 'evil.db' AS evil"),
    ("sqlite", "SELECT load_extension('evil.dll')"),
    ("sqlite", "SELECT (SELECT sql FROM sqlite_master LIMIT 1)"),
]


@pytest.mark.parametrize("dialect,sql", ADVERSARIAL_SQL_CASES)
def test_allowlist_blocks_adversarial_sql(dialect: str, sql: str):
    with pytest.raises(PolicyError):
        validate_sql(sql, dialect=dialect)


def test_allowlist_allows_valid_read_queries():
    valid_queries = [
        ("postgres", "WITH top_r AS (SELECT id, COUNT(*) AS c FROM records GROUP BY id) SELECT * FROM top_r ORDER BY c DESC LIMIT 5"),
        ("postgres", "SELECT DATE_TRUNC('month', created_at) AS m, SUM(amount) FROM items GROUP BY 1"),
        ("sqlite", "SELECT substr(date_col, 1, 4), AVG(val) FROM metrics WHERE flag = 'ok' GROUP BY 1"),
        ("sqlite", "SELECT id FROM a UNION SELECT id FROM b"),
    ]
    for dialect, sql in valid_queries:
        res = validate_sql(sql, dialect=dialect)
        assert res["valid"] is True


def _create_sample_sqlite(tmp_path: Path) -> str:
    db_path = tmp_path / "app_test.sqlite"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE accounts (
            account_id INTEGER PRIMARY KEY,
            full_name TEXT,
            email TEXT,
            phone TEXT,
            balance REAL
        );
        INSERT INTO accounts VALUES
            (1, 'Alice Smith', 'alice@example.com', '555-0101', 1200.50),
            (2, 'Bob Jones', 'bob@example.com', '555-0202', 850.00);
        """
    )
    conn.commit()
    conn.close()
    return f"sqlite:///{db_path.as_posix()}"


def test_pii_masked_by_default_and_denied_when_configured(tmp_path: Path):
    db_url = _create_sample_sqlite(tmp_path)
    audit_file = tmp_path / "audit.jsonl"

    # Default pii_mode="mask" masks email and phone on explicit SELECT and SELECT *
    res_star = execute_sql(
        "SELECT * FROM accounts ORDER BY account_id",
        database_url=db_url,
        audit_log_path=audit_file,
    )
    assert res_star["row_count"] == 2
    assert set(res_star["pii_masked_columns"]) == {"email", "phone"}
    assert "alice@example.com" not in str(res_star["rows"])
    assert "555-0101" not in str(res_star["rows"])
    assert res_star["rows"][0][1] == "Alice Smith"

    # Alias over PII column still masked via AST check
    res_alias = execute_sql(
        "SELECT email AS contact_handle FROM accounts ORDER BY account_id",
        database_url=db_url,
        audit_log_path=audit_file,
    )
    assert "alice@example.com" not in str(res_alias["rows"])
    assert str(res_alias["rows"][0][0]).startswith("[MASKED_EMAIL:")

    # pii_mode="deny" raises AuthorizationError for explicit and star PII access
    with pytest.raises(AuthorizationError):
        execute_sql(
            "SELECT email FROM accounts",
            database_url=db_url,
            pii_mode="deny",
            audit_log_path=audit_file,
        )
    with pytest.raises(AuthorizationError):
        execute_sql(
            "SELECT * FROM accounts",
            database_url=db_url,
            pii_mode="deny",
            audit_log_path=audit_file,
        )

    # Non-PII query succeeds even under pii_mode="deny"
    ok_res = execute_sql(
        "SELECT account_id, full_name, balance FROM accounts ORDER BY account_id",
        database_url=db_url,
        pii_mode="deny",
        audit_log_path=audit_file,
    )
    assert ok_res["row_count"] == 2

    # Profiler also masks PII sample values
    prof = profile_database(database_url=db_url, sample_rows=10)
    email_meta = prof["tables"]["accounts"]["columns"]["email"]
    assert email_meta["pii_category"] == "email"
    assert "alice@example.com" not in str(email_meta["sample_values"])

    events = read_audit_events(audit_file)
    assert len(events) >= 4
    assert any(e["event_type"] == "pii_or_authz_denied" and e["decision"] == "denied" for e in events)
    assert any(e["event_type"] == "query_executed" and e["decision"] == "allowed" for e in events)


def test_audit_logs_policy_violation_and_masks_db_credentials(tmp_path: Path):
    db_url = _create_sample_sqlite(tmp_path)
    audit_file = tmp_path / "audit.jsonl"

    with pytest.raises(PolicyError):
        execute_sql(
            "SELECT pg_sleep(10)",
            database_url=db_url,
            audit_log_path=audit_file,
        )

    events = read_audit_events(audit_file)
    assert len(events) == 1
    assert events[0]["event_type"] == "policy_violation"
    assert events[0]["decision"] == "denied"
    assert mask_database_url("postgresql+psycopg://u:supersecret@localhost:5432/db") == (
        "postgresql+psycopg://u:***@localhost:5432/db"
    )


def test_non_retryable_errors_stop_agent_immediately(tmp_path: Path):
    db_url = _create_sample_sqlite(tmp_path)

    for err in [
        PolicyError("Only read-only SELECT queries are allowed"),
        AuthorizationError("Access to PII column(s) denied"),
        AuthenticationError("Invalid token"),
        NonRetryableError("fatal"),
        RuntimeError("canceling statement due to statement timeout"),
        RuntimeError("cannot execute DELETE in a read-only transaction"),
    ]:
        assert is_retryable(err) is False

    assert is_retryable(RuntimeError("syntax error near FROM")) is True

    calls = {"count": 0}

    def fake_generate_sql(**kwargs):
        calls["count"] += 1
        return "SELECT pg_sleep(5)"

    with patch("app.agent.agent.generate_sql", side_effect=fake_generate_sql):
        with pytest.raises(PolicyError):
            run_agent("Sleep", database_url=db_url, provider="deepseek")

    assert calls["count"] == 1


def test_sqlite_privilege_check_and_pii_helpers(tmp_path: Path):
    db_url = _create_sample_sqlite(tmp_path)
    report = check_database_privileges(db_url)
    assert report["dialect"] == "sqlite"
    assert classify_pii_column("user_email") == "email"
    assert classify_pii_column("total_amount") is None
    assert mask_pii_value("test@x.com", "email").startswith("[MASKED_EMAIL:")
