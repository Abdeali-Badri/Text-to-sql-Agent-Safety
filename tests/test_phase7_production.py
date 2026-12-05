"""Phase 7 production readiness tests: auth, RBAC, row/col policy, audit, cost/load, incident."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api.auth import AuthStore
from app.api.main import create_app
from app.api.monitoring import MonitoringAndCostController
from app.security.audit_log import read_audit_events


def _setup_tenant_sqlite(tmp_path: Path) -> str:
    db_file = tmp_path / "prod.sqlite"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE accounts (
            account_id INTEGER PRIMARY KEY,
            org_id TEXT,
            full_name TEXT,
            email TEXT,
            phone TEXT,
            secret_notes TEXT,
            balance REAL
        );
        INSERT INTO accounts VALUES
            (1, 'org_a', 'Alice', 'alice@orga.test', '555-1001', 'alpha-note', 100.0),
            (2, 'org_a', 'Aaron', 'aaron@orga.test', '555-1002', 'alpha-note-2', 200.0),
            (3, 'org_b', 'Bella', 'bella@orgb.test', '555-2001', 'beta-note', 900.0);
        CREATE TABLE audit_sensitive (id INTEGER PRIMARY KEY, val TEXT);
        INSERT INTO audit_sensitive VALUES (1, 'hidden');
        """
    )
    conn.commit()
    conn.close()
    return f"sqlite:///{db_file.as_posix()}"


def _make_test_env(tmp_path: Path, *, max_rpm: int = 60, max_tokens: int = 100000):
    db_url = _setup_tenant_sqlite(tmp_path)
    audit_file = tmp_path / "prod_audit.jsonl"

    auth = AuthStore()
    auth.register_key(
        "viewer-key",
        {
            "actor": "viewer_1",
            "role": "viewer",
            "allowed_tables": ["accounts"],
            "denied_columns": ["secret_notes"],
            "row_filters": {"accounts": {"column": "org_id", "value": "org_a"}},
        },
    )
    auth.register_key(
        "analyst-key",
        {
            "actor": "analyst_1",
            "role": "analyst",
            "allowed_tables": ["accounts"],
            "denied_columns": ["secret_notes"],
            "row_filters": {"accounts": {"column": "org_id", "value": "org_a"}},
        },
    )
    auth.register_key(
        "auditor-key",
        {"actor": "auditor_1", "role": "auditor"},
    )
    auth.register_key(
        "admin-key",
        {"actor": "admin_1", "role": "admin"},
    )

    mon = MonitoringAndCostController(
        max_requests_per_minute=max_rpm,
        max_tokens_budget=max_tokens,
        max_cost_usd_budget=5.0,
    )
    app = create_app(
        auth_store=auth,
        database_url=db_url,
        audit_log_path=audit_file,
        monitoring=mon,
    )
    return TestClient(app), audit_file


def test_authentication_and_rbac(tmp_path: Path):
    client, audit_file = _make_test_env(tmp_path)

    # Unauthenticated health OK, protected endpoints fail closed (401)
    assert client.get("/health").status_code == 200
    assert client.post("/execute", json={"sql": "SELECT 1"}).status_code == 401
    assert client.post("/execute", json={"sql": "SELECT 1"}, headers={"X-API-Key": "wrong"}).status_code == 401

    # RBAC denials (403)
    assert client.get("/audit/logs", headers={"Authorization": "Bearer viewer-key"}).status_code == 403
    assert client.post(
        "/execute",
        json={"sql": "SELECT account_id FROM accounts"},
        headers={"Authorization": "Bearer auditor-key"},
    ).status_code == 403
    assert client.post(
        "/admin/rollback",
        json={"target_version": "1.0.0", "reason": "test"},
        headers={"Authorization": "Bearer analyst-key"},
    ).status_code == 403
    assert client.post(
        "/execute",
        json={"sql": "SELECT account_id FROM accounts", "pii_mode": "allow"},
        headers={"Authorization": "Bearer analyst-key"},
    ).status_code == 403

    events = read_audit_events(audit_file)
    assert any(e["event_type"] == "auth_failure" for e in events)
    assert any(e["event_type"] == "authz_denied" for e in events)


def test_row_column_policies_and_pii_masking_enforced(tmp_path: Path):
    client, audit_file = _make_test_env(tmp_path)

    # Denied column blocked directly and via SELECT *
    r_denied_col = client.post(
        "/execute",
        json={"sql": "SELECT secret_notes FROM accounts"},
        headers={"X-API-Key": "analyst-key"},
    )
    assert r_denied_col.status_code == 403

    r_denied_star = client.post(
        "/execute",
        json={"sql": "SELECT * FROM accounts"},
        headers={"X-API-Key": "analyst-key"},
    )
    assert r_denied_star.status_code == 403

    # Unauthorized table blocked (403) and hidden from /schema
    r_unauth_tbl = client.post(
        "/execute",
        json={"sql": "SELECT * FROM audit_sensitive"},
        headers={"X-API-Key": "analyst-key"},
    )
    assert r_unauth_tbl.status_code == 403
    schema_resp = client.get("/schema", headers={"X-API-Key": "analyst-key"})
    assert list(schema_resp.json()["schema"].keys()) == ["accounts"]
    col_names = [c["name"] for c in schema_resp.json()["schema"]["accounts"]["columns"]]
    assert "secret_notes" not in col_names

    # Row-level security restricts org_a analyst from seeing org_b (Bella, 900.0)
    r_rls = client.post(
        "/execute",
        json={"sql": "SELECT COUNT(*), SUM(balance) FROM accounts"},
        headers={"X-API-Key": "analyst-key"},
    )
    assert r_rls.status_code == 200
    assert r_rls.json()["result"]["rows"] == [[2, 300.0]]

    # PII masking enforced for analyst, PII denied for viewer
    r_mask = client.post(
        "/execute",
        json={"sql": "SELECT account_id, email, phone FROM accounts ORDER BY account_id"},
        headers={"X-API-Key": "analyst-key"},
    )
    assert r_mask.status_code == 200
    rows = r_mask.json()["result"]["rows"]
    assert len(rows) == 2
    assert "alice@orga.test" not in json.dumps(rows)
    assert rows[0][1].startswith("[MASKED_EMAIL:")
    assert rows[0][2].startswith("[MASKED_PHONE:")

    r_viewer_pii = client.post(
        "/execute",
        json={"sql": "SELECT email FROM accounts"},
        headers={"X-API-Key": "viewer-key"},
    )
    assert r_viewer_pii.status_code == 403

    # Audit log covers queries + results_access + denials
    events = read_audit_events(audit_file)
    types = {e["event_type"] for e in events}
    assert {"query_executed", "results_access", "pii_or_authz_denied"}.issubset(types)


def test_load_latency_timeout_and_cost_limits(tmp_path: Path):
    # Test load + rate limit + cost limit + timeout
    client, _ = _make_test_env(tmp_path, max_rpm=10, max_tokens=50)

    fake_gen = {
        "sql": "SELECT account_id, full_name FROM accounts ORDER BY account_id",
        "usage": {"total_tokens": 60},
    }
    with patch("app.api.main.generate_sql_with_metadata", return_value=fake_gen):
        # First /query consumes 60 tokens (exceeding max_tokens=50 for the NEXT request)
        first = client.post(
            "/query",
            json={"question": "Show accounts"},
            headers={"X-API-Key": "analyst-key"},
        )
        assert first.status_code == 200

        # Next /query blocked by cost/token budget (429)
        second = client.post(
            "/query",
            json={"question": "Show accounts again"},
            headers={"X-API-Key": "analyst-key"},
        )
        assert second.status_code == 429

    # Rate limit hit after 10 requests/min
    for _ in range(8):
        r = client.get("/schema", headers={"X-API-Key": "analyst-key"})
        assert r.status_code == 200
    r_limited = client.get("/schema", headers={"X-API-Key": "analyst-key"})
    assert r_limited.status_code == 429

    # Timeout enforcement via recursive heavy SQLite query (viewer max timeout=5s, request timeout=1s)
    r_timeout = client.post(
        "/execute",
        json={
            "sql": "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 100000000) SELECT COUNT(*) FROM cnt",
            "timeout": 1,
        },
        headers={"X-API-Key": "admin-key"},
    )
    assert r_timeout.status_code == 504

    metrics = client.get("/admin/metrics", headers={"X-API-Key": "admin-key"}).json()
    assert metrics["monitoring"]["latency_ms"]["samples"] >= 10


def test_incident_lockdown_and_rollback_procedures(tmp_path: Path):
    client, audit_file = _make_test_env(tmp_path)

    # Trigger emergency lockdown
    r_lock = client.post(
        "/admin/incident/lockdown",
        json={"reason": "Suspected prompt anomaly"},
        headers={"X-API-Key": "admin-key"},
    )
    assert r_lock.status_code == 200
    assert r_lock.json()["lockdown_active"] is True

    # Execution and readiness paused (503), health & audit still accessible
    assert client.get("/ready").status_code == 503
    assert client.post(
        "/execute",
        json={"sql": "SELECT COUNT(*) FROM accounts"},
        headers={"X-API-Key": "analyst-key"},
    ).status_code == 503
    assert client.get("/health").json()["lockdown_active"] is True
    assert client.get("/audit/logs", headers={"X-API-Key": "auditor-key"}).status_code == 200

    # Rollback prompt version
    r_rb = client.post(
        "/admin/rollback",
        json={"target_version": "1.0.0", "reason": "Revert contract change"},
        headers={"X-API-Key": "admin-key"},
    )
    assert r_rb.status_code == 200
    assert r_rb.json()["active_prompt_version"] == "1.0.0"

    # Recover from lockdown
    r_rec = client.post(
        "/admin/incident/recover",
        json={"reason": "Verified rollback"},
        headers={"X-API-Key": "admin-key"},
    )
    assert r_rec.status_code == 200
    assert r_rec.json()["lockdown_active"] is False
    assert client.get("/ready").status_code == 200

    events = read_audit_events(audit_file)
    admin_actions = [e for e in events if e["event_type"] == "admin_action"]
    assert len(admin_actions) == 3
