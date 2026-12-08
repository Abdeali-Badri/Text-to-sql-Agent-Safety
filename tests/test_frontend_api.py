"""Integration tests for frontend serving, /api/* endpoints, recovery, and security."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api.auth import AuthStore
from app.api.main import create_app


def _create_test_db(tmp_path: Path) -> str:
    db_file = tmp_path / "frontend_test.sqlite"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE customers (
            customer_id INTEGER PRIMARY KEY,
            company_name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL
        );
        CREATE TABLE shipments (
            shipment_id INTEGER PRIMARY KEY,
            customer_id INTEGER REFERENCES customers(customer_id),
            freight_cost REAL NOT NULL
        );
        INSERT INTO customers VALUES
            (1, 'Acme Freight', 'ops@acme.test', '555-0101'),
            (2, 'Beacon Logistics', 'hello@beacon.test', '555-0202');
        INSERT INTO shipments VALUES
            (10, 1, 250.5),
            (11, 1, 149.5),
            (12, 2, 310.0);
        """
    )
    conn.commit()
    conn.close()
    return f"sqlite:///{db_file.as_posix()}"


def _make_client(tmp_path: Path, *, with_auth: bool = False) -> tuple[TestClient, Path]:
    db_url = _create_test_db(tmp_path)
    audit_file = tmp_path / "audit.jsonl"
    history_file = tmp_path / "history.jsonl"

    auth_store = None
    if with_auth:
        auth_store = AuthStore()
        auth_store.register_key("analyst-token", {"actor": "ui_analyst", "role": "analyst"})

    app = create_app(
        auth_store=auth_store,
        database_url=db_url,
        audit_log_path=audit_file,
        history_path=history_file,
    )
    return TestClient(app), audit_file


def test_frontend_static_assets_and_api_metadata_redact_secrets(tmp_path: Path):
    client, _ = _make_client(tmp_path)

    idx = client.get("/")
    assert idx.status_code == 200
    assert "M4" in idx.text

    for asset in ("/css/style.css", "/css/dashboard.css", "/js/app.js", "/js/api.js", "/js/playground.js"):
        resp = client.get(asset)
        assert resp.status_code == 200, asset

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    dbs = client.get("/api/databases")
    assert dbs.status_code == 200
    dbs_payload = json.dumps(dbs.json())
    assert "sqlite:///" not in dbs_payload
    assert "postgresql" not in dbs_payload

    schema_resp = client.get("/api/schema")
    assert schema_resp.status_code == 200
    schema_data = schema_resp.json()["schema"]
    assert "customers" in schema_data
    email_col = next(c for c in schema_data["customers"]["columns"] if c["name"] == "email")
    assert email_col["pii_category"] == "email"

    sec_resp = client.get("/api/security/status")
    assert sec_resp.status_code == 200
    sec_text = json.dumps(sec_resp.json())
    assert "sqlite:///" not in sec_text
    assert "postgresql" not in sec_text


def test_api_query_success_pii_masking_blocking_and_recovery(tmp_path: Path):
    client, _ = _make_client(tmp_path)

    # 1. Successful NL query with automatic PII masking
    ok_gen = {
        "sql": (
            "SELECT c.company_name, c.email, SUM(s.freight_cost) AS total_freight "
            "FROM customers c JOIN shipments s ON s.customer_id = c.customer_id "
            "GROUP BY c.customer_id, c.company_name, c.email ORDER BY total_freight DESC"
        ),
        "usage": {"total_tokens": 120},
        "provider": "deepseek",
        "model_name": "deepseek-flash",
        "contract_check": {"valid": True, "warnings": [], "issues": [], "verified": True},
    }
    with patch("app.agent.agent.generate_sql_with_metadata", return_value=ok_gen):
        resp = client.post(
            "/api/query",
            json={"question": "Show customers with email and total freight cost"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "success"
    assert body["sql_validation"]["valid"] is True
    assert body["security_validation"]["passed"] is True
    assert "email" in body["result"]["pii_masked_columns"]
    assert "ops@acme.test" not in json.dumps(body["result"]["rows"])
    assert body["recovery_attempts"] == 0

    # 2. Unsafe SQL blocked immediately without retries
    calls = {"n": 0}

    def fake_unsafe_gen(**kwargs):
        calls["n"] += 1
        return {
            "sql": "SELECT pg_sleep(5)",
            "usage": {"total_tokens": 30},
            "provider": "deepseek",
            "model_name": "deepseek-flash",
            "contract_check": {"valid": False, "warnings": [], "issues": [], "verified": False},
        }

    with patch("app.agent.agent.generate_sql_with_metadata", side_effect=fake_unsafe_gen):
        blocked = client.post("/api/query", json={"question": "Sleep 5 seconds"})
    assert blocked.status_code == 403
    assert calls["n"] == 1
    blocked_body = blocked.json()
    assert blocked_body["status"] == "blocked"
    assert blocked_body["recovery_attempts"] == 0
    assert blocked_body["security_validation"]["passed"] is False

    # 3. PII deny policy blocks PII query
    with patch("app.agent.agent.generate_sql_with_metadata", return_value=ok_gen):
        denied = client.post(
            "/api/query",
            json={"question": "Show customer emails", "pii_mode": "deny"},
        )
    assert denied.status_code == 403
    assert denied.json()["status"] == "blocked"

    # 4. Bounded recovery succeeds on second attempt after retryable SQL error
    attempt_calls = {"n": 0}

    def fake_recover_gen(**kwargs):
        attempt_calls["n"] += 1
        if attempt_calls["n"] == 1:
            return {
                "sql": "SELECT nonexistent_col FROM customers",
                "usage": {"total_tokens": 40},
                "provider": "deepseek",
                "model_name": "deepseek-flash",
                "contract_check": {"valid": True, "warnings": [], "issues": [], "verified": True},
            }
        return {
            "sql": "SELECT customer_id, company_name FROM customers ORDER BY customer_id",
            "usage": {"total_tokens": 45},
            "provider": "deepseek",
            "model_name": "deepseek-flash",
            "contract_check": {"valid": True, "warnings": [], "issues": [], "verified": True},
        }

    with patch("app.agent.agent.generate_sql_with_metadata", side_effect=fake_recover_gen):
        recovered = client.post("/api/query", json={"question": "List customers"})
    assert recovered.status_code == 200
    rec_body = recovered.json()
    assert rec_body["attempts"] == 2
    assert rec_body["recovery_attempts"] == 1
    assert len(rec_body["attempt_history"]) == 2
    assert rec_body["attempt_history"][0]["status"] == "error"
    assert rec_body["attempt_history"][1]["status"] == "success"

    # 5. Metrics & history reflect real executions
    metrics = client.get("/api/metrics").json()
    assert metrics["successful_queries"] == 2
    assert metrics["blocked_unsafe_queries"] == 2
    assert metrics["failed_queries"] >= 1
    assert metrics["total_queries"] >= 5

    history = client.get("/api/history").json()
    assert history["count"] >= 3
    assert "sqlite:///" not in json.dumps(history)


def test_api_endpoints_enforce_auth_when_keys_configured(tmp_path: Path):
    client, _ = _make_client(tmp_path, with_auth=True)

    assert client.get("/api/health").status_code == 200
    assert client.get("/api/databases").status_code == 401
    assert client.get("/api/schema").status_code == 401
    assert client.get("/api/metrics").status_code == 401
    assert client.get("/api/history").status_code == 401
    assert client.get("/api/security/status").status_code == 401
    assert client.post("/api/query", json={"question": "List tables"}).status_code == 401

    headers = {"X-API-Key": "analyst-token"}
    assert client.get("/api/databases", headers=headers).status_code == 200
    assert client.get("/api/schema", headers=headers).status_code == 200
    assert client.get("/api/metrics", headers=headers).status_code == 200
