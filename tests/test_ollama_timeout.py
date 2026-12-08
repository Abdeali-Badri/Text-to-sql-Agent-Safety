"""Tests for provider-aware frontend timeouts, Ollama client timeouts, recovery policy, and isolation from DB timeouts."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.agent.agent import AgentRunError, run_agent_with_metadata
from app.api.main import create_app
from app.api.rbac import DEFAULT_ROLES
from app.llm import ollama_client
from app.llm.ollama_client import (
    DEFAULT_OLLAMA_TIMEOUT_SECONDS,
    OllamaTimeoutError,
    generate_response_with_metadata,
    get_ollama_timeout_seconds,
)
from app.recovery.policy import is_retryable
from app.security.errors import PolicyError
from app.sql_engine.sql_executor import execute_sql

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _create_test_db(tmp_path: Path) -> str:
    db_file = tmp_path / "ollama_timeout_test.sqlite"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE customers (
            customer_id INTEGER PRIMARY KEY,
            company_name TEXT NOT NULL,
            email TEXT NOT NULL
        );
        INSERT INTO customers VALUES
            (1, 'Acme Freight', 'ops@acme.test'),
            (2, 'Beacon Logistics', 'hello@beacon.test');
        """
    )
    conn.commit()
    conn.close()
    return f"sqlite:///{db_file.as_posix()}"


def test_ollama_timeout_env_default_and_validation(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("OLLAMA_TIMEOUT_SECONDS", raising=False)
    assert get_ollama_timeout_seconds() == DEFAULT_OLLAMA_TIMEOUT_SECONDS == 240.0

    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "300")
    assert get_ollama_timeout_seconds() == 300.0

    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "30")
    assert get_ollama_timeout_seconds() == 30.0

    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "600")
    assert get_ollama_timeout_seconds() == 600.0

    for bad in ("29", "601", "0", "-15", "abc", "nan", "inf"):
        monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", bad)
        with pytest.raises(ValueError, match="OLLAMA_TIMEOUT_SECONDS"):
            get_ollama_timeout_seconds()


def test_ollama_client_uses_configured_client_and_preserves_parsing(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "315")
    captured: dict[str, object] = {}

    class FakeClient:
        def __init__(self, host=None, **kwargs):
            captured["timeout"] = kwargs.get("timeout")
            captured["closed"] = False

        def chat(self, **kwargs):
            captured["chat_kwargs"] = kwargs
            return {
                "message": {"content": '{"sql": "SELECT COUNT(*) FROM customers"}'},
                "prompt_eval_count": 120,
                "eval_count": 24,
            }

        def close(self):
            captured["closed"] = True

    with patch("app.llm.ollama_client.ollama.Client", FakeClient):
        result = generate_response_with_metadata(
            "Count customers",
            model_name="qwen2.5:14b",
            temperature=0.1,
            seed=42,
            max_tokens=256,
            structured_json=True,
        )

    assert captured["timeout"] == 315.0
    assert captured["closed"] is True
    assert captured["chat_kwargs"]["model"] == "qwen2.5:14b"
    assert captured["chat_kwargs"]["format"] == "json"
    assert captured["chat_kwargs"]["options"] == {
        "temperature": 0.1,
        "seed": 42,
        "num_predict": 256,
    }
    assert result["provider"] == "ollama"
    assert result["model_name"] == "qwen2.5:14b"
    assert result["content"] == '{"sql": "SELECT COUNT(*) FROM customers"}'
    assert result["usage"] == {"prompt_tokens": 120, "completion_tokens": 24}


def test_ollama_timeout_exception_raises_structured_non_retryable_error(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "240")
    closed = {"flag": False}

    class TimeoutFakeClient:
        def __init__(self, host=None, **kwargs):
            self.timeout = kwargs.get("timeout")

        def chat(self, **kwargs):
            raise httpx.ReadTimeout("timed out reading from local ollama")

        def close(self):
            closed["flag"] = True

    with patch("app.llm.ollama_client.ollama.Client", TimeoutFakeClient):
        with pytest.raises(OllamaTimeoutError) as exc_info:
            generate_response_with_metadata("Complex query", structured_json=True)

    err = exc_info.value
    assert closed["flag"] is True
    assert err.error_type == "llm_timeout"
    assert err.provider == "ollama"
    assert err.model_name == ollama_client.MODEL_NAME
    assert err.timeout_seconds == 240.0
    assert "240s" in str(err)
    assert err.to_dict()["error_type"] == "llm_timeout"
    assert is_retryable(err) is False
    assert is_retryable(httpx.ReadTimeout("read timed out")) is False


def test_agent_does_not_retry_ollama_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "240")
    db_url = _create_test_db(tmp_path)
    chat_calls = {"count": 0}

    class HangingFakeClient:
        def __init__(self, host=None, **kwargs):
            pass

        def chat(self, **kwargs):
            chat_calls["count"] += 1
            raise httpx.ReadTimeout("timed out after 240s")

        def close(self):
            pass

    # Agent must abort immediately on attempt 1 without multiplying across MAX_RETRIES
    with patch("app.llm.ollama_client.ollama.Client", HangingFakeClient):
        with pytest.raises(AgentRunError) as run_exc:
            run_agent_with_metadata(
                "Rank customers by total freight value",
                database_url=db_url,
                provider="ollama",
                actor="analyst_1",
                role="analyst",
            )

    assert chat_calls["count"] == 1
    assert run_exc.value.attempts == 1
    assert run_exc.value.recovery_attempts == 0
    assert isinstance(run_exc.value.cause, OllamaTimeoutError)


def test_api_query_returns_504_on_ollama_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "240")
    db_url = _create_test_db(tmp_path)
    chat_calls = {"count": 0}

    class HangingFakeClient:
        def __init__(self, host=None, **kwargs):
            pass

        def chat(self, **kwargs):
            chat_calls["count"] += 1
            raise httpx.ReadTimeout("timed out after 240s")

        def close(self):
            pass

    # /api/query returns clean 504 JSON payload without retrying
    app = create_app(
        database_url=db_url,
        audit_log_path=tmp_path / "audit.jsonl",
        history_path=tmp_path / "history.jsonl",
    )
    client = TestClient(app)

    with patch("app.llm.ollama_client.ollama.Client", HangingFakeClient):
        resp = client.post(
            "/api/query",
            json={"question": "Complex analytical question", "provider": "ollama"},
        )

    assert resp.status_code == 504
    assert chat_calls["count"] == 1
    payload = resp.json()
    assert payload["status"] == "failed"
    assert payload["error_type"] == "llm_timeout"
    assert payload["provider"] == "ollama"
    assert payload["model_name"] == "qwen2.5:7b"
    assert payload["attempts"] == 1
    assert payload["recovery_attempts"] == 0
    assert payload["sql"] is None
    assert payload["sql_validation"]["status"] == "skipped"


def test_sql_recovery_still_works_and_db_timeouts_remain_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Setting a long Ollama timeout must NOT relax DB SQL execution timeouts or SQL recovery
    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "480")
    assert DEFAULT_ROLES["viewer"].timeout_seconds == 5
    assert DEFAULT_ROLES["analyst"].timeout_seconds == 10
    assert DEFAULT_ROLES["auditor"].timeout_seconds == 5
    assert DEFAULT_ROLES["admin"].timeout_seconds == 15

    db_url = _create_test_db(tmp_path)
    assert is_retryable(RuntimeError("syntax error near FROM")) is True
    assert is_retryable(RuntimeError("no such column: missing_col")) is True

    calls = {"n": 0}

    def fake_ollama_chat(self, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return {
                "message": {"content": '{"sql": "SELECT missing_col FROM customers"}'},
                "prompt_eval_count": 50,
                "eval_count": 15,
            }
        return {
            "message": {"content": '{"sql": "SELECT customer_id, company_name, email FROM customers ORDER BY customer_id"}'},
            "prompt_eval_count": 60,
            "eval_count": 20,
        }

    with (
        patch("app.llm.ollama_client.ollama.Client.chat", fake_ollama_chat),
        patch(
            "app.agent.sql_generator.verify_sql_semantics",
            return_value={"valid": True, "warnings": [], "issues": [], "verified": True},
        ),
    ):
        outcome = run_agent_with_metadata(
            "List customers with emails",
            database_url=db_url,
            provider="ollama",
            pii_mode="mask",
        )

    assert calls["n"] == 2
    assert outcome["attempts"] == 2
    assert outcome["recovery_attempts"] == 1
    assert "email" in outcome["result"]["pii_masked_columns"]
    assert "ops@acme.test" not in json.dumps(outcome["result"]["rows"])

    # Heavy SQL query still respects the 1s DB execution timeout even when OLLAMA_TIMEOUT_SECONDS=480
    with pytest.raises(Exception, match="interrupted|timeout"):
        execute_sql(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 100000000) SELECT COUNT(*) FROM cnt",
            database_url=db_url,
            timeout=1,
        )

    # Read-only security allowlist remains intact
    with pytest.raises(PolicyError):
        execute_sql("DELETE FROM customers", database_url=db_url)


def test_frontend_provider_aware_timeouts_and_settings_limits():
    node_exe = shutil.which("node")
    if not node_exe:
        pytest.skip("Node.js not available to execute ES module frontend tests")

    api_js_uri = (PROJECT_ROOT / "frontend" / "js" / "api.js").as_uri()
    js_script = f"""
import assert from "node:assert/strict";

const store = new Map();
const session = new Map();
globalThis.localStorage = {{
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
}};
globalThis.sessionStorage = {{
  getItem: (k) => (session.has(k) ? session.get(k) : null),
  setItem: (k, v) => session.set(k, String(v)),
  removeItem: (k) => session.delete(k),
}};

const recorded = [];
let nextTimerId = 1;
globalThis.setTimeout = (fn, ms) => {{
  recorded.push({{ fn, ms }});
  return nextTimerId++;
}};
globalThis.clearTimeout = () => {{}};

let abortOnFetch = false;
globalThis.fetch = async (url, init) => {{
  if (abortOnFetch) {{
    const err = new Error("Aborted");
    err.name = "AbortError";
    throw err;
  }}
  return {{
    ok: true,
    status: 200,
    headers: {{ get: () => "application/json" }},
    json: async () => ({{ status: "success", url }}),
  }};
}};

const api = await import({json.dumps(api_js_uri)});

// Defaults and UI bounds
assert.equal(api.DEFAULT_TIMEOUT_SEC, 60);
assert.equal(api.MIN_TIMEOUT_SEC, 5);
assert.equal(api.MAX_TIMEOUT_SEC, 600);
assert.equal(api.OLLAMA_MIN_TIMEOUT_SEC, 270);
assert.equal(api.getConfig().timeoutSec, 60);

// Provider-aware timeout calculation
assert.equal(api.getQueryTimeoutMs("deepseek"), 60000);
assert.equal(api.getQueryTimeoutMs("ollama"), 270000);

// Custom user timeout <= 600s applies cleanly; values above 600s or below 5s are ignored by setConfig
api.setConfig({{ timeoutSec: 420 }});
assert.equal(api.getConfig().timeoutSec, 420);
assert.equal(api.getQueryTimeoutMs("deepseek"), 420000);
assert.equal(api.getQueryTimeoutMs("ollama"), 420000);

api.setConfig({{ timeoutSec: 999 }});
assert.equal(api.getConfig().timeoutSec, 420);
api.setConfig({{ timeoutSec: 2 }});
assert.equal(api.getConfig().timeoutSec, 420);

api.setConfig({{ timeoutSec: 600 }});
assert.equal(api.getQueryTimeoutMs("ollama"), 600000);

// Reset to default 60s and check real fetch dispatch timeouts
api.resetConfig();
assert.equal(api.getConfig().timeoutSec, 60);

await api.runNlQuery({{ question: "Total shipments", provider: "deepseek" }});
await api.runNlQuery({{ question: "Complex join", provider: "ollama" }});
await api.fetchHealth();
await api.fetchSchema("logistics");
await api.fetchMetrics();
await api.fetchDatabases();

assert.equal(recorded[0].ms, 60000);
assert.equal(recorded[1].ms, 270000);
assert.equal(recorded[2].ms, 8000);
assert.equal(recorded[3].ms, 15000);
assert.equal(recorded[4].ms, 10000);
assert.equal(recorded[5].ms, 10000);

// Verify AbortError produces clear provider-aware timeout error
abortOnFetch = true;
await assert.rejects(
  () => api.runNlQuery({{ question: "Slow deepseek", provider: "deepseek" }}),
  (err) => err instanceof api.ApiError && err.status === 504 && err.isTimeout === true && err.message === "Request timed out after 60s."
);
await assert.rejects(
  () => api.runNlQuery({{ question: "Slow ollama", provider: "ollama" }}),
  (err) => err instanceof api.ApiError && err.status === 504 && err.isTimeout === true && err.message === "Request timed out after 270s."
);
console.log("NODE_FRONTEND_TIMEOUT_OK");
"""
    proc = subprocess.run(
        [node_exe, "--input-type=module", "-e", js_script],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"
    assert "NODE_FRONTEND_TIMEOUT_OK" in proc.stdout

    # Verify HTML UI limits and app.js validation align with api.js
    index_html = (PROJECT_ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    input_match = re.search(r'<input[^>]*id="setting-timeout"[^>]*>', index_html)
    assert input_match is not None
    tag = input_match.group(0)
    assert 'min="5"' in tag
    assert 'max="600"' in tag
    assert 'value="60"' in tag

    app_js = (PROJECT_ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    assert "MIN_TIMEOUT_SEC" in app_js
    assert "MAX_TIMEOUT_SEC" in app_js
