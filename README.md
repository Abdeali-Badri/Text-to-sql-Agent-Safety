# M4 Text-to-SQL

A policy-hardened Text-to-SQL application and reproducible evaluation harness supporting PostgreSQL (`m4_company`), Spider, and BIRD SQLite databases.

## Prerequisites & Setup

- **Python**: `>=3.15` (see `.python-version`)
- **Package manager**: [`uv`](https://docs.astral.sh/uv/)

Install dependencies and register the `text-sql` CLI in `.venv/`:

```powershell
uv sync
```

Configure environment variables in `.env`:

```env
DATABASE_URL=postgresql+psycopg://<user>:<password>@localhost:5432/m4_company
READONLY_DATABASE_URL=postgresql+psycopg://m4_readonly:<password>@localhost:5432/m4_company
DEEPSEEK_API_KEY=<your-api-key>
# Optional overrides:
# OLLAMA_MODEL=qwen2.5:7b
# AUDIT_LOG_PATH=logs/security_audit.jsonl
```

## Architecture Overview

- `app/` — Core application package:
  - `app/cli.py` — Unified CLI entrypoint (`text-sql`).
  - `app/agent/` — Text-to-SQL prompt contract v2.0.0 builder, context budgeter, evidence sanitizer, and bounded error-recovery agent.
  - `app/llm/` — LLM provider router (`deepseek`, `ollama`) with deterministic parameters and token/seed telemetry.
  - `app/schema/` — Read-only SQLAlchemy schema extraction and PII-aware data profiling.
  - `app/sql_engine/` — SQLGlot AST allowlist validator, credential-masking URL/dialect helper, and read-only timeout-bounded executor.
  - `app/security/` — Non-retryable policy exceptions, PII column classification/masking/denial, JSONL audit logger, and database privilege auditor.
  - `app/recovery/` — Shared retryability policy aborting immediately on security, auth, timeout, or read-only errors.
  - `app/api/` — Production FastAPI server (`/health`, `/ready`, `/schema`, `/query`, `/execute`, `/audit/logs`, `/admin/metrics`, `/admin/incident/*`, `/admin/rollback`) with constant-time auth, RBAC, row/column policies, rate/cost limits, and lockdown/rollback controls.
- `database/` — PostgreSQL least-privilege hardening SQL (`database/security/setup_readonly_role.sql`), synthetic company schema/generator (`database/synthetic_data/`), and local Spider/BIRD SQLite datasets (`database/sqlite/`).
- `evaluation/` — Manifest-driven dataset registry, CLI smoke checks, 5-metric Evaluator v2, AST failure analyzer, gold auditor, reproducibility verifier, cross-dataset validation, and Blind 50 benchmark suite (`evaluation/experiments/blind_50_runner.py`).
- `tests/` — Phase 1–7 automated pytest suite with automatic per-test `AUDIT_LOG_PATH` isolation (`tests/conftest.py`).
- `docs/` — Security review checklist (`docs/SECURITY_REVIEW.md`) and incident response runbook (`docs/INCIDENT_RESPONSE.md`).
- `logs/` & `archive/` — Blind 50 audit trail, reversible cleanup log, and archived historical logs/results.

## Synthetic PostgreSQL Setup & Least-Privilege Hardening

Create the company schema and seed deterministic Faker data:

```powershell
.\.venv\Scripts\python.exe -m database.synthetic_data.models
.\.venv\Scripts\python.exe -m database.synthetic_data.generate_data
```

Before production Postgres deployment, apply least-privilege read-only roles as a PostgreSQL superuser via `database/security/setup_readonly_role.sql`, set `READONLY_DATABASE_URL`, and verify:

```powershell
.\.venv\Scripts\text-sql.exe check-privileges
```

See `docs/SECURITY_REVIEW.md` and `docs/INCIDENT_RESPONSE.md` for operational security details.

## Running the CLI & API Server

```powershell
# Inspect CLI usage
.\.venv\Scripts\text-sql.exe --help

# Run a read-only Text-to-SQL query (default pii-mode=mask)
.\.venv\Scripts\text-sql.exe query "Show all dog breeds" --db-url sqlite:///database/sqlite/spider/database/dog_kennels/dog_kennels.sqlite --provider deepseek

# Inspect schema in read-only mode
.\.venv\Scripts\text-sql.exe schema --db-url sqlite:///database/sqlite/spider/database/dog_kennels/dog_kennels.sqlite

# Start the FastAPI server
.\.venv\Scripts\text-sql.exe serve --host 127.0.0.1 --port 8000
```

## Datasets & Benchmark Evaluation

```powershell
# List manifest datasets and smoke-test all available SQLite databases
.\.venv\Scripts\python.exe -m evaluation.dataset_cli list-datasets
.\.venv\Scripts\python.exe -m evaluation.dataset_cli smoke-test

# Run manifest benchmark, recovery evaluation, or cross-dataset validation
.\.venv\Scripts\python.exe -m evaluation.benchmark_runner --suite development --provider deepseek --limit 5
.\.venv\Scripts\python.exe -m evaluation.recovery_evaluator --suite development --provider deepseek --limit 5
.\.venv\Scripts\python.exe -m evaluation.cross_dataset --mode gold_smoke

# Verify run completeness and compare two runs offline
.\.venv\Scripts\python.exe -m evaluation.reproducibility verify evaluation/runs/phase5_run_a.json
.\.venv\Scripts\python.exe -m evaluation.reproducibility compare evaluation/runs/phase5_run_a.json evaluation/runs/phase5_run_b.json
```

## Running Tests

Run the full 62-test suite (`tests/conftest.py` automatically isolates `AUDIT_LOG_PATH` so tests never pollute `logs/security_audit.jsonl`):

```powershell
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -v
```

Note: `tests/test_phase7_production.py` starts FastAPI `TestClient` (ASGI loopback/socketpair), so on Windows it must be executed outside restrictive local socket sandboxes.
