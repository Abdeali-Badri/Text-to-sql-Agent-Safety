# M4 Text-to-SQL

**Failure-aware, policy-hardened Text-to-SQL execution engine and multi-metric evaluation framework across SQLite (Spider, BIRD) and PostgreSQL (`m4_company`, `m4_logistics_test`).**

M4 pairs read-only schema introspection, structured query planning (`Prompt Contract v2.0.0`), dual-stage SQLGlot AST verification, PII-aware read-only execution, and selective error-feedback recovery with an offline-recomputable five-metric evaluation harness and AST failure analyzer.

---

## Problem Statement

Translating natural-language questions into executable SQL over real relational schemas remains error-prone for Large Language Models (LLMs) due to four compounding challenges:

1. **Schema grounding and structural ambiguity:** Models must map informal phrasing onto exact table and column identifiers, multi-hop foreign-key paths, aggregation grains, and dialect-specific temporal or casting semantics (e.g., PostgreSQL `DATE_TRUNC` and explicit casts vs. SQLite `STRFTIME`/`SUBSTR`).
2. **Syntactic, semantic, and safety risks:** Generated SQL can fail database parsing or execution, mutate data (`INSERT`/`UPDATE`/`DELETE`, DML inside CTEs, `SELECT INTO`), invoke dangerous database functions (`pg_sleep`, `dblink`, `lo_import`, `pg_read_file`), probe system catalogs (`pg_catalog`, `information_schema`, `sqlite_master`), or leak Personally Identifiable Information (PII).
3. **Limitations of generation-only pipelines:** Conventional Text-to-SQL systems often treat SQL generation as the final step rather than validating AST safety, detecting execution failures, or separating errors that can be fixed from tracebacks from silent semantic mistakes.
4. **Execution vs. correctness gap:** A SQL statement that parses cleanly and returns `status="ok"` from the database engine can still join the wrong table, omit a filter, miscalculate an aggregate, or project the wrong columns. Reliability requires measuring both whether execution succeeds safely and whether the returned tuples match the intended semantics.

This motivates the central engineering question investigated in M4:

> **Can a Text-to-SQL system not only generate SQL, but also recognize failures, recover from them, and execute queries safely?**

---

## Our Approach

M4 approaches Text-to-SQL as a guarded, failure-aware execution pipeline rather than single-shot text generation:

1. **Read-only metadata extraction and bounded local profiling:** Before prompting the LLM, M4 reflects DDL metadata (tables, columns, types, primary keys, foreign keys, unique constraints) and profiles up to `50` sampled rows per table locally to capture null counts, distinct counts, date-string patterns, and hybrid PII signals (`app/schema/`, `app/security/pii.py`).
2. **Versioned query planning (`Prompt Contract v2.0.0`):** The generator (`app/agent/sql_generator.py`) instructs the LLM to emit a structured JSON plan (`query_plan`) prior to `sql`, conditioned on dialect capabilities, relationship cardinality summaries (`one-to-one` vs. `many-to-one`), sanitized evidence, and character-budgeted context.
3. **Dual-stage static verification and safety enforcement:**
   - Pre-execution semantic verification (`verify_sql_semantics`) checks SQLGlot AST safety, output contract compliance, schema grounding, per-group top-K window filtering, redundant primary-key aliasing, and `LEFT JOIN` + `COUNT(*)` footguns, performing up to `1` pre-execution LLM repair pass (`max_refinements=1`) on non-security issues.
   - Execution-time safety enforcement (`app/sql_engine/sql_validator.py`, `app/sql_engine/sql_executor.py`) independently re-validates every SQL statement against a strict AST allowlist (`80` AST node classes, `97` allowlisted functions, `38` explicitly blocked functions, `6` blocked system catalogs) and executes inside read-only, timeout-bounded database sessions with PII masking or denial.
4. **Selective error-feedback recovery (`MAX_RETRIES = 3`):** In the bounded agent loop (`app/agent/agent.py`), actionable runtime/syntax exceptions are routed back to the LLM as `error_feedback`, while security policy violations, authorization denials, authentication failures, read-only transaction errors, and timeouts abort immediately via `app/recovery/policy.py`.
5. **Failure-centric evaluation (`Evaluator v2` + AST failure analyzer):** Rather than relying on a single pass/fail score, M4 logs complete raw execution snapshots (`evaluation/schemas.py`), audits gold SQL quality (`evaluation/gold_audit.py`), computes five independent accuracy metrics (`evaluation/metrics.py`), and classifies every mismatch via AST structural diffing (`evaluation/failure_analyzer.py`).

---

## What Makes M4 Different?

M4 focuses on **failure-aware Text-to-SQL engineering**. Without claiming algorithmic novelty or superiority over external systems without head-to-head evidence, five design choices distinguish the repository from minimal generation scripts:

| Design Pillar | Implementation | Engineering Motivation |
|---|---|---|
| **1. Failure-aware pipeline** | Pre-execution static verification (`verify_sql_semantics`) + bounded runtime error loop (`_run_bounded_loop`) + JSONL audit trail (`app/security/audit_log.py`) | Stops treating raw LLM SQL emission as completion; surfaces validation, policy, timeout, and execution states explicitly across CLI, API, and UI. |
| **2. Independent AST validation & read-only enforcement** | SQLGlot allowlist (`validate_sql`) enforced inside `execute_sql` independently of prompt instructions, paired with DB-level read-only sessions and `database/security/setup_readonly_role.sql` | Prompt rules alone cannot prevent adversarial or hallucinated DML/UDF/catalog access; deterministic AST parsing and DB read-only transactions enforce defense-in-depth. |
| **3. Non-retryable policy gating on recovery** | `app/recovery/policy.py:is_retryable` gates `agent.py` and `recovery_evaluator.py` (`MAX_RETRIES = 3`) | Retrying `PolicyError`, `AuthorizationError`, permission errors, or LLM/DB timeouts wastes tokens and enables adversarial error-feedback probing. |
| **4. Dual failure taxonomy** | `evaluation/failure_analyzer.py` + `evaluation/metrics.py` separate `execution_error` / `policy_blocked` / `syntax_error` from silent AST mismatches (`table_selection_error`, `join_error`, `column_selection_error`, etc.) | Separates **traceback-repairable failures** (where database errors can guide retries) from **silent failures** (where execution returns `status="ok"` with wrong rows). |
| **5. Five-metric, offline-recomputable evaluation** | `evaluation/evaluator_v2.py` + `evaluation/reproducibility.py` store SHA-256 code/prompt/dataset hashes, execution rows, and independent metrics | Prevents projection/alias noise from obscuring record-level correctness, exposes benchmark defects (`vacuous`, `tie_flaky`, `latent`), and enables deterministic offline re-scoring. |

---

## System Architecture

### Pipeline Overview

M4 executes natural-language queries through the following implemented stages:

1. **Ingress & Operational Guardrails** (`app/cli.py`, `app/api/main.py`, `app/api/auth.py`, `app/api/rbac.py`, `app/api/monitoring.py`, `app/api/incident.py`): Accepts a user question (plus optional dataset `evidence`). The FastAPI layer checks emergency lockdown state, authenticates via SHA-256 API keys (when `M4_API_KEYS_JSON` is set; `/api/*` falls back to least-privilege `local_analyst` when unconfigured, while `/query` and `/execute` fail closed), enforces RBAC permissions, and applies sliding-window rate limits (`60 req/min` default) and token/USD cost caps (`500,000` tokens / `$5.00` default).
2. **Schema Introspection & Local Profiling** (`app/schema/schema_extractor.py`, `app/schema/data_profiler.py`): Opens a read-only SQLAlchemy connection to extract sorted tables, columns, data types, nullability, PKs, FKs, and unique constraints, and samples up to `50` rows per table locally to compute column statistics, format patterns, and hybrid PII flags (`app/security/pii.py`).
3. **Context Budgeting & Prompt Construction** (`app/agent/sql_generator.py`): Summarizes FK join paths and key roles (`summarize_schema_relationships`), fits schema (`12,000` chars) and profile (`8,000` chars) within character budgets (`apply_context_budget`), sanitizes untrusted `evidence` (`sanitize_evidence`, `1,500` chars), and renders `Prompt Contract v2.0.0` (`build_sql_prompt`).
4. **LLM SQL Generation** (`app/llm/llm_router.py`, `app/llm/deepseek_client.py`, `app/llm/ollama_client.py`): Routes prompts to DeepSeek (`deepseek-flash`, `temperature=0.0`, `response_format={"type": "json_object"}`) or local Ollama (`qwen2.5:7b`, `format="json"`, configurable `OLLAMA_TIMEOUT_SECONDS` 30–600s, default `240s`) and parses `SqlGenerationResponse` JSON (`parse_structured_response`).
5. **Pre-Execution Verification & Optional Static Repair** (`app/agent/sql_generator.py:verify_sql_semantics`): Runs `validate_sql` (raising `PolicyError` immediately if unsafe) plus schema-grounding, output-contract, per-group top-K, PK aliasing, and `LEFT JOIN`/`COUNT(*)` checks. If non-security issues are detected (and no prior `error_feedback` exists), `generate_sql_with_metadata` triggers up to `1` automatic refinement pass (`max_refinements=1`).
6. **AST Safety Validation & RBAC Policy Rewriting** (`app/sql_engine/sql_validator.py`, `app/api/rbac.py`): In the API layer (`_run_guarded_sql`), `check_denied_columns` blocks restricted columns (including `SELECT *` expansion) and `apply_row_level_policies` rewrites table references into scoped `__rls_<table>` CTEs. `execute_sql` independently validates the final SQL AST against the allowlist before connecting.
7. **Read-Only Execution & PII Enforcement** (`app/sql_engine/sql_executor.py`, `app/security/pii.py`, `app/security/audit_log.py`): Enforces read-only transactions (`mode=ro&uri=true` + `PRAGMA query_only = ON` + `set_progress_handler` deadline on SQLite; `SET TRANSACTION READ ONLY` + `statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout` on PostgreSQL; `SET SESSION TRANSACTION READ ONLY` + `max_execution_time`/`max_statement_time` on MySQL), caps rows via `fetchmany(max_rows + 1)`, enforces `pii_mode` (`mask` default, `deny`, or `allow`), and logs credential-masked JSONL events to `logs/security_audit.jsonl` (or `AUDIT_LOG_PATH`).
8. **Error Detection & Bounded Recovery** (`app/agent/agent.py`, `app/recovery/policy.py`): When invoked via `run_agent` / `run_agent_with_metadata` (used by CLI `text-sql query` and FastAPI `/api/query`), exceptions are inspected by `is_retryable(error)`. Non-retryable policy/auth/timeout/read-only errors abort immediately via `AgentRunError`; retryable syntax or operational errors loop up to `MAX_RETRIES = 3` (4 total attempts) passing the truncated error string as `error_feedback`.

> **Implementation note on entrypoints:** CLI `text-sql query` and FastAPI `POST /api/query` run the full `agent.py` execution-recovery loop (`MAX_RETRIES = 3`). By contrast, `POST /query` in `app/api/main.py` and the single-pass benchmark runners (`evaluation/benchmark_runner.py`, `evaluation/cross_dataset.py`, `evaluation/experiments/blind_50_runner.py`) invoke `generate_sql_with_metadata` (`max_refinements = 1` pre-execution repair) followed by execution without `agent.py`'s post-execution retry loop; post-execution retry evaluation is handled by `evaluation/recovery_evaluator.py`.

### Architecture Diagram

```mermaid
flowchart TD
    Q["User Question + Optional Evidence"] --> IN["CLI (app/cli.py) or FastAPI (/api/query, /query)"]
    IN --> GUARD["API Auth, RBAC, Rate/Cost Caps & Lockdown Check"]
    GUARD --> SCHEMA["Read-Only Schema Introspection (schema_extractor.py)"]
    GUARD --> PROF["Local 50-Row Profiling & Hybrid PII Scan (data_profiler.py, pii.py)"]
    SCHEMA --> BUDGET["Context Budgeter & FK Summary (sql_generator.py)"]
    PROF --> BUDGET
    BUDGET --> LLM["LLM Router: DeepSeek / Ollama (llm_router.py)"]
    LLM --> PARSE["Structured JSON / SQL Parser"]
    PARSE --> VERIFY{"Pre-Execution Semantic & Safety Check (verify_sql_semantics)"}
    VERIFY -- "PolicyError (Unsafe AST)" --> ABORT["Abort Immediately & Audit Log"]
    VERIFY -- "Non-Security Issue (max_refinements=1)" --> LLM
    VERIFY -- "Verified / Pass" --> RBAC["API Column Denial & CTE Row-Level Rewrite (rbac.py)"]
    RBAC --> EXECVAL{"SQLGlot AST Allowlist (sql_validator.py)"}
    EXECVAL -- "PolicyError" --> ABORT
    EXECVAL -- "Valid Read-Only AST" --> DB["Read-Only Timeout-Bounded Execution (sql_executor.py)"]
    DB -- "Rows Returned" --> PII["PII Policy Enforcement: mask / deny / allow (pii.py)"]
    PII --> OUT["Final Result + Security Audit Log (audit_log.py)"]
    DB -- "Exception Raised" --> RETRY{"is_retryable(error)? (recovery/policy.py)"}
    RETRY -- "False (Policy, Auth, Timeout, Read-Only)" --> ABORT
    RETRY -- "True & attempt < MAX_RETRIES (3)" --> LLM
    RETRY -- "True & Max Retries Reached" --> FAIL["Raise AgentRunError / Return Failed"]
```

---

## Schema Introspection and Data Isolation

### Metadata Extraction & Context Construction

`app/schema/schema_extractor.py:extract_schema` connects in read-only mode and inspects the database via SQLAlchemy's `inspect(engine)` to build a dictionary keyed by sorted table name containing:

- **Table names** (`inspector.get_table_names()`, sorted alphabetically).
- **Column names, SQL data types, nullability, and primary-key flags** (`inspector.get_columns(table)` + `inspector.get_pk_constraint(table)`).
- **Foreign keys** (`inspector.get_foreign_keys(table)`): `constrained_columns`, `referred_table`, and `referred_columns`.
- **Unique constraints and unique indexes** (`get_unique_constraints` / `get_indexes`), used by `summarize_schema_relationships` to annotate FK edges as `[one-to-one]` vs. `[many-to-one]`.

### Complete vs. Selective Schema Retrieval

In `app/agent/sql_generator.py:apply_context_budget`:

- **Small/medium schemas (`len(schema_text) <= 12,000` characters):** The **complete** extracted schema JSON is sent to the LLM (`budget_applied = False`).
- **Large schemas (`len(schema_text) > 12,000` characters):** `_rank_tables_for_budget` scores tables by lexical token overlap with `question` and `evidence` (`+5` exact table name match, `+2` underscore-part match, `+3` column name match, `+1` column part match) and boosts 1-hop FK neighbors by `+2` to keep join paths intact. Top-ranked tables receive full metadata until the `12,000`-character budget fills; overflow tables are compacted to `{"columns": [...], "foreign_keys": [...], "compacted": True}` while budget remains, or omitted once exhausted. Similarly, `profile_text` is capped at `8,000` characters.

### Data Isolation Boundary (Schema Metadata vs. Database Records)

M4 separates database execution from LLM prompting, with a specific, verifiable boundary around local profiling:

| Information Category | Remains Inside DB / Local Process? | Sent to LLM Provider? | Governing Implementation |
|---|---|---|---|
| **DDL schema (tables, columns, types, PKs, FKs, uniques)** | Used locally & formatted | **Yes** (full if `<= 12k` chars, else ranked/compacted) | `schema_extractor.py`, `sql_generator.py` |
| **Full database tables & unrequested rows** | **Yes** | **No** | `sql_executor.py`, `data_profiler.py` |
| **Query result rows (`columns`, `rows`)** | **Yes** (returned to caller after `max_rows` + `pii_mode` enforcement) | **No** (never sent back on retry) | `sql_executor.py`, `agent.py` |
| **Raw values of detected PII columns (`email`, `phone`, `gov_id`, `financial_secret`, `credential`, `dob_address`, or `extra_pii_columns`)** | **Yes** (classified locally via column name, regex + Luhn/MOD-97/Verhoeff checksums, and context; masked locally) | **No** (`categorical_samples` suppressed when `pii_category` is set) | `pii.py`, `data_profiler.py`, `sql_generator.py:format_profile` |
| **Column statistics (`sample_count`, `null_count`, `distinct_count_in_sample`, `detected_pattern`, `pii_category`)** | Computed locally from `SELECT * FROM <table> LIMIT 50` | **Yes** (within `8,000`-char profile budget) | `data_profiler.py`, `sql_generator.py:format_profile` |
| **Bounded non-PII categorical/pattern samples** | Sampled locally (`<= 50` rows) | **Yes, selectively** (up to `2` pattern examples or `6` low-cardinality values `<= 40` chars when `pii_category` is `None` and uniqueness is low) | `sql_generator.py:_safe_categorical_samples` |
| **Execution error messages on retry** | Logged locally | **Yes** (truncated to `1,200` chars when `is_retryable` is `True`) | `agent.py`, `sql_generator.py:build_sql_prompt` |

**Explicit isolation caveat:** M4 does **not** guarantee zero cell-value exposure to the LLM in all schemas. Because `profile_database` runs `SELECT * LIMIT 50` locally and `_safe_categorical_samples` includes low-cardinality non-PII values (and does not inspect `candidate_category` when `pii_category` is `None`, though `profile_table` already replaces `sample_values` with `[MASKED_...]` tokens for low-confidence candidates), sensitive domain values that do not match the six built-in PII categories or `extra_pii_columns`—as well as database error tracebacks on retry—can enter prompts sent to the external DeepSeek API (`ollama` keeps inference local).

---

## Evaluation Methodology

### Registered Datasets & Database Engines

Datasets and suites are registered declaratively in [`evaluation/datasets/manifest.json`](evaluation/datasets/manifest.json) and [`evaluation/datasets/blind_50_manifest.json`](evaluation/datasets/blind_50_manifest.json) and loaded via `evaluation/dataset_registry.py`:

| Dataset / Bundle | Engine (Dialect) | Questions | Databases | Role in Evaluation |
|---|---|---:|---:|---|
| **Spider 1.0** (`spider_dev`, `spider_train`, `spider_train_others`) | SQLite | 1,034 / 7,000 / 1,659 | 166 unique (20 / 140 / 6) | Cross-domain multi-table SQLite generalization (`spider_test`, 2,147 questions, excluded due to 40 missing SQLite files) |
| **BIRD Mini-Dev** (`bird_mini_dev`) | SQLite | 500 | 11 | Domain-evidence reasoning, string-date parsing, arithmetic calculations |
| **M4 Company** (`company_dev`, `company_validation`, `company_final_test`) | PostgreSQL | 15 / 15 / 30 | 1 (`m4_company`, 6 tables) | Baseline, Prompt Contract v2.0.0 A/B test, gold audit, PII & temporal semantics |
| **M4 Logistics** (`logistics_test`, `logistics_hard`) | PostgreSQL | 30 / 40 | 1 (`m4_logistics_test`, 12 tables) | Complex multi-CTE enterprise schema with least-privilege `m4_logistics_readonly` role |
| **Blind 50 Holdout** (`spider_blind`, `bird_blind`, `company_blind`) | SQLite + PostgreSQL | 20 / 20 / 10 (50 total) | Multiple | Paired unseen holdout comparison (`blind_50_runner.py`, `pii_mode="mask"`, dual-SQL verified gold) |

> **Database engine note:** Runtime execution and dynamic connections also support **MySQL** (`mysql+pymysql`), covered in `tests/test_database_connections.py` with mocked/SQLite-backed checks, but no evaluation benchmark dataset in `evaluation/` targets MySQL.

### Gold SQL Comparison & Five Independent Metrics (`Evaluator v2`)

Gold SQL and model SQL are executed read-only via `execute_sql` (`max_rows=100000`) and compared using `evaluation/evaluator.py:compare_results`:
- Values are normalized (`Decimal`/`float` rounded to 6 decimal places, `date`/`datetime` to ISO strings, `bytes` UTF-8 decoded).
- Rows are compared as sorted multisets (`order_matters=False`) unless question metadata sets `order_matters=True`.

`evaluation/metrics.py` and `evaluation/evaluator_v2.py` compute five strictly independent metrics:
1. **Strict Execution Accuracy (`strict`):** Exact tuple/row-multiset match against gold execution.
2. **Record-Level Accuracy (`record`):** Groups rows by manifest `record_key`, `alternate_keys`, or an inferred unique column subset present in both projections, testing entity-key and common-column value agreement independently of missing/extra projected columns.
3. **Projection Fidelity (`projection`):** Compares AST `SELECT` expression signatures (ignoring output aliases) via exact signature match, `required_recall`, and `extra_rate`.
4. **Column-Name Accuracy (`column_names`):** Checks `exact`, case-normalized (`normalized`), and manifest `acceptable_aliases` (`alias_normalized`) header matches.
5. **Semantic Audit & Gold Quality (`semantic` + `evaluation/gold_audit.py`):** Records human-reviewed equivalence/ambiguity/benchmark-defect annotations alongside automated read-only probes for `vacuous` filters (empty gold sets or zero-match string literals), `tie_flaky` `LIMIT` boundaries, and `latent` 1:N snapshot assumptions.

### Reliability, Execution, Recovery, and Failure Metrics

To avoid conflating SQL generation with execution safety or semantic correctness, M4 distinguishes the following metrics:

| Metric | Exact Formula | Meaning | Authoritative Source |
|---|---|---|---|
| **SQL Generation Success** | $\frac{\text{non-empty } \text{generated\_sql}}{N} \times 100$ | Share of questions for which the LLM client returned parseable non-empty SQL | `results[*].generated_sql` in run JSONs |
| **Validation Success Rate** | $\frac{\text{SQL passing } \texttt{validate\_sql}}{N} \times 100$ | Share of generated queries passing SQLGlot's read-only AST allowlist | Verified via `app/sql_engine/sql_validator.py:validate_sql` |
| **Initial Execution Success Rate** | $\frac{\text{attempt-0 queries with } \text{status}=\texttt{"ok"}}{N} \times 100$ | Share of queries executing cleanly against the DB without syntax/runtime/policy errors before retries | `model_execution.status == "ok"` (v2 single-pass) or `error is None` (`recovery_results.json`) |
| **Initial Execution Accuracy** | $\frac{\text{attempt-0 } \text{initial\_correct}}{N} \times 100$ | Share of questions returning the exact expected gold result on the initial attempt (before retries) | `evaluation/recovery_evaluator.py` |
| **Final Execution Accuracy (Strict)** | $\frac{\text{final } \text{correct}}{\text{evaluated\_questions}} \times 100$ | Share of valid evaluated questions whose final executed rows strictly match gold results | `evaluation/evaluator_v2.py`, `evaluation/recovery_evaluator.py` |
| **Recovery Success Rate** | $\frac{\text{successful\_repairs}}{N - \text{initial\_correct}} \times 100$ (overall); $\frac{\text{successful\_repairs}}{\text{traceback errors}}$ (on retryable errors) | Share of failed initial attempts recovered via bounded error-feedback retries (`MAX_RETRIES=3`) | `evaluation/recovery_evaluator.py` |
| **Traceback-Repairable Failures** | $\frac{\text{queries with execution/syntax error}}{N} \times 100$ | Failures accompanied by an explicit DB/syntax exception (`model_execution.status != "ok"`) that can feed retry loops | `evaluation/failure_analyzer.py`, `model_execution.status` |
| **Silent Failures** | $\frac{\text{queries with } \text{status}=\texttt{"ok"} \land \neg \text{correct}}{N} \times 100$ | Queries executing cleanly without any runtime error yet returning incorrect rows/projections | `model_execution.status == "ok"` & `correct == False` |
| **Average Retry Count** | $\frac{\sum \text{retries\_used}}{N}$ | Mean post-execution recovery retries per question | `evaluation/recovery_evaluator.py` |

---

## Experimental Results

Because evaluation runs in the repository span different configurations (single-pass v2 benchmarks vs. pre-v2 multi-retry recovery vs. paired Blind 50 evaluation with `pii_mode="mask"`), **results are reported strictly per experiment and never pooled across incompatible runs.** All counts and percentages below are verified directly from the stored raw JSON artifacts.

### 1. Cross-Dataset Stratified Validation (Evaluator v2, Prompt v2.0.0)

**Configuration:** `evaluation/runs/phase6_cross_dataset.json` (`timestamp_utc: 2026-12-05T13:58:15Z`, `provider: deepseek`, `model_name: deepseek-flash`, `temperature: 0.0`, `seed: 42`, `prompt_version: 2.0.0`, `pii_mode: "allow"`, single-pass execution with `max_refinements=1` pre-execution verification; post-execution `MAX_RETRIES=3` not invoked). Stratified sampling covered all `20` `spider_dev` DBs (1/DB), all `11` `bird_mini_dev` DBs (2/DB), `company_validation`, and `company_final_test`.

| Dataset / Scope | Total ($N$) | SQL Gen Success | SQLGlot Valid | Exec Success (`ok`) | Strict Exec Accuracy | Record Accuracy (Computed / Overall) | Projection Exact | Column Names Exact | Traceback Failures | Silent Failures | Avg Retry Count |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **`spider_dev`** | 20 | 20 (100.00%) | 20 (100.00%) | 20 (100.00%) | **35.00%** (7/20) | 75.00% (12/16) / 60.00% | 40.00% (8/20) | 45.00% (9/20) | 0 (0.00%) | 13 (65.00%) | N/A (single-pass) |
| **`bird_mini_dev`** | 22 | 22 (100.00%) | 22 (100.00%) | 22 (100.00%) | **31.82%** (7/22) | 60.00% (6/10) / 27.27% | 18.18% (4/22) | 13.64% (3/22) | 0 (0.00%) | 15 (68.18%) | N/A (single-pass) |
| **`company_validation`** | 15 | 15 (100.00%) | 15 (100.00%) | 15 (100.00%) | **60.00%** (9/15) | 100.00% (15/15) / 100.00% | 53.33% (8/15) | 40.00% (6/15) | 0 (0.00%) | 6 (40.00%) | N/A (single-pass) |
| **`company_final_test`** | 30 | 30 (100.00%) | 30 (100.00%) | 30 (100.00%) | **63.33%** (19/30) | 100.00% (30/30) / 100.00% | 53.33% (16/30) | 53.33% (16/30) | 0 (0.00%) | 11 (36.67%) | N/A (single-pass) |
| **Aggregate (`phase6`)** | **87** | **87 (100.00%)** | **87 (100.00%)** | **87 (100.00%)** | **48.28%** (42/87) | **88.73%** (63/71) / **72.41%** | **41.38%** (36/87) | **39.08%** (34/87) | **0 (0.00%)** | **45 (51.72%)** | N/A (single-pass) |

- **Difficulty breakdown (`phase6_cross_dataset.json`, `breakdown.by_difficulty`):** `simple` `33.33%` (1/3), `moderate` `61.54%` (24/39), `challenging` `39.53%` (17/43), `extra` `0.00%` (0/2). Mean total latency: `1579.50 ms` (`1369.60 ms` generation).
- **Database connectivity smoke test (`phase6_cross_dataset.json`):** `178/178` unique available databases across Spider, BIRD, and `m4_company` passed read-only schema extraction, profiling, and `SELECT COUNT(*)` smoke queries (`0` failures).

### 2. Prompt Contract v2.0.0 A/B Comparison (`company_final_test`, $N=30$)

**Configuration:** Compares the pre-v2 baseline re-evaluated under Evaluator v2 ([`evaluation/audits/phase1_baseline_eval_v2.json`](evaluation/audits/phase1_baseline_eval_v2.json), from frozen [`phase0_baseline_executions.json`](evaluation/baselines/phase0_baseline_executions.json)) against Prompt Contract v2.0.0 ([`evaluation/runs/phase4_ab_company_final_test.json`](evaluation/runs/phase4_ab_company_final_test.json), `deepseek-flash`, `temperature=0.0`, `seed=42`, `pii_mode="allow"`).

| Run / Source | $N$ | SQL Gen / Valid / Exec `ok` | Strict Accuracy | Record Accuracy | Projection Exact | Column Names Exact (Alias-Norm) | Semantic Accuracy (Reviewed=30) | Silent Failures |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Phase 1 Baseline (pre-v2 prompt)** | 30 | 100% / 100% / 100% | **43.33%** (13/30) | 93.33% (28/30) | 43.33% (13/30) | 20.00% (6/30) / (46.67%) | 83.33% (25/30) | 17 (56.67%) |
| **Phase 4 Prompt Contract v2.0.0** | 30 | 100% / 100% / 100% | **63.33%** (19/30) | **100.00%** (30/30) | **53.33%** (16/30) | **53.33%** (16/30) / (**60.00%**) | 83.33% (25/30) | 11 (36.67%) |

Prompt Contract v2.0.0 improved strict accuracy by **+20.00 percentage points** and eliminated record-level mismatches (`93.33%` -> `100.00%`) while semantic accuracy on reviewed questions held steady at `83.33%` (with `1` question flagged `ambiguous` and `1` flagged `benchmark_defect` in `phase1_gold_audit.json`).

### 3. Independent 12-Table PostgreSQL Logistics Benchmarks ($N=30$ and $N=40$)

**Configuration:** [`evaluation/runs/logistics_baseline.json`](evaluation/runs/logistics_baseline.json) (`2026-12-05T17:12:59Z`) and [`evaluation/runs/logistics_hard_baseline.json`](evaluation/runs/logistics_hard_baseline.json) (`2026-12-05T17:33:09Z`), run on `m4_logistics_test` via `LOGISTICS_READONLY_DATABASE_URL`, `deepseek-flash`, `temperature=0.0`, `seed=42`, Prompt Contract v2.0.0, `pii_mode="allow"`, single-pass (`benchmark_runner.py`).

| Suite / Source | $N$ | SQL Gen Success | SQLGlot Valid | Exec Success (`ok`) | Strict Exec Accuracy | Record Accuracy (Computed / Overall) | Projection Exact | Column Names Exact | Traceback Failures | Silent Failures | Mean Total Latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`logistics_test`** (`logistics_baseline.json`) | 30 | 30 (100.00%) | 30 (100.00%) | 30 (100.00%) | **83.33%** (25/30) | 83.33% (25/30) / 83.33% | 80.00% (24/30) | 86.67% (26/30) | 0 (0.00%) | 5 (16.67%) | 2579.53 ms |
| **`logistics_hard`** (`logistics_hard_baseline.json`) | 40 | 40 (100.00%) | 40 (100.00%) | 39 (**97.50%**) | **77.50%** (31/40) | 87.18% (34/39) / 85.00% | 37.50% (15/40) | 50.00% (20/40) | **1 (2.50%)** | 8 (20.00%) | 3835.58 ms |

`logistics_hard` is the only v2 DeepSeek run exhibiting an execution error (`log_hard_034`: PostgreSQL `ProgrammingError` from calling `EXTRACT(EPOCH FROM ...)` on integer `DATE - DATE` subtraction). Because `benchmark_runner.py` does not invoke `agent.py` retries, recovery on `log_hard_034` was not measured in that run.

### 4. Blind 50 Holdout Evaluation (`pii_mode="mask"`, $N=50$)

**Configuration:** `evaluation/experiments/blind_50_runner.py` on 50 unseen dual-SQL-verified questions (`20` `spider_blind`, `20` `bird_blind`, `10` `company_blind`), `deepseek-flash`, `temperature=0.0`, `seed=42`, production default `pii_mode="mask"`. Reports both the paired baseline comparison ([`evaluation/runs/blind_50_comparison.json`](evaluation/runs/blind_50_comparison.json), [`evaluation/runs/blind_50_report.md`](evaluation/runs/blind_50_report.md)) and the post-improvement re-run matching the current `PROMPT_TEMPLATE_HASH` (`71815b20...`, [`evaluation/runs/blind_50_post_improvement.json`](evaluation/runs/blind_50_post_improvement.json)).

| System / Slice | $N$ | SQL Gen / Valid / Exec `ok` | Strict Accuracy (`mask`) | Record Overall | Projection Exact | Column Names Exact | Silent Failures | PII Exposed | Total Tokens |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Reconstructed 03-12 Baseline** (`blind_50_comparison.json`) | 50 | 100% / 100% / 100% | **100.00%** (50/50) | 94.00% (47/50) | 80.00% (40/50) | 58.00% (29/50) | 0 | 0 | 308,504 |
| **Frozen M4 (before prompt update)** (`blind_50_comparison.json`) | 50 | 100% / 100% / 100% | **98.00%** (49/50) | 88.00% (44/50) | 86.00% (43/50) | 62.00% (31/50) | 1 (`blind_company_008`) | 0 | 220,226 |
| **M4 Post-Improvement (Aggregate)** (`blind_50_post_improvement.json`) | **50** | **100% / 100% / 100%** | **100.00%** (50/50) | **96.00%** (48/50; 100% on 48 computed) | **86.00%** (43/50) | **78.00%** (39/50) | **0 (0.00%)** | **0** | **265,732** |
| — `spider_blind` (Post-Improvement) | 20 | 100% / 100% / 100% | **100.00%** (20/20) | 100.00% (20/20) | 90.00% (18/20) | 90.00% (18/20) | 0 | 0 | 94,419 |
| — `bird_blind` (Post-Improvement) | 20 | 100% / 100% / 100% | **100.00%** (20/20) | 90.00% (18/20; 100% on 18 computed) | 80.00% (16/20) | 55.00% (11/20) | 0 | 0 | 123,901 |
| — `company_blind` (Post-Improvement) | 10 | 100% / 100% / 100% | **100.00%** (10/10) | 100.00% (10/10) | 90.00% (9/10) | 100.00% (10/10) | 0 | 0 | 47,412 |

*Why Blind 50 accuracy (98%–100%) exceeds `phase6` (48.28%):* Questions in `blind_50_*` explicitly specify output columns and tie-breakers in the prompt and provide `evidence` where schema codes require clarification, whereas raw Spider/BIRD/`company_final_test` questions in `phase6` frequently contain underspecified projections or implicit domain idioms. Note also that `after_telemetry` in `blind_50_post_improvement.json` logged `50/50` structured JSON parses and `0` pre-execution refinement loops (`refinements_used = 0`), plus `100/100` `query_executed` audit entries in `logs/blind_50_audit.jsonl`.

### 5. Bounded Error-Recovery Evaluation (Archived Pre-v2 Ollama Run, $N=15$)

**Configuration:** [`archive/pre_v2_evaluation_results/recovery_results.json`](archive/pre_v2_evaluation_results/recovery_results.json) (archived pre-v2 run of `evaluation/recovery_evaluator.py`, `provider: "ollama"`, `MAX_RETRIES = 3`, `5` questions each from Spider, BIRD, and `m4_company`).

| Source | $N$ | Final SQL Valid (`validate_sql`) | Attempt-0 Exec Success (No DB Error) | Initial Accuracy (`initial_correct`) | Final Accuracy (`final_correct`) | Successful Repairs | Recovery Rate (of Initial Incorrect) | Recovery Rate (of Traceback Errors) | Traceback Errors (Initial) | Silent Failures | Total Retries (Avg) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Spider** | 5 | 5/5 (100%) | 4/5 (80.00%) | 4/5 (80.00%) | **5/5 (100.00%)** | 1 | 100.00% (1/1) | 100.00% (1/1) | 1 (20.00%) | 0 (0.00%) | 1 (0.20) |
| **BIRD** | 5 | 5/5 (100%) | 4/5 (80.00%) | 0/5 (0.00%) | **0/5 (0.00%)** | 0 | 0.00% (0/5) | 0.00% (0/1) | 1 (20.00%) | 4 (80.00%) | 3 (0.60) |
| **Company** | 5 | 5/5 (100%) | 5/5 (100.00%) | 4/5 (80.00%) | **4/5 (80.00%)** | 0 | 0.00% (0/1) | — (0/0) | 0 (0.00%) | 1 (20.00%) | 0 (0.00) |
| **Aggregate** | **15** | **15/15 (100%)** | **13/15 (86.67%)** | **8/15 (53.33%)** | **9/15 (60.00%)** | **1** | **14.29% (1/7)** | **50.00% (1/2)** | **2 (13.33%)** | **5 (33.33%)** | **4 (0.27)** |

### 6. Reproducibility Check (`phase5_run_a.json` vs. `phase5_run_b.json`, $N=15$)

Running `evaluation/benchmark_runner.py --suite development --limit 5` twice back-to-back with identical code/prompt/dataset hashes, `deepseek-flash`, `temperature=0.0`, and `seed=42` (`evaluation/runs/phase5_rerun_comparison.json`) yielded `10/15` (`66.67%`) in Run A vs. `11/15` (`73.33%`) in Run B: `14/15` queries produced identical SQL, result SHA-256 hashes, and correctness, while `bird_mini_dev_0002` switched from `AVG(ym.Consumption)` (incorrect) to `AVG(ym.Consumption) / 12` (correct), demonstrating residual API non-determinism.

### Unavailable / Unmeasured Metrics

- **Post-v2 (`Prompt Contract v2.0.0`) recovery evaluation:** No `recovery_evaluator.py` run using `Prompt Contract v2.0.0` (DeepSeek or Ollama) has been executed and stored in `evaluation/runs/`. All recovery numbers above come strictly from the archived pre-v2 Ollama run (`recovery_results.json`).
- **Pre-execution refinement telemetry outside Blind 50:** `BenchmarkReport` (`evaluation/schemas.py`) does not persist `refinements_used` from `generate_sql_with_metadata` in `phase4`, `phase5`, `phase6`, `logistics_baseline`, or `logistics_hard_baseline` (only `blind_50_post_improvement.json` records `refinements_used = 0/50`).
- **MySQL benchmark accuracy & `spider_test`:** Not measured (no MySQL dataset in `manifest.json`; `spider_test` has 40 missing SQLite files).

---

## Failure Analysis and Key Findings

### Failure Taxonomy Observed in M4

M4's `evaluation/failure_analyzer.py` and execution telemetry divide failures into two fundamentally different classes:

1. **Traceback-repairable failures (explicit execution or syntax errors):**
   - Queries that raise a SQL engine error (`OperationalError`, `ProgrammingError`, syntax error, missing table/column).
   - Observed examples in raw logs:
     - `recovery_results.json` (Spider): `no such table: country` — **repaired in 1 retry**, changing `JOIN country` to `WHERE T1.Country = 'France'` (`initial_correct=False` -> `final_correct=True`).
     - `recovery_results.json` (BIRD): `no such column: t.Currency` — **unresolved after all 3 retries** (`retries_used=3`, `repaired=False`), because the model repeatedly joined `transactions_1k` without retrieving `Currency` from `customers`.
     - `logistics_hard_baseline.json` (`log_hard_034`): PostgreSQL `UndefinedFunction` (`function pg_catalog.extract(unknown, integer) does not exist`) from `EXTRACT(EPOCH FROM (r.requested_date - s.actual_delivery_at::date))`, where `DATE - DATE` returns an integer rather than an interval.
2. **Silent failures (execution succeeds with `status="ok"`, results are incorrect):**
   - Observed AST categories in `evaluation/runs/`: `table_selection_error`, `join_error`, `column_selection_error`, `filtering_error`, `aggregation_error`, `grouping_error`, `ordering_error`, and `distinct_error` (note: `calculation_error`, `limit_error`, and `semantic_error` exist in `failure_analyzer.py` and appear as secondary categories, though none appeared as primary categories in the stored v2 DeepSeek runs).

### Quantitative Breakdown of Failure Modes

| Run ($N$) | Total Failed | Traceback Errors | Silent Failures | Most Frequent Primary Failure Categories (`failure_counts`) | Key Root Causes (`root_cause`) |
|---|---:|---:|---:|---|---|
| `phase1_baseline_eval_v2.json` (30) | 17 | 0 (0.0%) | **17 (100%)** | `column_selection_error` (11), `table_selection_error` (3), `grouping_error` (2), `join_error` (1) | `projection_mismatch_same_records` (8), `select_star_overprojection` (4), `schema_table_or_key_substitution` (3), `temporal_grouping_format_mismatch` (2) |
| `phase4_ab_company_final_test.json` (30) | 11 | 0 (0.0%) | **11 (100%)** | `column_selection_error` (6), `table_selection_error` (5) | `projection_mismatch_same_records` (6), `schema_table_or_key_substitution` (5) |
| `phase6_cross_dataset.json` (87) | 45 | 0 (0.0%) | **45 (100%)** | `join_error` (15), `column_selection_error` (11), `table_selection_error` (10), `filtering_error` (5), `aggregation_error` (2), `distinct_error` (1), `grouping_error` (1) | `join_error` (15), `projection_mismatch_same_records` (11), `schema_table_or_key_substitution` (9), `filtering_error` (5) |
| `logistics_baseline.json` (30) | 5 | 0 (0.0%) | **5 (100%)** | `table_selection_error` (4), `ordering_error` (1) | `schema_table_or_key_substitution` (2), `table_selection_error` (2), `ordering_error` (1) |
| `logistics_hard_baseline.json` (40) | 9 | 1 (11.1%) | **8 (88.9%)** | `table_selection_error` (7), `aggregation_error` (1), `execution_error` (1) | `schema_table_or_key_substitution` (6), `table_selection_error` (1), `aggregation_error` (1), `ProgrammingError` (1) |
| `recovery_results.json` (15, pre-v2 Ollama) | 6 final (7 initial) | 2 initial (1 unresolved) | **5 (83.3% of final)** | 2 execution errors (1 repaired, 1 failed after 3 retries), 5 silent BIRD/Company semantic errors | Missing table/column exceptions vs. silent wrong join/filter/projection/formula |

### Key Empirical Findings

1. **Silent failures vastly outnumber traceback errors:** Across the v2 DeepSeek runs, every failure in `phase6_cross_dataset.json` (`45/45` failures across `87` queries), `phase4_ab_company_final_test.json` (`11/11` across `30`), `logistics_baseline.json` (`5/5` across `30`), and `blind_50_comparison.json` M4 (`1/1` across `50`) executed cleanly with `status="ok"` (`0` database tracebacks). Only `logistics_hard_baseline.json` (`40` queries) produced a database runtime exception (`1/9` failures: `log_hard_034`; the remaining `8/9` were silent).
2. **Error-based retries help only when an execution exception surfaces:** In `recovery_results.json`, bounded retries lifted strict accuracy from `53.33%` (`8/15`) to `60.00%` (`9/15`) by repairing `1` of `2` SQL execution errors (`50.0%`). However, `recovery_evaluator.py` (line 91) breaks immediately once `execute_sql` succeeds, so **0 of 5 silent failures triggered a retry**.
3. **Why silent failures are hard to detect at inference time:**
   - **Record-correct projection mismatches:** In `phase6_cross_dataset.json`, `63/71` (`88.73%`) of record-computable queries identified the exact right database entities (`record.correct == True`), including `100%` (`45/45`) of `company_validation` + `company_final_test`, yet `11` of those failed strict tuple matching purely due to extra or missing projected columns (`projection_mismatch_same_records`).
   - **Plausible table/metric substitutions:** On the 12-table `m4_logistics_test` schema (`log_hard_008`, `log_hard_038`), the model substituted `inventory_transactions` (`tx_type = 'return'`) instead of `returns` + `shipment_items`, or hardcoded `0` placeholders instead of joining `shipment_items`/`returns`—producing valid SQL that returned wrong numbers or 0 rows without raising any error.
   - **Subtle temporal/formula semantics:** Using `EXTRACT(EPOCH FROM (actual_delivery_at - promised_delivery_date)) / 86400.0` instead of `(actual_delivery_at::date - promised_delivery_date)` (`log_hard_031`), or omitting `/ 12` in monthly averages (`bird_mini_dev_0002`), produces valid numeric outputs with no runtime signal.
4. **Structured contracts curb surface formatting failures but not deep join/domain errors:** Moving from pre-v2 (`phase1`) to `Prompt Contract v2.0.0` (`phase4`) eliminated `select_star_overprojection` (`4 -> 0`) and `temporal_grouping_format_mismatch` (`2 -> 0`) on `company_final_test`, lifting strict accuracy by `+20.00 pp`, while `join_error` (`15/45` failures in `phase6`) and `table_selection_error` (`7/9` failures in `logistics_hard`) remain the primary bottlenecks.

---

## Why M4 Matters

- **SQL generation is only one piece of a reliable Text-to-SQL system.** Validation, schema grounding, read-only isolation, and failure telemetry are required for safe execution.
- **Successful execution does not mean the answer is correct.** In M4's cross-dataset benchmarks, `99.5%–100%` of generated queries execute cleanly, yet up to `51.7%` fail strict correctness due to silent join, table-selection, filter, or projection errors.
- **Error-feedback retries cannot solve semantic mistakes on their own.** Retries act on database tracebacks (`1/2` repaired in `recovery_results.json`), leaving silent semantic errors untouched unless caught by static checks or semantic verification.
- **Safety cannot rely on prompt instructions alone.** Enforcing an independent SQLGlot AST allowlist (`sql_validator.py`), DB-level read-only transactions, timeouts, RBAC/row-level CTE rewriting, and deterministic PII policies prevents unsafe queries regardless of model output.
- **Reliability requires end-to-end pipeline evaluation.** Evaluating generation, validation, execution, recovery, projection fidelity, record accuracy, and gold-SQL defects separately exposes where systems actually succeed or break down.

> **We study not only whether a Text-to-SQL system works, but also how it fails, whether it can recover, and where recovery breaks down.**

---

## Technology Stack

- **Language & Package Management:** Python `>=3.15` (`.python-version`: `3.15`), [`uv`](https://docs.astral.sh/uv/) (`uv_build`)
- **LLM Clients:** `openai` (`>=3.60.0`, DeepSeek OpenAI-compatible endpoint, default `deepseek-flash`), `ollama` (`>=0.6.3`) + `httpx` (local inference, default `qwen2.5:7b`)
- **SQL Parsing & Database Abstraction:** `sqlglot` (`>=30.35.0`), `sqlalchemy` (`>=2.1.9`)
- **Database Engines & Drivers:** SQLite (`sqlite3`, read-only URI + `PRAGMA query_only`), PostgreSQL (`psycopg[binary]>=3.3.9`, tested against PostgreSQL 19.0), MySQL (`pymysql>=1.2.4`, supported in runtime/connection manager)
- **Web API & UI:** `fastapi` (`>=0.165.0`), `uvicorn` (`>=0.55.0`), `pydantic` (`>=2.14.4`), Vanilla HTML5 / CSS3 / ES6+ (`frontend/`)
- **Data Generation, Config & Testing:** `faker` (`>=40.63.0`), `pandas` (`>=3.1.1`), `python-dotenv` (`>=1.2.4`), `pytest` (`>=9.2.0`)

---

## Project Structure

```text
TEXT-SQL/
├── app/
│   ├── cli.py                       # Unified CLI (`text-sql query|schema|check-privileges|serve`)
│   ├── agent/
│   │   ├── agent.py                 # Bounded error-recovery loop (`MAX_RETRIES=3`, `AgentRunError`)
│   │   └── sql_generator.py         # Prompt Contract v2.0.0, context budgeter, semantic verifier, 1x repair
│   ├── api/
│   │   ├── main.py                  # FastAPI server (`/health`, `/ready`, `/query`, `/execute`, `/api/*`, `/admin/*`)
│   │   ├── auth.py                  # Constant-time SHA-256 API key store (`AuthStore`)
│   │   ├── rbac.py                  # Role policies, denied columns, SQLGlot CTE row-level filtering
│   │   ├── connection_manager.py    # In-memory dynamic PostgreSQL/MySQL registry & host policy checks
│   │   ├── monitoring.py            # Latency tracking, sliding-window rate limits, token/USD cost caps
│   │   ├── incident.py              # Emergency lockdown switch & logical prompt version rollback
│   │   └── services.py              # Static/dynamic DB catalog, combined history, dashboard metrics
│   ├── llm/
│   │   ├── llm_router.py            # Provider dispatch (`deepseek` / `ollama`)
│   │   ├── deepseek_client.py       # DeepSeek API client (`deepseek-flash`)
│   │   └── ollama_client.py         # Local Ollama client (`qwen2.5:7b`, configurable timeout)
│   ├── recovery/
│   │   └── policy.py                # Shared `is_retryable()` policy (blocks retries on policy/auth/timeout)
│   ├── schema/
│   │   ├── schema_extractor.py      # Read-only DDL reflection (tables, columns, PKs, FKs, uniques)
│   │   └── data_profiler.py         # Read-only 50/100-row profiler with pattern & PII classification
│   ├── security/
│   │   ├── pii.py                   # Hybrid PII detection (names, regex + Luhn/MOD-97/Verhoeff, context), masking, denial
│   │   ├── audit_log.py             # Thread-safe JSONL audit logger with credential masking
│   │   ├── db_privileges.py         # Read-only privilege auditor for PostgreSQL, MySQL, and SQLite
│   │   └── errors.py                # `PolicyError`, `AuthenticationError`, `AuthorizationError`, `NonRetryableError`
│   └── sql_engine/
│       ├── sql_validator.py         # SQLGlot AST allowlist (80 node classes, 97 functions, 6 blocked schemas)
│       ├── sql_executor.py          # Read-only timeout-bounded execution, `max_rows`, PII enforcement, auditing
│       └── dialect.py               # Dialect detection, URL resolution, credential masking
├── database/
│   ├── security/setup_readonly_role.sql      # Least-privilege role DDL for `m4_company`
│   ├── synthetic_data/                       # `m4_company` 6-table schema & deterministic Faker generator
│   ├── logistics/                            # `m4_logistics_test` 12-table schema, generator & PG provisioner
│   └── sqlite/                               # Local Spider & BIRD SQLite benchmark files
├── evaluation/
│   ├── dataset_registry.py          # Manifest loader, dataset adapters, shared URL resolver, dataset hashes
│   ├── dataset_cli.py               # Dataset listing and 178-DB smoke test CLI
│   ├── evaluator.py                 # Value normalization & strict multiset result comparison
│   ├── evaluator_v2.py              # Five-metric evaluator & offline report recomputation
│   ├── metrics.py                   # Independent strict, record, projection, column-name, semantic metrics
│   ├── failure_analyzer.py          # SQLGlot AST diff classifier & execution-evidence builder
│   ├── gold_audit.py                # Automated vacuous, tie-flaky, and latent-cardinality auditor
│   ├── benchmark_runner.py          # Single-pass manifest benchmark runner
│   ├── recovery_evaluator.py        # Multi-retry (`MAX_RETRIES=3`) recovery evaluator
│   ├── cross_dataset.py             # Stratified cross-dataset & difficulty runner (`phase6`)
│   ├── reproducibility.py           # SHA-256 code hashing, report completeness check, run comparison
│   ├── schemas.py                   # Pydantic schemas & `evaluation/schemas/raw_result.schema.json`
│   ├── experiments/blind_50_runner.py        # Paired Blind 50 evaluation harness
│   ├── datasets/                    # `manifest.json`, `blind_50_manifest.json`, per-question metadata
│   ├── baselines/                   # Phase 0 & Blind 50 freeze snapshots
│   ├── audits/                      # Phase 1 Evaluator v2 baseline & gold audit outputs
│   └── runs/                        # Versioned benchmark JSON reports & `blind_50_report.md`
├── archive/                         # Pre-v2 benchmark/recovery results & historical security audit log
├── docs/                            # `SECURITY_REVIEW.md` & `INCIDENT_RESPONSE.md`
├── frontend/                        # Vanilla HTML/CSS/JS analytics & security dashboard
├── logs/                            # `security_audit.jsonl`, `query_history.jsonl`, `blind_50_audit.jsonl`
├── tests/                           # 12 pytest test modules (91 collected tests)
├── pyproject.toml                   # Project metadata, dependencies, `text-sql` entrypoint
└── uv.lock                          # Locked dependency graph
```

---

## Limitations

1. **No runtime detection of silent semantic failures:** Execution-error recovery only fires when SQL generation, validation, or DB execution raises a retryable exception. Semantically wrong queries that execute cleanly (`status="ok"`) return without retry or warning.
2. **Incomplete post-v2 recovery coverage:** Only the archived pre-v2 Ollama run (`recovery_results.json`, $N=15$) exercises `recovery_evaluator.py`. Furthermore, `/query` in `app/api/main.py` and the single-pass v2 benchmark runners (`benchmark_runner.py`, `cross_dataset.py`, `blind_50_runner.py`) do not invoke `agent.py`'s `MAX_RETRIES=3` loop.
3. **Non-PII profile sample leakage surface:** When profiling succeeds, `_safe_categorical_samples` can include up to `6` low-cardinality non-PII values (or `2` pattern samples) from the `50`-row local sample in LLM prompts, and retry feedback passes up to `1,200` characters of database error messages. Unclassified sensitive columns could therefore appear in prompts unless listed in `extra_pii_columns` or run on a local Ollama model.
4. **Heuristic table budgeting above `12,000` chars:** Complete schemas are sent below `12,000` characters; above that threshold, `_rank_tables_for_budget` uses lexical token overlap + 1-hop FK boosting rather than semantic schema linking, which may compact relevant tables with non-overlapping names.
5. **Infrastructure and coverage gaps:**
   - As documented in [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md), the live local `m4_company` PostgreSQL configuration still relies on `m4_user` until a superuser runs `database/security/setup_readonly_role.sql` and configures `READONLY_DATABASE_URL` (`m4_logistics_test` includes `database/logistics/provision.py` to automate `m4_logistics_readonly`).
   - `spider_test` (`2,147` questions) is unavailable locally due to `40` missing SQLite files, and MySQL has no benchmark evaluation suite.
   - Dynamic database connections (`connection_manager.py`), API key stores (`auth.py`), rate limits, and cost counters (`monitoring.py`) are stored strictly in server memory and reset on restart.
   - Even with `temperature=0.0` and `seed=42`, minor LLM API non-determinism persists (`1/15` query divergence in `phase5_rerun_comparison.json`).

---

## Future Improvements

The following enhancements are **proposed** (not yet implemented):

1. **Benchmark `recovery_evaluator.py` on Prompt Contract v2.0.0:** Run bounded retry evaluations across `logistics_hard`, `phase6`, and `ollama` (`qwen2.5:7b`) to quantify recovery rates on dialect/type-cast failures such as `log_hard_034`.
2. **Silent-failure heuristics and runtime sanity checks:** Add lightweight post-execution signals (e.g., unexpected empty-set alerts, join-fanout checks, or cross-checking generated SQL against `query_plan` entities) and unify `/query` with `/api/query` so both use `agent.py` recovery.
3. **Strict zero-data profiling mode:** Add a configuration flag to disable `categorical_samples` in `format_profile` for high-sensitivity environments, leaving only schema DDL and numeric counts.
4. **Expanded evaluation and persistence:** Add MySQL benchmark evaluation suites, test-time query-plan verification for `table_selection_error` / `join_error`, and persistent storage for dynamic connections and rate/cost telemetry.

---

## Reproducibility and Setup

### Prerequisites & Installation

- **Python:** `>=3.15` (see `.python-version`)
- **Package Manager:** [`uv`](https://docs.astral.sh/uv/)

```powershell
uv sync
```

### Environment Variables

Configure only the variables actually read by the application in `.env`:

```env
# PostgreSQL (m4_company)
DATABASE_URL=postgresql+psycopg://<user>:<password>@localhost:5432/m4_company
READONLY_DATABASE_URL=postgresql+psycopg://m4_readonly:<password>@localhost:5432/m4_company

# PostgreSQL (m4_logistics_test, optional)
LOGISTICS_DATABASE_URL=postgresql+psycopg://<user>:<password>@localhost:5432/m4_logistics_test
LOGISTICS_READONLY_DATABASE_URL=postgresql+psycopg://m4_logistics_readonly:<password>@localhost:5432/m4_logistics_test

# LLM Providers
DEEPSEEK_API_KEY=<your-api-key>
# OLLAMA_TIMEOUT_SECONDS=240

# Auditing, API Auth, Network & CORS Controls (optional)
# AUDIT_LOG_PATH=logs/security_audit.jsonl
# QUERY_HISTORY_PATH=logs/query_history.jsonl
# M4_API_KEYS_JSON={"<raw-or-sha256-token>":{"actor":"analyst_1","role":"analyst"}}
# M4_ALLOWED_DB_HOSTS=127.0.0.1,db.internal
# M4_BLOCK_PRIVATE_DB_HOSTS=true
# M4_REQUIRE_DB_READONLY_ROLE=true
# M4_CORS_ORIGINS=http://localhost:3000
```

### Database Provisioning & Least-Privilege Hardening

```powershell
# Seed synthetic m4_company PostgreSQL database
.\.venv\Scripts\python.exe -m database.synthetic_data.models
.\.venv\Scripts\python.exe -m database.synthetic_data.generate_data

# Provision & harden 12-table m4_logistics_test PostgreSQL database (prompts for superuser if omitted)
.\.venv\Scripts\python.exe -m database.logistics.provision

# Verify database read-only least privilege
.\.venv\Scripts\text-sql.exe check-privileges
```

For `m4_company`, have a PostgreSQL superuser execute [`database/security/setup_readonly_role.sql`](database/security/setup_readonly_role.sql) and configure `READONLY_DATABASE_URL`. See [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) and [`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md).

### Running the CLI & API Server

```powershell
# Inspect CLI options
.\.venv\Scripts\text-sql.exe --help

# Run a read-only Text-to-SQL query (default pii-mode=mask)
.\.venv\Scripts\text-sql.exe query "Show all dog breeds" --db-url sqlite:///database/sqlite/spider/database/dog_kennels/dog_kennels.sqlite --provider deepseek

# Inspect schema in read-only mode
.\.venv\Scripts\text-sql.exe schema --db-url sqlite:///database/sqlite/spider/database/dog_kennels/dog_kennels.sqlite

# Start FastAPI server + static dashboard at http://127.0.0.1:8000/
.\.venv\Scripts\text-sql.exe serve --host 127.0.0.1 --port 8000
```

### Running Evaluations & Offline Reproducibility Audits

```powershell
# Dataset registry & 178-DB read-only smoke test
.\.venv\Scripts\python.exe -m evaluation.dataset_cli list-datasets
.\.venv\Scripts\python.exe -m evaluation.dataset_cli smoke-test

# Single-pass manifest benchmark, bounded recovery evaluation, and cross-dataset validation
.\.venv\Scripts\python.exe -m evaluation.benchmark_runner --suite development --provider deepseek --limit 5
.\.venv\Scripts\python.exe -m evaluation.recovery_evaluator --suite development --provider deepseek --limit 5
.\.venv\Scripts\python.exe -m evaluation.cross_dataset --mode gold_smoke

# Paired Blind 50 holdout evaluation
.\.venv\Scripts\python.exe -m evaluation.experiments.blind_50_runner

# Verify stored report completeness & compare runs offline (zero LLM calls)
.\.venv\Scripts\python.exe -m evaluation.reproducibility verify evaluation/runs/phase5_run_a.json
.\.venv\Scripts\python.exe -m evaluation.reproducibility compare evaluation/runs/phase5_run_a.json evaluation/runs/phase5_run_b.json
```

### Running Tests

The automated test suite contains **91 collected tests** across 12 modules (`tests/conftest.py` isolates `AUDIT_LOG_PATH` per test):

```powershell
# Full 91-test suite (requires unrestricted local sockets / PostgreSQL for API & DB connection tests)
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -v

# Fast offline pure-unit subset (65 tests: Evaluator v2, SQLGlot allowlist, hybrid PII, Prompt Contract v2, reproducibility, improvements)
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider tests/test_phase1_evaluator.py tests/test_phase2_security.py tests/test_phase4_prompt_contract.py tests/test_phase5_reproducibility.py tests/test_hybrid_pii_detection.py tests/test_sql_generation_improvements.py -v

# Offline dataset & cross-dataset smoke subset (6 tests, exercises 177 local SQLite databases)
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider tests/test_phase3_datasets.py tests/test_phase6_cross_dataset.py -v
```
