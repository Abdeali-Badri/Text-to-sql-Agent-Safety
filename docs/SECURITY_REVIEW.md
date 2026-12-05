# Security Review & Sign-Off Checklist (Phase 2 & Phase 7)

## Verified Controls (Implemented & Tested)
1. **SQL AST Allowlist (`app/sql_engine/sql_validator.py`)**:
   - Only `SELECT`, `UNION`, `INTERSECT`, and `EXCEPT` query roots and explicitly allowlisted AST nodes/functions are allowed.
   - DML inside CTEs, `SELECT INTO`, `FOR UPDATE`/`FOR SHARE`, `pg_sleep`, `dblink*`, `lo_*`, `pg_read_file`, `pg_ls_dir`, `nextval`/`setval`, `set_config`, `load_extension`, multi-statement queries, and system catalogs (`pg_catalog`, `information_schema`, `pg_*`, `sqlite_*`) are blocked with non-retryable `PolicyError`.
2. **Execution Guardrails (`app/sql_engine/sql_executor.py`, `app/recovery/policy.py`)**:
   - Session read-only enforcement (`SET TRANSACTION READ ONLY` on PostgreSQL; `mode=ro&uri=true` + `PRAGMA query_only = ON` on SQLite).
   - Bounded execution timeouts (`statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout` on PostgreSQL; `busy_timeout` + `set_progress_handler` on SQLite) and `max_rows` caps.
   - `PolicyError`, `AuthenticationError`, `AuthorizationError`, and timeout/read-only errors are non-retryable.
3. **PII Policy (`app/security/pii.py`)**:
   - Generic column pattern detection (`email`, `phone`, `gov_id`, `financial_secret`, `credential`, `dob_address`).
   - Masks PII columns by default (`pii_mode="mask"`), supports strict denial (`pii_mode="deny"`), and prevents raw PII samples in `data_profiler.py`.
4. **API Auth, RBAC, Row/Column Policies & Cost Controls (`app/api/*`)**:
   - Constant-time SHA-256 token verification (`auth.py`), fail-closed authentication.
   - Role permissions (`viewer`, `analyst`, `auditor`, `admin`), `denied_columns` enforcement (including `SELECT *`), and SQLGlot CTE row-level security (`apply_row_level_policies`).
   - Sliding-window rate limiting, token/USD cost caps, structured JSONL audit logging (`query_executed`, `results_access`, `auth_failure`, `authz_denied`, `policy_violation`, `admin_action`), and emergency lockdown/rollback endpoints.

## Open Infrastructure Blocker (PostgreSQL Live Server)
- **Finding**: On the live local `m4_company` PostgreSQL instance, `.env` provides only `m4_user`, which currently owns the 6 company tables/sequences and has `INSERT/UPDATE/DELETE/CREATE/TEMP` privileges (`default_transaction_read_only = off`, `least_privilege = false`).
- **Remediation Delivered**: `database/security/setup_readonly_role.sql` creates `m4_schema_owner` and `m4_readonly`, transfers table/sequence ownership, sets `default_transaction_read_only = on` at database and role levels, and revokes `CREATE`/`TEMP`/write grants.
- **Sign-Off Status**: Application-layer security & API controls pass automated adversarial and production test suites; **production PostgreSQL DB deployment sign-off remains conditional** until a PostgreSQL superuser executes `database/security/setup_readonly_role.sql`, sets `READONLY_DATABASE_URL`, and `python -m app.security.db_privileges` returns `"least_privilege": true`.
