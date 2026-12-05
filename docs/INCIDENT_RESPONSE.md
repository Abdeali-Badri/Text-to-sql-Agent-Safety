# Incident Response and Rollback Procedures

## 1. Immediate Containment (Kill Switch)
If anomalous SQL generation, PII leakage, elevated policy denial spikes, or LLM provider instability occurs:

1. **Trigger Emergency Lockdown** (returns HTTP 503 for `/query` and `/execute` while preserving `/health`, `/audit/logs`, and `/admin/*`):
   - Call `POST /admin/incident/lockdown` with an `admin` API key and incident reason.
   - All lockdown transitions are written to `logs/security_audit.jsonl` as `admin_action`.

2. **Database Privilege Verification**:
   - Run `python -m app.security.db_privileges` to confirm `least_privilege: true` and `default_transaction_read_only: on`.
   - Confirm `READONLY_DATABASE_URL` points to the non-owner read-only role (`m4_readonly`).

## 2. Prompt / Configuration Rollback
If a prompt or model change degrades strict accuracy, projection compliance, or safety:

1. **Logical Rollback via API**:
   - Call `POST /admin/rollback` with `{"target_version": "1.0.0", "reason": "..."}` using an `admin` token.
   - Verify active version via `GET /health` and `GET /admin/metrics`.

2. **Artifact / Code Rollback**:
   - Compare run hashes via `python -m evaluation.reproducibility compare <bad_run.json> <good_run.json>`.
   - Restore the previous verified prompt/code revision and re-run `pytest` + `evaluation/audits/phase1_baseline_eval_v2.json` offline verification before lifting lockdown.

## 3. Recovery & Post-Incident Audit
1. Inspect `GET /audit/logs` (`logs/security_audit.jsonl`) for `policy_violation`, `auth_failure`, `authz_denied`, `rate_limit_exceeded`, and `cost_limit_exceeded`.
2. Re-run adversarial security tests: `pytest tests/test_phase2_security.py tests/test_phase7_production.py`.
3. Lift lockdown via `POST /admin/incident/recover` with resolution summary.
