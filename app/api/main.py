"""Production FastAPI application with auth, RBAC, row/col policies, audit, and monitoring."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from app.agent.sql_generator import PROMPT_VERSION, generate_sql_with_metadata
from app.api.auth import AuthStore, Principal
from app.api.incident import EmergencyLockdownError, IncidentController
from app.api.monitoring import (
    CostLimitExceededError,
    MonitoringAndCostController,
    RateLimitExceededError,
)
from app.api.rbac import (
    DEFAULT_ROLES,
    RolePolicy,
    apply_row_level_policies,
    check_denied_columns,
    require_permission,
    resolve_effective_pii_mode,
)
from app.schema.schema_extractor import extract_schema
from app.security.audit_log import log_audit_event, read_audit_events
from app.security.errors import AuthenticationError, AuthorizationError, PolicyError
from app.sql_engine.dialect import detect_dialect, get_database_url
from app.sql_engine.sql_executor import execute_sql


class QueryRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    provider: str | None = None
    evidence: str | None = None
    max_rows: int | None = Field(default=None, ge=1)
    timeout: int | None = Field(default=None, ge=1)
    pii_mode: str | None = None


class ExecuteSqlRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=10000)
    max_rows: int | None = Field(default=None, ge=1)
    timeout: int | None = Field(default=None, ge=1)
    pii_mode: str | None = None


class LockdownRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500)


class RollbackRequest(BaseModel):
    target_version: str = Field(..., min_length=1, max_length=64)
    reason: str = Field(..., min_length=3, max_length=500)


def create_app(
    *,
    auth_store: AuthStore | None = None,
    database_url: str | None = None,
    audit_log_path: str | Path | None = None,
    monitoring: MonitoringAndCostController | None = None,
    incident: IncidentController | None = None,
    roles: dict[str, RolePolicy] | None = None,
) -> FastAPI:
    app = FastAPI(title="M4 Text-to-SQL Production API", version="2.0.0")

    state_auth = auth_store or AuthStore.from_env()
    state_mon = monitoring or MonitoringAndCostController()
    state_inc = incident or IncidentController(active_prompt_version=PROMPT_VERSION)
    state_roles = roles or DEFAULT_ROLES

    def _resolve_db_url() -> str:
        return database_url or get_database_url(prefer_readonly=True)

    def _auth(authorization: str | None, x_api_key: str | None) -> Principal:
        try:
            return state_auth.authenticate(
                authorization=authorization,
                api_key=x_api_key,
                audit_log_path=audit_log_path,
            )
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    def _run_guarded_sql(
        principal: Principal,
        policy: RolePolicy,
        sql: str,
        requested_max_rows: int | None,
        requested_timeout: int | None,
        requested_pii_mode: str | None,
    ) -> dict[str, Any]:
        db_url = _resolve_db_url()
        dialect = detect_dialect(db_url)
        eff_pii = resolve_effective_pii_mode(
            principal,
            policy,
            requested_pii_mode,
            audit_log_path=audit_log_path,
        )

        # Inspect table columns if denied_columns policy is active and query uses SELECT *
        table_columns = None
        if principal.denied_columns and "*" in sql:
            schema = extract_schema(db_url)
            table_columns = {
                t.lower(): [c["name"] for c in info.get("columns", [])]
                for t, info in schema.items()
            }

        check_denied_columns(
            sql,
            dialect=dialect,
            denied_columns=principal.denied_columns,
            table_columns=table_columns,
        )

        scoped_sql = apply_row_level_policies(
            sql,
            dialect=dialect,
            row_filters=principal.row_filters,
        )

        eff_max_rows = min(requested_max_rows or policy.max_rows, policy.max_rows)
        eff_timeout = min(requested_timeout or policy.timeout_seconds, policy.timeout_seconds)

        res = execute_sql(
            scoped_sql,
            database_url=db_url,
            max_rows=eff_max_rows,
            timeout=eff_timeout,
            pii_mode=eff_pii,  # type: ignore[arg-type]
            allowed_tables=principal.allowed_tables,
            actor=principal.actor,
            role=principal.role,
            audit_log_path=audit_log_path,
        )

        log_audit_event(
            "results_access",
            "allowed",
            actor=principal.actor,
            role=principal.role,
            sql=scoped_sql,
            database_url=db_url,
            dialect=dialect,
            row_count=res["row_count"],
            masked_columns=res.get("pii_masked_columns", []),
            log_path=audit_log_path,
        )
        return {"sql": scoped_sql, "result": res, "pii_mode": eff_pii}

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "lockdown_active": state_inc.lockdown_active,
            "prompt_version": state_inc.active_prompt_version,
        }

    @app.get("/ready")
    def ready() -> dict[str, Any]:
        if state_inc.lockdown_active:
            raise HTTPException(status_code=503, detail="Service in emergency lockdown")
        try:
            db_url = _resolve_db_url()
            schema = extract_schema(db_url)
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Database unavailable: {exc}") from exc
        return {"status": "ready", "tables": len(schema)}

    @app.get("/schema")
    def get_schema(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        principal = _auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "schema:read", roles=state_roles, audit_log_path=audit_log_path
            )
            state_mon.check_rate_limit(principal.actor, audit_log_path=audit_log_path)
            schema = extract_schema(_resolve_db_url())
            filtered: dict[str, Any] = {}
            denied_lower = {c.lower() for c in principal.denied_columns}
            for tname, info in schema.items():
                if principal.allowed_tables is not None and tname.lower() not in {
                    t.lower() for t in principal.allowed_tables
                }:
                    continue
                filtered[tname] = {
                    "columns": [
                        c for c in info.get("columns", []) if c["name"].lower() not in denied_lower
                    ],
                    "foreign_keys": info.get("foreign_keys", []),
                }
            state_mon.record_request("/schema", 200, (time.perf_counter() - started) * 1000)
            return {"schema": filtered}
        except AuthorizationError as exc:
            state_mon.record_request("/schema", 403, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RateLimitExceededError as exc:
            state_mon.record_request("/schema", 429, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=429, detail=str(exc)) from exc

    @app.post("/query")
    def query_nl(
        request: QueryRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        principal = _auth(authorization, x_api_key)
        tokens_used = 0
        try:
            state_inc.assert_operational()
            policy = require_permission(
                principal, "query:execute", roles=state_roles, audit_log_path=audit_log_path
            )
            state_mon.check_rate_limit(principal.actor, audit_log_path=audit_log_path)
            state_mon.check_cost_budget(principal.actor, audit_log_path=audit_log_path)

            gen = generate_sql_with_metadata(
                question=request.question,
                database_url=_resolve_db_url(),
                provider=request.provider,
                evidence=request.evidence,
            )
            tokens_used = int((gen.get("usage") or {}).get("total_tokens") or 0)
            outcome = _run_guarded_sql(
                principal,
                policy,
                gen["sql"],
                request.max_rows,
                request.timeout,
                request.pii_mode,
            )
            elapsed = (time.perf_counter() - started) * 1000
            state_mon.record_request("/query", 200, elapsed, tokens_used=tokens_used)
            return {
                "sql": outcome["sql"],
                "prompt_version": state_inc.active_prompt_version,
                "pii_mode": outcome["pii_mode"],
                "result": outcome["result"],
            }
        except EmergencyLockdownError as exc:
            state_mon.record_request("/query", 503, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except (RateLimitExceededError, CostLimitExceededError) as exc:
            state_mon.record_request("/query", 429, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except (AuthorizationError, PolicyError) as exc:
            state_mon.record_request(
                "/query", 403, (time.perf_counter() - started) * 1000, tokens_used=tokens_used
            )
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            msg = str(exc).lower()
            code = 504 if ("timeout" in msg or "interrupted" in msg) else 400
            state_mon.record_request(
                "/query", code, (time.perf_counter() - started) * 1000, tokens_used=tokens_used
            )
            raise HTTPException(status_code=code, detail=str(exc)) from exc

    @app.post("/execute")
    def execute_direct_sql(
        request: ExecuteSqlRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        principal = _auth(authorization, x_api_key)
        try:
            state_inc.assert_operational()
            policy = require_permission(
                principal, "query:execute", roles=state_roles, audit_log_path=audit_log_path
            )
            state_mon.check_rate_limit(principal.actor, audit_log_path=audit_log_path)
            outcome = _run_guarded_sql(
                principal,
                policy,
                request.sql,
                request.max_rows,
                request.timeout,
                request.pii_mode,
            )
            state_mon.record_request("/execute", 200, (time.perf_counter() - started) * 1000)
            return outcome
        except EmergencyLockdownError as exc:
            state_mon.record_request("/execute", 503, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except RateLimitExceededError as exc:
            state_mon.record_request("/execute", 429, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except (AuthorizationError, PolicyError) as exc:
            state_mon.record_request("/execute", 403, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            msg = str(exc).lower()
            code = 504 if ("timeout" in msg or "interrupted" in msg) else 400
            state_mon.record_request("/execute", code, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=code, detail=str(exc)) from exc

    @app.get("/audit/logs")
    def get_audit_logs(
        limit: int = 100,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "audit:read", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        events = read_audit_events(audit_log_path, limit=limit)
        log_audit_event(
            "results_access",
            "allowed",
            actor=principal.actor,
            role=principal.role,
            reason=f"Read {len(events)} audit events",
            log_path=audit_log_path,
        )
        return {"count": len(events), "events": events}

    @app.get("/admin/metrics")
    def get_metrics(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "audit:read", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {
            "monitoring": state_mon.snapshot(),
            "incident": state_inc.status(),
        }

    @app.post("/admin/incident/lockdown")
    def trigger_lockdown(
        request: LockdownRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "admin:manage", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return state_inc.trigger_lockdown(
            principal.actor, principal.role, request.reason, audit_log_path=audit_log_path
        )

    @app.post("/admin/incident/recover")
    def recover_lockdown(
        request: LockdownRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "admin:manage", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return state_inc.clear_lockdown(
            principal.actor, principal.role, request.reason, audit_log_path=audit_log_path
        )

    @app.post("/admin/rollback")
    def rollback_prompt(
        request: RollbackRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "admin:manage", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return state_inc.rollback_prompt_version(
            principal.actor,
            principal.role,
            request.target_version,
            request.reason,
            audit_log_path=audit_log_path,
        )

    return app


app = create_app()
