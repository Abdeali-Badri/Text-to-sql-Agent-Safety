"""Production FastAPI application with auth, RBAC, row/col policies, audit, and monitoring."""

from __future__ import annotations

import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.agent.agent import AgentRunError, run_agent_with_metadata
from app.agent.sql_generator import PROMPT_VERSION, generate_sql_with_metadata
from app.api.auth import AuthStore, Principal
from app.api.connection_manager import (
    ConnectionProbeError,
    ConnectionValidationError,
    DatabaseConnectionManager,
)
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
from app.api.services import (
    PROJECT_ROOT,
    DatabaseTarget,
    build_database_catalog,
    build_security_status,
    compute_dashboard_metrics,
    get_combined_history,
    get_default_database_id,
    record_query_history,
    resolve_database_target,
)
from app.schema.schema_extractor import extract_schema
from app.security.audit_log import log_audit_event, read_audit_events
from app.security.errors import AuthenticationError, AuthorizationError, PolicyError
from app.security.pii import assess_pii_column
from app.sql_engine.dialect import detect_dialect, get_database_url
from app.sql_engine.sql_executor import execute_sql
from app.sql_engine.sql_validator import validate_sql


class QueryRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    provider: str | None = None
    evidence: str | None = None
    max_rows: int | None = Field(default=None, ge=1)
    timeout: int | None = Field(default=None, ge=1)
    pii_mode: str | None = None


class ApiQueryRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    database: str | None = None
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


class DatabaseConnectionTestRequest(BaseModel):
    connection_name: str = Field(default="test", min_length=1, max_length=80)
    db_type: str = Field(..., min_length=1, max_length=32)
    host: str = Field(..., min_length=1, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    database_name: str = Field(..., min_length=1, max_length=128)
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=512)


class DatabaseConnectRequest(DatabaseConnectionTestRequest):
    connection_name: str = Field(..., min_length=1, max_length=80)


def create_app(
    *,
    auth_store: AuthStore | None = None,
    database_url: str | None = None,
    audit_log_path: str | Path | None = None,
    history_path: str | Path | None = None,
    frontend_dir: str | Path | None = None,
    monitoring: MonitoringAndCostController | None = None,
    incident: IncidentController | None = None,
    roles: dict[str, RolePolicy] | None = None,
    connection_manager: DatabaseConnectionManager | None = None,
) -> FastAPI:
    state_auth = auth_store or AuthStore.from_env()
    state_mon = monitoring or MonitoringAndCostController()
    state_inc = incident or IncidentController(active_prompt_version=PROMPT_VERSION)
    state_roles = roles or DEFAULT_ROLES
    state_conns = connection_manager or DatabaseConnectionManager(
        audit_log_path=audit_log_path
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        yield
        state_conns.dispose_all()

    app = FastAPI(
        title="M4 Text-to-SQL Production API",
        version="2.0.0",
        lifespan=_lifespan,
    )

    cors_raw = os.getenv("M4_CORS_ORIGINS", "")
    cors_origins = [o.strip() for o in cors_raw.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-API-Key"],
    )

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

    def _api_auth(authorization: str | None, x_api_key: str | None) -> Principal:
        if state_auth.has_keys():
            return _auth(authorization, x_api_key)
        # Local single-user mode when no API keys are configured: least-privilege analyst (PII masked).
        return Principal(actor="local_analyst", role="analyst")

    def _filter_schema_for_principal(
        schema: dict[str, Any],
        principal: Principal,
        *,
        include_pii_metadata: bool = False,
        pii_metadata: dict[str, dict[str, dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        filtered: dict[str, Any] = {}
        denied_lower = {c.lower() for c in principal.denied_columns}
        allowed_lower = (
            {t.lower() for t in principal.allowed_tables}
            if principal.allowed_tables is not None
            else None
        )
        for tname, info in schema.items():
            if allowed_lower is not None and tname.lower() not in allowed_lower:
                continue
            table_pii = (pii_metadata or {}).get(tname) or {}
            cols = []
            for c in info.get("columns", []):
                if c["name"].lower() in denied_lower:
                    continue
                col_entry = dict(c)
                if include_pii_metadata:
                    prof_pii = table_pii.get(col_entry["name"]) or {}
                    if prof_pii.get("pii_category"):
                        col_entry["pii_category"] = prof_pii.get("pii_category")
                        col_entry["pii_confidence"] = prof_pii.get("pii_confidence")
                    else:
                        pii_info = assess_pii_column(
                            col_entry["name"], data_type=col_entry.get("type")
                        )
                        col_entry["pii_category"] = pii_info.get("pii_category")
                        col_entry["pii_confidence"] = pii_info.get("confidence_level")
                cols.append(col_entry)
            filtered[tname] = {
                "columns": cols,
                "foreign_keys": info.get("foreign_keys", []),
            }
        return filtered

    def _effective_allowed_tables(
        principal: Principal,
        target_tables: frozenset[str] | None,
    ) -> set[str] | None:
        if principal.allowed_tables is None and target_tables is None:
            return None
        if principal.allowed_tables is None:
            return set(target_tables)  # type: ignore[arg-type]
        if target_tables is None:
            return set(principal.allowed_tables)
        target_lower = {t.lower(): t for t in target_tables}
        return {
            target_lower[t.lower()]
            for t in principal.allowed_tables
            if t.lower() in target_lower
        }

    def _run_guarded_sql(
        principal: Principal,
        policy: RolePolicy,
        sql: str,
        requested_max_rows: int | None,
        requested_timeout: int | None,
        requested_pii_mode: str | None,
        *,
        db_url_override: str | None = None,
        allowed_tables_override: set[str] | None = None,
        engine_override: Any = None,
        audit_tracker: dict[str, bool] | None = None,
    ) -> dict[str, Any]:
        db_url = db_url_override or _resolve_db_url()
        dialect = detect_dialect(db_url)
        try:
            eff_pii = resolve_effective_pii_mode(
                principal,
                policy,
                requested_pii_mode,
                audit_log_path=audit_log_path,
            )
        except AuthorizationError:
            if audit_tracker is not None:
                audit_tracker["logged"] = True
            raise

        # Inspect table columns if denied_columns policy is active and query uses SELECT *
        table_columns = None
        if principal.denied_columns and "*" in sql:
            schema = extract_schema(db_url)
            table_columns = {
                t.lower(): [c["name"] for c in info.get("columns", [])]
                for t, info in schema.items()
            }

        try:
            check_denied_columns(
                sql,
                dialect=dialect,
                denied_columns=principal.denied_columns,
                table_columns=table_columns,
            )
        except AuthorizationError as exc:
            log_audit_event(
                "pii_or_authz_denied",
                "denied",
                actor=principal.actor,
                role=principal.role,
                sql=sql,
                database_url=db_url,
                dialect=dialect,
                reason=str(exc),
                log_path=audit_log_path,
            )
            if audit_tracker is not None:
                audit_tracker["logged"] = True
            raise

        scoped_sql = apply_row_level_policies(
            sql,
            dialect=dialect,
            row_filters=principal.row_filters,
        )

        eff_max_rows = min(requested_max_rows or policy.max_rows, policy.max_rows)
        eff_timeout = min(requested_timeout or policy.timeout_seconds, policy.timeout_seconds)

        eff_allowed_tables = (
            allowed_tables_override
            if allowed_tables_override is not None
            else principal.allowed_tables
        )
        try:
            res = execute_sql(
                scoped_sql,
                database_url=db_url,
                max_rows=eff_max_rows,
                timeout=eff_timeout,
                pii_mode=eff_pii,  # type: ignore[arg-type]
                allowed_tables=eff_allowed_tables,
                actor=principal.actor,
                role=principal.role,
                audit_log_path=audit_log_path,
                engine=engine_override,
            )
        except Exception:
            if audit_tracker is not None:
                audit_tracker["logged"] = True
            raise

        if audit_tracker is not None:
            audit_tracker["logged"] = True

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
            filtered = _filter_schema_for_principal(schema, principal)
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
            is_timeout = (
                getattr(exc, "error_type", None) == "llm_timeout"
                or "timeout" in msg
                or "timed out" in msg
                or "interrupted" in msg
            )
            code = 504 if is_timeout else 400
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

    def _list_database_dicts() -> tuple[str | None, str | None, list[dict[str, Any]]]:
        catalog = build_database_catalog(override_url=database_url)
        default_db = get_default_database_id(catalog, has_override=bool(database_url))
        active_id = state_conns.get_active_database_id() or default_db
        dynamic_items = [
            conn.to_public_dict(active_id=active_id)
            for conn in state_conns.list_connections()
        ]
        static_items = [item.to_public_dict(active_id=active_id) for item in catalog]
        return default_db, active_id, dynamic_items + static_items

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        default_db, active_db, all_dbs = _list_database_dicts()
        return {
            "status": "ok",
            "service": "M4 Text-to-SQL Production API",
            "lockdown_active": state_inc.lockdown_active,
            "lockdown_reason": state_inc.lockdown_reason,
            "prompt_version": state_inc.active_prompt_version,
            "auth_configured": state_auth.has_keys(),
            "auth_mode": "api_key" if state_auth.has_keys() else "local_analyst_readonly",
            "default_database": default_db,
            "active_database": active_db,
            "default_provider": "deepseek",
            "available_providers": ["deepseek", "ollama"],
            "databases_count": len(all_dbs),
            "dynamic_databases_count": len(state_conns.list_connections()),
        }

    @app.get("/api/databases")
    def api_databases(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "schema:read", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        default_db, active_db, all_dbs = _list_database_dicts()
        return {
            "default_database": default_db,
            "active_database": active_db,
            "databases": all_dbs,
        }

    @app.post("/api/databases/test")
    def api_test_database_connection(
        request: DatabaseConnectionTestRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "query:execute", roles=state_roles, audit_log_path=audit_log_path
            )
            state_mon.check_rate_limit(principal.actor, audit_log_path=audit_log_path)
            report = state_conns.test_connection(
                connection_name=request.connection_name,
                db_type=request.db_type,
                host=request.host,
                port=request.port,
                database_name=request.database_name,
                username=request.username,
                password=request.password,
            )
            state_mon.record_request(
                "/api/databases/test", 200, (time.perf_counter() - started) * 1000
            )
            return report
        except AuthorizationError as exc:
            state_mon.record_request(
                "/api/databases/test", 403, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RateLimitExceededError as exc:
            state_mon.record_request(
                "/api/databases/test", 429, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ConnectionValidationError as exc:
            state_mon.record_request(
                "/api/databases/test", 400, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ConnectionProbeError as exc:
            state_mon.record_request(
                "/api/databases/test", exc.status_code, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    @app.post("/api/databases/connect", status_code=201)
    def api_connect_database(
        request: DatabaseConnectRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        principal = _api_auth(authorization, x_api_key)
        try:
            state_inc.assert_operational()
            require_permission(
                principal, "query:execute", roles=state_roles, audit_log_path=audit_log_path
            )
            state_mon.check_rate_limit(principal.actor, audit_log_path=audit_log_path)
            entry = state_conns.connect_database(
                connection_name=request.connection_name,
                db_type=request.db_type,
                host=request.host,
                port=request.port,
                database_name=request.database_name,
                username=request.username,
                password=request.password,
                actor=principal.actor,
                role=principal.role,
                audit_log_path=audit_log_path,
            )
            default_db, active_db, _ = _list_database_dicts()
            state_mon.record_request(
                "/api/databases/connect", 201, (time.perf_counter() - started) * 1000
            )
            return {
                "status": "connected",
                "default_database": default_db,
                "active_database": active_db,
                "database": entry.to_public_dict(active_id=active_db),
            }
        except EmergencyLockdownError as exc:
            state_mon.record_request(
                "/api/databases/connect", 503, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except AuthorizationError as exc:
            state_mon.record_request(
                "/api/databases/connect", 403, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RateLimitExceededError as exc:
            state_mon.record_request(
                "/api/databases/connect", 429, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ConnectionValidationError as exc:
            state_mon.record_request(
                "/api/databases/connect", 400, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ConnectionProbeError as exc:
            state_mon.record_request(
                "/api/databases/connect", exc.status_code, (time.perf_counter() - started) * 1000
            )
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    @app.get("/api/databases/{conn_id}/schema")
    def api_database_schema_by_id(
        conn_id: str,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "schema:read", roles=state_roles, audit_log_path=audit_log_path
            )
            state_mon.check_rate_limit(principal.actor, audit_log_path=audit_log_path)
            target = resolve_database_target(
                conn_id, override_url=database_url, conn_manager=state_conns
            )
            raw_schema = (
                state_conns.get_connection(target.id).schema  # type: ignore[union-attr]
                if target.is_dynamic and state_conns.get_connection(target.id) is not None
                else extract_schema(target.url)
            )
            filtered = _filter_schema_for_principal(
                raw_schema,
                principal,
                include_pii_metadata=True,
                pii_metadata=target.pii_metadata,
            )
            state_mon.record_request(
                "/api/databases/schema", 200, (time.perf_counter() - started) * 1000
            )
            return {
                "database": target.id,
                "label": target.label,
                "dialect": target.dialect,
                "readonly_configured": target.readonly_configured,
                "is_dynamic": target.is_dynamic,
                "allowed_tables": sorted(filtered.keys()),
                "pii_columns_detected": target.pii_columns_detected,
                "table_count": len(filtered),
                "schema": filtered,
            }
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RateLimitExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Schema inspection failed: {exc}") from exc

    @app.post("/api/databases/{conn_id}/select")
    def api_select_database(
        conn_id: str,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "schema:read", roles=state_roles, audit_log_path=audit_log_path
            )
            target = resolve_database_target(
                conn_id, override_url=database_url, conn_manager=state_conns
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        state_conns.set_active_database_id(target.id)
        return {
            "status": "selected",
            "active_database": target.id,
            "database": target.to_public_dict(active_id=target.id),
        }

    @app.delete("/api/databases/{conn_id}")
    def api_delete_database(
        conn_id: str,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "query:execute", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        if state_conns.get_connection(conn_id) is None:
            # Check if caller tried deleting a built-in target
            try:
                target = resolve_database_target(conn_id, override_url=database_url)
                if not target.is_dynamic:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Built-in database '{conn_id}' cannot be removed.",
                    )
            except ValueError:
                pass
            raise HTTPException(status_code=404, detail=f"Connected database '{conn_id}' not found.")

        state_conns.remove_connection(
            conn_id,
            actor=principal.actor,
            role=principal.role,
            audit_log_path=audit_log_path,
        )
        default_db, active_db, _ = _list_database_dicts()
        return {
            "status": "removed",
            "removed": conn_id,
            "default_database": default_db,
            "active_database": active_db,
        }

    @app.get("/api/schema")
    def api_schema(
        database: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "schema:read", roles=state_roles, audit_log_path=audit_log_path
            )
            state_mon.check_rate_limit(principal.actor, audit_log_path=audit_log_path)
            target = resolve_database_target(
                database, override_url=database_url, conn_manager=state_conns
            )
            schema = (
                state_conns.get_connection(target.id).schema  # type: ignore[union-attr]
                if target.is_dynamic and state_conns.get_connection(target.id) is not None
                else extract_schema(target.url)
            )
            filtered = _filter_schema_for_principal(
                schema,
                principal,
                include_pii_metadata=True,
                pii_metadata=target.pii_metadata,
            )
            state_mon.record_request("/api/schema", 200, (time.perf_counter() - started) * 1000)
            return {
                "database": target.id,
                "label": target.label,
                "dialect": target.dialect,
                "readonly_configured": target.readonly_configured,
                "is_dynamic": target.is_dynamic,
                "table_count": len(filtered),
                "schema": filtered,
            }
        except ValueError as exc:
            state_mon.record_request("/api/schema", 400, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except AuthorizationError as exc:
            state_mon.record_request("/api/schema", 403, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RateLimitExceededError as exc:
            state_mon.record_request("/api/schema", 429, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except Exception as exc:
            state_mon.record_request("/api/schema", 500, (time.perf_counter() - started) * 1000)
            raise HTTPException(status_code=500, detail=f"Schema inspection failed: {exc}") from exc

    @app.post("/api/query")
    def api_query_nl(
        request: ApiQueryRequest,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ):
        started = time.perf_counter()
        principal = _api_auth(authorization, x_api_key)
        query_id = uuid.uuid4().hex[:12]
        tokens_used = 0
        target = None
        eff_pii = principal.pii_mode or "mask"
        audit_tracker = {"logged": False}

        try:
            state_inc.assert_operational()
            policy = require_permission(
                principal, "query:execute", roles=state_roles, audit_log_path=audit_log_path
            )
            state_mon.check_rate_limit(principal.actor, audit_log_path=audit_log_path)
            state_mon.check_cost_budget(principal.actor, audit_log_path=audit_log_path)

            target = resolve_database_target(
                request.database, override_url=database_url, conn_manager=state_conns
            )
            eff_pii = resolve_effective_pii_mode(
                principal,
                policy,
                request.pii_mode,
                audit_log_path=audit_log_path,
            )

            eff_max_rows = min(request.max_rows or policy.max_rows, policy.max_rows)
            eff_timeout = min(request.timeout or policy.timeout_seconds, policy.timeout_seconds)
            eff_allowed_tables = _effective_allowed_tables(principal, target.allowed_tables)

            def _guarded_exec(sql: str) -> dict[str, Any]:
                return _run_guarded_sql(
                    principal,
                    policy,
                    sql,
                    eff_max_rows,
                    eff_timeout,
                    eff_pii,
                    db_url_override=target.url,
                    allowed_tables_override=eff_allowed_tables,
                    engine_override=target.engine,
                    audit_tracker=audit_tracker,
                )

            agent_outcome = run_agent_with_metadata(
                question=request.question,
                database_url=target.url,
                provider=request.provider,
                evidence=request.evidence,
                pii_mode=eff_pii,
                actor=principal.actor,
                role=principal.role,
                max_rows=eff_max_rows,
                timeout=eff_timeout,
                allowed_tables=eff_allowed_tables,
                audit_log_path=audit_log_path,
                executor_fn=_guarded_exec,
            )

            tokens_used = int(agent_outcome.get("total_tokens") or 0)
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            state_mon.record_request("/api/query", 200, elapsed_ms, tokens_used=tokens_used)

            res = agent_outcome["result"]
            gen = agent_outcome.get("generation") or {}
            contract_check = gen.get("contract_check") or {}
            masked_cols = list(res.get("pii_masked_columns") or [])
            sql_warnings = list(res.get("warnings") or contract_check.get("warnings") or [])

            record_query_history(
                {
                    "id": query_id,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "question": request.question,
                    "database": target.id,
                    "dialect": target.dialect,
                    "provider": gen.get("provider"),
                    "model_name": gen.get("model_name"),
                    "sql": agent_outcome["sql"],
                    "status": "success",
                    "sql_validation_status": "valid",
                    "security_status": "passed",
                    "execution_status": "executed",
                    "row_count": res.get("row_count"),
                    "elapsed_ms": elapsed_ms,
                    "recovery_attempts": agent_outcome.get("recovery_attempts", 0),
                    "attempts": agent_outcome.get("attempts", 1),
                    "pii_masked_columns": masked_cols,
                    "error": None,
                    "actor": principal.actor,
                    "role": principal.role,
                },
                audit_log_path=audit_log_path,
                history_path=history_path,
            )

            return {
                "id": query_id,
                "status": "success",
                "database": target.id,
                "database_label": target.label,
                "dialect": target.dialect,
                "provider": gen.get("provider"),
                "model_name": gen.get("model_name"),
                "prompt_version": state_inc.active_prompt_version,
                "sql": agent_outcome["sql"],
                "sql_validation": {
                    "valid": True,
                    "status": "valid",
                    "issues": [],
                    "warnings": sql_warnings,
                },
                "security_validation": {
                    "passed": True,
                    "status": "passed",
                    "pii_mode": eff_pii,
                    "masked_columns": masked_cols,
                    "reason": (
                        f"PII masked ({', '.join(masked_cols)})"
                        if masked_cols
                        else "Passed SQLGlot allowlist, read-only enforcement, and PII checks"
                    ),
                },
                "execution_status": "executed",
                "pii_mode": eff_pii,
                "recovery_attempts": agent_outcome.get("recovery_attempts", 0),
                "attempts": agent_outcome.get("attempts", 1),
                "attempt_history": agent_outcome.get("attempt_history", []),
                "usage": gen.get("usage") or {},
                "elapsed_ms": elapsed_ms,
                "result": res,
            }

        except EmergencyLockdownError as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            state_mon.record_request("/api/query", 503, elapsed_ms)
            return JSONResponse(
                status_code=503,
                content={
                    "id": query_id,
                    "status": "blocked",
                    "detail": str(exc),
                    "database": target.id if target else request.database,
                    "dialect": target.dialect if target else None,
                    "sql": None,
                    "sql_validation": {"valid": False, "status": "skipped", "issues": [], "warnings": []},
                    "security_validation": {
                        "passed": False,
                        "status": "blocked",
                        "pii_mode": eff_pii,
                        "masked_columns": [],
                        "reason": str(exc),
                    },
                    "execution_status": "blocked",
                    "recovery_attempts": 0,
                    "attempts": 0,
                    "attempt_history": [],
                    "elapsed_ms": elapsed_ms,
                },
            )
        except (RateLimitExceededError, CostLimitExceededError) as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            state_mon.record_request("/api/query", 429, elapsed_ms)
            return JSONResponse(
                status_code=429,
                content={
                    "id": query_id,
                    "status": "blocked",
                    "detail": str(exc),
                    "database": target.id if target else request.database,
                    "dialect": target.dialect if target else None,
                    "sql": None,
                    "sql_validation": {"valid": False, "status": "skipped", "issues": [], "warnings": []},
                    "security_validation": {
                        "passed": False,
                        "status": "rate_or_cost_limited",
                        "pii_mode": eff_pii,
                        "masked_columns": [],
                        "reason": str(exc),
                    },
                    "execution_status": "blocked",
                    "recovery_attempts": 0,
                    "attempts": 0,
                    "attempt_history": [],
                    "elapsed_ms": elapsed_ms,
                },
            )
        except AgentRunError as wrapped:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            cause = wrapped.cause
            tokens_used = int(wrapped.total_tokens or 0)
            is_security = isinstance(cause, (AuthorizationError, PolicyError))
            msg_lower = str(cause).lower()
            is_timeout = (
                getattr(cause, "error_type", None) == "llm_timeout"
                or "timeout" in msg_lower
                or "timed out" in msg_lower
                or "interrupted" in msg_lower
            )
            code = 403 if is_security else (504 if is_timeout else 400)
            status_label = "blocked" if is_security else "failed"
            error_type = getattr(cause, "error_type", None) or ("timeout" if is_timeout else None)
            err_provider = (
                (wrapped.generation or {}).get("provider")
                or getattr(cause, "provider", None)
                or request.provider
            )
            err_model_name = (
                (wrapped.generation or {}).get("model_name")
                or getattr(cause, "model_name", None)
            )

            if not audit_tracker["logged"] and target is not None:
                ev_type = (
                    "policy_violation"
                    if isinstance(cause, PolicyError)
                    else ("pii_or_authz_denied" if isinstance(cause, AuthorizationError) else "query_generation_failed")
                )
                dec = "denied" if is_security else "error"
                log_audit_event(
                    ev_type,
                    dec,
                    actor=principal.actor,
                    role=principal.role,
                    sql=wrapped.sql,
                    database_url=target.url,
                    dialect=target.dialect,
                    reason=str(cause),
                    elapsed_ms=elapsed_ms,
                    metadata={"database": target.id, "question": request.question[:300]},
                    log_path=audit_log_path,
                )

            sql_valid = False
            if wrapped.sql and target is not None and not isinstance(cause, PolicyError):
                try:
                    validate_sql(
                        wrapped.sql,
                        dialect=target.dialect,
                        allowed_tables=_effective_allowed_tables(principal, target.allowed_tables),
                    )
                    sql_valid = True
                except PolicyError:
                    sql_valid = False

            sql_val_status = (
                "valid"
                if sql_valid
                else (
                    "blocked"
                    if isinstance(cause, PolicyError)
                    else ("skipped" if is_timeout and not wrapped.sql else "invalid")
                )
            )
            sec_status = "blocked" if is_security else "error"

            state_mon.record_request("/api/query", code, elapsed_ms, tokens_used=tokens_used)
            record_query_history(
                {
                    "id": query_id,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "question": request.question,
                    "database": target.id if target else request.database,
                    "dialect": target.dialect if target else None,
                    "provider": err_provider,
                    "model_name": err_model_name,
                    "sql": wrapped.sql,
                    "status": status_label,
                    "sql_validation_status": sql_val_status,
                    "security_status": sec_status,
                    "execution_status": status_label,
                    "row_count": 0,
                    "elapsed_ms": elapsed_ms,
                    "recovery_attempts": wrapped.recovery_attempts,
                    "attempts": wrapped.attempts,
                    "pii_masked_columns": [],
                    "error": str(cause),
                    "actor": principal.actor,
                    "role": principal.role,
                },
                audit_log_path=audit_log_path,
                history_path=history_path,
            )

            content: dict[str, Any] = {
                "id": query_id,
                "status": status_label,
                "detail": str(cause),
                "database": target.id if target else request.database,
                "database_label": target.label if target else None,
                "dialect": target.dialect if target else None,
                "provider": err_provider,
                "model_name": err_model_name,
                "prompt_version": state_inc.active_prompt_version,
                "sql": wrapped.sql,
                "sql_validation": {
                    "valid": sql_valid,
                    "status": sql_val_status,
                    "issues": [] if sql_valid else [str(cause)],
                    "warnings": [],
                },
                "security_validation": {
                    "passed": not is_security,
                    "status": sec_status,
                    "pii_mode": eff_pii,
                    "masked_columns": [],
                    "reason": str(cause),
                },
                "execution_status": status_label,
                "pii_mode": eff_pii,
                "recovery_attempts": wrapped.recovery_attempts,
                "attempts": wrapped.attempts,
                "attempt_history": wrapped.attempt_history,
                "elapsed_ms": elapsed_ms,
            }
            if error_type:
                content["error_type"] = error_type
            return JSONResponse(status_code=code, content=content)
        except AuthorizationError as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            state_mon.record_request("/api/query", 403, elapsed_ms)
            return JSONResponse(
                status_code=403,
                content={
                    "id": query_id,
                    "status": "blocked",
                    "detail": str(exc),
                    "database": target.id if target else request.database,
                    "dialect": target.dialect if target else None,
                    "sql": None,
                    "sql_validation": {"valid": False, "status": "skipped", "issues": [], "warnings": []},
                    "security_validation": {
                        "passed": False,
                        "status": "denied",
                        "pii_mode": eff_pii,
                        "masked_columns": [],
                        "reason": str(exc),
                    },
                    "execution_status": "blocked",
                    "recovery_attempts": 0,
                    "attempts": 0,
                    "attempt_history": [],
                    "elapsed_ms": elapsed_ms,
                },
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            code = 400
            state_mon.record_request("/api/query", code, elapsed_ms)
            return JSONResponse(
                status_code=code,
                content={
                    "id": query_id,
                    "status": "failed",
                    "detail": str(exc),
                    "database": target.id if target else request.database,
                    "dialect": target.dialect if target else None,
                    "sql": None,
                    "sql_validation": {"valid": False, "status": "invalid", "issues": [str(exc)], "warnings": []},
                    "security_validation": {
                        "passed": False,
                        "status": "error",
                        "pii_mode": eff_pii,
                        "masked_columns": [],
                        "reason": str(exc),
                    },
                    "execution_status": "failed",
                    "recovery_attempts": 0,
                    "attempts": 0,
                    "attempt_history": [],
                    "elapsed_ms": elapsed_ms,
                },
            )

    @app.get("/api/history")
    def api_history(
        limit: int = Query(default=50, ge=1, le=500),
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "schema:read", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        items = get_combined_history(
            audit_log_path=audit_log_path,
            history_path=history_path,
            limit=limit,
        )
        return {"count": len(items), "history": items}

    @app.get("/api/security/status")
    def api_security_status(
        database: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "schema:read", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return build_security_status(
            database_id=database,
            override_url=database_url,
            conn_manager=state_conns,
            audit_log_path=audit_log_path,
            incident_status=state_inc.status(),
            auth_configured=state_auth.has_keys(),
            principal_actor=principal.actor,
            principal_role=principal.role,
        )

    @app.get("/api/metrics")
    def api_metrics(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _api_auth(authorization, x_api_key)
        try:
            require_permission(
                principal, "schema:read", roles=state_roles, audit_log_path=audit_log_path
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return compute_dashboard_metrics(
            audit_log_path=audit_log_path,
            monitoring_snapshot=state_mon.snapshot(),
            incident_status=state_inc.status(),
        )

    fe_dir = Path(frontend_dir) if frontend_dir else PROJECT_ROOT / "frontend"
    if fe_dir.exists() and (fe_dir / "index.html").exists():
        for sub in ("css", "js", "assets"):
            sub_dir = fe_dir / sub
            if sub_dir.exists():
                app.mount(f"/{sub}", StaticFiles(directory=str(sub_dir)), name=f"frontend_{sub}")

        @app.get("/", include_in_schema=False)
        def serve_frontend_index() -> FileResponse:
            return FileResponse(fe_dir / "index.html")

    return app


app = create_app()
