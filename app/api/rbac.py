"""Generic RBAC, column/table authorization, and AST row-level filtering."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import sqlglot
from sqlglot import exp

from app.api.auth import Principal
from app.security.audit_log import log_audit_event
from app.security.errors import AuthorizationError, PolicyError


@dataclass(frozen=True)
class RolePolicy:
    name: str
    permissions: frozenset[str]
    default_pii_mode: str
    max_rows: int
    timeout_seconds: int


DEFAULT_ROLES: dict[str, RolePolicy] = {
    "viewer": RolePolicy(
        name="viewer",
        permissions=frozenset({"query:execute", "schema:read"}),
        default_pii_mode="deny",
        max_rows=50,
        timeout_seconds=5,
    ),
    "analyst": RolePolicy(
        name="analyst",
        permissions=frozenset({"query:execute", "schema:read", "results:read"}),
        default_pii_mode="mask",
        max_rows=500,
        timeout_seconds=10,
    ),
    "auditor": RolePolicy(
        name="auditor",
        permissions=frozenset({"schema:read", "audit:read"}),
        default_pii_mode="deny",
        max_rows=100,
        timeout_seconds=5,
    ),
    "admin": RolePolicy(
        name="admin",
        permissions=frozenset(
            {
                "query:execute",
                "schema:read",
                "results:read",
                "results:pii_unmasked",
                "audit:read",
                "admin:manage",
            }
        ),
        default_pii_mode="mask",
        max_rows=5000,
        timeout_seconds=15,
    ),
}


def get_role_policy(role_name: str, roles: dict[str, RolePolicy] | None = None) -> RolePolicy:
    catalog = roles or DEFAULT_ROLES
    policy = catalog.get(role_name)
    if policy is None:
        raise AuthorizationError(f"Unknown role: {role_name}")
    return policy


def require_permission(
    principal: Principal,
    permission: str,
    *,
    roles: dict[str, RolePolicy] | None = None,
    audit_log_path=None,
) -> RolePolicy:
    policy = get_role_policy(principal.role, roles)
    if permission not in policy.permissions:
        log_audit_event(
            "authz_denied",
            "denied",
            actor=principal.actor,
            role=principal.role,
            reason=f"Missing required permission: {permission}",
            log_path=audit_log_path,
        )
        raise AuthorizationError(
            f"Role '{principal.role}' lacks permission '{permission}'"
        )
    return policy


def resolve_effective_pii_mode(
    principal: Principal,
    policy: RolePolicy,
    requested_pii_mode: str | None = None,
    *,
    audit_log_path=None,
) -> str:
    mode = principal.pii_mode or policy.default_pii_mode
    if requested_pii_mode:
        if requested_pii_mode == "allow" and "results:pii_unmasked" not in policy.permissions:
            log_audit_event(
                "authz_denied",
                "denied",
                actor=principal.actor,
                role=principal.role,
                reason="Role cannot request unmasked PII results",
                log_path=audit_log_path,
            )
            raise AuthorizationError("Unmasked PII access requires results:pii_unmasked permission")
        if requested_pii_mode == "mask" and policy.default_pii_mode == "deny":
            log_audit_event(
                "authz_denied",
                "denied",
                actor=principal.actor,
                role=principal.role,
                reason="Role policy denies PII access",
                log_path=audit_log_path,
            )
            raise AuthorizationError("Role policy denies PII access")
        mode = requested_pii_mode
    return mode


def _projection_stars(ast: exp.Expression) -> list[exp.Star]:
    return [
        star
        for star in ast.find_all(exp.Star)
        if not isinstance(star.parent, exp.Count)
    ]


def check_denied_columns(
    sql: str,
    dialect: str,
    denied_columns: set[str],
    *,
    table_columns: dict[str, list[str]] | None = None,
) -> None:
    """Block any reference (direct or via SELECT *) to explicitly denied columns."""

    if not denied_columns:
        return
    denied_lower = {c.strip().lower() for c in denied_columns}
    try:
        ast = sqlglot.parse_one(sql, read=dialect)
    except Exception as exc:
        raise PolicyError(f"Invalid SQL syntax: {exc}") from exc

    for col in ast.find_all(exp.Column):
        if isinstance(col.this, exp.Star):
            continue
        if col.name and col.name.lower() in denied_lower:
            raise AuthorizationError(f"Column '{col.name}' is denied by column policy")

    if _projection_stars(ast) and table_columns:
        for table in ast.find_all(exp.Table):
            tname = (table.name or "").lower()
            for col_name in table_columns.get(tname, []):
                if col_name.lower() in denied_lower:
                    raise AuthorizationError(
                        f"SELECT * on '{table.name}' includes denied column '{col_name}'"
                    )


def apply_row_level_policies(
    sql: str,
    dialect: str,
    row_filters: dict[str, dict[str, Any]],
) -> str:
    """Rewrite table references generically to enforce row-level security predicates.

    Each entry in row_filters maps lowercase table_name -> {"column": str, "value": Any}.
    Using a scoped CTE per policy-constrained table ensures joins, aggregates,
    and subqueries only ever read authorized rows.
    """

    if not row_filters:
        return sql

    normalized_filters = {t.lower(): f for t, f in row_filters.items()}
    ast = sqlglot.parse_one(sql, read=dialect)

    referenced = {
        (t.name or "").lower(): t.name
        for t in ast.find_all(exp.Table)
        if t.name and (t.name or "").lower() in normalized_filters
    }
    if not referenced:
        return sql

    existing_cte_names = {
        cte.alias_or_name.lower()
        for cte in ast.find_all(exp.CTE)
        if cte.alias_or_name
    }

    cte_names: dict[str, str] = {}
    for lower_t in referenced:
        candidate = f"__rls_{lower_t}"
        while candidate in existing_cte_names or candidate in cte_names.values():
            candidate = f"_{candidate}"
        cte_names[lower_t] = candidate

    def replace_table(node):
        if isinstance(node, exp.Table) and node.name:
            lower_name = node.name.lower()
            if lower_name in cte_names:
                alias = node.alias or node.name
                return exp.table_(cte_names[lower_name], alias=alias)
        return node

    rewritten = ast.transform(replace_table)

    existing_with = rewritten.args.get("with_")
    rls_ctes = []
    for lower_t, cte_alias in cte_names.items():
        spec = normalized_filters[lower_t]
        col_ident = exp.column(str(spec["column"]))
        val = spec["value"]
        lit = (
            exp.Literal.number(val)
            if isinstance(val, (int, float)) and not isinstance(val, bool)
            else exp.Literal.string(str(val))
        )
        inner_table = exp.Table(this=exp.to_identifier(referenced[lower_t]))
        inner_select = (
            exp.select("*").from_(inner_table).where(exp.EQ(this=col_ident, expression=lit))
        )
        rls_ctes.append(
            exp.CTE(
                this=inner_select,
                alias=exp.TableAlias(this=exp.to_identifier(cte_alias)),
            )
        )

    if existing_with is not None:
        existing_ctes = list(existing_with.expressions)
        rewritten.set("with_", exp.With(expressions=rls_ctes + existing_ctes))
    else:
        rewritten.set("with_", exp.With(expressions=rls_ctes))

    return rewritten.sql(dialect=dialect)
