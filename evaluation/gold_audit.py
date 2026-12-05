"""Generic read-only gold SQL and dataset auditor.

Detects vacuous predicates, tie-flaky LIMIT boundaries, and latent
1:N cardinality/tie-breaker assumptions purely from SQL AST, schema
foreign keys, and read-only SQL probes—with zero hardcoded table names,
column names, status values, or question IDs.
"""

from __future__ import annotations

import time
from typing import Any

import sqlglot
from sqlalchemy import create_engine, inspect, text
from sqlglot import exp

from app.sql_engine.dialect import detect_dialect
from evaluation.evaluator import serialize_cell


def _quote_ident(name: str, dialect: str) -> str:
    if dialect == "postgres":
        escaped = name.replace('"', '""')
        return f'"{escaped}"'
    escaped = name.replace('"', '""')
    return f'"{escaped}"'


def _open_readonly_engine(database_url: str):
    dialect = detect_dialect(database_url)
    if dialect == "sqlite":
        db_path = database_url.replace("sqlite:///", "", 1)
        return create_engine(f"sqlite:///file:{db_path}?mode=ro&uri=true")
    return create_engine(database_url)


def _set_readonly(connection, dialect: str) -> None:
    if dialect == "postgres":
        connection.execute(text("SET TRANSACTION READ ONLY"))
        connection.execute(text("SET LOCAL statement_timeout = 10000"))
    else:
        connection.exec_driver_sql("PRAGMA query_only = ON")


def collect_schema_cardinality_profile(database_url: str) -> dict[str, Any]:
    """Inspect FKs and identify 1:N relationships acting 1:1 in current data."""

    dialect = detect_dialect(database_url)
    engine = _open_readonly_engine(database_url)
    profile: dict[str, Any] = {
        "tables": {},
        "one_to_one_in_snapshot_fks": [],
    }
    try:
        inspector = inspect(engine)
        table_names = sorted(inspector.get_table_names())
        table_columns: dict[str, list[dict]] = {}
        unique_col_sets: dict[str, set[tuple[str, ...]]] = {}

        for table in table_names:
            cols = inspector.get_columns(table)
            table_columns[table] = cols
            pk_cols = tuple(inspector.get_pk_constraint(table).get("constrained_columns") or [])
            uniques = {pk_cols} if pk_cols else set()
            for uc in inspector.get_unique_constraints(table):
                ucols = tuple(uc.get("column_names") or [])
                if ucols:
                    uniques.add(ucols)
            unique_col_sets[table] = uniques

        with engine.connect() as conn:
            _set_readonly(conn, dialect)
            for table in table_names:
                q_table = _quote_ident(table, dialect)
                cnt = conn.execute(text(f"SELECT COUNT(*) FROM {q_table}")).scalar()
                date_cols = [
                    c["name"]
                    for c in table_columns[table]
                    if any(tok in str(c["type"]).upper() for tok in ("DATE", "TIME"))
                ]
                profile["tables"][table] = {
                    "row_count": int(cnt or 0),
                    "date_columns": date_cols,
                    "pk": list(inspector.get_pk_constraint(table).get("constrained_columns") or []),
                }

            for table in table_names:
                for fk in inspector.get_foreign_keys(table):
                    constrained = tuple(fk.get("constrained_columns") or [])
                    referred_table = fk.get("referred_table")
                    referred_cols = tuple(fk.get("referred_columns") or [])
                    if len(constrained) != 1 or not referred_table:
                        continue
                    fk_col = constrained[0]
                    is_unique_fk = (fk_col,) in unique_col_sets.get(table, set())
                    q_table = _quote_ident(table, dialect)
                    q_col = _quote_ident(fk_col, dialect)
                    row = conn.execute(
                        text(
                            f"SELECT COALESCE(MIN(c), 0), COALESCE(MAX(c), 0), COUNT(*) "
                            f"FROM (SELECT {q_col}, COUNT(*) AS c FROM {q_table} "
                            f"WHERE {q_col} IS NOT NULL GROUP BY {q_col}) sub"
                        )
                    ).fetchone()
                    min_c, max_c, distinct_parents = int(row[0]), int(row[1]), int(row[2])
                    if not is_unique_fk and max_c <= 1 and distinct_parents > 0:
                        profile["one_to_one_in_snapshot_fks"].append(
                            {
                                "child_table": table,
                                "child_column": fk_col,
                                "parent_table": referred_table,
                                "parent_column": referred_cols[0] if referred_cols else None,
                                "min_rows_per_parent": min_c,
                                "max_rows_per_parent": max_c,
                                "distinct_parents": distinct_parents,
                                "child_date_columns": profile["tables"][table]["date_columns"],
                            }
                        )
    finally:
        engine.dispose()

    return profile


def _check_zero_match_literals(conn, sql: str, dialect: str) -> list[dict[str, Any]]:
    try:
        ast = sqlglot.parse_one(sql, read=dialect)
    except Exception:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for select_node in ast.find_all(exp.Select):
        aliases: dict[str, str] = {}
        for table in select_node.find_all(exp.Table):
            if table.name:
                if table.alias:
                    aliases[table.alias.lower()] = table.name
                aliases[table.name.lower()] = table.name

        for eq in select_node.find_all(exp.EQ):
            col, lit = None, None
            if isinstance(eq.left, exp.Column) and isinstance(eq.right, exp.Literal) and eq.right.is_string:
                col, lit = eq.left, eq.right.this
            elif isinstance(eq.right, exp.Column) and isinstance(eq.left, exp.Literal) and eq.left.is_string:
                col, lit = eq.right, eq.left.this
            if col is None:
                continue

            tbl = aliases.get((col.table or "").lower())
            if not tbl and len(set(aliases.values())) == 1:
                tbl = next(iter(aliases.values()))
            if not tbl:
                continue

            key = (tbl.lower(), col.name.lower(), str(lit))
            if key in seen:
                continue
            seen.add(key)

            q_tbl = _quote_ident(tbl, dialect)
            q_col = _quote_ident(col.name, dialect)
            try:
                cnt = conn.execute(
                    text(f"SELECT COUNT(*) FROM {q_tbl} WHERE {q_col} = :val"),
                    {"val": lit},
                ).scalar()
                if int(cnt or 0) == 0:
                    sample_vals = [
                        serialize_cell(r[0])
                        for r in conn.execute(
                            text(f"SELECT DISTINCT {q_col} FROM {q_tbl} LIMIT 10")
                        ).fetchall()
                    ]
                    findings.append(
                        {
                            "type": "zero_match_literal",
                            "table": tbl,
                            "column": col.name,
                            "literal": lit,
                            "match_count": 0,
                            "sample_actual_values": sample_vals,
                        }
                    )
            except Exception:
                continue
    return findings


def _check_tie_at_limit(conn, sql: str, dialect: str) -> dict[str, Any] | None:
    try:
        ast = sqlglot.parse_one(sql, read=dialect)
    except Exception:
        return None

    if not isinstance(ast, exp.Select):
        return None

    limit_node = ast.args.get("limit")
    order_node = ast.args.get("order")
    if limit_node is None or order_node is None:
        return None

    try:
        limit_val = int(limit_node.expression.this)
    except Exception:
        return None

    if limit_val <= 0:
        return None

    probe_ast = ast.copy()
    probe_ast.set("limit", exp.Limit(expression=exp.Literal.number(limit_val + 1)))

    orig_exprs = list(probe_ast.expressions)
    has_star = any(
        isinstance(e, exp.Star) or (isinstance(e, exp.Column) and isinstance(e.this, exp.Star))
        for e in orig_exprs
    )
    if has_star:
        return None

    alias_to_expr: dict[str, exp.Expression] = {}
    for expr in orig_exprs:
        if isinstance(expr, exp.Alias) and expr.alias:
            alias_to_expr[expr.alias.lower()] = expr.this.copy()

    order_exprs = []
    for ordered in order_node.expressions:
        oe = ordered.this.copy()
        if isinstance(oe, exp.Column) and not oe.table and oe.name.lower() in alias_to_expr:
            order_exprs.append(alias_to_expr[oe.name.lower()])
        else:
            order_exprs.append(oe)

    for idx, oe in enumerate(order_exprs):
        probe_ast.append("expressions", exp.alias_(oe, f"__audit_tie_k{idx}"))

    try:
        rows = conn.execute(text(probe_ast.sql(dialect=dialect))).fetchall()
    except Exception:
        return None

    if len(rows) <= limit_val:
        return {"has_limit": True, "limit": limit_val, "tie_at_boundary": False}

    k_keys = [serialize_cell(v) for v in rows[limit_val - 1][len(orig_exprs) :]]
    next_keys = [serialize_cell(v) for v in rows[limit_val][len(orig_exprs) :]]
    return {
        "has_limit": True,
        "limit": limit_val,
        "tie_at_boundary": k_keys == next_keys,
        "kth_order_keys": k_keys,
        "next_order_keys": next_keys,
    }


def _check_latent_cardinality(
    sql: str,
    dialect: str,
    schema_profile: dict[str, Any],
    candidate_sql: str | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    fks = schema_profile.get("one_to_one_in_snapshot_fks", [])
    if not fks:
        return findings

    def extract_tables_and_cols(query_sql: str | None) -> tuple[set[str], set[str], str]:
        if not query_sql:
            return set(), set(), ""
        try:
            ast = sqlglot.parse_one(query_sql, read=dialect)
        except Exception:
            return set(), set(), query_sql.lower()
        tables = {(t.name or "").lower() for t in ast.find_all(exp.Table) if t.name}
        cols = {(c.name or "").lower() for c in ast.find_all(exp.Column) if c.name}
        return tables, cols, query_sql.lower()

    gold_tables, gold_cols, gold_lower = extract_tables_and_cols(sql)
    cand_tables, cand_cols, cand_lower = extract_tables_and_cols(candidate_sql)
    used_tables = gold_tables | cand_tables

    for fk in fks:
        child = fk["child_table"].lower()
        if child not in used_tables:
            continue
        date_cols = [c.lower() for c in (fk.get("child_date_columns") or [])]
        if not date_cols:
            continue

        gold_uses_date = any(dc in gold_cols for dc in date_cols)
        cand_uses_date = any(dc in cand_cols for dc in date_cols)
        uses_ranking_or_latest = any(
            kw in gold_lower or kw in cand_lower
            for kw in ("distinct on", "row_number", "rank(", "dense_rank", "max(", "min(")
        )

        # Trigger generically when a 1:N temporal child table (acting 1:1 in snapshot)
        # has temporal latest/ranking logic or a gold-vs-candidate temporal divergence.
        if (gold_uses_date or cand_uses_date) and (uses_ranking_or_latest or gold_uses_date != cand_uses_date):
            findings.append(
                {
                    "type": "latent_cardinality_assumption",
                    "child_table": fk["child_table"],
                    "child_column": fk["child_column"],
                    "parent_table": fk["parent_table"],
                    "max_rows_per_parent": fk["max_rows_per_parent"],
                    "date_columns": fk.get("child_date_columns") or [],
                    "detail": (
                        f"Table '{fk['child_table']}' has non-unique FK '{fk['child_column']}' -> "
                        f"'{fk['parent_table']}' and date column(s) {fk.get('child_date_columns')}, "
                        f"with max={fk['max_rows_per_parent']} row(s) per parent in snapshot; "
                        f"temporal latest/history semantics or tie-breakers are latent/untested."
                    ),
                }
            )

    return findings


def audit_question(
    record: dict[str, Any],
    database_url: str,
    schema_profile: dict[str, Any] | None = None,
    candidate_sql: str | None = None,
) -> dict[str, Any]:
    """Run generic automated audit checks on one question and its gold SQL."""

    dialect = record.get("dialect") or detect_dialect(database_url)
    if schema_profile is None:
        schema_profile = collect_schema_cardinality_profile(database_url)

    gold_sql = record["gold_sql"]
    engine = _open_readonly_engine(database_url)

    flags: list[str] = []
    evidence: list[dict[str, Any]] = []
    exec_info: dict[str, Any] = {}

    try:
        with engine.connect() as conn:
            _set_readonly(conn, dialect)
            t0 = time.perf_counter()
            try:
                res = conn.execute(text(gold_sql))
                cols = list(res.keys())
                rows = res.fetchall()
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                exec_info = {
                    "status": "ok",
                    "columns": cols,
                    "row_count": len(rows),
                    "elapsed_ms": elapsed_ms,
                    "error": None,
                }
            except Exception as exc:
                exec_info = {
                    "status": "error",
                    "columns": [],
                    "row_count": 0,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
                    "error": str(exc),
                }
                flags.append("gold_execution_error")
                evidence.append({"type": "gold_execution_error", "error": str(exc)})
                return {
                    "id": record.get("id"),
                    "flags": sorted(set(flags)),
                    "evidence": evidence,
                    "gold_execution": exec_info,
                }

            if exec_info["row_count"] == 0:
                flags.append("vacuous")
                flags.append("empty_result")
                evidence.append({"type": "empty_result", "row_count": 0})

            zero_lits = _check_zero_match_literals(conn, gold_sql, dialect)
            if zero_lits:
                flags.append("vacuous")
                evidence.extend(zero_lits)

            gold_tie = _check_tie_at_limit(conn, gold_sql, dialect)
            if gold_tie and gold_tie.get("tie_at_boundary"):
                flags.append("tie_flaky")
                evidence.append({"type": "tie_at_limit", "source": "gold", **gold_tie})

            if candidate_sql:
                cand_tie = _check_tie_at_limit(conn, candidate_sql, dialect)
                if cand_tie and cand_tie.get("tie_at_boundary"):
                    flags.append("tie_flaky")
                    evidence.append({"type": "tie_at_limit", "source": "candidate", **cand_tie})

            latent = _check_latent_cardinality(gold_sql, dialect, schema_profile, candidate_sql)
            if latent:
                flags.append("latent")
                evidence.extend(latent)
    finally:
        engine.dispose()

    # Merge any manifest/question metadata flags without overriding automated detection
    meta = record.get("metadata") or {}
    for tag in meta.get("audit_flags", []) or []:
        flags.append(tag)

    return {
        "id": record.get("id"),
        "question": record.get("question"),
        "gold_sql": gold_sql,
        "flags": sorted(set(flags)),
        "evidence": evidence,
        "gold_execution": exec_info,
    }


def audit_dataset(
    records: list[dict[str, Any]],
    database_url_resolver,
    candidate_sql_by_id: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Audit a collection of benchmark questions grouped by database URL."""

    profiles_cache: dict[str, dict[str, Any]] = {}
    items: list[dict[str, Any]] = []
    flag_counts: dict[str, int] = {}

    for rec in records:
        db_url = database_url_resolver(rec)
        if db_url not in profiles_cache:
            profiles_cache[db_url] = collect_schema_cardinality_profile(db_url)
        cand_sql = (candidate_sql_by_id or {}).get(rec.get("id"))
        item = audit_question(
            rec,
            database_url=db_url,
            schema_profile=profiles_cache[db_url],
            candidate_sql=cand_sql,
        )
        items.append(item)
        for flag in item["flags"]:
            flag_counts[flag] = flag_counts.get(flag, 0) + 1

    return {
        "total_audited": len(items),
        "flag_counts": flag_counts,
        "items": items,
    }
