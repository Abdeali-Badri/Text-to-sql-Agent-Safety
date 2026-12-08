"""Generic AST allowlist SQL validator.

All SQL statements are rejected by default unless every statement, clause,
operator, function, and table target belongs to a documented read-only
allowlist. No company-specific table names or rules appear here.
"""

from __future__ import annotations

import sqlglot
from sqlglot import exp

from app.security.errors import PolicyError

# Documented rationale for every allowlisted / blocked construct.
ALLOWLIST_RATIONALE = {
    "statement_roots": (
        "Only SELECT and pure set operations (UNION, INTERSECT, EXCEPT) are allowed; "
        "DML, DDL, COPY, PRAGMA, ATTACH, CALL, and transaction-control commands are denied."
    ),
    "nested_statements": (
        "Every subquery and CTE must also be a pure read query; DML inside CTEs "
        "(e.g. WITH d AS (DELETE ... RETURNING *)) is blocked."
    ),
    "clauses": (
        "SELECT INTO and row-locking clauses (FOR UPDATE, FOR SHARE) mutate state or acquire "
        "exclusive row locks and are rejected."
    ),
    "functions": (
        "Only explicitly allowlisted analytical, aggregate, window, scalar, math, string, "
        "date/time, JSON-read, and conditional functions may be invoked. Side-effect, sleep, "
        "remote-connection, filesystem, and sequence-mutating functions are denied."
    ),
    "catalogs": (
        "System catalogs (pg_catalog, information_schema, pg_toast, pg_*, sqlite_*) expose "
        "server metadata, roles, and internal tables and are denied."
    ),
}

ALLOWED_STATEMENT_ROOTS = (
    exp.Select,
    exp.Union,
    exp.Intersect,
    exp.Except,
)

# Explicit safe AST node classes permitted anywhere inside a read-only query.
ALLOWED_AST_NODE_CLASSES = (
    # Query structure
    exp.Select,
    exp.Union,
    exp.Intersect,
    exp.Except,
    exp.With,
    exp.CTE,
    exp.Subquery,
    exp.From,
    exp.Join,
    exp.Where,
    exp.Group,
    exp.Having,
    exp.Qualify,
    exp.Order,
    exp.Ordered,
    exp.Limit,
    exp.Offset,
    exp.Distinct,
    exp.Window,
    exp.WindowSpec,
    exp.Partition,
    exp.Filter,
    exp.WithinGroup,
    exp.Values,
    exp.Unnest,
    # Identifiers, projections, literals, types
    exp.Column,
    exp.Table,
    exp.TableAlias,
    exp.Alias,
    exp.Aliases,
    exp.Star,
    exp.Identifier,
    exp.Literal,
    exp.Boolean,
    exp.Null,
    exp.DataType,
    exp.DataTypeParam,
    exp.Interval,
    exp.Var,
    exp.Tuple,
    exp.Array,
    exp.Paren,
    exp.Cast,
    exp.TryCast,
    exp.AtTimeZone,
    # Boolean, comparison, arithmetic, string operators
    exp.And,
    exp.Or,
    exp.Not,
    exp.Xor,
    exp.EQ,
    exp.NEQ,
    exp.GT,
    exp.GTE,
    exp.LT,
    exp.LTE,
    exp.NullSafeEQ,
    exp.Is,
    exp.In,
    exp.Between,
    exp.Like,
    exp.ILike,
    exp.SimilarTo,
    exp.RegexpLike,
    exp.Exists,
    exp.Any,
    exp.All,
    exp.Case,
    exp.If,
    exp.Add,
    exp.Sub,
    exp.Mul,
    exp.Div,
    exp.Mod,
    exp.IntDiv,
    exp.Neg,
    exp.DPipe,
    exp.BitwiseAnd,
    exp.BitwiseOr,
    exp.BitwiseXor,
    # Allowlisted built-in SQL functions (validated by name too when Anonymous/Func)
    exp.Func,
)

# Explicit function allowlist (lowercased SQL names and SQLGlot normalized names).
ALLOWED_FUNCTIONS = {
    # Aggregates
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "group_concat",
    "string_agg",
    "array_agg",
    "total",
    # Window / ranking
    "row_number",
    "rank",
    "dense_rank",
    "ntile",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "nth_value",
    "percent_rank",
    "cume_dist",
    # Conditional & null handling
    "coalesce",
    "nullif",
    "ifnull",
    "iif",
    "if",
    "case",
    "greatest",
    "least",
    "cast",
    "try_cast",
    # Logical / subquery helpers SQLGlot classifies under Func
    "and",
    "or",
    "exists",
    # Math
    "abs",
    "round",
    "ceil",
    "ceiling",
    "floor",
    "mod",
    "pow",
    "power",
    "sqrt",
    "sign",
    "trunc",
    # String
    "lower",
    "upper",
    "trim",
    "ltrim",
    "rtrim",
    "length",
    "char_length",
    "character_length",
    "substr",
    "substring",
    "instr",
    "str_position",
    "position",
    "replace",
    "concat",
    "concat_ws",
    "split_part",
    "left",
    "right",
    "lpad",
    "rpad",
    "printf",
    "format",
    # Date / time (read-only)
    "date",
    "datetime",
    "time",
    "timestamp",
    "julianday",
    "strftime",
    "time_to_str",
    "ts_or_ds_to_timestamp",
    "timestamp_trunc",
    "date_trunc",
    "date_part",
    "extract",
    "to_char",
    "to_date",
    "to_timestamp",
    "date_add",
    "date_sub",
    "datediff",
    "age",
    "now",
    "current_date",
    "current_time",
    "current_timestamp",
    "localtime",
    "localtimestamp",
    # Safe inspection / JSON read
    "typeof",
    "json_extract",
    "json_valid",
    "json_array_length",
    "json_type",
}

# Explicit high-risk functions kept for informative security messages.
EXPLICITLY_BLOCKED_FUNCTIONS = {
    "dblink",
    "dblink_connect",
    "dblink_disconnect",
    "dblink_exec",
    "lo_export",
    "lo_import",
    "lo_get",
    "lo_put",
    "nextval",
    "setval",
    "currval",
    "lastval",
    "pg_cancel_backend",
    "pg_create_restore_point",
    "pg_ls_dir",
    "pg_ls_logdir",
    "pg_read_binary_file",
    "pg_read_file",
    "pg_reload_conf",
    "pg_rotate_logfile",
    "pg_sleep",
    "pg_stat_file",
    "pg_start_backup",
    "pg_stop_backup",
    "pg_switch_wal",
    "pg_terminate_backend",
    "set_config",
    "current_setting",
    "load_extension",
    "query_to_xml",
    "txid_current",
    "sleep",
    "benchmark",
    "load_file",
    "get_lock",
    "release_lock",
    "sys_exec",
    "sys_eval",
}

BLOCKED_SCHEMAS = {
    "pg_catalog",
    "information_schema",
    "pg_toast",
    "mysql",
    "performance_schema",
    "sys",
}


def _function_name(function: exp.Func) -> str:
    if isinstance(function, exp.Anonymous):
        return str(function.name).strip().lower()
    return str(function.sql_name() or type(function).__name__).strip().lower()


def _validate_ast_allowlist(
    statement: exp.Expression,
    allowed_schemas: set[str] | None = None,
    allowed_tables: set[str] | None = None,
) -> None:
    if not isinstance(statement, ALLOWED_STATEMENT_ROOTS):
        raise PolicyError("Only read-only SELECT queries are allowed")

    cte_names = {
        cte.alias_or_name.lower()
        for cte in statement.find_all(exp.CTE)
        if cte.alias_or_name
    }

    for node in statement.walk():
        if isinstance(node, (exp.Insert, exp.Update, exp.Delete, exp.Create, exp.Drop, exp.Alter, exp.Merge, exp.TruncateTable)):
            raise PolicyError("Only read-only SELECT queries are allowed")
        if isinstance(node, exp.Returning):
            raise PolicyError("DML RETURNING clauses are not allowed")
        if isinstance(node, exp.Into) or (isinstance(node, exp.Select) and node.args.get("into") is not None):
            raise PolicyError("SELECT INTO is not allowed")
        if isinstance(node, exp.Lock) or (isinstance(node, exp.Select) and node.args.get("locks")):
            raise PolicyError("Row locking clauses are not allowed")
        if isinstance(node, (exp.Copy, exp.Command, exp.Pragma, exp.Attach, exp.Detach, exp.Set, exp.Transaction, exp.Commit, exp.Rollback)):
            raise PolicyError("Non-SELECT SQL commands are not allowed")

        if isinstance(node, exp.CTE):
            if not isinstance(node.this, ALLOWED_STATEMENT_ROOTS):
                raise PolicyError("Only SELECT CTEs are allowed")

        if not isinstance(node, ALLOWED_AST_NODE_CLASSES):
            raise PolicyError(f"SQL construct is not allowlisted: {type(node).__name__}")

        if isinstance(node, exp.Func):
            fname = _function_name(node)
            if fname in EXPLICITLY_BLOCKED_FUNCTIONS or fname.startswith(("pg_", "dblink", "lo_")):
                raise PolicyError(f"Function is not allowed: {fname}")
            if fname not in ALLOWED_FUNCTIONS:
                raise PolicyError(f"Function is not allowlisted: {fname}")

        if isinstance(node, exp.Table):
            schema = (node.db or "").lower()
            name = (node.name or "").lower()
            if schema in BLOCKED_SCHEMAS or schema.startswith("pg_temp") or schema.startswith("pg_toast"):
                raise PolicyError("System catalog access is not allowed")
            if name.startswith("pg_") or name.startswith("sqlite_"):
                raise PolicyError("System catalog access is not allowed")
            if allowed_schemas is not None and schema and schema not in allowed_schemas:
                raise PolicyError(f"Schema is not authorized: {schema}")
            if allowed_tables is not None and name and name not in cte_names and name not in allowed_tables:
                raise PolicyError(f"Table is not authorized: {name}")


def validate_sql(
    sql: str,
    dialect: str = "postgres",
    allowed_schemas: set[str] | list[str] | None = None,
    allowed_tables: set[str] | list[str] | None = None,
) -> dict:
    """Validate one read-only SQL statement against the generic AST allowlist."""

    if not sql or not sql.strip():
        raise PolicyError("SQL query cannot be empty")

    try:
        statements = sqlglot.parse(sql, read=dialect)
    except sqlglot.errors.ParseError as error:
        raise PolicyError(f"Invalid SQL syntax: {error}") from error

    if len(statements) != 1 or statements[0] is None:
        raise PolicyError("Only one SQL statement is allowed")

    statement = statements[0]
    norm_schemas = {s.lower() for s in allowed_schemas} if allowed_schemas is not None else None
    norm_tables = {t.lower() for t in allowed_tables} if allowed_tables is not None else None

    _validate_ast_allowlist(statement, allowed_schemas=norm_schemas, allowed_tables=norm_tables)

    warnings = []
    if any(not isinstance(s.parent, exp.Count) for s in statement.find_all(exp.Star)):
        warnings.append("Query projects all columns with SELECT *")
    if isinstance(statement, exp.Select) and statement.args.get("limit") is None:
        warnings.append("Query has no LIMIT; execution row limits still apply")

    return {
        "valid": True,
        "sql": statement.sql(dialect=dialect),
        "warnings": warnings,
    }
