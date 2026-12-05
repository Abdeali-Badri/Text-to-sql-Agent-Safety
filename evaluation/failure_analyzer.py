
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import sqlglot
from sqlglot import exp


# ==================================================
# 1. SQL PARSING
# ==================================================

def parse_sql(sql, dialect=None):
    """
    Parse SQL into an Abstract Syntax Tree (AST).

    Returns:
        AST when parsing succeeds.
        None when SQL is empty, invalid, or contains
        multiple statements.
    """

    if not sql or not sql.strip():
        return None

    try:
        statements = sqlglot.parse(sql, read=dialect)

        if len(statements) != 1 or statements[0] is None:
            return None

        return statements[0]

    except (sqlglot.errors.ParseError, ValueError):
        return None


# ==================================================
# 2. ALIAS NORMALIZATION
# ==================================================

def get_table_identity(table):
    """
    Return a table identity without its alias.

    Schema and catalog are retained to distinguish
    tables with the same name in different schemas.
    """

    return (
        (table.catalog or "").lower(),
        (table.db or "").lower(),
        (table.name or "").lower()
    )


def build_alias_map(ast):
    """
    Map table aliases to their actual table names.

    Example:
        customers AS c  ->  c: customers
        orders AS o     ->  o: orders
    """

    alias_map = {}

    for table in ast.find_all(exp.Table):
        identity = get_table_identity(table)

        alias = table.alias

        if alias:
            alias_map[alias.lower()] = identity

        # A table can also be referenced by its own name.
        alias_map[table.name.lower()] = identity

    return alias_map


def canonicalize_expression(expression, alias_map):
    """
    Replace table aliases in column references
    with their actual table names.

    The original AST is not modified.
    """

    if expression is None:
        return None

    expression = expression.copy()

    def replace_alias(node):

        if isinstance(node, exp.Column) and node.table:

            alias = node.table.lower()

            if alias in alias_map:
                identity = alias_map[alias]

                node.set(
                    "table",
                    exp.to_identifier(identity[2])
                )

        return node

    return expression.transform(replace_alias)


# ==================================================
# 3. EXPRESSION NORMALIZATION
# ==================================================

def normalize_expression(expression, alias_map=None):
    """
    Normalize SQL expressions for comparison.

    Reduces differences caused by:
        - Formatting
        - Identifier casing
        - Table aliases
    """

    if expression is None:
        return None

    if alias_map is not None:
        expression = canonicalize_expression(
            expression,
            alias_map
        )

    return expression.sql(
        normalize=True,
        pretty=False
    ).lower()


def flatten_boolean(expression, operator_type):
    """
    Flatten nested AND/OR expressions.

    Example:
        A AND (B AND C)

    Becomes:
        [A, B, C]
    """

    if isinstance(expression, operator_type):

        return (
            flatten_boolean(expression.this, operator_type)
            +
            flatten_boolean(expression.expression, operator_type)
        )

    return [expression]


def normalize_boolean(expression, alias_map=None):
    """
    Normalize boolean conditions.

    Independent AND/OR terms are sorted so that
    changing their textual order does not create
    a false mismatch.

    Nested boolean structure is retained.
    """

    if expression is None:
        return None

    expression = canonicalize_expression(
        expression,
        alias_map or {}
    )

    def normalize_node(node):

        if isinstance(node, exp.And):
            terms = flatten_boolean(node, exp.And)

            normalized = sorted(
                normalize_node(term)
                for term in terms
            )

            return " AND ".join(normalized)

        if isinstance(node, exp.Or):
            terms = flatten_boolean(node, exp.Or)

            normalized = sorted(
                normalize_node(term)
                for term in terms
            )

            return " OR ".join(
                f"({term})" for term in normalized
            )

        if isinstance(node, exp.EQ):
            left_sql = normalize_node(node.left)
            right_sql = normalize_node(node.right)
            a, b = sorted([left_sql, right_sql])
            return f"{a} = {b}"

        return node.sql(
            normalize=True,
            pretty=False
        ).lower()

    return normalize_node(expression)


# ==================================================
# 4. TABLE EXTRACTION
# ==================================================

def extract_tables(ast):
    """
    Extract referenced tables without aliases.

    Catalog and schema information are retained.
    """

    return {
        get_table_identity(table)
        for table in ast.find_all(exp.Table)
    }


# ==================================================
# 5. JOIN EXTRACTION
# ==================================================

def extract_joins(ast, alias_map):
    """
    Extract JOIN structure.

    Compares:
        - Joined table
        - Join type
        - Join side
        - Join method
        - ON condition

    Table aliases are normalized first.
    """

    joins = set()

    for join in ast.find_all(exp.Join):

        joined_table = join.this

        if isinstance(joined_table, exp.Table):
            table_identity = get_table_identity(joined_table)
        else:
            table_identity = normalize_expression(
                joined_table,
                alias_map
            )

        join_type = (
            join.args.get("kind") or "INNER"
        ).upper()

        join_side = (
            join.args.get("side") or ""
        ).upper()

        join_method = (
            join.args.get("method") or ""
        ).upper()

        on_condition = normalize_boolean(
            join.args.get("on"),
            alias_map
        )

        using_columns = tuple(
            sorted(
                normalize_expression(column, alias_map)
                for column in join.args.get("using", [])
            )
        )

        joins.add((
            table_identity,
            join_type,
            join_side,
            join_method,
            on_condition,
            using_columns
        ))

    return joins


# ==================================================
# 6. FILTER EXTRACTION
# ==================================================

def extract_where(ast, alias_map):
    """
    Extract normalized WHERE conditions.
    """

    where = ast.find(exp.Where)

    if where is None:
        return None

    return normalize_boolean(
        where.this,
        alias_map
    )


def extract_having(ast, alias_map):
    """
    Extract normalized HAVING conditions.
    """

    having = ast.find(exp.Having)

    if having is None:
        return None

    return normalize_boolean(
        having.this,
        alias_map
    )


# ==================================================
# 7. AGGREGATION EXTRACTION
# ==================================================

def extract_aggregates(ast, alias_map):
    """
    Extract aggregate expressions.
    """

    aggregate_types = (
        exp.Sum,
        exp.Avg,
        exp.Count,
        exp.Min,
        exp.Max
    )

    return {
        normalize_expression(node, alias_map)
        for node in ast.walk()
        if isinstance(node, aggregate_types)
    }


# ==================================================
# 8. GROUPING EXTRACTION
# ==================================================

def extract_grouping(ast, alias_map):
    """
    Extract GROUP BY expressions.
    """

    group = ast.find(exp.Group)

    if group is None:
        return set()

    return {
        normalize_expression(expression, alias_map)
        for expression in group.expressions
    }


# ==================================================
# 9. SELECT EXTRACTION
# ==================================================

def extract_select(ast, alias_map):
    """
    Extract SELECT expressions.

    Output aliases are ignored because different
    output labels do not necessarily change the
    selected data.
    """

    expressions = set()

    for expression in ast.expressions:

        if isinstance(expression, exp.Alias):
            expression = expression.this

        expressions.add(
            normalize_expression(expression, alias_map)
        )

    return expressions


# ==================================================
# 10. ARITHMETIC EXTRACTION
# ==================================================

def extract_arithmetic(ast, alias_map):
    """
    Extract arithmetic expressions.
    """

    arithmetic_types = (
        exp.Add,
        exp.Sub,
        exp.Mul,
        exp.Div
    )

    return {
        normalize_expression(node, alias_map)
        for node in ast.walk()
        if isinstance(node, arithmetic_types)
    }


# ==================================================
# 11. ORDERING EXTRACTION
# ==================================================

def extract_ordering(ast, alias_map):
    """
    Extract ORDER BY expressions, expanding SELECT output aliases when used.
    """

    order = ast.find(exp.Order)

    if order is None:
        return set()

    select_aliases = {}
    for expr in getattr(ast, "expressions", []) or []:
        if isinstance(expr, exp.Alias) and expr.alias:
            select_aliases[expr.alias.lower()] = expr.this

    def expand_alias(node):
        if isinstance(node, exp.Ordered) and isinstance(node.this, exp.Column) and not node.this.table:
            col_name = node.this.name.lower()
            if col_name in select_aliases:
                copied = node.copy()
                copied.set("this", select_aliases[col_name].copy())
                return copied
        return node

    return {
        normalize_expression(expand_alias(expression), alias_map)
        for expression in order.expressions
    }


# ==================================================
# 12. LIMIT AND OFFSET
# ==================================================

def extract_limit(ast, alias_map):
    """
    Extract LIMIT and OFFSET.
    """

    limit = ast.args.get("limit")
    offset = ast.args.get("offset")

    return (
        normalize_expression(limit, alias_map),
        normalize_expression(offset, alias_map)
    )


# ==================================================
# 13. DISTINCT
# ==================================================

def extract_distinct(ast):
    """
    Check whether SELECT uses DISTINCT.
    """

    return bool(ast.args.get("distinct"))


# ==================================================
# 14. FEATURE EXTRACTION
# ==================================================

def extract_features(ast):
    """
    Extract all structural features from a query.
    """

    alias_map = build_alias_map(ast)

    features = {
        "tables": extract_tables(ast),

        "joins": extract_joins(
            ast,
            alias_map
        ),

        "where": extract_where(
            ast,
            alias_map
        ),

        "having": extract_having(
            ast,
            alias_map
        ),

        "aggregates": extract_aggregates(
            ast,
            alias_map
        ),

        "grouping": extract_grouping(
            ast,
            alias_map
        ),

        "select": extract_select(
            ast,
            alias_map
        ),

        "arithmetic": extract_arithmetic(
            ast,
            alias_map
        ),

        "ordering": extract_ordering(
            ast,
            alias_map
        ),

        "limit": extract_limit(
            ast,
            alias_map
        ),

        "distinct": extract_distinct(ast)
    }

    return features


# ==================================================
# 15. FAILURE CLASSIFICATION
# ==================================================

def classify_failure(
    question,
    generated_sql,
    gold_sql,
    dialect=None
):
    """
    Classify structural differences between generated
    SQL and gold SQL.

    Gold SQL is used only during evaluation.

    Returns:
        primary_category
        secondary_categories
        diagnostics
    """

    generated = parse_sql(
        generated_sql,
        dialect
    )

    gold = parse_sql(
        gold_sql,
        dialect
    )

    # ----------------------------------------------
    # Parsing failures
    # ----------------------------------------------

    if generated is None:

        return {
            "primary_category": "syntax_error",
            "secondary_categories": [],
            "diagnostics": [
                "Generated SQL could not be parsed."
            ]
        }

    if gold is None:

        return {
            "primary_category": "invalid_gold_sql",
            "secondary_categories": [],
            "diagnostics": [
                "Gold SQL could not be parsed."
            ]
        }

    # ----------------------------------------------
    # Extract structural features
    # ----------------------------------------------

    generated_features = extract_features(generated)
    gold_features = extract_features(gold)

    categories = []
    diagnostics = []

    # ----------------------------------------------
    # Table selection
    # ----------------------------------------------

    if (
        generated_features["tables"]
        != gold_features["tables"]
    ):

        categories.append("table_selection_error")

        diagnostics.append(
            "Referenced tables differ."
        )

    # ----------------------------------------------
    # Join structure
    # ----------------------------------------------

    if (
        generated_features["joins"]
        != gold_features["joins"]
    ):

        categories.append("join_error")

        diagnostics.append(
            "Join tables, types, or conditions differ."
        )

    # ----------------------------------------------
    # Filtering
    # ----------------------------------------------

    if (
        generated_features["where"]
        != gold_features["where"]
    ):

        categories.append("filtering_error")

        diagnostics.append(
            "WHERE conditions differ."
        )

    # ----------------------------------------------
    # Aggregation
    # ----------------------------------------------

    if (
        generated_features["aggregates"]
        != gold_features["aggregates"]
    ):

        categories.append("aggregation_error")

        diagnostics.append(
            "Aggregate expressions differ."
        )

    # ----------------------------------------------
    # Grouping and HAVING
    # ----------------------------------------------

    if (
        generated_features["grouping"]
        != gold_features["grouping"]
        or
        generated_features["having"]
        != gold_features["having"]
    ):

        categories.append("grouping_error")

        diagnostics.append(
            "GROUP BY or HAVING expressions differ."
        )

    # ----------------------------------------------
    # Arithmetic
    # ----------------------------------------------

    if (
        generated_features["arithmetic"]
        != gold_features["arithmetic"]
    ):

        categories.append("calculation_error")

        diagnostics.append(
            "Arithmetic expressions differ."
        )

    # ----------------------------------------------
    # Selected columns
    # ----------------------------------------------

    if (
        generated_features["select"]
        != gold_features["select"]
    ):

        categories.append("column_selection_error")

        diagnostics.append(
            "SELECT expressions differ."
        )

    # ----------------------------------------------
    # Ordering
    # ----------------------------------------------

    if (
        generated_features["ordering"]
        != gold_features["ordering"]
    ):

        categories.append("ordering_error")

        diagnostics.append(
            "ORDER BY expressions differ."
        )

    # ----------------------------------------------
    # Limit and offset
    # ----------------------------------------------

    if (
        generated_features["limit"]
        != gold_features["limit"]
    ):

        categories.append("limit_error")

        diagnostics.append(
            "LIMIT or OFFSET differs."
        )

    # ----------------------------------------------
    # DISTINCT
    # ----------------------------------------------

    if (
        generated_features["distinct"]
        != gold_features["distinct"]
    ):

        categories.append("distinct_error")

        diagnostics.append(
            "DISTINCT behavior differs."
        )

    # ----------------------------------------------
    # Final classification
    # ----------------------------------------------

    if not categories:

        categories.append("semantic_error")

        diagnostics.append(
            "No structural mismatch was detected. "
            "The result may still differ semantically."
        )

    return {
        "primary_category": categories[0],

        "secondary_categories": categories[1:],

        "diagnostics": diagnostics
    }


def classify_failure_with_evidence(
    question: str,
    generated_sql: str | None,
    gold_sql: str,
    dialect: str | None = None,
    gold_execution: dict | None = None,
    model_execution: dict | None = None,
    metrics: dict | None = None,
) -> dict:
    """Classify a failure with concrete SQL AST and execution evidence."""

    gold_exec = gold_execution or {}
    model_exec = model_execution or {}
    evidence: list[str] = []

    if gold_exec.get("status") not in (None, "ok"):
        return {
            "primary_category": "benchmark_reference_error",
            "secondary_categories": [],
            "root_cause": gold_exec.get("error_type") or "gold_execution_error",
            "evidence": [str(gold_exec.get("error") or "Gold SQL execution failed")],
            "diagnostics": ["Gold SQL could not be executed."],
        }

    if model_exec.get("status") not in (None, "ok"):
        status = model_exec.get("status") or "error"
        category = "policy_blocked" if status == "policy_blocked" else "execution_error"
        return {
            "primary_category": category,
            "secondary_categories": [],
            "root_cause": model_exec.get("error_type") or status,
            "evidence": [str(model_exec.get("error") or f"Model execution status: {status}")],
            "diagnostics": [f"Model SQL failed during {status}."],
        }

    structural = classify_failure(
        question=question,
        generated_sql=generated_sql or "",
        gold_sql=gold_sql,
        dialect=dialect,
    )

    gold_cols = gold_exec.get("columns", [])
    actual_cols = model_exec.get("columns", [])
    gold_rows = gold_exec.get("rows", [])
    actual_rows = model_exec.get("rows", [])
    proj = (metrics or {}).get("projection", {})
    rec = (metrics or {}).get("record", {})

    gold_sig = proj.get("gold_signature", [])
    actual_sig = proj.get("actual_signature", [])
    if gold_sig != actual_sig:
        missing = [c for c in gold_sig if c not in actual_sig]
        extra = [c for c in actual_sig if c not in gold_sig]
        if missing:
            evidence.append(f"missing_projection: {missing}")
        if extra:
            evidence.append(f"extra_projection: {extra}")

    if gold_cols != actual_cols:
        evidence.append(f"columns_diff: gold={gold_cols} actual={actual_cols}")

    evidence.append(f"row_counts: gold={len(gold_rows)} actual={len(actual_rows)}")

    generated_ast = parse_sql(generated_sql or "", dialect)
    gold_ast = parse_sql(gold_sql, dialect)
    if generated_ast is not None and gold_ast is not None:
        gf = extract_features(generated_ast)
        rf = extract_features(gold_ast)
        if gf["tables"] != rf["tables"]:
            evidence.append(
                f"tables_diff: gold={sorted(t[2] for t in rf['tables'])} "
                f"actual={sorted(t[2] for t in gf['tables'])}"
            )
        if gf["joins"] != rf["joins"]:
            evidence.append(f"joins_diff: gold={len(rf['joins'])} actual={len(gf['joins'])}")
        if gf["where"] != rf["where"]:
            evidence.append(f"where_diff: gold={rf['where']} actual={gf['where']}")
        if gf["grouping"] != rf["grouping"] or gf["having"] != rf["having"]:
            evidence.append(
                f"grouping_diff: gold={sorted(rf['grouping'])} actual={sorted(gf['grouping'])}"
            )

    if gold_rows != actual_rows and len(gold_rows) == len(actual_rows) and gold_rows:
        evidence.append(f"sample_gold_row0: {gold_rows[0]}")
        evidence.append(f"sample_actual_row0: {actual_rows[0]}")

    # Derive a concise, generic root_cause
    primary = structural["primary_category"]
    root_cause = primary
    if "*" in actual_sig and "*" not in gold_sig:
        root_cause = "select_star_overprojection"
    elif primary == "column_selection_error":
        if rec.get("status") == "computed" and rec.get("correct") is True:
            root_cause = "projection_mismatch_same_records"
        elif any("date_trunc" in s.lower() or "to_char" in s.lower() or "extract" in s.lower() for s in gold_sig + actual_sig):
            root_cause = "temporal_format_mismatch"
        else:
            root_cause = "missing_or_extra_selected_columns"
    elif primary == "grouping_error" and len(gold_rows) == len(actual_rows) and any(
        "date_trunc" in s.lower() or "to_char" in s.lower() or "extract" in s.lower()
        for s in gold_sig + actual_sig
    ):
        root_cause = "temporal_grouping_format_mismatch"
    elif primary == "table_selection_error" and len(gold_rows) == len(actual_rows):
        root_cause = "schema_table_or_key_substitution"

    return {
        "primary_category": primary,
        "secondary_categories": structural["secondary_categories"],
        "root_cause": root_cause,
        "evidence": evidence,
        "diagnostics": structural["diagnostics"],
    }


# ==================================================
# 16. LOCAL TESTS
# ==================================================

if __name__ == "__main__":

    print("\nM4 SQL Failure Analyzer")
    print("=======================")

    # ----------------------------------------------
    # Test 1: Basic failure classification
    # ----------------------------------------------

    generated_sql = """
    SELECT employee_id, first_name
    FROM employees
    """

    gold_sql = """
    SELECT *
    FROM employees
    WHERE hire_date > '2024-01-01'
    """

    result = classify_failure(
        question="Show employees hired after a given date.",
        generated_sql=generated_sql,
        gold_sql=gold_sql,
        dialect="postgres"
    )

    print("\nTest 1: Failure Classification")
    print("------------------------------")

    print("Primary:", result["primary_category"])
    print("Secondary:", result["secondary_categories"])

    for diagnostic in result["diagnostics"]:
        print("-", diagnostic)

    # ----------------------------------------------
    # Test 2: Alias equivalence
    # ----------------------------------------------

    query_one = """
    SELECT c.name
    FROM customers AS c
    JOIN orders AS o
        ON c.id = o.customer_id
    """

    query_two = """
    SELECT customer.name
    FROM customers AS customer
    JOIN orders AS orders
        ON customer.id = orders.customer_id
    """

    ast_one = parse_sql(query_one, "postgres")
    ast_two = parse_sql(query_two, "postgres")

    features_one = extract_features(ast_one)
    features_two = extract_features(ast_two)

    print("\nTest 2: Alias Comparison")
    print("------------------------")

    print(
        "Tables match:",
        features_one["tables"] == features_two["tables"]
    )

    print(
        "Joins match:",
        features_one["joins"] == features_two["joins"]
    )

    # ----------------------------------------------
    # Test 3: AND condition order
    # ----------------------------------------------

    query_three = """
    SELECT employee_id
    FROM employees
    WHERE department_id = 2
    AND hire_date > '2024-01-01'
    """

    query_four = """
    SELECT employee_id
    FROM employees
    WHERE hire_date > '2024-01-01'
    AND department_id = 2
    """

    ast_three = parse_sql(query_three, "postgres")
    ast_four = parse_sql(query_four, "postgres")

    features_three = extract_features(ast_three)
    features_four = extract_features(ast_four)

    print("\nTest 3: WHERE Condition Order")
    print("-----------------------------")

    print(
        "WHERE conditions match:",
        features_three["where"] == features_four["where"]
    )

    print("\nAll local tests completed.")
