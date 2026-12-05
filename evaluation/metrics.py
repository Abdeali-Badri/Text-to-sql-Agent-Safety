"""Independent accuracy metrics for Text-to-SQL results (Evaluator v2).

Strict tuple accuracy is kept strictly independent from record-level,
projection, column-name, and semantic metrics. No metric relaxes the
strict benchmark score. All question semantics come from metadata/manifest
data rather than hardcoded company rules.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from itertools import combinations

import sqlglot
from sqlglot import exp

from evaluation.evaluator import compare_results, normalize_value


def _name(value: str) -> str:
    return str(value).strip().lower()


def _is_projection_star(expression) -> bool:
    if isinstance(expression, exp.Star):
        return True
    if isinstance(expression, exp.Column) and isinstance(expression.this, exp.Star):
        return True
    return False


def _base_expression(expression):
    return expression.this if isinstance(expression, exp.Alias) else expression


def projection_signature(
    sql: str | None,
    dialect: str | None,
    result_columns: list[str] | None = None,
) -> list[str]:
    """Return expressions in a query's SELECT list, ignoring aliases."""

    if not sql:
        return list(result_columns or [])

    try:
        statement = sqlglot.parse_one(sql, read=dialect)
    except Exception:
        return list(result_columns or [])

    if isinstance(statement, exp.Union):
        statement = statement.left

    if not isinstance(statement, exp.Select):
        return list(result_columns or [])

    signature = []
    for expression in statement.expressions:
        base = _base_expression(expression)
        if _is_projection_star(base):
            signature.append("*")
            continue
        if isinstance(base, exp.Column):
            signature.append(_name(base.name))
        else:
            signature.append(base.sql(dialect=dialect).upper())
    return signature or list(result_columns or [])


def _canonicalize_column_with_aliases(
    column: str,
    acceptable_aliases: dict[str, list[str]] | None,
) -> str:
    col_lower = _name(column)
    if not acceptable_aliases:
        return col_lower
    for canonical, aliases in acceptable_aliases.items():
        if col_lower == _name(canonical):
            return _name(canonical)
        for alias in aliases or []:
            if col_lower == _name(alias):
                return _name(canonical)
    return col_lower


def projection_metrics(
    gold_sql: str | None,
    actual_sql: str | None,
    gold_columns: list[str],
    actual_columns: list[str],
    dialect: str | None,
    required_columns: list[str] | None = None,
    acceptable_aliases: dict[str, list[str]] | None = None,
) -> dict:
    gold_signature = projection_signature(gold_sql, dialect, gold_columns)
    actual_signature = projection_signature(actual_sql, dialect, actual_columns)

    gold_counter = Counter(gold_signature)
    actual_counter = Counter(actual_signature)
    matched = sum((gold_counter & actual_counter).values())
    required_recall = matched / len(gold_signature) if gold_signature else 1.0
    extra = sum((actual_counter - gold_counter).values())
    extra_rate = extra / len(actual_signature) if actual_signature else 0.0

    req_cols = list(required_columns or [])
    req_covered = None
    if req_cols:
        actual_mapped = {
            _canonicalize_column_with_aliases(col, acceptable_aliases)
            for col in actual_columns
        }
        req_mapped = {
            _canonicalize_column_with_aliases(col, acceptable_aliases)
            for col in req_cols
        }
        req_covered = req_mapped.issubset(actual_mapped)

    return {
        "exact": gold_signature == actual_signature,
        "gold_signature": gold_signature,
        "actual_signature": actual_signature,
        "required_recall": round(required_recall, 4),
        "extra_rate": round(extra_rate, 4),
        "required_columns": req_cols,
        "required_columns_covered": req_covered,
    }


def column_name_metrics(
    gold_columns: list[str],
    actual_columns: list[str],
    acceptable_aliases: dict[str, list[str]] | None = None,
) -> dict:
    exact = gold_columns == actual_columns
    normalized = [_name(c) for c in gold_columns] == [_name(c) for c in actual_columns]
    alias_normalized = [
        _canonicalize_column_with_aliases(c, acceptable_aliases) for c in gold_columns
    ] == [
        _canonicalize_column_with_aliases(c, acceptable_aliases) for c in actual_columns
    ]
    return {
        "exact": exact,
        "normalized": normalized,
        "alias_normalized": alias_normalized,
        "gold_columns": list(gold_columns),
        "actual_columns": list(actual_columns),
    }


def _build_column_index_map(
    columns: list[str],
    acceptable_aliases: dict[str, list[str]] | None = None,
) -> dict[str, int]:
    mapping: dict[str, int] = {}
    for idx, col in enumerate(columns):
        canonical = _canonicalize_column_with_aliases(col, acceptable_aliases)
        mapping.setdefault(canonical, idx)
        mapping.setdefault(_name(col), idx)
    return mapping


def _unique_key_subset(gold_rows, gold_columns, common_columns):
    if not gold_rows or not common_columns:
        return None

    for size in range(1, min(4, len(common_columns)) + 1):
        for candidate in combinations(common_columns, size):
            indexes = [gold_columns.index(column) for column in candidate]
            values = {
                tuple(normalize_value(row[index]) for index in indexes)
                for row in gold_rows
            }
            if len(values) == len(gold_rows):
                return list(candidate)
    return None


def record_metrics(
    gold_rows,
    actual_rows,
    gold_columns: list[str],
    actual_columns: list[str],
    record_key: list[str] | None = None,
    alternate_keys: list[list[str]] | None = None,
    acceptable_aliases: dict[str, list[str]] | None = None,
) -> dict:
    """Compare records using manifest record_key/alternate_keys or inferred unique key."""

    gold_map = _build_column_index_map(gold_columns, acceptable_aliases)
    actual_map = _build_column_index_map(actual_columns, acceptable_aliases)

    selected_key: list[str] | None = None
    key_source: str | None = None

    if record_key:
        norm_key = [_canonicalize_column_with_aliases(k, acceptable_aliases) for k in record_key]
        if all(k in gold_map and k in actual_map for k in norm_key):
            selected_key = norm_key
            key_source = "manifest_record_key"

    if selected_key is None and alternate_keys:
        for alt in alternate_keys:
            norm_alt = [_canonicalize_column_with_aliases(k, acceptable_aliases) for k in alt]
            if norm_alt and all(k in gold_map and k in actual_map for k in norm_alt):
                selected_key = norm_alt
                key_source = "manifest_alternate_key"
                break

    # Fallback: infer unique key across columns present in both projections
    common_canonical = [
        _canonicalize_column_with_aliases(col, acceptable_aliases)
        for col in gold_columns
        if _canonicalize_column_with_aliases(col, acceptable_aliases) in actual_map
    ]
    # Deduplicate preserving order
    seen = set()
    common_canonical = [c for c in common_canonical if not (c in seen or seen.add(c))]

    if selected_key is None:
        gold_canon_cols = [_canonicalize_column_with_aliases(c, acceptable_aliases) for c in gold_columns]
        inferred = _unique_key_subset(gold_rows, gold_canon_cols, common_canonical)
        if inferred:
            selected_key = inferred
            key_source = "inferred_unique_subset"

    if not selected_key:
        return {
            "status": "not_computable",
            "reason": "No record key or unique key subset is present in both projections",
            "key": None,
            "key_source": None,
            "gold_records": len(gold_rows),
            "actual_records": len(actual_rows),
            "key_match": None,
            "values_match": None,
            "correct": None,
        }

    gold_key_indexes = [gold_map[k] for k in selected_key]
    actual_key_indexes = [actual_map[k] for k in selected_key]

    value_cols = [c for c in common_canonical if c not in selected_key]
    gold_val_indexes = [gold_map[c] for c in value_cols]
    actual_val_indexes = [actual_map[c] for c in value_cols]

    def grouped(rows, key_indexes, val_indexes):
        result = defaultdict(list)
        for row in rows:
            key_val = tuple(repr(normalize_value(row[idx])) for idx in key_indexes)
            val = tuple(repr(normalize_value(row[idx])) for idx in val_indexes)
            result[key_val].append(val)
        for values in result.values():
            values.sort()
        return result

    gold_groups = grouped(gold_rows, gold_key_indexes, gold_val_indexes)
    actual_groups = grouped(actual_rows, actual_key_indexes, actual_val_indexes)

    key_match = set(gold_groups) == set(actual_groups)
    values_match = key_match and all(
        gold_groups[k] == actual_groups[k] for k in gold_groups
    )

    return {
        "status": "computed",
        "key": selected_key,
        "key_source": key_source,
        "gold_records": len(gold_rows),
        "actual_records": len(actual_rows),
        "key_match": key_match,
        "values_match": values_match,
        "correct": bool(key_match and values_match),
        "reason": None,
    }


def semantic_metrics(
    audit_entry: dict | None,
    audit_flags: list[str] | None = None,
) -> dict:
    """Return a semantic audit result combined with automated audit flags."""

    flags = sorted(set(audit_flags or []))
    if not audit_entry:
        return {
            "status": "not_audited",
            "correct": None,
            "reason": None,
            "reviewed": False,
            "audit_flags": flags,
        }

    status = audit_entry.get("status", "not_audited")
    return {
        "status": status,
        "correct": status in ("correct", "equivalent_diff_format", "equivalent_projection")
        if status != "not_audited"
        else None,
        "reason": audit_entry.get("reason"),
        "reviewed": bool(audit_entry.get("reviewed", True)),
        "audit_flags": flags,
    }


def compute_question_metrics(
    gold_result: dict,
    actual_result: dict,
    gold_sql: str,
    actual_sql: str | None,
    dialect: str | None,
    order_matters: bool = False,
    audit_entry: dict | None = None,
    metadata: dict | None = None,
    audit_flags: list[str] | None = None,
) -> dict:
    meta = metadata or {}
    gold_rows = gold_result.get("rows", [])
    actual_rows = actual_result.get("rows", [])
    gold_columns = gold_result.get("columns", [])
    actual_columns = actual_result.get("columns", [])

    if actual_result.get("status", "ok") != "ok":
        strict = False
    else:
        strict = compare_results(
            gold_rows,
            actual_rows,
            order_matters=bool(meta.get("order_matters", order_matters)),
        )

    return {
        "strict": {
            "correct": bool(strict),
            "order_matters": bool(meta.get("order_matters", order_matters)),
            "gold_rows": len(gold_rows),
            "actual_rows": len(actual_rows),
        },
        "record": record_metrics(
            gold_rows,
            actual_rows,
            gold_columns,
            actual_columns,
            record_key=meta.get("record_key"),
            alternate_keys=meta.get("alternate_keys"),
            acceptable_aliases=meta.get("acceptable_aliases"),
        )
        if actual_result.get("status", "ok") == "ok"
        else {
            "status": "not_computable",
            "reason": f"Model execution status is {actual_result.get('status')}",
            "key": None,
            "key_source": None,
            "gold_records": len(gold_rows),
            "actual_records": len(actual_rows),
            "key_match": None,
            "values_match": None,
            "correct": None,
        },
        "projection": projection_metrics(
            gold_sql,
            actual_sql,
            gold_columns,
            actual_columns,
            dialect,
            required_columns=meta.get("required_columns"),
            acceptable_aliases=meta.get("acceptable_aliases"),
        ),
        "column_names": column_name_metrics(
            gold_columns,
            actual_columns,
            acceptable_aliases=meta.get("acceptable_aliases"),
        ),
        "semantic": semantic_metrics(audit_entry, audit_flags=audit_flags),
    }


def aggregate_metrics(results: list[dict]) -> dict:
    """Aggregate all five independent metrics without weakening strict accuracy."""

    total = len(results)
    strict_correct = sum(bool(item.get("correct")) for item in results)

    metric_items = [item.get("metrics", {}) for item in results if item.get("metrics")]

    projection_exact = sum(
        bool(item.get("projection", {}).get("exact")) for item in metric_items
    )
    projection_recall = sum(
        float(item.get("projection", {}).get("required_recall", 0.0))
        for item in metric_items
    )
    projection_extra = sum(
        float(item.get("projection", {}).get("extra_rate", 0.0))
        for item in metric_items
    )

    column_exact = sum(
        bool(item.get("column_names", {}).get("exact")) for item in metric_items
    )
    column_normalized = sum(
        bool(item.get("column_names", {}).get("normalized")) for item in metric_items
    )
    column_alias = sum(
        bool(item.get("column_names", {}).get("alias_normalized")) for item in metric_items
    )

    record_computed = [
        item.get("record", {})
        for item in metric_items
        if item.get("record", {}).get("status") == "computed"
    ]
    record_correct = sum(bool(item.get("correct")) for item in record_computed)

    semantic_reviewed = [
        item.get("semantic", {})
        for item in metric_items
        if item.get("semantic", {}).get("correct") is not None
    ]
    semantic_correct = sum(bool(item.get("correct")) for item in semantic_reviewed)
    semantic_ambiguous = sum(
        item.get("semantic", {}).get("status") == "ambiguous" for item in metric_items
    )
    semantic_defects = sum(
        item.get("semantic", {}).get("status") == "benchmark_defect" for item in metric_items
    )

    def pct(value, denominator):
        return round(value / denominator * 100, 2) if denominator else 0.0

    return {
        "total": total,
        "strict": {
            "correct": strict_correct,
            "accuracy": pct(strict_correct, total),
        },
        "record": {
            "computed": len(record_computed),
            "not_computable": len(metric_items) - len(record_computed),
            "correct": record_correct,
            "accuracy_on_computed": pct(record_correct, len(record_computed)),
            "accuracy_overall": pct(record_correct, total),
        },
        "projection": {
            "exact": projection_exact,
            "exact_accuracy": pct(projection_exact, len(metric_items)),
            "mean_required_recall": round(projection_recall / len(metric_items), 4)
            if metric_items
            else 0.0,
            "mean_extra_rate": round(projection_extra / len(metric_items), 4)
            if metric_items
            else 0.0,
        },
        "column_names": {
            "exact": column_exact,
            "normalized": column_normalized,
            "alias_normalized": column_alias,
            "exact_accuracy": pct(column_exact, len(metric_items)),
            "normalized_accuracy": pct(column_normalized, len(metric_items)),
            "alias_normalized_accuracy": pct(column_alias, len(metric_items)),
        },
        "semantic": {
            "reviewed": len(semantic_reviewed),
            "correct": semantic_correct,
            "accuracy_on_reviewed": pct(semantic_correct, len(semantic_reviewed)),
            "ambiguous": semantic_ambiguous,
            "benchmark_defects": semantic_defects,
        },
    }
