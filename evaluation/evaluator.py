"""Result normalization and strict execution comparison."""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal
from typing import Any


def serialize_cell(value: Any) -> Any:
    """Convert a database cell value into a JSON-serializable primitive."""

    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def serialize_rows(rows) -> list[list[Any]]:
    """Serialize raw DB result rows cleanly for JSON storage."""

    return [[serialize_cell(value) for value in row] for row in rows]


def normalize_value(value: Any) -> Any:
    """Normalize values for strict result comparison."""

    if isinstance(value, bool):
        return value
    if isinstance(value, Decimal):
        return round(float(value), 6)
    if isinstance(value, float):
        return round(value, 6)
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _cell_sort_key(value: Any) -> tuple[int, str]:
    if value is None:
        return (0, "")
    if isinstance(value, bool):
        return (1, "1" if value else "0")
    if isinstance(value, (int, float)):
        return (2, f"{float(value):024.6f}")
    return (3, repr(value))


def normalize_rows(rows, order_matters: bool = False) -> list[tuple[Any, ...]]:
    """Normalize database results before comparison."""

    normalized = [
        tuple(normalize_value(value) for value in row)
        for row in rows
    ]

    if not order_matters:
        normalized.sort(key=lambda row: tuple(_cell_sort_key(v) for v in row))

    return normalized


def compare_results(
    expected_rows,
    actual_rows,
    order_matters: bool = False,
) -> bool:
    """Compare actual SQL results with expected results strictly."""

    expected = normalize_rows(expected_rows, order_matters=order_matters)
    actual = normalize_rows(actual_rows, order_matters=order_matters)
    return expected == actual


if __name__ == "__main__":
    expected = [(1, "Ammar"), (2, "Rahul"), (3, "John")]
    actual = [(3, "John"), (1, "Ammar"), (2, "Rahul")]
    print("Results match:", compare_results(expected, actual, order_matters=False))
