"""Manifest-driven recovery evaluator sharing the single URL resolver and retry policy."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv

from app.agent.sql_generator import generate_sql
from app.recovery.policy import is_retryable
from app.sql_engine.sql_executor import execute_sql
from evaluation.dataset_registry import (
    get_suite_datasets,
    load_datasets,
    resolve_record_database_url,
)
from evaluation.evaluator import compare_results

load_dotenv(PROJECT_ROOT / ".env")

MAX_RETRIES = 3
DEFAULT_LIMIT = 5
RUNS_DIR = PROJECT_ROOT / "evaluation" / "runs"


def get_database_url(record: dict) -> str:
    """Shared URL resolver delegated to evaluation.dataset_registry."""
    return resolve_record_database_url(record)


def evaluate_question(
    record: dict,
    provider: str = "deepseek",
    *,
    pii_mode: str = "allow",
) -> dict:
    question = record["question"]
    gold_sql = record["gold_sql"]
    database_url = get_database_url(record)
    order_matters = bool((record.get("metadata") or {}).get("order_matters", False))

    expected = execute_sql(
        gold_sql,
        database_url,
        max_rows=100000,
        pii_mode=pii_mode,
    )

    error_feedback = None
    initial_correct = False
    final_correct = False
    retries_used = 0
    generated_sql = None
    last_error = None
    aborted_non_retryable = False

    for attempt in range(MAX_RETRIES + 1):
        try:
            generated_sql = generate_sql(
                question=question,
                database_url=database_url,
                provider=provider,
                error_feedback=error_feedback,
                evidence=record.get("evidence"),
            )

            actual = execute_sql(
                generated_sql,
                database_url,
                max_rows=100000,
                pii_mode=pii_mode,
            )

            correct = compare_results(
                expected["rows"],
                actual["rows"],
                order_matters=order_matters,
            )

            if attempt == 0:
                initial_correct = correct
            final_correct = correct
            break

        except Exception as error:
            last_error = str(error)

            if not is_retryable(error):
                aborted_non_retryable = True
                break

            if attempt == MAX_RETRIES:
                break

            retries_used += 1
            error_feedback = last_error

    repaired = (not initial_correct) and final_correct and retries_used > 0
    return {
        "id": record.get("id"),
        "question": question,
        "dataset": record.get("dataset"),
        "source": record.get("source"),
        "provider": provider,
        "initial_correct": initial_correct,
        "final_correct": final_correct,
        "retries_used": retries_used,
        "repaired": repaired,
        "aborted_non_retryable": aborted_non_retryable,
        "generated_sql": generated_sql,
        "error": last_error,
    }


def run_recovery_evaluation(
    provider: str = "deepseek",
    limit: int | None = DEFAULT_LIMIT,
    suite: str | None = "development",
    datasets: list[str] | None = None,
    output_path: str | Path | None = None,
) -> dict:
    dataset_names = list(datasets) if datasets else get_suite_datasets(suite or "development")
    records = load_datasets(dataset_names, limit_per_dataset=limit)
    results = []

    for index, record in enumerate(records, start=1):
        print(f"\nQuestion {index}/{len(records)} [{record.get('id')}]")
        try:
            result = evaluate_question(record=record, provider=provider)
            results.append(result)
        except Exception as error:
            results.append(
                {
                    "id": record.get("id"),
                    "question": record["question"],
                    "dataset": record.get("dataset"),
                    "source": record.get("source"),
                    "provider": provider,
                    "initial_correct": False,
                    "final_correct": False,
                    "retries_used": 0,
                    "repaired": False,
                    "error": str(error),
                }
            )

    total = len(results)
    initial_correct = sum(r["initial_correct"] for r in results)
    final_correct = sum(r["final_correct"] for r in results)
    repaired = sum(r["repaired"] for r in results)
    total_retries = sum(r["retries_used"] for r in results)

    initial_accuracy = initial_correct / total * 100 if total else 0.0
    final_accuracy = final_correct / total * 100 if total else 0.0
    repair_rate = (
        repaired / (total - initial_correct) * 100 if total > initial_correct else 0.0
    )

    report = {
        "provider": provider,
        "datasets": dataset_names,
        "total_questions": total,
        "initial_accuracy": round(initial_accuracy, 2),
        "final_accuracy": round(final_accuracy, 2),
        "successful_repairs": repaired,
        "repair_rate": round(repair_rate, 2),
        "total_retries": total_retries,
        "average_retries": round(total_retries / total, 2) if total else 0.0,
        "results": results,
    }

    if output_path is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = RUNS_DIR / f"recovery_{provider}_{stamp}.json"
    else:
        target = Path(output_path)

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nRecovery results saved to: {target}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="M4 Manifest Recovery Evaluator")
    parser.add_argument("--provider", default="deepseek", choices=["deepseek", "ollama"])
    parser.add_argument("--suite", default="development")
    parser.add_argument("--datasets", nargs="*", default=None)
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    run_recovery_evaluation(
        provider=args.provider,
        limit=args.limit,
        suite=args.suite,
        datasets=args.datasets,
        output_path=args.output,
    )


if __name__ == "__main__":
    main()
