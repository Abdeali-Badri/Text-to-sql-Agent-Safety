"""Manifest-driven benchmark runner using Evaluator v2 and shared URL resolution."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv

from app.agent.sql_generator import (
    PROMPT_VERSION,
    build_prompt_metadata,
    generate_sql_with_metadata,
)
from app.sql_engine.dialect import detect_dialect
from app.sql_engine.sql_executor import execute_sql
from evaluation.dataset_registry import (
    dataset_hash,
    get_suite_datasets,
    load_datasets,
    load_records,
    resolve_record_database_url,
)
from evaluation.evaluator_v2 import build_report, evaluate_from_executions
from evaluation.reproducibility import compute_code_hash
from evaluation.schemas import BenchmarkReport

load_dotenv(PROJECT_ROOT / ".env")

RUNS_DIR = PROJECT_ROOT / "evaluation" / "runs"


def get_database_url(record: dict) -> str:
    """Shared URL resolver delegated to evaluation.dataset_registry."""
    return resolve_record_database_url(record)


def _error_execution(error: Exception, status: str = "error") -> dict:
    return {
        "status": status,
        "columns": [],
        "rows": [],
        "row_count": 0,
        "truncated": False,
        "elapsed_ms": 0.0,
        "error": str(error),
        "error_type": type(error).__name__,
    }


def evaluate_question(
    record: dict,
    provider: str = "deepseek",
    *,
    pii_mode: str = "allow",
    model_name: str | None = None,
    temperature: float = 0.0,
    seed: int | None = None,
    max_rows: int = 100000,
) -> tuple:
    """Evaluate one benchmark record using shared resolver, Executor, and Evaluator v2."""

    try:
        database_url = get_database_url(record)
        dialect = record.get("dialect") or detect_dialect(database_url)
    except Exception as error:
        eval_rec = evaluate_from_executions(
            record=record,
            generated_sql=None,
            gold_execution=_error_execution(error),
            model_execution={"status": "not_executed"},
            provider=provider,
        )
        eval_rec.status = "setup_error"
        return eval_rec, {}

    try:
        expected = execute_sql(
            record["gold_sql"],
            database_url,
            max_rows=max_rows,
            pii_mode=pii_mode,
        )
        gold_exec = {"status": "ok", **expected}
    except Exception as error:
        eval_rec = evaluate_from_executions(
            record=record,
            generated_sql=None,
            gold_execution=_error_execution(error),
            model_execution={"status": "not_executed"},
            provider=provider,
        )
        return eval_rec, {}

    generated_sql = None
    gen_meta: dict = {}
    t_gen = time.perf_counter()
    try:
        gen_result = generate_sql_with_metadata(
            question=record["question"],
            database_url=database_url,
            provider=provider,
            evidence=record.get("evidence"),
            model_name=model_name,
            temperature=temperature,
            seed=seed,
        )
        generated_sql = gen_result["sql"]
        gen_meta = gen_result
        gen_ms = round((time.perf_counter() - t_gen) * 1000, 2)

        actual = execute_sql(
            generated_sql,
            database_url,
            max_rows=max_rows,
            pii_mode=pii_mode,
        )
        model_exec = {"status": "ok", **actual}
    except Exception as error:
        gen_ms = round((time.perf_counter() - t_gen) * 1000, 2)
        err_status = "policy_blocked" if "PolicyError" in type(error).__name__ or "AuthorizationError" in type(error).__name__ else "error"
        model_exec = _error_execution(error, status=err_status)

    eval_rec = evaluate_from_executions(
        record=record,
        generated_sql=generated_sql,
        gold_execution=gold_exec,
        model_execution=model_exec,
        provider=provider,
        generation_ms=gen_ms,
    )
    return eval_rec, gen_meta


def run_benchmark(
    provider: str = "deepseek",
    limit: int | None = 5,
    suite: str | None = None,
    datasets: list[str] | None = None,
    output_path: str | Path | None = None,
    pii_mode: str = "allow",
    model_name: str | None = None,
    temperature: float = 0.0,
    seed: int | None = None,
) -> BenchmarkReport:
    """Run a manifest-configured benchmark without overwriting historical reports."""

    if datasets:
        dataset_names = list(datasets)
        benchmark_name = "+".join(dataset_names)
    else:
        suite_name = suite or "development"
        dataset_names = get_suite_datasets(suite_name)
        benchmark_name = suite_name

    records = load_datasets(dataset_names, limit_per_dataset=limit)
    if not records:
        raise ValueError("No benchmark questions found.")

    evaluated = []
    last_gen_meta: dict = {}
    for index, record in enumerate(records, start=1):
        print(f"\nQuestion {index}/{len(records)} [{record['id']}]")
        eval_rec, gen_meta = evaluate_question(
            record=record,
            provider=provider,
            pii_mode=pii_mode,
            model_name=model_name,
            temperature=temperature,
            seed=seed,
        )
        if gen_meta:
            last_gen_meta = gen_meta
        evaluated.append(eval_rec)
        print(f"Status: {eval_rec.status} | Strict: {eval_rec.correct}")

    ds_hashes = {name: dataset_hash(name) for name in dataset_names}
    import hashlib
    combined_ds_hash = hashlib.sha256(
        json.dumps(ds_hashes, sort_keys=True).encode("utf-8")
    ).hexdigest()

    prompt_meta = build_prompt_metadata()
    report = build_report(
        benchmark_name=benchmark_name,
        evaluated_records=evaluated,
        provider=provider,
        model_name=last_gen_meta.get("model_name") or model_name,
        model_params={"temperature": temperature, "seed": seed},
        prompt_version=last_gen_meta.get("prompt_version") or PROMPT_VERSION,
        prompt_hash=last_gen_meta.get("prompt_hash") or prompt_meta["prompt_template_hash"],
        dataset_hash=combined_ds_hash,
        code_hash=compute_code_hash(),
        seed=seed,
    )

    if output_path is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = RUNS_DIR / f"benchmark_{benchmark_name}_{provider}_{stamp}.json"
    else:
        target = Path(output_path)

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    print(f"\nStrict accuracy: {report.correct}/{report.evaluated_questions} ({report.execution_accuracy}%)")
    print(f"Results saved to: {target}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="M4 Manifest Benchmark Runner")
    parser.add_argument("--provider", default="deepseek", choices=["deepseek", "ollama"])
    parser.add_argument("--suite", default="development")
    parser.add_argument("--datasets", nargs="*", default=None)
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--output", default=None)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--temperature", type=float, default=0.0)
    args = parser.parse_args()

    run_benchmark(
        provider=args.provider,
        limit=args.limit,
        suite=args.suite,
        datasets=args.datasets,
        output_path=args.output,
        seed=args.seed,
        temperature=args.temperature,
    )


if __name__ == "__main__":
    main()
