"""Phase 6: Stratified cross-dataset validation, difficulty breakdown, and smoke validation."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import sqlglot
from sqlglot import exp

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from evaluation.benchmark_runner import evaluate_question
from evaluation.dataset_cli import smoke_test_datasets
from evaluation.dataset_registry import (
    dataset_hash,
    get_dataset_definition,
    load_records,
)
from evaluation.evaluator_v2 import build_report, evaluate_from_executions
from evaluation.metrics import aggregate_metrics
from evaluation.reproducibility import compute_code_hash
from app.agent.sql_generator import PROMPT_VERSION, build_prompt_metadata
from app.sql_engine.sql_executor import execute_sql


def classify_sql_difficulty(sql: str, dialect: str = "sqlite", explicit_difficulty: str | None = None) -> str:
    """Classify query difficulty generically using explicit label or SQL AST complexity."""

    if explicit_difficulty:
        return str(explicit_difficulty).strip().lower()

    try:
        ast = sqlglot.parse_one(sql, read=dialect)
    except Exception:
        return "unknown"

    joins = len(list(ast.find_all(exp.Join)))
    subqueries = len(list(ast.find_all(exp.Subquery)))
    set_ops = len(list(ast.find_all((exp.Union, exp.Intersect, exp.Except))))
    has_group = ast.find(exp.Group) is not None
    has_having = ast.find(exp.Having) is not None
    has_order = ast.find(exp.Order) is not None
    has_limit = ast.args.get("limit") is not None

    score = joins + (2 * subqueries) + (2 * set_ops) + int(has_group) + int(has_having) + int(has_order and has_limit)
    if score == 0:
        return "simple"
    if score <= 2:
        return "moderate"
    if score <= 4:
        return "challenging"
    return "extra"


def stratify_records(
    dataset_name: str,
    *,
    per_db: int = 1,
    max_total: int | None = None,
) -> list[dict[str, Any]]:
    """Select a stratified sample covering every database and difficulty level."""

    records = load_records(dataset_name)
    by_db: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        raw_diff = (rec.get("raw") or {}).get("difficulty")
        diff = classify_sql_difficulty(rec["gold_sql"], rec.get("dialect", "sqlite"), raw_diff)
        rec = {**rec, "difficulty": diff}
        by_db[rec["db_id"]].append(rec)

    difficulty_order = {"simple": 0, "moderate": 1, "challenging": 2, "extra": 3}
    selected: list[dict[str, Any]] = []
    for db_index, db_id in enumerate(sorted(by_db.keys())):
        db_items = by_db[db_id]
        by_diff: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in db_items:
            by_diff[item["difficulty"]].append(item)
        diff_keys = sorted(by_diff.keys(), key=lambda d: (difficulty_order.get(d, 99), d))
        taken = 0
        idx = db_index % len(diff_keys) if diff_keys else 0
        while taken < per_db and any(by_diff.values()):
            key = diff_keys[idx % len(diff_keys)]
            if by_diff[key]:
                selected.append(by_diff[key].pop(0))
                taken += 1
            else:
                diff_keys.remove(key)
                if not diff_keys:
                    break
                continue
            idx += 1

    if max_total is not None and len(selected) > max_total:
        selected = selected[:max_total]
    return selected


def breakdown_metrics_by_dataset_and_difficulty(
    results: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute all five independent metrics per dataset and per difficulty."""

    by_dataset: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_difficulty: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for item in results:
        ds = item.get("dataset") or item.get("source") or "unknown"
        diff = item.get("difficulty") or "unknown"
        by_dataset[ds].append(item)
        by_difficulty[diff].append(item)

    return {
        "by_dataset": {ds: aggregate_metrics(items) for ds, items in sorted(by_dataset.items())},
        "by_difficulty": {d: aggregate_metrics(items) for d, items in sorted(by_difficulty.items())},
    }


def run_cross_dataset_validation(
    *,
    provider: str = "deepseek",
    mode: str = "live",
    spider_dev_per_db: int = 1,
    bird_per_db: int = 2,
    spider_train_per_db: int = 0,
    include_holdout: bool = True,
    smoke_datasets: list[str] | None = None,
    seed: int = 42,
    temperature: float = 0.0,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run stratified cross-dataset validation across Spider, BIRD, and holdout sets."""

    smoke = smoke_test_datasets(dataset_names=smoke_datasets)
    excluded_datasets = {}
    for ds_name in ("spider_test",):
        defn = get_dataset_definition(ds_name)
        if not defn.get("available", True):
            excluded_datasets[ds_name] = defn.get("excluded_reason")

    suite_records: list[dict[str, Any]] = []
    suite_records.extend(stratify_records("spider_dev", per_db=spider_dev_per_db))
    suite_records.extend(stratify_records("bird_mini_dev", per_db=bird_per_db))
    if spider_train_per_db > 0:
        suite_records.extend(stratify_records("spider_train", per_db=spider_train_per_db))
    if include_holdout:
        for ds in ("company_validation", "company_final_test"):
            for rec in load_records(ds):
                rec = {**rec, "difficulty": classify_sql_difficulty(rec["gold_sql"], rec.get("dialect", "postgres"))}
                suite_records.append(rec)

    evaluated_items: list[dict[str, Any]] = []
    eval_objects = []
    last_gen_meta: dict[str, Any] = {}

    for rec in suite_records:
        if mode == "gold_smoke":
            # Gold-only read-only execution validation (zero LLM cost)
            from evaluation.dataset_registry import resolve_record_database_url
            db_url = resolve_record_database_url(rec)
            res = execute_sql(rec["gold_sql"], db_url, max_rows=100000, pii_mode="allow")
            exec_rec = {"status": "ok", **res}
            eval_obj = evaluate_from_executions(
                record=rec,
                generated_sql=rec["gold_sql"],
                gold_execution=exec_rec,
                model_execution=exec_rec,
                provider="gold_reference",
                generation_ms=0.0,
            )
        else:
            eval_obj, gen_meta = evaluate_question(
                rec,
                provider=provider,
                pii_mode="allow",
                temperature=temperature,
                seed=seed,
            )
            if gen_meta:
                last_gen_meta = gen_meta

        eval_objects.append(eval_obj)
        dumped = eval_obj.model_dump()
        dumped["difficulty"] = rec["difficulty"]
        evaluated_items.append(dumped)

    used_datasets = sorted({r["dataset"] for r in suite_records})
    ds_hashes = {d: dataset_hash(d) for d in used_datasets}
    combined_ds_hash = hashlib.sha256(
        json.dumps(ds_hashes, sort_keys=True).encode("utf-8")
    ).hexdigest()
    prompt_meta = build_prompt_metadata()

    report = build_report(
        benchmark_name="cross_dataset_validation",
        evaluated_records=eval_objects,
        provider=provider if mode != "gold_smoke" else "gold_reference",
        model_name=last_gen_meta.get("model_name"),
        model_params={"temperature": temperature, "seed": seed, "mode": mode},
        prompt_version=PROMPT_VERSION,
        prompt_hash=last_gen_meta.get("prompt_hash") or prompt_meta["prompt_template_hash"],
        dataset_hash=combined_ds_hash,
        code_hash=compute_code_hash(),
        seed=seed,
    )

    breakdown = breakdown_metrics_by_dataset_and_difficulty(evaluated_items)
    payload = report.model_dump()
    payload["difficulty_results"] = evaluated_items
    payload["breakdown"] = breakdown
    payload["database_smoke_test"] = smoke
    payload["excluded_datasets"] = excluded_datasets

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Phase 6 Cross-Dataset Validation")
    parser.add_argument("--provider", default="deepseek", choices=["deepseek", "ollama"])
    parser.add_argument("--mode", default="live", choices=["live", "gold_smoke"])
    parser.add_argument("--spider-dev-per-db", type=int, default=1)
    parser.add_argument("--bird-per-db", type=int, default=2)
    parser.add_argument("--spider-train-per-db", type=int, default=0)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", default="evaluation/runs/phase6_cross_dataset.json")
    args = parser.parse_args()

    res = run_cross_dataset_validation(
        provider=args.provider,
        mode=args.mode,
        spider_dev_per_db=args.spider_dev_per_db,
        bird_per_db=args.bird_per_db,
        spider_train_per_db=args.spider_train_per_db,
        seed=args.seed,
        output_path=args.output,
    )
    print("Smoke DBs passed:", res["database_smoke_test"]["unique_databases_passed"], "/", res["database_smoke_test"]["unique_databases_tested"])
    print("Excluded datasets:", res["excluded_datasets"])
    print("Breakdown:", json.dumps(res["breakdown"], indent=2))


if __name__ == "__main__":
    main()
