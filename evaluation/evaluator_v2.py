"""Evaluator v2: five independent metrics, raw-result schema, failure evidence, and gold audit."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from evaluation.dataset_registry import load_records, resolve_record_database_url
from evaluation.evaluator import serialize_rows
from evaluation.failure_analyzer import classify_failure_with_evidence
from evaluation.gold_audit import audit_dataset
from evaluation.metrics import aggregate_metrics, compute_question_metrics
from evaluation.schemas import (
    BenchmarkReport,
    ExecutionRecord,
    QuestionEvaluationRecord,
    QuestionMetadata,
    TimingBreakdown,
    export_json_schema,
)


def _sha256_rows(rows: list[list[Any]]) -> str:
    payload = json.dumps(rows, sort_keys=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _normalize_metadata(meta: dict[str, Any] | None, record: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = dict(meta or {})
    rec = record or {}
    return {
        "db_url": meta.get("db_url") or rec.get("db_url"),
        "dialect": meta.get("dialect") or rec.get("dialect"),
        "record_key": list(meta.get("record_key") or []),
        "alternate_keys": list(meta.get("alternate_keys") or []),
        "required_columns": list(meta.get("required_columns") or []),
        "order_matters": bool(meta.get("order_matters", False)),
        "acceptable_aliases": dict(meta.get("acceptable_aliases") or {}),
        "tags": list(meta.get("tags") or []),
        "evidence": meta.get("evidence") if meta.get("evidence") is not None else rec.get("evidence"),
        "gold_provenance": dict(meta.get("gold_provenance") or {}),
    }


def _to_execution_record(raw_exec: dict[str, Any] | None) -> ExecutionRecord:
    if not raw_exec:
        return ExecutionRecord(status="not_executed")
    rows = serialize_rows(raw_exec.get("rows", []))
    return ExecutionRecord(
        status=raw_exec.get("status", "ok"),
        columns=list(raw_exec.get("columns", [])),
        rows=rows,
        row_count=int(raw_exec.get("row_count", len(rows))),
        truncated=bool(raw_exec.get("truncated", False)),
        elapsed_ms=raw_exec.get("elapsed_ms"),
        error=raw_exec.get("error"),
        error_type=raw_exec.get("error_type"),
        rows_sha256=raw_exec.get("rows_sha256") or _sha256_rows(rows),
        warnings=list(raw_exec.get("warnings", [])),
    )


def evaluate_from_executions(
    record: dict[str, Any],
    generated_sql: str | None,
    gold_execution: dict[str, Any] | None,
    model_execution: dict[str, Any] | None,
    audit_item: dict[str, Any] | None = None,
    provider: str | None = None,
    generation_ms: float | None = None,
) -> QuestionEvaluationRecord:
    """Evaluate one question given raw gold and model execution records (offline-safe)."""

    meta_raw = record.get("metadata") or {}
    meta = _normalize_metadata(meta_raw, record)
    dialect = meta["dialect"] or record.get("dialect") or "sqlite"

    gold_exec = _to_execution_record(gold_execution)
    model_exec = _to_execution_record(model_execution)

    audit_entry = meta_raw.get("audit")
    audit_flags = sorted(set((audit_item or {}).get("flags", [])))
    audit_evidence = list((audit_item or {}).get("evidence", []))

    metrics = compute_question_metrics(
        gold_result=gold_exec.model_dump(),
        actual_result=model_exec.model_dump(),
        gold_sql=record["gold_sql"],
        actual_sql=generated_sql,
        dialect=dialect,
        order_matters=meta["order_matters"],
        audit_entry=audit_entry,
        metadata=meta,
        audit_flags=audit_flags,
    )

    if gold_exec.status != "ok":
        status = "reference_error"
        correct = False
    elif model_exec.status != "ok":
        status = "model_error"
        correct = False
    else:
        correct = bool(metrics["strict"]["correct"])
        status = "passed" if correct else "incorrect"

    failure_classification = None
    if not correct:
        failure_classification = classify_failure_with_evidence(
            question=record["question"],
            generated_sql=generated_sql,
            gold_sql=record["gold_sql"],
            dialect=dialect,
            gold_execution=gold_exec.model_dump(),
            model_execution=model_exec.model_dump(),
            metrics=metrics,
        )

    total_ms = round(
        sum(
            x
            for x in (generation_ms, gold_exec.elapsed_ms, model_exec.elapsed_ms)
            if x is not None
        ),
        2,
    )

    return QuestionEvaluationRecord(
        id=str(record["id"]),
        dataset=record.get("dataset"),
        source=str(record.get("source") or record.get("dataset") or "unknown"),
        db_id=record.get("db_id"),
        dialect=dialect,
        provider=provider,
        question=record["question"],
        gold_sql=record["gold_sql"],
        generated_sql=generated_sql,
        status=status,
        correct=correct,
        gold_execution=gold_exec,
        model_execution=model_exec,
        metrics=metrics,
        failure_classification=failure_classification,
        audit_flags=audit_flags,
        audit_evidence=audit_evidence,
        metadata=QuestionMetadata(**meta),
        timings=TimingBreakdown(
            generation_ms=generation_ms,
            gold_execution_ms=gold_exec.elapsed_ms,
            model_execution_ms=model_exec.elapsed_ms,
            total_ms=total_ms,
        ),
        error=model_exec.error or gold_exec.error,
    )


def build_report(
    benchmark_name: str,
    evaluated_records: list[QuestionEvaluationRecord],
    provider: str | None = None,
    model_name: str | None = None,
    model_params: dict[str, Any] | None = None,
    prompt_version: str | None = None,
    prompt_hash: str | None = None,
    dataset_hash: str | None = None,
    code_hash: str | None = None,
    seed: int | None = None,
    run_id: str | None = None,
) -> BenchmarkReport:
    total = len(evaluated_records)
    valid = [
        r for r in evaluated_records if r.status in ("passed", "incorrect", "model_error")
    ]
    correct = sum(1 for r in valid if r.correct)
    incorrect = len(valid) - correct
    ref_errors = sum(1 for r in evaluated_records if r.status == "reference_error")
    setup_errors = sum(1 for r in evaluated_records if r.status == "setup_error")
    acc = round(correct / len(valid) * 100, 2) if valid else 0.0

    serialized_items = [r.model_dump() for r in evaluated_records]
    metrics_summary = aggregate_metrics(serialized_items)

    failure_counts = Counter()
    flag_counts = Counter()
    for r in evaluated_records:
        if r.failure_classification:
            failure_counts[r.failure_classification.primary_category] += 1
        for flag in r.audit_flags:
            flag_counts[flag] += 1

    return BenchmarkReport(
        run_id=run_id or str(uuid.uuid4()),
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        benchmark=benchmark_name,
        provider=provider,
        model_name=model_name,
        model_params=dict(model_params or {}),
        prompt_version=prompt_version,
        prompt_hash=prompt_hash,
        dataset_hash=dataset_hash,
        code_hash=code_hash,
        seed=seed,
        total_questions=total,
        evaluated_questions=len(valid),
        correct=correct,
        incorrect=incorrect,
        reference_errors=ref_errors,
        setup_errors=setup_errors,
        execution_accuracy=acc,
        metrics_summary=metrics_summary,
        audit_summary={
            "flag_counts": dict(flag_counts),
            "unclassified_failures": sum(
                1 for r in evaluated_records if not r.correct and r.failure_classification is None
            ),
        },
        failure_counts=dict(failure_counts),
        results=evaluated_records,
    )


def recompute_report_offline(stored_report_path: str | Path) -> BenchmarkReport:
    """Recompute all five metrics offline from a stored raw-result JSON report."""

    raw = json.loads(Path(stored_report_path).read_text(encoding="utf-8"))
    recomputed_items: list[QuestionEvaluationRecord] = []
    for item in raw.get("results", []):
        rec = {
            "id": item["id"],
            "dataset": item.get("dataset"),
            "source": item.get("source"),
            "db_id": item.get("db_id"),
            "dialect": item.get("dialect"),
            "question": item["question"],
            "gold_sql": item["gold_sql"],
            "metadata": {
                **(item.get("metadata") or {}),
                "audit": {
                    "status": (item.get("metrics") or {}).get("semantic", {}).get("status", "not_audited"),
                    "reason": (item.get("metrics") or {}).get("semantic", {}).get("reason"),
                    "reviewed": (item.get("metrics") or {}).get("semantic", {}).get("reviewed", False),
                },
            },
        }
        audit_item = {
            "flags": item.get("audit_flags", []),
            "evidence": item.get("audit_evidence", []),
        }
        recomputed_items.append(
            evaluate_from_executions(
                record=rec,
                generated_sql=item.get("generated_sql"),
                gold_execution=item.get("gold_execution"),
                model_execution=item.get("model_execution"),
                audit_item=audit_item,
                provider=item.get("provider") or raw.get("provider"),
                generation_ms=(item.get("timings") or {}).get("generation_ms"),
            )
        )

    return build_report(
        benchmark_name=raw.get("benchmark", "offline_recomputed"),
        evaluated_records=recomputed_items,
        provider=raw.get("provider"),
        model_name=raw.get("model_name"),
        model_params=raw.get("model_params"),
        prompt_version=raw.get("prompt_version"),
        prompt_hash=raw.get("prompt_hash"),
        dataset_hash=raw.get("dataset_hash"),
        code_hash=raw.get("code_hash"),
        seed=raw.get("seed"),
        run_id=raw.get("run_id"),
    )


def evaluate_baseline_phase1(
    baseline_executions_path: str | Path,
    final_dataset_name: str = "company_final_test",
    dev_dataset_name: str = "company_dev",
    output_eval_path: str | Path | None = None,
    output_audit_path: str | Path | None = None,
) -> tuple[BenchmarkReport, dict[str, Any]]:
    """Run Phase 1 Evaluator v2 + Gold Audit without altering model/prompts."""

    project_root = Path(__file__).resolve().parents[1]
    load_dotenv(project_root / ".env")
    export_json_schema(project_root / "evaluation" / "schemas" / "raw_result.schema.json")

    baseline_doc = json.loads(Path(baseline_executions_path).read_text(encoding="utf-8"))
    exec_by_id = {item["id"]: item for item in baseline_doc["executions"]}

    final_records = load_records(final_dataset_name)
    dev_records = load_records(dev_dataset_name)

    cand_sql_by_id = {
        qid: item.get("generated_sql") for qid, item in exec_by_id.items()
    }

    final_audit = audit_dataset(final_records, resolve_record_database_url, cand_sql_by_id)
    dev_audit = audit_dataset(dev_records, resolve_record_database_url)

    final_audit_by_id = {item["id"]: item for item in final_audit["items"]}

    evaluated_records: list[QuestionEvaluationRecord] = []
    for rec in final_records:
        qid = rec["id"]
        exec_item = exec_by_id[qid]
        evaluated_records.append(
            evaluate_from_executions(
                record=rec,
                generated_sql=exec_item.get("generated_sql"),
                gold_execution=exec_item.get("gold_execution"),
                model_execution=exec_item.get("baseline_execution"),
                audit_item=final_audit_by_id.get(qid),
                provider="deepseek",
            )
        )

    report = build_report(
        benchmark_name=final_dataset_name,
        evaluated_records=evaluated_records,
        provider="deepseek",
        model_name="deepseek-flash",
    )

    audit_report = {
        "phase": "Phase 1 - Gold Audit (30 Final + 15 Development Questions)",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "final_questions": final_audit,
        "development_questions": dev_audit,
    }

    if output_eval_path:
        out = Path(output_eval_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    if output_audit_path:
        out_a = Path(output_audit_path)
        out_a.parent.mkdir(parents=True, exist_ok=True)
        out_a.write_text(json.dumps(audit_report, indent=2), encoding="utf-8")

    return report, audit_report


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    report, audit = evaluate_baseline_phase1(
        baseline_executions_path=root / "evaluation" / "baselines" / "phase0_baseline_executions.json",
        output_eval_path=root / "evaluation" / "audits" / "phase1_baseline_eval_v2.json",
        output_audit_path=root / "evaluation" / "audits" / "phase1_gold_audit.json",
    )
    print("Phase 1 Strict:", f"{report.correct}/{report.evaluated_questions} ({report.execution_accuracy}%)")
    print("Metrics Summary:", json.dumps(report.metrics_summary, indent=2))
    print("Audit Summary:", json.dumps(report.audit_summary, indent=2))
    print("Failure Counts:", json.dumps(report.failure_counts, indent=2))
