"""Reproducibility verification, code hashing, and deterministic rerun comparison."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from evaluation.evaluator_v2 import recompute_report_offline
from evaluation.schemas import BenchmarkReport

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def compute_code_hash(project_root: str | Path | None = None) -> str:
    """Compute a deterministic SHA-256 hash over application, evaluation, and manifest code."""

    root = Path(project_root) if project_root else PROJECT_ROOT
    digest = hashlib.sha256()

    files: list[Path] = []
    for folder in ("app", "evaluation"):
        base = root / folder
        if base.exists():
            for path in sorted(base.rglob("*.py")):
                if "__pycache__" not in path.parts:
                    files.append(path)

    for extra in (
        root / "pyproject.toml",
        root / "evaluation" / "datasets" / "manifest.json",
    ):
        if extra.exists():
            files.append(extra)

    for file_path in sorted(set(files)):
        rel = file_path.relative_to(root).as_posix()
        digest.update(rel.encode("utf-8"))
        digest.update(file_path.read_bytes())

    return digest.hexdigest()


def verify_report_completeness(report_path: str | Path) -> dict[str, Any]:
    """Verify full telemetry, metadata completeness, and offline 5-metric recomputability."""

    path = Path(report_path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    report = BenchmarkReport.model_validate(raw)

    missing_top_level = [
        field
        for field in (
            "run_id",
            "timestamp_utc",
            "provider",
            "model_name",
            "prompt_version",
            "prompt_hash",
            "dataset_hash",
            "code_hash",
        )
        if not getattr(report, field)
    ]
    if report.seed is None:
        missing_top_level.append("seed")
    if not report.model_params:
        missing_top_level.append("model_params")

    missing_question_fields: list[dict[str, Any]] = []
    for item in report.results:
        missing: list[str] = []
        if not item.dialect:
            missing.append("dialect")
        if item.gold_execution.elapsed_ms is None:
            missing.append("gold_execution.elapsed_ms")
        if item.model_execution.status == "ok" and item.model_execution.elapsed_ms is None:
            missing.append("model_execution.elapsed_ms")
        if item.metrics is None:
            missing.append("metrics")
        if item.metadata is None:
            missing.append("metadata")
        elif not item.metadata.dialect:
            missing.append("metadata.dialect")
        if item.timings.total_ms is None:
            missing.append("timings.total_ms")
        if not item.correct and item.failure_classification is None:
            missing.append("failure_classification")
        if missing:
            missing_question_fields.append({"id": item.id, "missing": missing})

    recomputed = recompute_report_offline(path)
    offline_matches = (
        recomputed.metrics_summary == report.metrics_summary
        and recomputed.correct == report.correct
        and recomputed.execution_accuracy == report.execution_accuracy
    )

    return {
        "report_path": str(path),
        "total_questions": report.total_questions,
        "missing_top_level": missing_top_level,
        "missing_question_fields": missing_question_fields,
        "offline_recomputation_matches": offline_matches,
        "auditable_without_model": (
            not missing_top_level
            and not missing_question_fields
            and offline_matches
        ),
    }


def compare_runs(
    run_a_path: str | Path,
    run_b_path: str | Path,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compare two benchmark runs for SQL/result determinism and variance."""

    run_a = BenchmarkReport.model_validate(
        json.loads(Path(run_a_path).read_text(encoding="utf-8"))
    )
    run_b = BenchmarkReport.model_validate(
        json.loads(Path(run_b_path).read_text(encoding="utf-8"))
    )

    b_by_id = {item.id: item for item in run_b.results}
    identical_sql = 0
    identical_results = 0
    identical_strict = 0
    variances: list[dict[str, Any]] = []

    for item_a in run_a.results:
        item_b = b_by_id.get(item_a.id)
        if item_b is None:
            variances.append({"id": item_a.id, "reason": "missing_in_run_b"})
            continue

        sql_same = (item_a.generated_sql or "").strip() == (item_b.generated_sql or "").strip()
        rows_same = (
            item_a.model_execution.rows_sha256 == item_b.model_execution.rows_sha256
            and item_a.model_execution.status == item_b.model_execution.status
        )
        strict_same = item_a.correct == item_b.correct

        if sql_same:
            identical_sql += 1
        if rows_same:
            identical_results += 1
        if strict_same:
            identical_strict += 1

        if not (sql_same and rows_same and strict_same):
            variances.append(
                {
                    "id": item_a.id,
                    "sql_identical": sql_same,
                    "results_identical": rows_same,
                    "strict_identical": strict_same,
                    "run_a_sql": item_a.generated_sql,
                    "run_b_sql": item_b.generated_sql,
                    "run_a_correct": item_a.correct,
                    "run_b_correct": item_b.correct,
                }
            )

    total = len(run_a.results)
    report = {
        "compared_at_utc": datetime.now(timezone.utc).isoformat(),
        "run_a": {
            "run_id": run_a.run_id,
            "path": str(run_a_path),
            "provider": run_a.provider,
            "model_name": run_a.model_name,
            "seed": run_a.seed,
            "prompt_hash": run_a.prompt_hash,
            "dataset_hash": run_a.dataset_hash,
            "code_hash": run_a.code_hash,
            "strict_accuracy": run_a.execution_accuracy,
        },
        "run_b": {
            "run_id": run_b.run_id,
            "path": str(run_b_path),
            "provider": run_b.provider,
            "model_name": run_b.model_name,
            "seed": run_b.seed,
            "prompt_hash": run_b.prompt_hash,
            "dataset_hash": run_b.dataset_hash,
            "code_hash": run_b.code_hash,
            "strict_accuracy": run_b.execution_accuracy,
        },
        "identical_inputs": (
            run_a.provider == run_b.provider
            and run_a.model_name == run_b.model_name
            and run_a.seed == run_b.seed
            and run_a.prompt_hash == run_b.prompt_hash
            and run_a.dataset_hash == run_b.dataset_hash
            and run_a.code_hash == run_b.code_hash
        ),
        "total_compared": total,
        "identical_sql_count": identical_sql,
        "identical_results_count": identical_results,
        "identical_strict_count": identical_strict,
        "variance_count": len(variances),
        "variances": variances,
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="M4 Reproducibility & Audit Verifier")
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify report telemetry and offline recomputability")
    p_verify.add_argument("report_path")

    p_cmp = sub.add_parser("compare", help="Compare two stored benchmark runs")
    p_cmp.add_argument("run_a")
    p_cmp.add_argument("run_b")
    p_cmp.add_argument("--output", default=None)

    args = parser.parse_args()
    if args.command == "verify":
        print(json.dumps(verify_report_completeness(args.report_path), indent=2))
    elif args.command == "compare":
        print(json.dumps(compare_runs(args.run_a, args.run_b, args.output), indent=2))


if __name__ == "__main__":
    main()
