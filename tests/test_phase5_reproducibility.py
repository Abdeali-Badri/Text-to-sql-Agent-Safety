"""Phase 5 tests: offline recomputability, metadata completeness, and rerun comparison."""

from __future__ import annotations

import json
from pathlib import Path

from evaluation.reproducibility import (
    compare_runs,
    compute_code_hash,
    verify_report_completeness,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_code_hash_is_deterministic():
    h1 = compute_code_hash(PROJECT_ROOT)
    h2 = compute_code_hash(PROJECT_ROOT)
    assert h1 == h2
    assert len(h1) == 64


def test_phase5_saved_runs_are_complete_and_auditable_offline():
    run_a = PROJECT_ROOT / "evaluation" / "runs" / "phase5_run_a.json"
    run_b = PROJECT_ROOT / "evaluation" / "runs" / "phase5_run_b.json"
    cmp_path = PROJECT_ROOT / "evaluation" / "runs" / "phase5_rerun_comparison.json"

    assert run_a.exists()
    assert run_b.exists()
    assert cmp_path.exists()

    v_a = verify_report_completeness(run_a)
    v_b = verify_report_completeness(run_b)
    assert v_a["missing_top_level"] == []
    assert v_a["missing_question_fields"] == []
    assert v_a["offline_recomputation_matches"] is True
    assert v_a["auditable_without_model"] is True
    assert v_b["auditable_without_model"] is True

    cmp_data = compare_runs(run_a, run_b)
    assert cmp_data["identical_inputs"] is True
    assert cmp_data["total_compared"] == 15
    assert cmp_data["identical_sql_count"] + cmp_data["variance_count"] == 15
