"""Phase 1 tests: Evaluator v2, raw schema, 5 independent metrics, failure evidence, and gold audit."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from evaluation.evaluator import compare_results
from evaluation.evaluator_v2 import evaluate_from_executions, recompute_report_offline
from evaluation.gold_audit import audit_dataset
from evaluation.metrics import compute_question_metrics
from evaluation.schemas import BenchmarkReport

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_phase1_baseline_outputs_and_offline_recompute():
    eval_path = PROJECT_ROOT / "evaluation" / "audits" / "phase1_baseline_eval_v2.json"
    audit_path = PROJECT_ROOT / "evaluation" / "audits" / "phase1_gold_audit.json"
    schema_path = PROJECT_ROOT / "evaluation" / "schemas" / "raw_result.schema.json"

    assert eval_path.exists()
    assert audit_path.exists()
    assert schema_path.exists()

    raw = json.loads(eval_path.read_text(encoding="utf-8"))
    report = BenchmarkReport.model_validate(raw)

    assert report.total_questions == 30
    assert report.evaluated_questions == 30
    assert report.correct == 13
    assert report.incorrect == 17
    assert report.audit_summary["unclassified_failures"] == 0

    for item in report.results:
        assert item.gold_execution.status == "ok"
        assert item.model_execution.status == "ok"
        assert item.gold_execution.elapsed_ms is not None
        assert item.model_execution.elapsed_ms is not None
        assert item.metrics is not None
        if not item.correct:
            assert item.failure_classification is not None
            assert item.failure_classification.evidence

    recomputed = recompute_report_offline(eval_path)
    assert recomputed.metrics_summary == report.metrics_summary
    assert recomputed.correct == 13

    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    assert audit["final_questions"]["total_audited"] == 30
    assert audit["development_questions"]["total_audited"] == 15

    flags_by_id = {x["id"]: set(x["flags"]) for x in audit["final_questions"]["items"]}
    assert "tie_flaky" in flags_by_id["company_050"]
    assert "vacuous" in flags_by_id["company_054"]
    assert "latent" in flags_by_id["company_056"]
    assert "latent" in flags_by_id["company_057"]

    dev_flags = {x["id"]: set(x["flags"]) for x in audit["development_questions"]["items"]}
    assert "vacuous" in dev_flags["company_008"]


def test_generic_audit_detects_vacuous_tie_and_latent_on_synthetic_sqlite(tmp_path: Path):
    db_file = tmp_path / "generic_audit.sqlite"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE teams (team_id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE reviews (
            review_id INTEGER PRIMARY KEY,
            team_id INTEGER REFERENCES teams(team_id),
            review_date DATE,
            score INTEGER,
            state TEXT
        );
        INSERT INTO teams VALUES (1, 'Alpha'), (2, 'Beta');
        INSERT INTO reviews VALUES (10, 1, '2025-01-01', 90, 'active');
        INSERT INTO reviews VALUES (11, 2, '2025-01-01', 90, 'archived');
        """
    )
    conn.commit()
    conn.close()

    db_url = f"sqlite:///{db_file.as_posix()}"
    records = [
        {
            "id": "q_vac",
            "question": "Teams without deleted reviews",
            "gold_sql": "SELECT t.team_id FROM teams t WHERE NOT EXISTS (SELECT 1 FROM reviews r WHERE r.team_id = t.team_id AND r.state = 'deleted')",
            "dialect": "sqlite",
        },
        {
            "id": "q_tie",
            "question": "Top scoring team",
            "gold_sql": "SELECT team_id, score FROM reviews ORDER BY score DESC LIMIT 1",
            "dialect": "sqlite",
        },
        {
            "id": "q_lat",
            "question": "Latest review per team",
            "gold_sql": "SELECT r.team_id, r.score, r.review_date FROM reviews r",
            "dialect": "sqlite",
        },
    ]
    cands = {
        "q_lat": "SELECT r.team_id, r.score FROM reviews r JOIN (SELECT team_id, MAX(review_date) d FROM reviews GROUP BY team_id) m ON r.team_id = m.team_id AND r.review_date = m.d"
    }
    report = audit_dataset(records, lambda _: db_url, cands)
    flags = {item["id"]: set(item["flags"]) for item in report["items"]}
    assert "vacuous" in flags["q_vac"]
    assert "tie_flaky" in flags["q_tie"]
    assert "latent" in flags["q_lat"]


def test_five_metrics_remain_strictly_independent():
    metrics = compute_question_metrics(
        gold_result={"status": "ok", "columns": ["id", "total"], "rows": [[1, 100.0]]},
        actual_result={"status": "ok", "columns": ["id"], "rows": [[1]]},
        gold_sql="SELECT id, total FROM items",
        actual_sql="SELECT id FROM items",
        dialect="sqlite",
        metadata={
            "record_key": ["id"],
            "required_columns": ["id", "total"],
            "acceptable_aliases": {},
        },
    )
    assert metrics["strict"]["correct"] is False
    assert metrics["record"]["correct"] is True
    assert metrics["record"]["key_source"] == "manifest_record_key"
    assert metrics["projection"]["exact"] is False
    assert metrics["projection"]["required_columns_covered"] is False
    assert metrics["column_names"]["exact"] is False
    assert compare_results([[1, 2]], [[1, 2]], order_matters=True) is True
