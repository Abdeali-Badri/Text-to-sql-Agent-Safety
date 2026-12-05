"""Phase 6 tests: stratified Spider/BIRD sampling, difficulty breakdown, and exclusion check."""

from __future__ import annotations

from evaluation.cross_dataset import (
    breakdown_metrics_by_dataset_and_difficulty,
    classify_sql_difficulty,
    run_cross_dataset_validation,
    stratify_records,
)
from evaluation.dataset_registry import get_dataset_definition, list_database_ids


def test_stratified_sampling_covers_all_20_spider_dev_and_11_bird_dbs():
    spider_sample = stratify_records("spider_dev", per_db=1)
    assert len({r["db_id"] for r in spider_sample}) == 20

    bird_sample = stratify_records("bird_mini_dev", per_db=2)
    assert len({r["db_id"] for r in bird_sample}) == 11
    assert {"simple", "moderate", "challenging"}.issubset({r["difficulty"] for r in bird_sample})

    spider_train_sample = stratify_records("spider_train", per_db=1)
    assert len({r["db_id"] for r in spider_train_sample}) == 140
    assert len(list_database_ids("spider_train")) == 166


def test_missing_spider_test_databases_are_explicitly_excluded():
    defn = get_dataset_definition("spider_test")
    assert defn["available"] is False
    assert "40" in defn["excluded_reason"]


def test_gold_smoke_cross_dataset_difficulty_breakdown():
    res = run_cross_dataset_validation(
        mode="gold_smoke",
        spider_dev_per_db=1,
        bird_per_db=1,
        include_holdout=False,
        smoke_datasets=["spider_dev", "bird_mini_dev"],
    )
    assert res["database_smoke_test"]["unique_databases_failed"] == 0
    assert "spider_dev" in res["breakdown"]["by_dataset"]
    assert "bird_mini_dev" in res["breakdown"]["by_dataset"]
    assert len(res["breakdown"]["by_difficulty"]) >= 2
    assert res["excluded_datasets"].get("spider_test")

    # Verify SQL difficulty classifier handles varying AST shapes
    assert classify_sql_difficulty("SELECT name FROM t", "sqlite") == "simple"
    assert classify_sql_difficulty(
        "SELECT a.id FROM a JOIN b ON a.id = b.id GROUP BY a.id", "sqlite"
    ) == "moderate"
