"""Phase 3 tests: dataset manifest, adapter interface, shared URL resolver, and smoke tests."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from evaluation.dataset_cli import smoke_test_datasets
from evaluation.dataset_registry import (
    dataset_hash,
    list_database_ids,
    list_datasets,
    load_records,
    resolve_record_database_url,
)
from evaluation.recovery_evaluator import get_database_url as recovery_get_url

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_manifest_loads_all_166_spider_11_bird_and_company():
    available = set(list_datasets(only_available=True))
    assert {"spider_dev", "spider_train", "spider_train_others", "bird_mini_dev", "company_dev", "company_validation", "company_final_test"}.issubset(available)

    spider_dbs = (
        set(list_database_ids("spider_dev"))
        | set(list_database_ids("spider_train"))
        | set(list_database_ids("spider_train_others"))
    )
    assert len(spider_dbs) == 166

    bird_dbs = set(list_database_ids("bird_mini_dev"))
    assert len(bird_dbs) == 11

    comp_recs = load_records("company_final_test")
    assert len(comp_recs) == 30
    assert comp_recs[0]["metadata"]["record_key"] == ["order_id"]
    assert comp_recs[0]["metadata"]["gold_provenance"]


def test_adding_new_sqlite_dataset_requires_only_manifest_json(tmp_path: Path):
    # Create a brand-new SQLite database + questions + manifest without any code changes
    db_dir = tmp_path / "dbs" / "inventory_db"
    db_dir.mkdir(parents=True)
    db_file = db_dir / "inventory_db.sqlite"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE widgets (widget_id INTEGER PRIMARY KEY, label TEXT, qty INTEGER)")
    conn.execute("INSERT INTO widgets VALUES (1, 'Gear', 10), (2, 'Bolt', 25)")
    conn.commit()
    conn.close()

    q_path = tmp_path / "questions.json"
    q_path.write_text(
        json.dumps(
            [
                {
                    "qid": "inv_001",
                    "prompt": "Count widgets",
                    "expected": "SELECT COUNT(*) FROM widgets",
                    "db": "inventory_db",
                }
            ]
        ),
        encoding="utf-8",
    )

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "version": 2,
                "datasets": {
                    "custom_inventory": {
                        "adapter": "sqlite_directory",
                        "source": "custom_inventory",
                        "dialect": "sqlite",
                        "questions_path": str(q_path),
                        "db_root": str(tmp_path / "dbs"),
                        "db_file": "{db_id}/{db_id}.sqlite",
                        "id_field": "qid",
                        "question_field": "prompt",
                        "gold_field": "expected",
                        "db_id_field": "db",
                        "required_columns": ["count"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    records = load_records("custom_inventory", manifest_path=manifest_path)
    assert len(records) == 1
    assert records[0]["id"] == "inv_001"
    assert resolve_record_database_url(records[0]) == recovery_get_url(records[0])
    assert dataset_hash("custom_inventory", manifest_path=manifest_path)

    smoke = smoke_test_datasets(["custom_inventory"], manifest_path=manifest_path)
    assert smoke["unique_databases_passed"] == 1
    assert smoke["unique_databases_failed"] == 0


def test_smoke_test_passes_for_all_sqlite_manifest_datasets():
    report = smoke_test_datasets(["spider_dev", "spider_train", "spider_train_others", "bird_mini_dev"])
    assert report["unique_databases_tested"] == 177
    assert report["unique_databases_passed"] == 177
    assert report["unique_databases_failed"] == 0
