"""CLI for manifest dataset discovery, inspection, and database smoke testing."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.schema.data_profiler import profile_database
from app.schema.schema_extractor import extract_schema
from app.sql_engine.dialect import detect_dialect, mask_database_url
from app.sql_engine.sql_executor import execute_sql
from evaluation.dataset_registry import (
    dataset_hash,
    get_adapter,
    get_dataset_definition,
    list_database_ids,
    list_datasets,
    load_manifest,
    load_records,
    resolve_record_database_url,
)


def _smoke_quote(ident: str) -> str:
    escaped = ident.replace('"', '""')
    return f'"{escaped}"'


def smoke_test_database(db_url: str, db_id: str) -> dict[str, Any]:
    """Run schema extraction, profiling, and a read-only SELECT smoke query on one DB."""

    dialect = detect_dialect(db_url)
    schema = extract_schema(db_url)
    tables = sorted(schema.keys())
    if not tables:
        return {
            "db_id": db_id,
            "dialect": dialect,
            "database_url": mask_database_url(db_url),
            "status": "failed",
            "error": "No tables found in database",
        }

    first_table = tables[0]
    profile = profile_database(db_url, sample_rows=5, table_names=[first_table])
    res = execute_sql(
        f"SELECT COUNT(*) AS row_count FROM {_smoke_quote(first_table)}",
        database_url=db_url,
        max_rows=5,
        timeout=10,
    )
    return {
        "db_id": db_id,
        "dialect": dialect,
        "database_url": mask_database_url(db_url),
        "status": "ok",
        "table_count": len(tables),
        "profiled_table": first_table,
        "profile_sample_rows": profile["tables"][first_table]["sample_rows"],
        "smoke_row_count": res["rows"][0][0] if res["rows"] else None,
        "elapsed_ms": res["elapsed_ms"],
    }


def smoke_test_datasets(
    dataset_names: list[str] | None = None,
    manifest_path: str | Path | None = None,
    *,
    include_unavailable: bool = False,
) -> dict[str, Any]:
    """Smoke-test every unique available database across the manifest datasets."""

    names = dataset_names or list_datasets(
        manifest_path, only_available=not include_unavailable
    )
    tested_urls: dict[str, dict[str, Any]] = {}
    dataset_summaries: dict[str, Any] = {}
    failures: list[dict[str, Any]] = []

    for name in names:
        defn = get_dataset_definition(name, manifest_path)
        if not defn.get("available", True) and not include_unavailable:
            dataset_summaries[name] = {
                "available": False,
                "excluded_reason": defn.get("excluded_reason"),
                "tested": 0,
            }
            continue

        adapter = get_adapter(name, defn)
        records = load_records(name, manifest_path=manifest_path)
        db_ids = sorted({r["db_id"] for r in records})

        ok_count = 0
        fail_count = 0
        for db_id in db_ids:
            db_url, err = adapter.resolve_database_url(db_id)
            if err or not db_url:
                fail_count += 1
                failures.append({"dataset": name, "db_id": db_id, "error": err or "Missing URL"})
                continue

            if db_url not in tested_urls:
                try:
                    tested_urls[db_url] = smoke_test_database(db_url, db_id)
                except Exception as exc:
                    tested_urls[db_url] = {
                        "db_id": db_id,
                        "database_url": mask_database_url(db_url),
                        "status": "failed",
                        "error": str(exc),
                    }
            outcome = tested_urls[db_url]
            if outcome["status"] == "ok":
                ok_count += 1
            else:
                fail_count += 1
                failures.append({"dataset": name, "db_id": db_id, "error": outcome.get("error")})

        dataset_summaries[name] = {
            "available": defn.get("available", True),
            "dialect": defn.get("dialect"),
            "questions": len(records),
            "databases": len(db_ids),
            "passed": ok_count,
            "failed": fail_count,
        }

    return {
        "unique_databases_tested": len(tested_urls),
        "unique_databases_passed": sum(1 for v in tested_urls.values() if v["status"] == "ok"),
        "unique_databases_failed": sum(1 for v in tested_urls.values() if v["status"] != "ok"),
        "datasets": dataset_summaries,
        "failures": failures,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="M4 Dataset Manifest CLI")
    parser.add_argument("--manifest", default=None, help="Path to manifest.json")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list-datasets", help="List manifest datasets and availability")

    p_dbs = sub.add_parser("list-dbs", help="List databases for a dataset")
    p_dbs.add_argument("dataset")

    p_info = sub.add_parser("info", help="Show dataset metadata and hash")
    p_info.add_argument("dataset")

    p_smoke = sub.add_parser("smoke-test", help="Run read-only smoke test on all available DBs")
    p_smoke.add_argument("--datasets", nargs="*", default=None)
    p_smoke.add_argument("--include-unavailable", action="store_true")

    args = parser.parse_args()

    if args.command == "list-datasets":
        manifest = load_manifest(args.manifest)
        out = {}
        for name in list_datasets(args.manifest):
            defn = manifest["datasets"][name]
            out[name] = {
                "adapter": defn.get("adapter"),
                "dialect": defn.get("dialect"),
                "available": defn.get("available", True),
                "excluded_reason": defn.get("excluded_reason"),
            }
        print(json.dumps(out, indent=2))
    elif args.command == "list-dbs":
        dbs = list_database_ids(args.dataset, args.manifest)
        print(json.dumps({"dataset": args.dataset, "count": len(dbs), "databases": dbs}, indent=2))
    elif args.command == "info":
        defn = get_dataset_definition(args.dataset, args.manifest)
        records = load_records(args.dataset, limit=2, manifest_path=args.manifest)
        print(
            json.dumps(
                {
                    "dataset": args.dataset,
                    "definition": defn,
                    "hash": dataset_hash(args.dataset, args.manifest),
                    "sample_record_ids": [r["id"] for r in records],
                    "sample_resolved_url": mask_database_url(resolve_record_database_url(records[0]))
                    if records and records[0].get("db_url")
                    else None,
                },
                indent=2,
            )
        )
    elif args.command == "smoke-test":
        report = smoke_test_datasets(
            dataset_names=args.datasets,
            manifest_path=args.manifest,
            include_unavailable=args.include_unavailable,
        )
        print(json.dumps(report, indent=2))
        if report["unique_databases_failed"] > 0:
            sys.exit(1)


if __name__ == "__main__":
    main()
