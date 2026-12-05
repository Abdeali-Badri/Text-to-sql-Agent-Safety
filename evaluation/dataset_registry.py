"""Manifest-driven dataset abstraction, adapter interface, and shared URL resolver.

All dataset paths, dialects, URLs, and per-question semantics live in
evaluation/datasets/manifest.json and per-dataset metadata files.
Adding a SQLite or PostgreSQL dataset requires zero Python code changes.
"""

from __future__ import annotations

import hashlib
import json
import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "manifest.json"


def _resolve_path(path_value: str) -> Path:
    path = Path(path_value)
    return path if path.is_absolute() else PROJECT_ROOT / path


def _resolve_url_token(url_or_token: str | None) -> str | None:
    if not url_or_token:
        return None
    if url_or_token.startswith("env:"):
        env_var = url_or_token.split(":", 1)[1].strip()
        return os.getenv(env_var)
    return url_or_token


class DatasetAdapter(ABC):
    """Abstract adapter interface for manifest-configured datasets."""

    def __init__(self, dataset_name: str, definition: dict[str, Any]):
        self.dataset_name = dataset_name
        self.definition = definition

    @abstractmethod
    def resolve_database_url(
        self,
        db_id: str,
        question_meta: dict[str, Any] | None = None,
    ) -> tuple[str | None, str | None]:
        """Return (database_url, setup_error) for one database identifier."""

    @abstractmethod
    def discover_database_ids(self, records: list[dict[str, Any]] | None = None) -> list[str]:
        """List available database IDs for this dataset."""


class SqliteDirectoryAdapter(DatasetAdapter):
    """Adapter for directory-structured SQLite benchmarks (e.g. {db_root}/{db_id}/{db_id}.sqlite)."""

    def resolve_database_url(
        self,
        db_id: str,
        question_meta: dict[str, Any] | None = None,
    ) -> tuple[str | None, str | None]:
        explicit = _resolve_url_token((question_meta or {}).get("db_url"))
        if explicit and not explicit.startswith("env:"):
            return explicit, None
        db_root = _resolve_path(self.definition["db_root"])
        db_file = self.definition.get("db_file", "{db_id}/{db_id}.sqlite")
        db_path = db_root / db_file.format(db_id=db_id)
        if not db_path.exists():
            return None, f"Database file not found: {db_path}"
        return f"sqlite:///{db_path.as_posix()}", None

    def discover_database_ids(self, records: list[dict[str, Any]] | None = None) -> list[str]:
        if records is not None:
            return sorted({r["db_id"] for r in records if r.get("db_url")})
        db_root = _resolve_path(self.definition["db_root"])
        if not db_root.exists():
            return []
        db_file = self.definition.get("db_file", "{db_id}/{db_id}.sqlite")
        found = []
        for entry in sorted(db_root.iterdir()):
            if entry.is_dir():
                candidate = db_root / db_file.format(db_id=entry.name)
                if candidate.exists():
                    found.append(entry.name)
        return found


class DatabaseUrlAdapter(DatasetAdapter):
    """Adapter for single-database URL/env datasets (e.g. PostgreSQL or single SQLite URL)."""

    def resolve_database_url(
        self,
        db_id: str,
        question_meta: dict[str, Any] | None = None,
    ) -> tuple[str | None, str | None]:
        load_dotenv(PROJECT_ROOT / ".env")
        readonly_env = self.definition.get("readonly_database_url_env")
        if readonly_env:
            ro_val = os.getenv(readonly_env)
            if ro_val:
                return ro_val, None

        meta_url = _resolve_url_token((question_meta or {}).get("db_url"))
        if meta_url:
            return meta_url, None

        if self.definition.get("db_url"):
            direct = _resolve_url_token(self.definition["db_url"])
            if direct:
                return direct, None

        env_var = self.definition.get("database_url_env")
        if env_var:
            value = os.getenv(env_var)
            if not value:
                return None, f"Environment variable not set: {env_var}"
            return value, None

        return None, f"No database URL configured for dataset {self.dataset_name}"

    def discover_database_ids(self, records: list[dict[str, Any]] | None = None) -> list[str]:
        if records:
            return sorted({r["db_id"] for r in records if r.get("db_id")})
        fixed = self.definition.get("db_id")
        return [fixed] if fixed else []


ADAPTER_CLASSES: dict[str, type[DatasetAdapter]] = {
    "sqlite_directory": SqliteDirectoryAdapter,
    "postgres_env": DatabaseUrlAdapter,
    "database_url": DatabaseUrlAdapter,
}


def get_adapter(dataset_name: str, definition: dict[str, Any]) -> DatasetAdapter:
    adapter_name = definition.get("adapter")
    if not adapter_name:
        if definition.get("database_url_env") or definition.get("db_url"):
            adapter_name = "database_url"
        else:
            adapter_name = "sqlite_directory"
    adapter_cls = ADAPTER_CLASSES.get(adapter_name)
    if adapter_cls is None:
        raise ValueError(f"Unsupported dataset adapter: {adapter_name}")
    return adapter_cls(dataset_name, definition)


def load_manifest(manifest_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(manifest_path) if manifest_path else DEFAULT_MANIFEST_PATH
    if not path.exists():
        raise FileNotFoundError(f"Dataset manifest not found: {path}")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(manifest.get("datasets"), dict):
        raise ValueError("Manifest must contain a 'datasets' object")
    return manifest


def list_datasets(
    manifest_path: str | Path | None = None,
    *,
    only_available: bool = False,
) -> list[str]:
    datasets = load_manifest(manifest_path)["datasets"]
    if only_available:
        return sorted(
            name for name, defn in datasets.items() if defn.get("available", True)
        )
    return sorted(datasets)


def get_suite_datasets(
    suite_name: str,
    manifest_path: str | Path | None = None,
) -> list[str]:
    manifest = load_manifest(manifest_path)
    suites = manifest.get("suites") or {}
    if suite_name not in suites:
        raise ValueError(f"Unknown dataset suite: {suite_name}")
    return list(suites[suite_name])


def get_dataset_definition(
    dataset_name: str,
    manifest_path: str | Path | None = None,
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    if dataset_name not in manifest["datasets"]:
        raise ValueError(f"Unknown dataset: {dataset_name}")
    return manifest["datasets"][dataset_name]


def _load_questions(definition: dict[str, Any]) -> list[dict[str, Any]]:
    path = _resolve_path(definition["questions_path"])
    if not path.exists():
        raise FileNotFoundError(f"Questions not found: {path}")
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError(f"Questions must be a JSON list: {path}")
    return records


def _load_metadata(definition: dict[str, Any]) -> dict[str, Any]:
    path_value = definition.get("metadata_path")
    if not path_value:
        return {}
    path = _resolve_path(path_value)
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _merge_question_metadata(
    definition: dict[str, Any],
    raw: dict[str, Any],
    sidecar_meta: dict[str, Any],
    db_url: str | None,
    dialect: str,
    evidence: Any,
) -> dict[str, Any]:
    merged: dict[str, Any] = {
        "db_url": sidecar_meta.get("db_url") or raw.get("db_url") or db_url,
        "dialect": sidecar_meta.get("dialect") or raw.get("dialect") or dialect,
        "record_key": list(sidecar_meta.get("record_key") or raw.get("record_key") or definition.get("record_key") or []),
        "alternate_keys": list(sidecar_meta.get("alternate_keys") or raw.get("alternate_keys") or definition.get("alternate_keys") or []),
        "required_columns": list(sidecar_meta.get("required_columns") or raw.get("required_columns") or definition.get("required_columns") or []),
        "order_matters": bool(
            sidecar_meta.get(
                "order_matters",
                raw.get("order_matters", definition.get("order_matters", False)),
            )
        ),
        "acceptable_aliases": dict(
            sidecar_meta.get("acceptable_aliases")
            or raw.get("acceptable_aliases")
            or definition.get("acceptable_aliases")
            or {}
        ),
        "tags": list(sidecar_meta.get("tags") or raw.get("tags") or definition.get("tags") or []),
        "evidence": sidecar_meta.get("evidence") if sidecar_meta.get("evidence") is not None else evidence,
        "gold_provenance": dict(
            sidecar_meta.get("gold_provenance")
            or raw.get("gold_provenance")
            or definition.get("gold_provenance")
            or {}
        ),
    }
    if "audit" in sidecar_meta:
        merged["audit"] = sidecar_meta["audit"]
    if "audit_flags" in sidecar_meta:
        merged["audit_flags"] = sidecar_meta["audit_flags"]
    return merged


def load_records(
    dataset_name: str,
    limit: int | None = None,
    ids: list[str] | None = None,
    manifest_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Load normalized records for a manifest dataset."""

    load_dotenv(PROJECT_ROOT / ".env")
    definition = get_dataset_definition(dataset_name, manifest_path)
    adapter = get_adapter(dataset_name, definition)
    raw_records = _load_questions(definition)
    metadata_map = _load_metadata(definition)

    question_field = definition.get("question_field", "question")
    gold_field = definition.get("gold_field", "gold_sql")
    db_id_field = definition.get("db_id_field", "db_id")
    id_field = definition.get("id_field", "id")
    evidence_field = definition.get("evidence_field", "evidence")
    source = definition.get("source", dataset_name)
    default_dialect = definition.get("dialect", "sqlite")
    fixed_db_id = definition.get("db_id")

    records = []
    for index, raw in enumerate(raw_records):
        record_id = raw.get(id_field) or f"{dataset_name}_{index:04d}"
        if ids is not None and record_id not in ids:
            continue

        db_id = raw.get(db_id_field) or fixed_db_id
        if not db_id:
            raise ValueError(f"Missing db_id for record: {record_id}")

        sidecar_meta = metadata_map.get(record_id, {}) if metadata_map else {}
        db_url, setup_error = adapter.resolve_database_url(db_id, sidecar_meta)
        evidence = raw.get(evidence_field) if evidence_field else raw.get("evidence")
        dialect = sidecar_meta.get("dialect") or raw.get("dialect") or default_dialect
        merged_meta = _merge_question_metadata(
            definition, raw, sidecar_meta, db_url, dialect, evidence
        )

        records.append(
            {
                "id": record_id,
                "question": raw[question_field],
                "gold_sql": raw[gold_field],
                "evidence": merged_meta["evidence"],
                "db_id": db_id,
                "db_url": db_url,
                "dialect": dialect,
                "source": source,
                "dataset": dataset_name,
                "metadata": merged_meta,
                "setup_error": setup_error,
                "raw": raw,
            }
        )

        if limit is not None and len(records) >= limit:
            break

    return records


def load_datasets(
    dataset_names: list[str],
    limit_per_dataset: int | None = None,
    manifest_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Load and concatenate records from multiple manifest datasets."""

    all_records: list[dict[str, Any]] = []
    for name in dataset_names:
        all_records.extend(
            load_records(name, limit=limit_per_dataset, manifest_path=manifest_path)
        )
    return all_records


def resolve_record_database_url(record: dict[str, Any]) -> str:
    """Single shared URL resolver used by benchmark, recovery, audit, and CLI."""

    if record.get("db_url"):
        resolved = _resolve_url_token(record["db_url"])
        if resolved:
            return resolved
    meta_url = _resolve_url_token((record.get("metadata") or {}).get("db_url"))
    if meta_url:
        return meta_url
    if record.get("setup_error"):
        raise FileNotFoundError(record["setup_error"])
    raise ValueError(f"No database URL available for {record.get('id')}")


def list_database_ids(
    dataset_name: str,
    manifest_path: str | Path | None = None,
) -> list[str]:
    definition = get_dataset_definition(dataset_name, manifest_path)
    adapter = get_adapter(dataset_name, definition)
    if definition.get("adapter", "").startswith("sqlite") or definition.get("db_root"):
        return adapter.discover_database_ids()
    records = load_records(dataset_name, manifest_path=manifest_path)
    return adapter.discover_database_ids(records)


def dataset_hash(
    dataset_name: str,
    manifest_path: str | Path | None = None,
) -> str:
    definition = get_dataset_definition(dataset_name, manifest_path)
    path = _resolve_path(definition["questions_path"])
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    meta_path = definition.get("metadata_path")
    if meta_path and _resolve_path(meta_path).exists():
        digest.update(_resolve_path(meta_path).read_bytes())
    digest.update(json.dumps(definition, sort_keys=True).encode("utf-8"))
    return digest.hexdigest()
