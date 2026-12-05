"""Pydantic schemas and JSON Schema generator for Evaluator v2 raw results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


class ExecutionRecord(BaseModel):
    status: Literal["ok", "error", "policy_blocked", "timeout", "not_executed"]
    columns: list[str] = Field(default_factory=list)
    rows: list[list[Any]] = Field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    elapsed_ms: float | None = None
    error: str | None = None
    error_type: str | None = None
    rows_sha256: str | None = None
    warnings: list[str] = Field(default_factory=list)


class StrictMetric(BaseModel):
    correct: bool
    order_matters: bool = False
    gold_rows: int = 0
    actual_rows: int = 0


class RecordMetric(BaseModel):
    status: Literal["computed", "not_computable"]
    key: list[str] | None = None
    key_source: str | None = None
    gold_records: int | None = None
    actual_records: int | None = None
    key_match: bool | None = None
    values_match: bool | None = None
    correct: bool | None = None
    reason: str | None = None


class ProjectionMetric(BaseModel):
    exact: bool
    gold_signature: list[str] = Field(default_factory=list)
    actual_signature: list[str] = Field(default_factory=list)
    required_recall: float = 0.0
    extra_rate: float = 0.0
    required_columns: list[str] = Field(default_factory=list)
    required_columns_covered: bool | None = None


class ColumnNameMetric(BaseModel):
    exact: bool
    normalized: bool
    alias_normalized: bool = False
    gold_columns: list[str] = Field(default_factory=list)
    actual_columns: list[str] = Field(default_factory=list)


class SemanticMetric(BaseModel):
    status: str = "not_audited"
    correct: bool | None = None
    reason: str | None = None
    reviewed: bool = False
    audit_flags: list[str] = Field(default_factory=list)


class QuestionMetrics(BaseModel):
    strict: StrictMetric
    record: RecordMetric
    projection: ProjectionMetric
    column_names: ColumnNameMetric
    semantic: SemanticMetric


class FailureClassification(BaseModel):
    primary_category: str
    secondary_categories: list[str] = Field(default_factory=list)
    root_cause: str = ""
    evidence: list[str] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)


class QuestionMetadata(BaseModel):
    db_url: str | None = None
    dialect: str | None = None
    record_key: list[str] = Field(default_factory=list)
    alternate_keys: list[list[str]] = Field(default_factory=list)
    required_columns: list[str] = Field(default_factory=list)
    order_matters: bool = False
    acceptable_aliases: dict[str, list[str]] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    evidence: str | None = None
    gold_provenance: dict[str, Any] = Field(default_factory=dict)


class TimingBreakdown(BaseModel):
    generation_ms: float | None = None
    gold_execution_ms: float | None = None
    model_execution_ms: float | None = None
    total_ms: float | None = None


class QuestionEvaluationRecord(BaseModel):
    id: str
    dataset: str | None = None
    source: str
    db_id: str | None = None
    dialect: str | None = None
    provider: str | None = None
    question: str
    gold_sql: str
    generated_sql: str | None = None
    status: Literal["passed", "incorrect", "model_error", "reference_error", "setup_error"]
    correct: bool
    gold_execution: ExecutionRecord
    model_execution: ExecutionRecord
    metrics: QuestionMetrics | None = None
    failure_classification: FailureClassification | None = None
    audit_flags: list[str] = Field(default_factory=list)
    audit_evidence: list[dict[str, Any]] = Field(default_factory=list)
    metadata: QuestionMetadata = Field(default_factory=QuestionMetadata)
    timings: TimingBreakdown = Field(default_factory=TimingBreakdown)
    error: str | None = None


class BenchmarkReport(BaseModel):
    schema_version: str = "2.0.0"
    run_id: str
    timestamp_utc: str
    benchmark: str
    provider: str | None = None
    model_name: str | None = None
    model_params: dict[str, Any] = Field(default_factory=dict)
    prompt_version: str | None = None
    prompt_hash: str | None = None
    dataset_hash: str | None = None
    code_hash: str | None = None
    seed: int | None = None
    total_questions: int
    evaluated_questions: int
    correct: int
    incorrect: int
    reference_errors: int = 0
    setup_errors: int = 0
    execution_accuracy: float
    metrics_summary: dict[str, Any] = Field(default_factory=dict)
    audit_summary: dict[str, Any] = Field(default_factory=dict)
    failure_counts: dict[str, int] = Field(default_factory=dict)
    results: list[QuestionEvaluationRecord] = Field(default_factory=list)


def export_json_schema(output_path: str | Path | None = None) -> dict:
    schema = BenchmarkReport.model_json_schema()
    if output_path is not None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(schema, indent=2), encoding="utf-8")
    return schema
