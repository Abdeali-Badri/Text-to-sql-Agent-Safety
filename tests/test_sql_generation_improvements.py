"""General, schema-independent regression tests for SQL generation accuracy improvements."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest

from app.agent.sql_generator import (
    DIALECT_CAPABILITIES,
    build_sql_prompt,
    format_profile,
    generate_sql_with_metadata,
    parse_structured_response,
    summarize_schema_relationships,
    verify_sql_semantics,
)
from app.schema.data_profiler import profile_database
from app.schema.schema_extractor import extract_schema
from app.security.errors import PolicyError


def _create_diverse_org_dbs(tmp_path: Path) -> tuple[str, str]:
    """Create two structurally distinct unfamiliar schemas expressing the same domain concepts."""
    db_a = tmp_path / "org_compact.sqlite"
    conn_a = sqlite3.connect(db_a)
    conn_a.executescript(
        """
        CREATE TABLE units (
            dept_code TEXT PRIMARY KEY,
            unit_label TEXT NOT NULL
        );
        CREATE TABLE workers (
            worker_num INTEGER PRIMARY KEY,
            emp_name TEXT NOT NULL,
            dept_code TEXT REFERENCES units(dept_code),
            work_email TEXT,
            employment_state TEXT
        );
        CREATE TABLE payroll_entries (
            entry_seq INTEGER PRIMARY KEY,
            worker_num INTEGER REFERENCES workers(worker_num),
            monthly_pay REAL NOT NULL,
            pay_month TEXT
        );
        INSERT INTO units VALUES ('D1', 'Platform'), ('D2', 'Analytics');
        INSERT INTO workers VALUES
            (101, 'Asha Rao', 'D1', 'asha@org.test', 'active'),
            (102, 'Ben Cole', 'D1', 'ben@org.test', 'active'),
            (103, 'Cara Diaz', 'D1', 'cara@org.test', 'leave'),
            (201, 'Dan Kim', 'D2', 'dan@org.test', 'active');
        INSERT INTO payroll_entries VALUES
            (1, 101, 9500.0, '202501'),
            (2, 102, 8200.0, '202501'),
            (3, 103, 7100.0, '202501'),
            (4, 201, 9100.0, '202501');
        """
    )
    conn_a.commit()
    conn_a.close()

    db_b = tmp_path / "org_verbose.sqlite"
    conn_b = sqlite3.connect(db_b)
    conn_b.executescript(
        """
        CREATE TABLE org_divisions (
            division_id INTEGER PRIMARY KEY,
            division_title TEXT UNIQUE NOT NULL
        );
        CREATE TABLE staff_directory (
            staff_id INTEGER PRIMARY KEY,
            staff_full_name TEXT NOT NULL,
            division_id INTEGER REFERENCES org_divisions(division_id),
            badge_tier TEXT
        );
        CREATE TABLE annual_comp_packages (
            package_id INTEGER PRIMARY KEY,
            staff_id INTEGER UNIQUE REFERENCES staff_directory(staff_id),
            annual_compensation REAL NOT NULL
        );
        INSERT INTO org_divisions VALUES (10, 'Research'), (20, 'Security');
        INSERT INTO staff_directory VALUES (1, 'Eva Lin', 10, 'gold'), (2, 'Fred Wu', 20, 'silver');
        INSERT INTO annual_comp_packages VALUES (11, 1, 180000.0), (12, 2, 165000.0);
        """
    )
    conn_b.commit()
    conn_b.close()
    return f"sqlite:///{db_a.as_posix()}", f"sqlite:///{db_b.as_posix()}"


def test_schema_extraction_relationships_and_safe_profile_samples(tmp_path: Path):
    db_a, db_b = _create_diverse_org_dbs(tmp_path)

    schema_a = extract_schema(db_a)
    rel_a = summarize_schema_relationships(schema_a)
    assert "workers(dept_code) -> units(dept_code) [many-to-one]" in rel_a
    assert "payroll_entries(worker_num) -> workers(worker_num) [many-to-one]" in rel_a

    schema_b = extract_schema(db_b)
    rel_b = summarize_schema_relationships(schema_b)
    assert "annual_comp_packages(staff_id) -> staff_directory(staff_id) [one-to-one]" in rel_b
    assert "UNIQUE=(division_title)" in rel_b

    prof_a = profile_database(db_a, sample_rows=50)
    formatted = json.loads(format_profile(prof_a))
    worker_cols = formatted["tables"]["workers"]["columns"]
    assert "categorical_samples" in worker_cols["employment_state"]
    assert set(worker_cols["employment_state"]["categorical_samples"]) == {"active", "leave"}
    assert "categorical_samples" not in worker_cols["work_email"]
    assert "asha@org.test" not in json.dumps(formatted)


def test_semantic_verifier_catches_per_group_topk_missing_filter_and_triggers_repair(tmp_path: Path):
    db_a, _ = _create_diverse_org_dbs(tmp_path)

    bad_resp = json.dumps(
        {
            "query_plan": {
                "target_tables": ["units", "workers", "payroll_entries"],
                "join_paths": ["workers.dept_code = units.dept_code", "payroll_entries.worker_num = workers.worker_num"],
                "ranking_mode": "per_group_top_k",
            },
            "sql": (
                "WITH latest_pay AS ("
                "  SELECT worker_num, monthly_pay, ROW_NUMBER() OVER (PARTITION BY worker_num ORDER BY entry_seq DESC) AS rn "
                "  FROM payroll_entries"
                ") "
                "SELECT u.dept_code, w.worker_num, w.emp_name, lp.monthly_pay "
                "FROM workers w "
                "JOIN units u ON w.dept_code = u.dept_code "
                "JOIN latest_pay lp ON lp.worker_num = w.worker_num AND lp.rn = 1 "
                "ORDER BY u.dept_code, lp.monthly_pay DESC"
            ),
            "selected_columns": ["dept_code", "worker_num", "emp_name", "monthly_pay"],
            "uses_select_star": False,
            "tie_policy": "ordered_no_tie_break",
        }
    )

    fixed_resp = json.dumps(
        {
            "query_plan": {
                "target_tables": ["units", "workers", "payroll_entries"],
                "join_paths": ["workers.dept_code = units.dept_code", "payroll_entries.worker_num = workers.worker_num"],
                "ranking_mode": "per_group_top_k",
            },
            "sql": (
                "WITH ranked AS ("
                "  SELECT u.dept_code, w.worker_num, w.emp_name, p.monthly_pay, "
                "         ROW_NUMBER() OVER (PARTITION BY u.dept_code ORDER BY p.monthly_pay DESC, w.worker_num ASC) AS rn "
                "  FROM units u "
                "  JOIN workers w ON u.dept_code = w.dept_code "
                "  JOIN payroll_entries p ON w.worker_num = p.worker_num"
                ") "
                "SELECT dept_code, worker_num, emp_name, monthly_pay FROM ranked WHERE rn <= 2"
            ),
            "selected_columns": ["dept_code", "worker_num", "emp_name", "monthly_pay"],
            "uses_select_star": False,
            "tie_policy": "deterministic_pk_tie_break",
        }
    )

    llm_replies = [
        {
            "content": bad_resp,
            "provider": "deepseek",
            "model_name": "deepseek-flash",
            "model_params": {"temperature": 0.0},
            "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
            "latency_ms": 100.0,
        },
        {
            "content": fixed_resp,
            "provider": "deepseek",
            "model_name": "deepseek-flash",
            "model_params": {"temperature": 0.0},
            "usage": {"prompt_tokens": 120, "completion_tokens": 60, "total_tokens": 180},
            "latency_ms": 110.0,
        },
    ]

    with patch("app.agent.sql_generator.route_request_with_metadata", side_effect=llm_replies):
        result = generate_sql_with_metadata(
            "Find the top 2 highest-paid workers in each unit, showing dept_code, worker_num, emp_name, and monthly_pay.",
            database_url=db_a,
            provider="deepseek",
        )

    assert result["refinements_used"] == 1
    assert "WHERE rn <= 2" in result["sql"]
    assert result["contract_check"]["verified"] is True
    assert result["usage"]["total_tokens"] == 330


def test_semantic_verifier_catches_pk_realiasing_unknown_column_camelcase_and_left_join_count(tmp_path: Path):
    db_a, _ = _create_diverse_org_dbs(tmp_path)
    schema = extract_schema(db_a)

    bad_alias = verify_sql_semantics(
        "SELECT w.worker_num AS emp_id, w.emp_name, SUM(p.monthly_pay) AS TotalPay "
        "FROM workers w JOIN payroll_entries p ON w.worker_num = p.worker_num GROUP BY w.worker_num, w.emp_name",
        dialect="sqlite",
        schema=schema,
        question="Show worker number, name, and total pay.",
    )
    assert bad_alias["verified"] is False
    assert any("Unnecessary alias 'emp_id' on schema column 'worker_num'" in i for i in bad_alias["issues"])
    assert any("CamelCase" in i for i in bad_alias["issues"])

    bad_col = verify_sql_semantics(
        "SELECT w.worker_num, w.nonexistent_col FROM workers w",
        dialect="sqlite",
        schema=schema,
        question="Show workers",
    )
    assert any("does not exist on table 'workers'" in i for i in bad_col["issues"])

    bad_left = verify_sql_semantics(
        "SELECT u.dept_code, COUNT(*) AS worker_count FROM units u LEFT JOIN workers w ON u.dept_code = w.dept_code GROUP BY u.dept_code",
        dialect="sqlite",
        schema=schema,
        question="Count workers in each unit including zero.",
    )
    assert any("LEFT JOIN paired with COUNT(*)" in i for i in bad_left["issues"])

    good_label = verify_sql_semantics(
        "SELECT u.dept_code, u.unit_label AS unit_name, COUNT(w.worker_num) AS worker_count "
        "FROM units u LEFT JOIN workers w ON u.dept_code = w.dept_code GROUP BY u.dept_code, u.unit_label",
        dialect="sqlite",
        schema=schema,
        question="For each unit, count workers.",
        contract={"required_columns": ["dept_code", "unit_name", "worker_count"]},
    )
    assert good_label["verified"] is True


def test_security_allowlist_still_raises_immediately_and_mysql_dialect_extensible(tmp_path: Path):
    db_a, _ = _create_diverse_org_dbs(tmp_path)
    schema = extract_schema(db_a)

    with pytest.raises(PolicyError):
        verify_sql_semantics(
            "SELECT * FROM sqlite_master",
            dialect="sqlite",
            schema=schema,
            question="Show tables",
        )

    assert "mysql" in DIALECT_CAPABILITIES
    mysql_prompt = build_sql_prompt(
        question="Show monthly payroll totals",
        dialect="mysql",
        schema_text=json.dumps(schema),
        profile_text="{}",
    )
    assert "DATE_FORMAT" in mysql_prompt
    assert "Target dialect (mysql)" in mysql_prompt
    parsed = parse_structured_response('{"query_plan": {"ranking_mode": "none"}, "sql": "SELECT dept_code FROM units"}')
    assert parsed["structured_output_parsed"] is True


def test_apply_context_budget_when_only_profile_exceeds_limit(tmp_path: Path):
    """Regression guard: compacting profile alone must not fail when schema fits budget."""
    from app.agent.sql_generator import apply_context_budget

    db_a, _ = _create_diverse_org_dbs(tmp_path)
    schema = extract_schema(db_a)
    profile = profile_database(db_a, sample_rows=50)
    res = apply_context_budget(
        schema=schema,
        profile=profile,
        question="List active workers",
        max_schema_chars=50000,
        max_profile_chars=250,
    )
    assert res["budget_applied"] is True
    assert res["relationships_text"]

