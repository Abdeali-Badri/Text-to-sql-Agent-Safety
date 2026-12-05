"""Tests for hybrid, local-only, schema-independent PII detection and privacy controls."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest

from app.agent.sql_generator import build_sql_prompt, format_profile, get_database_context
from app.schema.data_profiler import profile_database
from app.security.errors import AuthorizationError
from app.security.pii import (
    assess_pii_column,
    classify_pii_column,
    enforce_pii_policy,
    find_pii_references_in_sql,
    mask_pii_value,
)
from app.sql_engine.sql_executor import execute_sql


def _create_unfamiliar_pii_sqlite(tmp_path: Path) -> str:
    """Create a generic schema mixing known names, opaque names, ambiguous values, and false positives."""
    db_path = tmp_path / "hybrid_pii_test.sqlite"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE opaque_entities (
            entity_id INTEGER PRIMARY KEY,
            field_27 TEXT,
            personal_info TEXT,
            customer_reference TEXT,
            attr_9 TEXT,
            iban_note TEXT,
            member_birth DATE,
            order_date DATE,
            has_email BOOLEAN,
            email_count INTEGER,
            comments TEXT,
            unit_price REAL
        );
        INSERT INTO opaque_entities VALUES
            (
                1001,
                'alice.meyer@example.com',
                'Email: alice.meyer@example.com; Phone: +1-415-555-0192',
                'REF-10021',
                '123-45-6789',
                'DE89370400440532013000',
                '1991-04-12',
                '2025-11-01',
                1,
                3,
                'Delivered on time to loading bay B',
                149.99
            ),
            (
                1002,
                'bob.chen@corp.org',
                '+1 (212) 555-0144',
                'REF-10022',
                '234-56-7890',
                'GB29NWBK60161331926819',
                '1987-09-23',
                '2025-11-05',
                0,
                0,
                'Fragile carton handled cleanly',
                285.50
            ),
            (
                1003,
                NULL,
                '742 Evergreen Terrace',
                'ACCT-9981',
                NULL,
                NULL,
                NULL,
                '2025-11-10',
                1,
                1,
                NULL,
                75.00
            );

        CREATE TABLE sparse_noise (
            row_id INTEGER PRIMARY KEY,
            remarks TEXT,
            ref_payload TEXT
        );
        INSERT INTO sparse_noise VALUES
            (1, 'Package left at front desk', 'SKU-1001'),
            (2, 'Requested Tuesday morning window', 'SKU-1002'),
            (3, 'Box corner dented slightly', 'SKU-1003'),
            (4, 'Standard pallet wrap ok', 'SKU-1004'),
            (5, 'Forklift unload requested', 'SKU-1005'),
            (6, 'Urgent: contact hidden@leak-test.org', 'SKU-1006'),
            (7, 'Awaiting signature confirmation', 'SKU-1007'),
            (8, 'Standard ground transit', 'SKU-1008'),
            (9, 'Dock 4 assignment', 'SKU-1009'),
            (10, 'Completed QA checklist', 'SKU-1010');
        """
    )
    conn.commit()
    conn.close()
    return f"sqlite:///{db_path.as_posix()}"


def test_known_pii_column_names_and_policy_overrides():
    for col, expected_cat in [
        ("email", "email"),
        ("EmailAddress", "email"),
        ("phone_number", "phone"),
        ("aadhaar", "gov_id"),
        ("ssn", "gov_id"),
        ("credit_card", "financial_secret"),
        ("api_key", "credential"),
        ("date_of_birth", "dob_address"),
    ]:
        assessment = assess_pii_column(col)
        assert assessment["is_pii"] is True
        assert assessment["pii_category"] == expected_cat
        assert assessment["detection_method"] == "column_name"
        assert assessment["confidence_level"] == "high"
        assert assessment["reason"]
        assert classify_pii_column(col) == expected_cat

    # Explicit policy override preserves backward compatibility
    assert classify_pii_column("internal_tag", {"internal_tag": "gov_id"}) == "gov_id"
    assert classify_pii_column("secret_tag", ["secret_tag"]) == "configured_pii"


def test_unknown_column_names_detected_from_local_values():
    res_email = assess_pii_column(
        "field_27",
        data_type="TEXT",
        sample_values=["alice@company.com", "bob@org.io", "carol@uni.edu"],
    )
    assert res_email["is_pii"] is True
    assert res_email["pii_category"] == "email"
    assert res_email["detection_method"] == "data_pattern"
    assert res_email["confidence_level"] == "high"
    # Raw sample values must never be echoed into metadata reason strings
    assert "alice@company.com" not in res_email["reason"]

    res_aadhaar = assess_pii_column(
        "col_9",
        data_type="VARCHAR(30)",
        sample_values=["2345 6789 0123", "3456 7890 1234"],
    )
    assert res_aadhaar["is_pii"] is True
    assert res_aadhaar["pii_category"] == "gov_id"

    res_card = assess_pii_column(
        "opaque_num",
        data_type="TEXT",
        sample_values=["4532-0151-1283-0366", "4532-0151-1283-0366"],
    )
    assert res_card["is_pii"] is True
    assert res_card["pii_category"] == "financial_secret"

    res_cred = assess_pii_column(
        "blob_val",
        data_type="TEXT",
        sample_values=["sk-live-abcdef1234567890abcd", "ghp_1234567890abcdefghijklmnopqr"],
    )
    assert res_cred["is_pii"] is True
    assert res_cred["pii_category"] == "credential"


def test_context_based_and_mixed_or_ambiguous_values():
    # Generic customer_reference with benign codes must NOT trigger PII
    benign_ref = assess_pii_column(
        "customer_reference",
        data_type="TEXT",
        sample_values=["REF-10021", "REF-10022", "CUST-8891"],
    )
    assert benign_ref["is_pii"] is False
    assert benign_ref["pii_category"] is None
    assert benign_ref["confidence_level"] == "none"

    # Generic customer_reference holding real PII values MUST be detected
    pii_ref = assess_pii_column(
        "customer_reference",
        data_type="TEXT",
        sample_values=["123-45-6789", "234-56-7890"],
    )
    assert pii_ref["is_pii"] is True
    assert pii_ref["pii_category"] == "gov_id"

    # Ambiguous personal_info with mixed PII values elevates to hybrid high confidence
    mixed_personal = assess_pii_column(
        "personal_info",
        data_type="TEXT",
        sample_values=[
            "Email: alice@example.com",
            "+1 (212) 555-0144",
            "742 Evergreen Terrace",
            None,
        ],
    )
    assert mixed_personal["is_pii"] is True
    assert mixed_personal["pii_category"] == "mixed_pii"
    assert mixed_personal["detection_method"] == "hybrid"
    assert mixed_personal["confidence_level"] == "high"

    # personal_info without samples is flagged conservatively by context
    ctx_only = assess_pii_column("personal_info", data_type="TEXT", sample_values=None)
    assert ctx_only["is_pii"] is True
    assert ctx_only["detection_method"] == "context"
    assert ctx_only["confidence_level"] == "medium"

    # Birth context + DATE type -> dob_address, while normal order_date is safe
    dob_res = assess_pii_column("member_birth", data_type="DATE", sample_values=["1991-04-12"])
    assert dob_res["is_pii"] is True
    assert dob_res["pii_category"] == "dob_address"
    assert dob_res["detection_method"] == "hybrid"

    order_dt = assess_pii_column("order_date", data_type="DATE", sample_values=["2025-11-01"])
    assert order_dt["is_pii"] is False
    assert order_dt["pii_category"] is None


def test_false_positives_suppressed_for_numeric_text_and_flag_columns():
    non_pii_cases = [
        ("order_id", "INTEGER", [1001, 1002, 1003, 10000001]),
        ("postal_code", "VARCHAR(16)", ["10001", "94107", "60601"]),
        ("total_amount", "NUMERIC(12,2)", [123.45, 9999.00, 123456.78]),
        ("tracking_number", "TEXT", ["TRK-2025-00001", "TRK-2025-00002"]),
        ("non_luhn_serial", "TEXT", ["1234567890123456", "9876543210987654"]),
        ("has_email", "BOOLEAN", [True, False, True]),
        ("email_count", "INTEGER", [0, 3, 12]),
        ("full_name", "TEXT", ["Alice Smith", "Bob Carter"]),
        ("product_description", "TEXT", ["Heavy-duty steel valve", "Insulated liner 24L"]),
        ("iso_dates", "TEXT", ["2025-11-01", "2025-12-05"]),
    ]
    for col, dtype, samples in non_pii_cases:
        res = assess_pii_column(col, data_type=dtype, sample_values=samples)
        assert res["is_pii"] is False, f"False positive on {col}: {res}"
        assert res["pii_category"] is None
        assert res["confidence_level"] == "none"


def test_missing_and_null_values_handled_safely():
    null_unknown = assess_pii_column(
        "field_99",
        data_type="TEXT",
        sample_values=[None, "", "  ", "N/A", None],
    )
    assert null_unknown["is_pii"] is False
    assert null_unknown["pii_category"] is None
    assert null_unknown["confidence_level"] == "none"

    empty_unknown = assess_pii_column("field_99", data_type="TEXT", sample_values=[])
    assert empty_unknown["is_pii"] is False

    # Known PII column names remain protected even when sampled values are NULL
    null_known = assess_pii_column("user_email", data_type="TEXT", sample_values=[None, None])
    assert null_known["is_pii"] is True
    assert null_known["pii_category"] == "email"
    assert null_known["detection_method"] == "column_name"

    assert mask_pii_value(None, "email") is None


def test_prompt_sanitization_never_exposes_raw_pii_or_calls_llm(tmp_path: Path):
    db_url = _create_unfamiliar_pii_sqlite(tmp_path)

    # Ensure profiling & prompt context generation execute locally with zero outbound LLM requests.
    with (
        patch("app.llm.llm_router.route_request_with_metadata", side_effect=AssertionError("LLM must not be called for PII!")),
        patch("app.llm.llm_router.route_request", side_effect=AssertionError("LLM must not be called for PII!")),
    ):
        profile = profile_database(db_url, sample_rows=50)
        formatted = format_profile(profile)
        ctx = get_database_context(db_url, sample_rows=50, question="Count entities by month")
        prompt = build_sql_prompt(
            question="Count entities by month",
            dialect="sqlite",
            schema_text=ctx["schema"],
            profile_text=ctx["profile"],
            relationship_text=ctx["relationships"],
        )

    # Confirm opaque/mixed PII columns detected in profiler metadata
    cols = profile["tables"]["opaque_entities"]["columns"]
    assert cols["field_27"]["pii_category"] == "email"
    assert cols["field_27"]["pii_detection_method"] == "data_pattern"
    assert cols["field_27"]["pii_confidence"] == "high"
    assert cols["personal_info"]["pii_category"] == "mixed_pii"
    assert cols["attr_9"]["pii_category"] == "gov_id"
    assert cols["iban_note"]["pii_category"] == "financial_secret"
    assert cols["member_birth"]["pii_category"] == "dob_address"
    assert cols["customer_reference"]["pii_category"] is None
    assert cols["order_date"]["pii_category"] is None

    # Sparse noisy column keeps is_pii conservative in query results, yet masks prompt samples conservatively
    remarks_col = profile["tables"]["sparse_noise"]["columns"]["remarks"]
    assert remarks_col["pii_category"] is None
    assert remarks_col["pii_confidence"] == "low"

    # Zero raw sensitive strings anywhere in profile JSON, formatted profile, or generated prompt
    forbidden_raw = [
        "alice.meyer@example.com",
        "bob.chen@corp.org",
        "+1-415-555-0192",
        "(212) 555-0144",
        "123-45-6789",
        "DE89370400440532013000",
        "742 Evergreen Terrace",
        "hidden@leak-test.org",
    ]
    combined_artifacts = formatted + "\n" + prompt + "\n" + str(profile)
    for raw_secret in forbidden_raw:
        assert raw_secret not in combined_artifacts, f"Raw PII leaked: {raw_secret}"


def test_query_result_masking_and_deny_policy_cover_opaque_columns(tmp_path: Path):
    db_url = _create_unfamiliar_pii_sqlite(tmp_path)
    audit_log = tmp_path / "audit.jsonl"

    # Default pii_mode="mask" redacts unknown/opaque columns carrying PII values
    res_mask = execute_sql(
        "SELECT entity_id, field_27, personal_info, customer_reference, unit_price FROM opaque_entities ORDER BY entity_id",
        database_url=db_url,
        audit_log_path=audit_log,
    )
    assert res_mask["row_count"] == 3
    assert set(res_mask["pii_masked_columns"]) == {"field_27", "personal_info"}
    assert "alice.meyer@example.com" not in str(res_mask["rows"])
    assert "+1-415-555-0192" not in str(res_mask["rows"])
    assert res_mask["rows"][0][1].startswith("[MASKED_EMAIL:")
    assert res_mask["rows"][0][2].startswith("[MASKED_MIXED_PII:")
    assert res_mask["rows"][2][1] is None  # NULL preserved cleanly
    # Benign columns remain unmasked
    assert res_mask["rows"][0][3] == "REF-10021"
    assert res_mask["rows"][0][4] == 149.99

    # pii_mode="deny" blocks even opaque column names whose values contain PII
    with pytest.raises(AuthorizationError):
        execute_sql(
            "SELECT field_27 FROM opaque_entities",
            database_url=db_url,
            pii_mode="deny",
            audit_log_path=audit_log,
        )

    # pii_mode="allow" permits raw access only when explicitly requested
    res_allow = execute_sql(
        "SELECT field_27 FROM opaque_entities WHERE entity_id = 1001",
        database_url=db_url,
        pii_mode="allow",
        audit_log_path=audit_log,
    )
    assert res_allow["rows"] == [["alice.meyer@example.com"]]


def test_backward_compatibility_of_pii_policy_helpers():
    # Direct policy unit test: aliased columns + mixed values + SQL AST star expansion
    res = enforce_pii_policy(
        sql="SELECT col_a AS alias_a, total_amt FROM t",
        dialect="sqlite",
        columns=["alias_a", "total_amt"],
        rows=[["bob@test.org", 42.5], [None, 10.0]],
        pii_mode="mask",
    )
    assert res["masked_columns"] == ["alias_a"]
    assert res["rows"][0][0].startswith("[MASKED_EMAIL:")
    assert res["rows"][0][1] == 42.5
    assert res["rows"][1][0] is None

    sql_refs = find_pii_references_in_sql(
        sql="SELECT * FROM users",
        dialect="postgres",
        table_columns={"users": ["id", "email", "field_27"]},
        table_profiles={
            "users": {
                "columns": {
                    "id": {"pii_category": None},
                    "email": {"pii_category": "email"},
                    "field_27": {"pii_category": "gov_id"},
                }
            }
        },
    )
    assert {r["column"] for r in sql_refs} == {"email", "field_27"}
