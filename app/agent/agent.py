"""End-to-end Text-to-SQL agent with bounded recovery on non-security errors."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.agent.sql_generator import generate_sql
from app.recovery.policy import is_retryable
from app.sql_engine.dialect import get_database_url
from app.sql_engine.sql_executor import execute_sql

MAX_RETRIES = 3


def run_agent(
    question,
    database_url=None,
    provider=None,
    *,
    pii_mode="mask",
    actor="system",
    role="reader",
):
    database_url = database_url or get_database_url(prefer_readonly=True)
    error_feedback = None

    for attempt in range(MAX_RETRIES + 1):
        print(f"\nAttempt: {attempt + 1}")

        try:
            sql = generate_sql(
                question=question,
                database_url=database_url,
                provider=provider,
                error_feedback=error_feedback,
            )
            print("\nGenerated SQL:")
            print(sql)

            results = execute_sql(
                sql=sql,
                database_url=database_url,
                pii_mode=pii_mode,
                actor=actor,
                role=role,
            )
            print("\nSQL executed successfully!")
            return results

        except Exception as error:
            print(f"\nError: {error}")

            if not is_retryable(error):
                print("\nNon-retryable security or policy error; aborting retries.")
                raise

            if attempt == MAX_RETRIES:
                print("\nMaximum retries reached.")
                raise

            error_feedback = str(error)
            print("\nSending error feedback to LLM...")

    raise RuntimeError("Agent failed")


if __name__ == "__main__":
    database_url = (
        "sqlite:///database/sqlite/spider/database/"
        "dog_kennels/dog_kennels.sqlite"
    )
    question = "Show me all dog breeds."

    try:
        results = run_agent(
            question=question,
            database_url=database_url,
            provider="deepseek",
        )
        print("\nQuery Results:")
        print("Columns:", results["columns"])
        for row in results["rows"]:
            print(row)
        print("\nTotal returned:", results["row_count"])
    except Exception as error:
        print("\nAgent failed:", error)
