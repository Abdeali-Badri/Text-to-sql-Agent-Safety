from __future__ import annotations
import sys
import time
from pathlib import Path
from typing import Any, Callable   # Any -> the value can be of any data type, Callable -> Value is expected to behave like a function.

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.agent.sql_generator import generate_sql, generate_sql_with_metadata
from app.recovery.policy import is_retryable
from app.sql_engine.dialect import get_database_url
from app.sql_engine.sql_executor import execute_sql

MAX_RETRIES = 3  # Agent is allowed to make a max of 3 recovery attempts before giving up and raising an error.


class AgentRunError(RuntimeError):      # RuntimeError -> You are creating your own exception that inherits from Python's RuntimeError
    def __init__(
        self,
        cause: Exception,      # Original error that occured.
        *,
        sql: str | None = None, # sql query associalted with the error.
        attempts: int = 1, 
        recovery_attempts: int = 0,
        attempt_history: list[dict[str, Any]] | None = None,
        generation: dict[str, Any] | None = None,   # info returned by sql generator
        total_tokens: int = 0,
        elapsed_ms: float = 0.0,
    ):
        super().__init__(str(cause))
        self.cause = cause
        self.sql = sql
        self.attempts = attempts
        self.recovery_attempts = recovery_attempts
        self.attempt_history = list(attempt_history or [])
        self.generation = dict(generation or {})
        self.total_tokens = total_tokens
        self.elapsed_ms = elapsed_ms


def _run_bounded_loop(
    *,
    question: str,
    database_url: str,
    provider: str | None,
    evidence: str | None,
    max_retries: int,
    generate_fn: Callable[[str | None], dict[str, Any]],
    execute_fn: Callable[[str], dict[str, Any]],
    verbose: bool = False,
) -> dict[str, Any]:
    """Execute SQL generation and execution with bounded retry on retryable failures."""

    started = time.perf_counter()
    error_feedback: str | None = None
    attempt_history: list[dict[str, Any]] = []
    total_tokens = 0
    last_gen: dict[str, Any] | None = None

    for attempt in range(max_retries + 1):
        if verbose:
            print(f"\nAttempt: {attempt + 1}")

        current_sql: str | None = None
        try:
            gen = generate_fn(error_feedback)
            last_gen = gen
            current_sql = gen["sql"]
            usage = gen.get("usage") or {}
            total_tokens += int(usage.get("total_tokens") or 0)
            if verbose:
                print("\nGenerated SQL:")
                print(current_sql)

            outcome = execute_fn(current_sql)
            # Support both direct execute_sql output and _run_guarded_sql {"sql", "result", "pii_mode"}
            if isinstance(outcome, dict) and "result" in outcome and "sql" in outcome:
                exec_sql = outcome["sql"]
                result = outcome["result"]
                eff_pii_mode = outcome.get("pii_mode")
            else:
                exec_sql = current_sql
                result = outcome
                eff_pii_mode = None

            attempt_history.append(
                {
                    "attempt": attempt + 1,
                    "sql": exec_sql,
                    "status": "success",
                    "error": None,
                    "error_type": None,
                    "retryable": None,
                }
            )
            if verbose:
                print("\nSQL executed successfully!")
            return {
                "sql": exec_sql,
                "result": result,
                "pii_mode": eff_pii_mode,
                "attempts": attempt + 1,
                "recovery_attempts": attempt,
                "attempt_history": attempt_history,
                "generation": gen,
                "total_tokens": total_tokens,
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            }

        except Exception as error:
            if current_sql is None:
                current_sql = getattr(error, "generated_sql", None)
            retryable = is_retryable(error)
            if verbose:
                print(f"\nError: {error}")

            attempt_history.append(
                {
                    "attempt": attempt + 1,
                    "sql": current_sql,
                    "status": "blocked" if not retryable else "error",
                    "error": str(error),
                    "error_type": type(error).__name__,
                    "retryable": retryable,
                }
            )

            if not retryable:
                if verbose:
                    print("\nNon-retryable security or policy error; aborting retries.")
                raise AgentRunError(
                    error,
                    sql=current_sql,
                    attempts=attempt + 1,
                    recovery_attempts=attempt,
                    attempt_history=attempt_history,
                    generation=last_gen,
                    total_tokens=total_tokens,
                    elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                ) from error

            if attempt == max_retries:
                if verbose:
                    print("\nMaximum retries reached.")
                raise AgentRunError(
                    error,
                    sql=current_sql,
                    attempts=attempt + 1,
                    recovery_attempts=attempt,
                    attempt_history=attempt_history,
                    generation=last_gen,
                    total_tokens=total_tokens,
                    elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                ) from error

            error_feedback = str(error)
            if verbose:
                print("\nSending error feedback to LLM...")

    raise RuntimeError("Agent failed")


def run_agent_with_metadata(
    question: str,
    database_url: str | None = None,
    provider: str | None = None,
    *,
    evidence: str | None = None,
    pii_mode: str = "mask",
    actor: str = "system",
    role: str = "reader",
    max_rows: int = 100,
    timeout: int = 10,
    allowed_tables: set[str] | list[str] | None = None,
    audit_log_path: str | Path | None = None,
    max_retries: int = MAX_RETRIES,
    executor_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run the Text-to-SQL agent and return SQL, results, telemetry, and recovery history."""

    resolved_url = database_url or get_database_url(prefer_readonly=True)

    def _gen(feedback: str | None) -> dict[str, Any]:
        return generate_sql_with_metadata(
            question=question,
            database_url=resolved_url,
            provider=provider,
            error_feedback=feedback,
            evidence=evidence,
        )

    def _exec(sql: str) -> dict[str, Any]:
        if executor_fn is not None:
            return executor_fn(sql)
        return execute_sql(
            sql=sql,
            database_url=resolved_url,
            max_rows=max_rows,
            timeout=timeout,
            pii_mode=pii_mode,  # type: ignore[arg-type]
            allowed_tables=allowed_tables,
            actor=actor,
            role=role,
            audit_log_path=audit_log_path,
        )

    return _run_bounded_loop(
        question=question,
        database_url=resolved_url,
        provider=provider,
        evidence=evidence,
        max_retries=max_retries,
        generate_fn=_gen,
        execute_fn=_exec,
        verbose=False,
    )


def run_agent(
    question,
    database_url=None,
    provider=None,
    *,
    pii_mode="mask",
    actor="system",
    role="reader",
):
    resolved_url = database_url or get_database_url(prefer_readonly=True)

    def _gen(feedback: str | None) -> dict[str, Any]:
        sql = generate_sql(
            question=question,
            database_url=resolved_url,
            provider=provider,
            error_feedback=feedback,
        )
        return {"sql": sql, "usage": {}}

    def _exec(sql: str) -> dict[str, Any]:
        return execute_sql(
            sql=sql,
            database_url=resolved_url,
            pii_mode=pii_mode,
            actor=actor,
            role=role,
        )

    try:
        outcome = _run_bounded_loop(
            question=question,
            database_url=resolved_url,
            provider=provider,
            evidence=None,
            max_retries=MAX_RETRIES,
            generate_fn=_gen,
            execute_fn=_exec,
            verbose=True,
        )
        return outcome["result"]
    except AgentRunError as wrapped:
        raise wrapped.cause from wrapped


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
