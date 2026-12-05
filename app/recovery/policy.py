"""Retry decisions shared by the agent and recovery evaluator."""

from __future__ import annotations

from app.security.errors import (
    AuthenticationError,
    AuthorizationError,
    NonRetryableError,
    PolicyError,
)


NON_RETRYABLE_EXCEPTION_NAMES = {
    "ReadOnlySqlTransaction",
    "InsufficientPrivilege",
    "QueryCanceled",
}

NON_RETRYABLE_SUBSTRINGS = (
    "read-only transaction",
    "read only transaction",
    "attempt to write a readonly database",
    "permission denied",
    "not authorized",
    "only select queries are allowed",
    "only read-only select queries are allowed",
    "only one sql statement is allowed",
    "system catalog access is not allowed",
    "function is not allowed",
    "function is not allowlisted",
    "sql construct is not allowlisted",
    "select into is not allowed",
    "row locking clauses are not allowed",
    "access to pii column(s) denied",
    "statement timeout",
    "canceling statement due to statement timeout",
    "interrupted",
)


def is_retryable(error: Exception) -> bool:
    """Return False for security, policy, permission, and timeout failures.

    Retrying security or policy errors wastes model calls and could allow
    adversarial error-feedback probing.
    """

    if isinstance(
        error,
        (PolicyError, AuthenticationError, AuthorizationError, NonRetryableError),
    ):
        return False

    name = type(error).__name__
    if name in NON_RETRYABLE_EXCEPTION_NAMES:
        return False

    text = str(error).lower()
    if any(token in text for token in NON_RETRYABLE_SUBSTRINGS):
        return False

    return True
