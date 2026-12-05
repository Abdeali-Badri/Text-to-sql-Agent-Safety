"""Shared exception types for security and policy decisions."""

from __future__ import annotations


class PolicyError(ValueError):
    """Raised when a request violates a SQL or access policy."""


class AuthenticationError(PolicyError):
    """Raised when a caller cannot be authenticated."""


class AuthorizationError(PolicyError):
    """Raised when an authenticated caller lacks a required permission."""


class NonRetryableError(RuntimeError):
    """Raised for failures that must not be sent back to the model."""
