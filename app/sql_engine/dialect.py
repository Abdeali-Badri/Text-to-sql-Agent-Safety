"""Shared helpers for database dialects, credential masking, and URL resolution."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def detect_dialect(database_url: str) -> str:
    """Return the SQLGlot dialect name for a SQLAlchemy URL."""

    if not database_url:
        raise ValueError("Database URL cannot be empty")
    lower = database_url.lower()
    if lower.startswith("sqlite"):
        return "sqlite"
    if lower.startswith("postgresql") or lower.startswith("postgres"):
        return "postgres"
    raise ValueError("Unsupported database dialect")


def get_database_url(prefer_readonly: bool = True) -> str:
    """Return the configured database URL.

    Prefers READONLY_DATABASE_URL when prefer_readonly is True,
    falling back to DATABASE_URL for local development.
    """

    load_dotenv(PROJECT_ROOT / ".env")
    if prefer_readonly:
        readonly_url = os.getenv("READONLY_DATABASE_URL")
        if readonly_url:
            return readonly_url

    database_url = os.getenv("DATABASE_URL")
    if not database_url:
        raise ValueError("DATABASE_URL is not configured")
    return database_url


def mask_database_url(database_url: str) -> str:
    """Hide credentials before a URL is written to a report or log."""

    try:
        parts = urlsplit(database_url)
    except ValueError:
        return "<invalid-url>"

    if not parts.password:
        return database_url

    netloc = parts.netloc.replace(f":{parts.password}@", ":***@", 1)
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
