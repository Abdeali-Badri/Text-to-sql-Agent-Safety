"""Pytest configuration isolating default security audit logs during automated test runs."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_security_audit_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Redirect default security audit logging to a temporary file during pytest runs."""
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "test_security_audit.jsonl"))
