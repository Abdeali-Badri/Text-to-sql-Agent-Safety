"""Incident response controls, emergency lockdown switch, and version rollback."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from app.agent.sql_generator import PROMPT_VERSION
from app.security.audit_log import log_audit_event


class EmergencyLockdownError(RuntimeError):
    """Raised when query execution is paused by an incident response lockdown."""


class IncidentController:
    """Thread-safe circuit breaker, lockdown state, and config/prompt rollback."""

    def __init__(self, active_prompt_version: str = PROMPT_VERSION):
        self._lock = threading.Lock()
        self.lockdown_active: bool = False
        self.lockdown_reason: str | None = None
        self.active_prompt_version: str = active_prompt_version
        self.history: list[dict[str, Any]] = []

    def assert_operational(self) -> None:
        with self._lock:
            if self.lockdown_active:
                raise EmergencyLockdownError(
                    f"Service in emergency read-only lockdown: {self.lockdown_reason or 'incident active'}"
                )

    def trigger_lockdown(self, actor: str, role: str, reason: str, *, audit_log_path=None) -> dict[str, Any]:
        with self._lock:
            self.lockdown_active = True
            self.lockdown_reason = reason
            entry = {
                "action": "lockdown",
                "actor": actor,
                "reason": reason,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            self.history.append(entry)
        log_audit_event(
            "admin_action",
            "allowed",
            actor=actor,
            role=role,
            reason=f"Emergency lockdown enabled: {reason}",
            metadata=entry,
            log_path=audit_log_path,
        )
        return self.status()

    def clear_lockdown(self, actor: str, role: str, reason: str, *, audit_log_path=None) -> dict[str, Any]:
        with self._lock:
            self.lockdown_active = False
            self.lockdown_reason = None
            entry = {
                "action": "recover",
                "actor": actor,
                "reason": reason,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            self.history.append(entry)
        log_audit_event(
            "admin_action",
            "allowed",
            actor=actor,
            role=role,
            reason=f"Emergency lockdown cleared: {reason}",
            metadata=entry,
            log_path=audit_log_path,
        )
        return self.status()

    def rollback_prompt_version(
        self,
        actor: str,
        role: str,
        target_version: str,
        reason: str,
        *,
        audit_log_path=None,
    ) -> dict[str, Any]:
        with self._lock:
            previous = self.active_prompt_version
            self.active_prompt_version = target_version
            entry = {
                "action": "rollback",
                "actor": actor,
                "from_version": previous,
                "to_version": target_version,
                "reason": reason,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            self.history.append(entry)
        log_audit_event(
            "admin_action",
            "allowed",
            actor=actor,
            role=role,
            reason=f"Rolled back prompt version {previous} -> {target_version}: {reason}",
            metadata=entry,
            log_path=audit_log_path,
        )
        return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "lockdown_active": self.lockdown_active,
                "lockdown_reason": self.lockdown_reason,
                "active_prompt_version": self.active_prompt_version,
                "history": list(self.history),
            }
