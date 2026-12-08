"""API key / bearer token authentication with constant-time hash verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from typing import Any

from app.security.audit_log import log_audit_event
from app.security.errors import AuthenticationError


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Principal:
    actor: str
    role: str
    tenant_id: str | None = None
    allowed_tables: set[str] | None = None
    denied_columns: set[str] = field(default_factory=set)
    row_filters: dict[str, dict[str, Any]] = field(default_factory=dict)
    pii_mode: str | None = None


class AuthStore:
    """In-memory / env-loaded API key store using SHA-256 digests."""

    def __init__(self, initial_keys: dict[str, dict[str, Any]] | None = None):
        self._records_by_hash: dict[str, Principal] = {}
        if initial_keys:
            for raw_or_hash, info in initial_keys.items():
                self.register_key(raw_or_hash, info)

    def has_keys(self) -> bool:
        """Return True when at least one API key has been registered."""
        return bool(self._records_by_hash)

    def register_key(self, raw_key: str, info: dict[str, Any], *, already_hashed: bool = False) -> None:
        digest = raw_key if already_hashed else hash_api_key(raw_key)
        self._records_by_hash[digest] = Principal(
            actor=str(info["actor"]),
            role=str(info.get("role", "viewer")),
            tenant_id=info.get("tenant_id"),
            allowed_tables=set(info["allowed_tables"]) if info.get("allowed_tables") is not None else None,
            denied_columns=set(info.get("denied_columns") or []),
            row_filters=dict(info.get("row_filters") or {}),
            pii_mode=info.get("pii_mode"),
        )

    @classmethod
    def from_env(cls) -> "AuthStore":
        raw_json = os.getenv("M4_API_KEYS_JSON")
        if not raw_json:
            return cls()
        payload = json.loads(raw_json)
        store = cls()
        for key, info in payload.items():
            is_hashed = bool(info.get("sha256", False))
            store.register_key(key, info, already_hashed=is_hashed)
        return store

    def authenticate(
        self,
        authorization: str | None = None,
        api_key: str | None = None,
        *,
        audit_log_path=None,
    ) -> Principal:
        token = None
        if authorization:
            parts = authorization.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                token = parts[1].strip()
        if not token and api_key:
            token = api_key.strip()

        if not token:
            log_audit_event(
                "auth_failure",
                "denied",
                actor="anonymous",
                role="none",
                reason="Missing bearer token or X-API-Key header",
                log_path=audit_log_path,
            )
            raise AuthenticationError("Authentication credentials are required")

        candidate_hash = hash_api_key(token)
        for stored_hash, principal in self._records_by_hash.items():
            if hmac.compare_digest(candidate_hash, stored_hash):
                return principal

        log_audit_event(
            "auth_failure",
            "denied",
            actor="unknown",
            role="none",
            reason="Invalid API token",
            log_path=audit_log_path,
        )
        raise AuthenticationError("Invalid authentication credentials")
