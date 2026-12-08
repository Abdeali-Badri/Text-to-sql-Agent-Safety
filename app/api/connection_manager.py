"""In-memory dynamic PostgreSQL and MySQL connection manager."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine, URL

from app.schema.data_profiler import profile_database
from app.schema.schema_extractor import extract_schema
from app.security.audit_log import log_audit_event
from app.security.db_privileges import check_database_privileges

_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]+$")
_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-$]+$")
_BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata",
    "instance-data",
}


class ConnectionValidationError(ValueError):
    """Raised when connection parameters fail validation or host policy."""


class ConnectionProbeError(RuntimeError):
    """Raised when testing or connecting to a target database fails."""

    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def normalize_db_type(db_type: str) -> str:
    val = str(db_type or "").strip().lower()
    if val in ("postgresql", "postgres"):
        return "postgresql"
    if val == "mysql":
        return "mysql"
    raise ConnectionValidationError(
        "Unsupported database type. Only PostgreSQL and MySQL are supported."
    )


def default_port_for_type(db_type: str) -> int:
    norm = normalize_db_type(db_type)
    return 5432 if norm == "postgresql" else 3306


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, block_private: bool) -> bool:
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if block_private and (ip_obj.is_private or ip_obj.is_loopback):
        return True
    return False


def validate_target_host(host: str) -> str:
    """Validate target database hostname/IP and enforce host network restrictions."""

    cleaned = str(host or "").strip()
    if not cleaned or len(cleaned) > 255:
        raise ConnectionValidationError("Host must be between 1 and 255 characters.")
    if any(tok in cleaned for tok in ("://", "/", "\\", "@", "?", "#", ";", " ", "\t", "\n", "\r")):
        raise ConnectionValidationError("Host contains invalid characters.")
    if not _HOST_RE.fullmatch(cleaned):
        raise ConnectionValidationError("Host must be a valid hostname or IP address.")

    lower_host = cleaned.lower().rstrip(".")
    if lower_host in _BLOCKED_HOSTNAMES:
        raise ConnectionValidationError(f"Host '{cleaned}' is blocked by network policy.")

    allowed_raw = os.getenv("M4_ALLOWED_DB_HOSTS", "").strip()
    allowed_entries = [item.strip().lower() for item in allowed_raw.split(",") if item.strip()]
    block_private = os.getenv("M4_BLOCK_PRIVATE_DB_HOSTS", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )

    if allowed_entries:
        if lower_host not in allowed_entries:
            # Also permit exact IP match against CIDR entries if host is an IP literal
            matched = False
            try:
                ip_lit = ipaddress.ip_address(lower_host)
                for entry in allowed_entries:
                    try:
                        if ip_lit in ipaddress.ip_network(entry, strict=False):
                            matched = True
                            break
                    except ValueError:
                        continue
            except ValueError:
                pass
            if not matched:
                raise ConnectionValidationError(
                    f"Host '{cleaned}' is not permitted by M4_ALLOWED_DB_HOSTS."
                )

    try:
        ip_literal = ipaddress.ip_address(lower_host)
        if _is_forbidden_ip(ip_literal, block_private=block_private):
            raise ConnectionValidationError(
                f"IP address '{cleaned}' is blocked by network security policy."
            )
    except ValueError:
        # Hostname: check DNS resolution safely when available without failing offline unit tests
        try:
            infos = socket.getaddrinfo(lower_host, None)
            for info in infos:
                addr = info[4][0].split("%", 1)[0]
                try:
                    resolved_ip = ipaddress.ip_address(addr)
                except ValueError:
                    continue
                if _is_forbidden_ip(resolved_ip, block_private=block_private):
                    raise ConnectionValidationError(
                        f"Host '{cleaned}' resolves to a restricted address."
                    )
        except socket.gaierror:
            pass

    return cleaned


def _validate_inputs(
    *,
    connection_name: str,
    db_type: str,
    host: str,
    port: int | None,
    database_name: str,
    username: str,
    password: str,
) -> dict[str, Any]:
    norm_type = normalize_db_type(db_type)
    clean_name = str(connection_name or "").strip()
    if not clean_name or len(clean_name) > 80:
        raise ConnectionValidationError("Connection name must be 1 to 80 characters.")

    clean_host = validate_target_host(host)
    eff_port = int(port) if port is not None else default_port_for_type(norm_type)
    if eff_port < 1 or eff_port > 65535:
        raise ConnectionValidationError("Port must be between 1 and 65535.")

    clean_db = str(database_name or "").strip()
    if not clean_db or len(clean_db) > 128 or not _DB_NAME_RE.fullmatch(clean_db):
        raise ConnectionValidationError(
            "Database name must be 1 to 128 characters using letters, digits, '_', '-', '.', or '$'."
        )

    clean_user = str(username or "").strip()
    if not clean_user or len(clean_user) > 128 or any(ch in clean_user for ch in ("\x00", "\n", "\r")):
        raise ConnectionValidationError("Username is invalid.")

    raw_password = str(password or "")
    if not raw_password or "\x00" in raw_password:
        raise ConnectionValidationError("Password is required.")

    return {
        "connection_name": clean_name,
        "db_type": norm_type,
        "dialect": "postgres" if norm_type == "postgresql" else "mysql",
        "host": clean_host,
        "port": eff_port,
        "database_name": clean_db,
        "username": clean_user,
        "password": raw_password,
    }


def _build_sqlalchemy_url(validated: dict[str, Any]) -> URL:
    drivername = (
        "postgresql+psycopg"
        if validated["db_type"] == "postgresql"
        else "mysql+pymysql"
    )
    return URL.create(
        drivername=drivername,
        username=validated["username"],
        password=validated["password"],
        host=validated["host"],
        port=validated["port"],
        database=validated["database_name"],
    )


def _create_managed_engine(url: URL, dialect: str, *, timeout_sec: int = 5) -> Engine:
    if dialect == "postgres":
        connect_args = {"connect_timeout": timeout_sec}
    else:
        connect_args = {
            "connect_timeout": timeout_sec,
            "read_timeout": max(timeout_sec * 3, 15),
            "write_timeout": max(timeout_sec * 3, 15),
        }
    return create_engine(
        url,
        connect_args=connect_args,
        pool_pre_ping=True,
        pool_size=2,
        max_overflow=2,
    )


def _sanitize_db_error(exc: Exception, *, password: str | None = None) -> tuple[str, int]:
    text_msg = str(exc)
    if password:
        text_msg = text_msg.replace(password, "***")
    text_msg = re.sub(r"://([^:@/\s]+):([^@/\s]+)@", r"://\1:***@", text_msg)
    lower = text_msg.lower()

    if any(tok in lower for tok in ("password authentication failed", "access denied for user", "authentication failed", "invalid authorization")):
        return ("Authentication failed: invalid database username or password.", 401)
    if any(tok in lower for tok in ("does not exist", "unknown database")):
        return ("Target database does not exist or is inaccessible to this user.", 400)
    if any(tok in lower for tok in ("timed out", "timeout", "could not connect", "can't connect", "connection refused", "name or service not known", "nodename nor servname", "getaddrinfo failed")):
        return ("Unable to reach database host/port within timeout.", 503)
    if "no module named" in lower:
        return (f"Database driver missing: {text_msg.splitlines()[0]}", 500)
    return (f"Database connection failed: {text_msg.splitlines()[0][:240]}", 400)


def _probe_readonly_connection(engine: Engine, expected_dialect: str) -> list[str]:
    expected_sa_name = "postgresql" if expected_dialect == "postgres" else "mysql"
    if engine.dialect.name != expected_sa_name:
        raise ConnectionValidationError(
            f"SQLAlchemy dialect mismatch: expected {expected_sa_name}, got {engine.dialect.name}"
        )

    with engine.connect() as conn:
        if expected_dialect == "postgres":
            conn.execute(text("SET TRANSACTION READ ONLY"))
            conn.execute(text("SET LOCAL statement_timeout = 5000"))
        else:
            conn.execute(text("SET SESSION TRANSACTION READ ONLY"))
        conn.execute(text("SELECT 1")).scalar()
        inspector = inspect(conn)
        return sorted(inspector.get_table_names())


@dataclass
class ManagedConnection:
    """In-memory registered external PostgreSQL or MySQL connection."""

    id: str
    connection_name: str
    db_type: str  # "postgresql" | "mysql"
    dialect: str  # "postgres" | "mysql"
    host: str
    port: int
    database_name: str
    engine: Engine
    _database_url: str = field(repr=False)
    schema: dict[str, Any] = field(default_factory=dict)
    allowed_tables: frozenset[str] = field(default_factory=frozenset)
    pii_metadata: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    pii_columns_detected: int = 0
    least_privilege: bool = False
    status: str = "connected"
    created_at_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def url(self) -> str:
        return self._database_url

    @property
    def label(self) -> str:
        display_type = "PostgreSQL" if self.db_type == "postgresql" else "MySQL"
        return f"{self.connection_name} ({display_type}: {self.database_name})"

    def to_public_dict(self, *, active_id: str | None = None) -> dict[str, Any]:
        """Serialize connection metadata without passwords, usernames, or URLs."""
        display_type = "PostgreSQL" if self.db_type == "postgresql" else "MySQL"
        return {
            "id": self.id,
            "label": self.label,
            "connection_name": self.connection_name,
            "db_type": display_type,
            "dialect": self.dialect,
            "database_name": self.database_name,
            "host": self.host,
            "port": self.port,
            "group": "Connected Databases",
            "status": self.status,
            "table_count": len(self.schema),
            "allowed_tables": sorted(self.allowed_tables),
            "pii_columns_detected": self.pii_columns_detected,
            "least_privilege": self.least_privilege,
            "readonly_configured": True,
            "available": True,
            "is_dynamic": True,
            "is_active": self.id == active_id,
            "created_at_utc": self.created_at_utc,
        }


class DatabaseConnectionManager:
    """Thread-safe in-memory registry for dynamic PostgreSQL and MySQL engines."""

    def __init__(self, *, audit_log_path: str | Path | None = None):
        self._lock = threading.RLock()
        self._connections: dict[str, ManagedConnection] = {}
        self._active_database_id: str | None = None
        self._audit_log_path = audit_log_path

    def test_connection(
        self,
        *,
        connection_name: str = "test",
        db_type: str,
        host: str,
        port: int | None = None,
        database_name: str,
        username: str,
        password: str,
    ) -> dict[str, Any]:
        validated = _validate_inputs(
            connection_name=connection_name,
            db_type=db_type,
            host=host,
            port=port,
            database_name=database_name,
            username=username,
            password=password,
        )
        url = _build_sqlalchemy_url(validated)
        engine = _create_managed_engine(url, validated["dialect"], timeout_sec=5)
        started = time.perf_counter()
        try:
            tables = _probe_readonly_connection(engine, validated["dialect"])
            priv_url = url.render_as_string(hide_password=False)
            try:
                priv_report = check_database_privileges(priv_url)
                least_priv = bool(priv_report.get("least_privilege", False))
            except Exception:
                least_priv = False

            require_ro = os.getenv("M4_REQUIRE_DB_READONLY_ROLE", "").strip().lower() in (
                "1",
                "true",
                "yes",
            )
            if require_ro and not least_priv:
                raise ConnectionValidationError(
                    "Database user holds write privileges and M4_REQUIRE_DB_READONLY_ROLE is enabled."
                )

            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return {
                "ok": True,
                "status": "connected",
                "db_type": "PostgreSQL" if validated["db_type"] == "postgresql" else "MySQL",
                "dialect": validated["dialect"],
                "database_name": validated["database_name"],
                "host": validated["host"],
                "port": validated["port"],
                "table_count": len(tables),
                "least_privilege": least_priv,
                "readonly_session_enforced": True,
                "latency_ms": latency_ms,
                "message": f"Connected successfully in read-only mode ({len(tables)} tables discovered).",
            }
        except ConnectionValidationError:
            raise
        except Exception as exc:
            msg, code = _sanitize_db_error(exc, password=validated["password"])
            raise ConnectionProbeError(msg, status_code=code) from exc
        finally:
            engine.dispose()

    def connect_database(
        self,
        *,
        connection_name: str,
        db_type: str,
        host: str,
        port: int | None = None,
        database_name: str,
        username: str,
        password: str,
        actor: str = "system",
        role: str = "analyst",
        audit_log_path: str | Path | None = None,
    ) -> ManagedConnection:
        validated = _validate_inputs(
            connection_name=connection_name,
            db_type=db_type,
            host=host,
            port=port,
            database_name=database_name,
            username=username,
            password=password,
        )

        url = _build_sqlalchemy_url(validated)
        engine = _create_managed_engine(url, validated["dialect"], timeout_sec=5)
        raw_url = url.render_as_string(hide_password=False)
        eff_audit = audit_log_path or self._audit_log_path

        try:
            _probe_readonly_connection(engine, validated["dialect"])

            # 1. Extract schema & build explicit table allowlist
            schema = extract_schema(raw_url)
            allowed_tables = frozenset(schema.keys())

            # 2. Run PII profiling locally without storing raw sample values
            pii_meta: dict[str, dict[str, dict[str, Any]]] = {}
            pii_count = 0
            try:
                profile = profile_database(database_url=raw_url, sample_rows=50)
                for tname, tdata in (profile.get("tables") or {}).items():
                    cols_map: dict[str, dict[str, Any]] = {}
                    for cname, cdata in (tdata.get("columns") or {}).items():
                        if cdata.get("pii_category"):
                            pii_count += 1
                        cols_map[cname] = {
                            "pii_category": cdata.get("pii_category"),
                            "pii_detection_method": cdata.get("pii_detection_method"),
                            "pii_confidence": cdata.get("pii_confidence"),
                        }
                    pii_meta[tname] = cols_map
            except Exception:
                pii_meta = {}

            # 3. Check DB-level least privilege
            try:
                priv_report = check_database_privileges(raw_url)
                least_priv = bool(priv_report.get("least_privilege", False))
            except Exception:
                least_priv = False

            require_ro = os.getenv("M4_REQUIRE_DB_READONLY_ROLE", "").strip().lower() in (
                "1",
                "true",
                "yes",
            )
            if require_ro and not least_priv:
                raise ConnectionValidationError(
                    "Database user holds write privileges and M4_REQUIRE_DB_READONLY_ROLE is enabled."
                )

            conn_id = f"conn_{uuid.uuid4().hex[:8]}"
            entry = ManagedConnection(
                id=conn_id,
                connection_name=validated["connection_name"],
                db_type=validated["db_type"],
                dialect=validated["dialect"],
                host=validated["host"],
                port=validated["port"],
                database_name=validated["database_name"],
                engine=engine,
                _database_url=raw_url,
                schema=schema,
                allowed_tables=allowed_tables,
                pii_metadata=pii_meta,
                pii_columns_detected=pii_count,
                least_privilege=least_priv,
            )

            with self._lock:
                self._connections[conn_id] = entry

            log_audit_event(
                "db_connected",
                "allowed",
                actor=actor,
                role=role,
                database_url=raw_url,
                dialect=validated["dialect"],
                reason=f"Registered connection '{validated['connection_name']}' ({len(schema)} tables)",
                metadata={"connection_id": conn_id, "database": validated["database_name"]},
                log_path=eff_audit,
            )
            return entry

        except ConnectionValidationError:
            engine.dispose()
            raise
        except Exception as exc:
            engine.dispose()
            msg, code = _sanitize_db_error(exc, password=validated["password"])
            raise ConnectionProbeError(msg, status_code=code) from exc

    def list_connections(self) -> list[ManagedConnection]:
        with self._lock:
            return list(self._connections.values())

    def get_connection(self, conn_id: str) -> ManagedConnection | None:
        with self._lock:
            return self._connections.get(conn_id)

    def get_active_database_id(self) -> str | None:
        with self._lock:
            return self._active_database_id

    def set_active_database_id(self, database_id: str | None) -> None:
        with self._lock:
            self._active_database_id = database_id

    def remove_connection(
        self,
        conn_id: str,
        *,
        actor: str = "system",
        role: str = "analyst",
        audit_log_path: str | Path | None = None,
    ) -> bool:
        with self._lock:
            entry = self._connections.pop(conn_id, None)
            if entry is None:
                return False
            if self._active_database_id == conn_id:
                self._active_database_id = None

        try:
            entry.engine.dispose()
        except Exception:
            pass

        eff_audit = audit_log_path or self._audit_log_path
        log_audit_event(
            "db_disconnected",
            "allowed",
            actor=actor,
            role=role,
            database_url=entry.url,
            dialect=entry.dialect,
            reason=f"Removed dynamic connection '{entry.connection_name}'",
            metadata={"connection_id": conn_id, "database": entry.database_name},
            log_path=eff_audit,
        )
        return True

    def dispose_all(self) -> None:
        with self._lock:
            entries = list(self._connections.values())
            self._connections.clear()
            self._active_database_id = None
        for entry in entries:
            try:
                entry.engine.dispose()
            except Exception:
                pass
