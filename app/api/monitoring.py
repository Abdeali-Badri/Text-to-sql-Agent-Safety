"""Production monitoring, rate limiting, and LLM cost controls."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Any

from app.security.audit_log import log_audit_event


class RateLimitExceededError(RuntimeError):
    """Raised when an actor exceeds per-minute request limits."""


class CostLimitExceededError(RuntimeError):
    """Raised when cumulative token or cost budgets are exceeded."""


class MonitoringAndCostController:
    """Thread-safe latency metrics, sliding-window rate limits, and cost budgets."""

    def __init__(
        self,
        *,
        max_requests_per_minute: int = 60,
        max_tokens_budget: int = 500_000,
        max_cost_usd_budget: float = 5.0,
        cost_per_1k_tokens_usd: float = 0.002,
    ):
        self._lock = threading.Lock()
        self.max_requests_per_minute = max_requests_per_minute
        self.max_tokens_budget = max_tokens_budget
        self.max_cost_usd_budget = max_cost_usd_budget
        self.cost_per_1k_tokens_usd = cost_per_1k_tokens_usd

        self._request_windows: dict[str, deque[float]] = defaultdict(deque)
        self._counts: dict[str, int] = defaultdict(int)
        self._latencies_ms: deque[float] = deque(maxlen=2000)
        self._total_tokens: int = 0
        self._estimated_cost_usd: float = 0.0

    def check_rate_limit(self, actor: str, *, audit_log_path=None) -> None:
        now = time.monotonic()
        with self._lock:
            window = self._request_windows[actor]
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= self.max_requests_per_minute:
                self._counts["rate_limited"] += 1
                log_audit_event(
                    "rate_limit_exceeded",
                    "denied",
                    actor=actor,
                    reason=f"Exceeded {self.max_requests_per_minute} requests/minute",
                    log_path=audit_log_path,
                )
                raise RateLimitExceededError(
                    f"Rate limit exceeded ({self.max_requests_per_minute} req/min)"
                )
            window.append(now)

    def check_cost_budget(self, actor: str, *, audit_log_path=None) -> None:
        with self._lock:
            if (
                self._total_tokens >= self.max_tokens_budget
                or self._estimated_cost_usd >= self.max_cost_usd_budget
            ):
                self._counts["cost_limited"] += 1
                log_audit_event(
                    "cost_limit_exceeded",
                    "denied",
                    actor=actor,
                    reason=(
                        f"Budget reached: tokens={self._total_tokens}/{self.max_tokens_budget}, "
                        f"cost=${self._estimated_cost_usd:.4f}/${self.max_cost_usd_budget:.4f}"
                    ),
                    log_path=audit_log_path,
                )
                raise CostLimitExceededError("Daily token or cost limit reached")

    def record_request(
        self,
        endpoint: str,
        status_code: int,
        elapsed_ms: float,
        *,
        tokens_used: int = 0,
    ) -> None:
        with self._lock:
            self._counts["requests_total"] += 1
            self._counts[f"endpoint:{endpoint}"] += 1
            self._counts[f"status:{status_code}"] += 1
            self._latencies_ms.append(float(elapsed_ms))
            if tokens_used > 0:
                self._total_tokens += int(tokens_used)
                self._estimated_cost_usd += (tokens_used / 1000.0) * self.cost_per_1k_tokens_usd

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            lats = sorted(self._latencies_ms)
            n = len(lats)
            p50 = lats[n // 2] if n else 0.0
            p95 = lats[min(n - 1, int(n * 0.95))] if n else 0.0
            return {
                "counts": dict(self._counts),
                "latency_ms": {
                    "samples": n,
                    "p50": round(p50, 2),
                    "p95": round(p95, 2),
                    "max": round(max(lats), 2) if n else 0.0,
                },
                "cost_controls": {
                    "total_tokens": self._total_tokens,
                    "max_tokens_budget": self.max_tokens_budget,
                    "estimated_cost_usd": round(self._estimated_cost_usd, 6),
                    "max_cost_usd_budget": self.max_cost_usd_budget,
                    "max_requests_per_minute": self.max_requests_per_minute,
                },
            }
