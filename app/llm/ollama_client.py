"""Ollama local LLM client with deterministic parameters, timeouts, and telemetry."""

from __future__ import annotations

import math
import os
import time
from typing import Any

import httpx
import ollama

from app.security.errors import NonRetryableError

MODEL_NAME = "qwen2.5:7b"
DEFAULT_OLLAMA_TIMEOUT_SECONDS = 240.0
MIN_OLLAMA_TIMEOUT_SECONDS = 30.0
MAX_OLLAMA_TIMEOUT_SECONDS = 600.0
SYSTEM_PROMPT = (
    "You are an expert, strictly read-only Text-to-SQL assistant. "
    "Follow the prompt output contract exactly and return only the requested format."
)


class OllamaTimeoutError(NonRetryableError):
    """Structured non-retryable error raised when Ollama inference exceeds its timeout."""

    def __init__(
        self,
        message: str,
        *,
        model_name: str = MODEL_NAME,
        timeout_seconds: float = DEFAULT_OLLAMA_TIMEOUT_SECONDS,
        latency_ms: float | None = None,
    ) -> None:
        super().__init__(message)
        self.error_type = "llm_timeout"
        self.provider = "ollama"
        self.model_name = model_name
        self.timeout_seconds = timeout_seconds
        self.latency_ms = latency_ms

    def to_dict(self) -> dict[str, Any]:
        return {
            "error_type": self.error_type,
            "provider": self.provider,
            "model_name": self.model_name,
            "timeout_seconds": self.timeout_seconds,
            "latency_ms": self.latency_ms,
            "detail": str(self),
        }


def _validate_timeout_seconds(value: float, raw_label: Any = None) -> float:
    if (
        not math.isfinite(value)
        or value < MIN_OLLAMA_TIMEOUT_SECONDS
        or value > MAX_OLLAMA_TIMEOUT_SECONDS
    ):
        display = raw_label if raw_label is not None else value
        raise ValueError(
            f"OLLAMA_TIMEOUT_SECONDS must be between "
            f"{int(MIN_OLLAMA_TIMEOUT_SECONDS)} and {int(MAX_OLLAMA_TIMEOUT_SECONDS)} seconds, "
            f"got {display!r}."
        )
    return value


def get_ollama_timeout_seconds() -> float:
    """Resolve and validate OLLAMA_TIMEOUT_SECONDS within the 30–600s range."""

    raw = os.getenv("OLLAMA_TIMEOUT_SECONDS")
    if raw is None or not raw.strip():
        return DEFAULT_OLLAMA_TIMEOUT_SECONDS

    try:
        parsed = float(raw.strip())
    except ValueError as exc:
        raise ValueError(
            f"OLLAMA_TIMEOUT_SECONDS must be a numeric value between "
            f"{int(MIN_OLLAMA_TIMEOUT_SECONDS)} and {int(MAX_OLLAMA_TIMEOUT_SECONDS)} seconds, "
            f"got {raw!r}."
        ) from exc

    return _validate_timeout_seconds(parsed, raw)


def _get_client(timeout_seconds: float | None = None) -> ollama.Client:
    eff_timeout = (
        get_ollama_timeout_seconds()
        if timeout_seconds is None
        else _validate_timeout_seconds(float(timeout_seconds), timeout_seconds)
    )
    return ollama.Client(timeout=eff_timeout)


def generate_response_with_metadata(
    prompt: str,
    *,
    model_name: str | None = None,
    temperature: float = 0.0,
    seed: int | None = None,
    max_tokens: int | None = None,
    structured_json: bool = False,
) -> dict[str, Any]:
    if not prompt or not prompt.strip():
        raise ValueError("Prompt cannot be empty")

    selected_model = model_name or MODEL_NAME
    timeout_seconds = get_ollama_timeout_seconds()
    options: dict[str, Any] = {"temperature": temperature}
    if seed is not None:
        options["seed"] = seed
    if max_tokens is not None:
        options["num_predict"] = max_tokens

    kwargs: dict[str, Any] = {
        "model": selected_model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "options": options,
    }
    if structured_json:
        kwargs["format"] = "json"

    client = _get_client(timeout_seconds)
    started = time.perf_counter()
    try:
        response = client.chat(**kwargs)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "content": response["message"]["content"],
            "provider": "ollama",
            "model_name": selected_model,
            "model_params": {
                "temperature": temperature,
                "seed": seed,
                "max_tokens": max_tokens,
                "structured_json": structured_json,
            },
            "usage": {
                "prompt_tokens": response.get("prompt_eval_count"),
                "completion_tokens": response.get("eval_count"),
            },
            "latency_ms": latency_ms,
        }
    except (httpx.TimeoutException, TimeoutError) as error:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        timeout_label = (
            int(timeout_seconds) if timeout_seconds.is_integer() else round(timeout_seconds, 2)
        )
        raise OllamaTimeoutError(
            f"Ollama LLM request timed out after {timeout_label}s "
            f"(timeout={timeout_label}s) for model '{selected_model}'.",
            model_name=selected_model,
            timeout_seconds=timeout_seconds,
            latency_ms=latency_ms,
        ) from error
    except ollama.ResponseError as error:
        raise RuntimeError(f"Ollama model error: {error}") from error
    except ConnectionError as error:
        raise RuntimeError("Could not connect to Ollama.") from error
    finally:
        close_fn = getattr(client, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass


def generate_response(prompt: str, **kwargs) -> str:
    return generate_response_with_metadata(prompt, **kwargs)["content"]
