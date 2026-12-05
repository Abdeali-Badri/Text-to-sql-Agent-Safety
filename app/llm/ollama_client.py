"""Ollama local LLM client with deterministic parameters and telemetry."""

from __future__ import annotations

import time
from typing import Any

import ollama

MODEL_NAME = "qwen2.5:7b"
SYSTEM_PROMPT = (
    "You are an expert, strictly read-only Text-to-SQL assistant. "
    "Follow the prompt output contract exactly and return only the requested format."
)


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

    started = time.perf_counter()
    try:
        response = ollama.chat(**kwargs)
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
    except ollama.ResponseError as error:
        raise RuntimeError(f"Ollama model error: {error}") from error
    except ConnectionError as error:
        raise RuntimeError("Could not connect to Ollama.") from error


def generate_response(prompt: str, **kwargs) -> str:
    return generate_response_with_metadata(prompt, **kwargs)["content"]
