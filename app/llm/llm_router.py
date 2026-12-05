"""LLM provider router returning response text and execution telemetry."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.llm.deepseek_client import (
    generate_response_with_metadata as deepseek_generate_meta,
)
from app.llm.ollama_client import (
    generate_response_with_metadata as ollama_generate_meta,
)

LLM_PROVIDER = "deepseek"


def route_request_with_metadata(
    prompt: str,
    provider: str | None = None,
    *,
    model_name: str | None = None,
    temperature: float = 0.0,
    seed: int | None = None,
    max_tokens: int | None = None,
    structured_json: bool = False,
) -> dict[str, Any]:
    if not prompt or not prompt.strip():
        raise ValueError("Prompt cannot be empty")

    selected_provider = (provider or LLM_PROVIDER).lower()
    if selected_provider == "deepseek":
        return deepseek_generate_meta(
            prompt,
            model_name=model_name,
            temperature=temperature,
            seed=seed,
            max_tokens=max_tokens,
            structured_json=structured_json,
        )
    if selected_provider == "ollama":
        return ollama_generate_meta(
            prompt,
            model_name=model_name,
            temperature=temperature,
            seed=seed,
            max_tokens=max_tokens,
            structured_json=structured_json,
        )
    raise ValueError(f"Unsupported LLM provider: {selected_provider}")


def route_request(prompt: str, provider: str | None = None, **kwargs) -> str:
    return route_request_with_metadata(prompt, provider=provider, **kwargs)["content"]
