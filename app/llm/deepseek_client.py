"""DeepSeek LLM client with deterministic parameters and telemetry."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from openai import (
    APIConnectionError,
    APIError,
    AuthenticationError,
    OpenAI,
    RateLimitError,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

MODEL_NAME = "deepseek-flash"
SYSTEM_PROMPT = (
    "You are an expert, strictly read-only Text-to-SQL assistant. "
    "Follow the prompt output contract exactly and return only the requested format."
)


def _get_client() -> OpenAI:
    api_key = os.getenv("DEEPSEEK_API_KEY")
    if not api_key:
        raise ValueError("DEEPSEEK_API_KEY not found in .env")
    return OpenAI(
        api_key=api_key,
        base_url="https://api.deepseek.com",
        timeout=60.0,
        max_retries=3,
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
    client = _get_client()
    started = time.perf_counter()

    kwargs: dict[str, Any] = {
        "model": selected_model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "temperature": temperature,
        "extra_body": {"thinking": {"type": "disabled"}},
    }
    if seed is not None:
        kwargs["seed"] = seed
    if max_tokens is not None:
        kwargs["max_tokens"] = max_tokens
    if structured_json:
        kwargs["response_format"] = {"type": "json_object"}

    try:
        response = client.chat.completions.create(**kwargs)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        usage = getattr(response, "usage", None)
        return {
            "content": response.choices[0].message.content,
            "provider": "deepseek",
            "model_name": getattr(response, "model", None) or selected_model,
            "model_params": {
                "temperature": temperature,
                "seed": seed,
                "max_tokens": max_tokens,
                "structured_json": structured_json,
            },
            "usage": {
                "prompt_tokens": getattr(usage, "prompt_tokens", None),
                "completion_tokens": getattr(usage, "completion_tokens", None),
                "total_tokens": getattr(usage, "total_tokens", None),
            }
            if usage
            else {},
            "latency_ms": latency_ms,
        }
    except AuthenticationError as error:
        raise RuntimeError("Invalid DeepSeek API key") from error
    except RateLimitError as error:
        raise RuntimeError("DeepSeek API rate limit or quota exceeded") from error
    except APIConnectionError as error:
        raise RuntimeError("Could not connect to DeepSeek API") from error
    except APIError as error:
        raise RuntimeError(f"DeepSeek API error: {error}") from error


def generate_response(prompt: str, **kwargs) -> str:
    return generate_response_with_metadata(prompt, **kwargs)["content"]
