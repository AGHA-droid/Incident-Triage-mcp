from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from vision_mcp.vlm_guard import BoundedVlmRunner


@dataclass(frozen=True)
class VlmConfig:
    base_url: str = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1")
    model: str = os.getenv("VISION_VLM_MODEL", "qwen3:8b")
    prompt_version: str = os.getenv("VISION_PROMPT_VERSION", "triage-v1")
    reasoning_effort: str = "none"
    timeout_seconds: float = 15.0
    max_concurrent: int = 2
    max_retries: int = 2


def _post_chat_completions(
    *,
    base_url: str,
    model: str,
    reasoning_effort: str,
    messages: list[dict[str, Any]],
    timeout_seconds: float,
) -> str:
    url = base_url.rstrip("/") + "/chat/completions"
    body = json.dumps(
        {
            "model": model,
            "messages": messages,
            "reasoning_effort": reasoning_effort,
            "response_format": {"type": "json_object"},
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Ollama request failed: {exc}") from exc

    choices = payload.get("choices") or []
    if not choices:
        raise ValueError("Ollama response missing choices")
    content = (choices[0].get("message") or {}).get("content")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Ollama response missing JSON content")
    return content


class GuardedVlmClient:
    def __init__(
        self,
        config: VlmConfig | None = None,
        runner: BoundedVlmRunner | None = None,
    ) -> None:
        self.config = config or VlmConfig()
        self.runner = runner or BoundedVlmRunner(
            max_concurrent=self.config.max_concurrent,
            timeout_seconds=self.config.timeout_seconds,
            max_retries=self.config.max_retries,
        )

    async def triage_messages(self, messages: list[dict[str, Any]]) -> dict[str, Any]:
        import asyncio

        async def _invoke() -> str:
            return await asyncio.to_thread(
                _post_chat_completions,
                base_url=self.config.base_url,
                model=self.config.model,
                reasoning_effort=self.config.reasoning_effort,
                messages=messages,
                timeout_seconds=self.config.timeout_seconds,
            )

        guarded = await self.runner.run(_invoke)
        provenance = {
            "model": self.config.model,
            "prompt_version": self.config.prompt_version,
            "reasoning_effort": self.config.reasoning_effort,
            "attempts": guarded.get("attempts", 0),
            "fallback_reason": None if guarded.get("ok") else guarded.get("error"),
        }
        return {
            "ok": bool(guarded.get("ok")),
            "payload": guarded.get("payload"),
            "fallback": guarded.get("fallback"),
            "provenance": provenance,
        }
