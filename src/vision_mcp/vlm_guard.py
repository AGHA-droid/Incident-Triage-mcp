from __future__ import annotations

import asyncio
import json
import random
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable


@dataclass
class CircuitBreakerState:
    failure_threshold: int = 3
    reset_timeout_seconds: float = 30.0
    consecutive_failures: int = 0
    open_until: float = 0.0

    def allow_request(self, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        if self.open_until <= 0.0:
            return True
        if current >= self.open_until:
            self.open_until = 0.0
            self.consecutive_failures = 0
            return True
        return False

    def record_success(self) -> None:
        self.consecutive_failures = 0
        self.open_until = 0.0

    def record_failure(self, now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        self.consecutive_failures += 1
        if self.consecutive_failures >= self.failure_threshold:
            self.open_until = current + self.reset_timeout_seconds


class BoundedVlmRunner:
    """Enforces concurrency limits, timeouts, jittered retries, and circuit breaking."""

    def __init__(
        self,
        *,
        max_concurrent: int = 2,
        timeout_seconds: float = 15.0,
        max_retries: int = 2,
        breaker: CircuitBreakerState | None = None,
    ) -> None:
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.breaker = breaker or CircuitBreakerState()

    async def run(self, call_fn: Callable[[], Awaitable[str]]) -> dict[str, Any]:
        if not self.breaker.allow_request():
            return {
                "ok": False,
                "error": "vlm_circuit_open",
                "fallback": "heuristic_bbox_only",
            }

        async with self._semaphore:
            last_err = "unknown"
            for attempt in range(self.max_retries + 1):
                try:
                    raw = await asyncio.wait_for(call_fn(), timeout=self.timeout_seconds)
                    parsed = json.loads(raw)
                    if not isinstance(parsed, dict):
                        raise ValueError("VLM response must be a JSON object")
                    self.breaker.record_success()
                    return {"ok": True, "payload": parsed, "attempts": attempt + 1}
                except (asyncio.TimeoutError, json.JSONDecodeError, ValueError, RuntimeError) as exc:
                    last_err = f"{type(exc).__name__}: {exc}"
                    self.breaker.record_failure()
                    if attempt < self.max_retries and self.breaker.allow_request():
                        backoff = min(1.0, 0.1 * (2 ** attempt)) + random.uniform(0.0, 0.05)
                        await asyncio.sleep(backoff)
                    else:
                        break

            return {
                "ok": False,
                "error": last_err,
                "fallback": "heuristic_bbox_only",
            }
