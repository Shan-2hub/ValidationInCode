"""Reusable runtime limits for bounded validation or external calls."""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
from collections.abc import Callable
from typing import Any, TypeVar

T = TypeVar("T")
LOGGER = logging.getLogger("validation")


def _event(name: str, **fields: Any) -> None:
    LOGGER.info(json.dumps({"event": name, **fields}, ensure_ascii=True))


class StepLimiter:
    def __init__(self, max_steps: int):
        if max_steps < 1:
            raise ValueError("max_steps must be at least 1")
        self.max_steps = max_steps
        self.steps = 0

    def consume(self) -> None:
        if self.steps >= self.max_steps:
            _event("step_limit_reached", limit=self.max_steps, steps=self.steps)
            raise RuntimeError(f"step limit reached ({self.max_steps})")
        self.steps += 1


class TransientError(RuntimeError):
    """An operation failure that is safe to retry."""


def run_with_retry(
    operation: Callable[[], T],
    *,
    timeout_seconds: float = 2.0,
    max_attempts: int = 3,
    base_delay_seconds: float = 0.1,
    transient_exceptions: tuple[type[Exception], ...] = (TransientError,),
) -> T:
    """Run a bounded operation with timeout and exponential backoff."""
    if timeout_seconds <= 0 or max_attempts < 1 or base_delay_seconds < 0:
        raise ValueError("timeout and attempts must be positive; delay cannot be negative")

    for attempt in range(1, max_attempts + 1):
        result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

        def invoke() -> None:
            try:
                result_queue.put((True, operation()))
            except Exception as error:
                result_queue.put((False, error))

        threading.Thread(target=invoke, daemon=True).start()
        try:
            succeeded, result = result_queue.get(timeout=timeout_seconds)
        except queue.Empty:
            _event(
                "call_timeout",
                attempt=attempt,
                max_attempts=max_attempts,
                timeout_seconds=timeout_seconds,
            )
            if attempt == max_attempts:
                raise TimeoutError(f"operation timed out after {max_attempts} attempt(s)")
        else:
            if succeeded:
                return result
            if not isinstance(result, transient_exceptions):
                raise result
            _event(
                "retry",
                attempt=attempt,
                max_attempts=max_attempts,
                error_type=type(result).__name__,
                backoff_seconds=base_delay_seconds * (2 ** (attempt - 1)),
            )
            if attempt == max_attempts:
                raise result

        time.sleep(base_delay_seconds * (2 ** (attempt - 1)))

    raise RuntimeError("retry loop exited unexpectedly")


def estimate_tokens(payload: Any) -> int:
    encoded = json.dumps(payload, ensure_ascii=True, sort_keys=True, default=str)
    return (len(encoded.encode("utf-8")) + 3) // 4


def enforce_token_budget(payload: Any, *, max_tokens: int) -> int:
    if max_tokens < 1:
        raise ValueError("max_tokens must be at least 1")
    estimated = estimate_tokens(payload)
    if estimated > max_tokens:
        _event("token_budget_rejected", estimated_tokens=estimated, max_tokens=max_tokens)
        raise ValueError(f"estimated token budget exceeded ({estimated} > {max_tokens})")
    return estimated
