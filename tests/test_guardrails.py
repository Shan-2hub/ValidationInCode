import time

import pytest

from guardrails import StepLimiter, TransientError, run_with_retry


def test_retry_is_bounded_and_recovers():
    attempts = 0

    def operation():
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise TransientError("temporary")
        return "done"

    assert run_with_retry(operation, max_attempts=3, base_delay_seconds=0) == "done"
    assert attempts == 3


def test_timeout_fires():
    with pytest.raises(TimeoutError):
        run_with_retry(
            lambda: time.sleep(0.05),
            timeout_seconds=0.001,
            max_attempts=1,
        )


def test_step_limiter_stops_at_cap():
    limiter = StepLimiter(max_steps=1)
    limiter.consume()
    with pytest.raises(RuntimeError, match="step limit reached"):
        limiter.consume()
