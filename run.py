"""Run the validation assessment and produce local evidence artifacts."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from guardrails import StepLimiter, TransientError, run_with_retry
from validation import CHAIN, ValidationError, build_metrics, redact_payload, validate

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "evidence"
TRACES = ROOT / "traces"
QUARANTINE = ROOT / "quarantine"


def configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")


def _write_trace(name: str, status: str, payload: dict[str, Any], **fields: Any) -> None:
    trace = {
        "trace_id": name,
        "status": status,
        "validation_order": [check.__name__ for check in CHAIN],
        "payload_redacted": redact_payload(payload),
        **fields,
    }
    (TRACES / f"{name}.json").write_text(
        json.dumps(trace, indent=2, ensure_ascii=True), encoding="utf-8"
    )


def _sample_payload(**updates: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "severity": 3,
        "source_id": "sensor-01",
        "status": "open",
        "summary": "Temperature anomaly detected",
    }
    payload.update(updates)
    return payload


def _metric_payloads() -> list[dict[str, Any]]:
    payloads = [_sample_payload() for _ in range(80)]
    payloads.extend(_sample_payload(summary="credential sk-" + "A" * 24) for _ in range(5))
    payloads.extend(_sample_payload(summary="contact person@example.com") for _ in range(5))
    payloads.extend(_sample_payload(severity=9) for _ in range(5))
    payloads.extend(_sample_payload(source_id="unknown-sensor") for _ in range(3))
    payloads.extend(_sample_payload(status="blocked") for _ in range(2))
    return payloads


def main() -> int:
    configure_logging()
    for folder in (EVIDENCE, TRACES, QUARANTINE):
        folder.mkdir(parents=True, exist_ok=True)

    valid = _sample_payload()
    validate(valid, quarantine_dir=QUARANTINE)
    _write_trace("valid_output", "passed", valid, checks_passed=len(CHAIN))
    print("PASS: valid payload passed all 5 validators")

    for trace_name, payload in (
        ("business_rule_failure", _sample_payload(severity=8)),
        ("safety_filter_block", _sample_payload(summary="Reach me at person@example.com")),
    ):
        try:
            validate(payload, quarantine_dir=QUARANTINE)
        except ValidationError as error:
            _write_trace(trace_name, "blocked", payload, failing_rule=error.rule)
            print(f"BLOCKED: {error.rule}; quarantined with redaction")

    metrics = build_metrics(_metric_payloads())
    (EVIDENCE / "metrics.json").write_text(
        json.dumps(metrics, indent=2), encoding="utf-8"
    )
    print(f"METRICS: exported per-validator results for {metrics['runs']} runs")

    attempts = 0

    def transient_operation() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise TransientError("temporary upstream failure")
        return "recovered"

    result = run_with_retry(
        transient_operation,
        max_attempts=3,
        base_delay_seconds=0,
        timeout_seconds=0.5,
    )
    print(f"RETRY: {result} after {attempts} attempts")

    try:
        run_with_retry(
            lambda: time.sleep(0.05),
            max_attempts=1,
            timeout_seconds=0.005,
        )
    except TimeoutError:
        print("TIMEOUT: per-call timeout fired")

    limiter = StepLimiter(max_steps=2)
    try:
        for _ in range(3):
            limiter.consume()
    except RuntimeError:
        print("STEP LIMIT: hard cap reached at 2 iterations")

    try:
        validate(_sample_payload(summary="x" * 1000), max_tokens=20, quarantine_dir=QUARANTINE)
    except ValidationError as error:
        print(f"BUDGET: rejected payload ({error.rule})")

    print(f"EVIDENCE: traces/, quarantine/, and evidence/metrics.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
