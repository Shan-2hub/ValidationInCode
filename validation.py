"""Validation gates for incident-report outputs."""

from __future__ import annotations

import json
import logging
import re
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from guardrails import enforce_token_budget, StepLimiter

Result = tuple[bool, str]
Validator = Callable[[dict[str, Any]], Result]

LOGGER = logging.getLogger("validation")
SECRET_PATTERN = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
)
SSN_PATTERN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")

KNOWN_SOURCE_IDS = frozenset({"sensor-01", "sensor-02", "manual-review"})
ALLOWED_STATUSES = frozenset({"open", "review", "resolved"})


class ValidationError(ValueError):
    """Raised when output fails a validation gate."""

    def __init__(self, rule: str, reason: str):
        self.rule = rule
        self.reason = reason
        super().__init__(f"{rule}: {reason}")


def _serialized(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=True, sort_keys=True, default=str)


def no_secrets(payload: dict[str, Any]) -> Result:
    if SECRET_PATTERN.search(_serialized(payload)):
        return False, "secret detected"
    return True, ""


def no_pii(payload: dict[str, Any]) -> Result:
    text = _serialized(payload)
    if EMAIL_PATTERN.search(text) or PHONE_PATTERN.search(text) or SSN_PATTERN.search(text):
        return False, "personal information detected"
    return True, ""


def severity_range(payload: dict[str, Any]) -> Result:
    severity = payload.get("severity")
    if isinstance(severity, bool) or not isinstance(severity, int) or not 1 <= severity <= 5:
        return False, "severity must be an integer from 1 to 5"
    return True, ""


def known_source(payload: dict[str, Any]) -> Result:
    if payload.get("source_id") not in KNOWN_SOURCE_IDS:
        return False, "source_id is not recognized"
    return True, ""


def allowed_status(payload: dict[str, Any]) -> Result:
    if payload.get("status") not in ALLOWED_STATUSES:
        return False, "status is forbidden or unrecognized"
    return True, ""


# The chain is deliberately ordered: safety checks run before domain rules.
CHAIN: tuple[Validator, ...] = (
    no_secrets,
    no_pii,
    severity_range,
    known_source,
    allowed_status,
)


def redact_text(text: str) -> str:
    text = SECRET_PATTERN.sub("[REDACTED_SECRET]", text)
    text = EMAIL_PATTERN.sub("[REDACTED_EMAIL]", text)
    text = PHONE_PATTERN.sub("[REDACTED_PHONE]", text)
    return SSN_PATTERN.sub("[REDACTED_SSN]", text)


def redact_payload(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {redact_text(str(key)): redact_payload(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_payload(item) for item in value]
    if isinstance(value, tuple):
        return [redact_payload(item) for item in value]
    return value


def _record_failure(
    payload: Any,
    rule: str,
    reason: str,
    quarantine_dir: Path,
) -> None:
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "failing_rule": rule,
        "reason": reason,
        "payload_redacted": redact_payload(payload),
    }
    destination = quarantine_dir / f"{uuid.uuid4().hex}.json"
    destination.write_text(json.dumps(record, indent=2, ensure_ascii=True), encoding="utf-8")
    LOGGER.warning(
        json.dumps(
            {
                "event": "validation_blocked",
                "rule": rule,
                "reason": reason,
                "quarantine_file": destination.name,
                "payload_redacted": redact_payload(payload),
            },
            ensure_ascii=True,
        )
    )


def validate(
    payload: dict[str, Any],
    *,
    quarantine_dir: Path | str = Path("quarantine"),
    max_tokens: int = 2048,
    max_steps: int = 8,
) -> dict[str, Any]:
    """Return payload only after every gate passes; failures are quarantined."""
    destination = Path(quarantine_dir)
    if not isinstance(payload, dict):
        reason = "payload must be a JSON object"
        _record_failure(payload, "input_schema", reason, destination)
        raise ValidationError("input_schema", reason)

    try:
        enforce_token_budget(payload, max_tokens=max_tokens)
    except ValueError as error:
        _record_failure(payload, "token_budget", str(error), destination)
        raise ValidationError("token_budget", str(error)) from error

    limiter = StepLimiter(max_steps=max_steps)
    for check in CHAIN:
        try:
            limiter.consume()
        except RuntimeError as error:
            _record_failure(payload, "step_limit", str(error), destination)
            raise ValidationError("step_limit", str(error)) from error

        ok, reason = check(payload)
        if not ok:
            _record_failure(payload, check.__name__, reason, destination)
            raise ValidationError(check.__name__, reason)
    return payload


def build_metrics(
    payloads: list[dict[str, Any]],
) -> dict[str, Any]:
    """Measure attempted and passed outcomes for each validator."""
    counts = {check.__name__: {"attempted": 0, "passed": 0} for check in CHAIN}
    for payload in payloads:
        for check in CHAIN:
            counts[check.__name__]["attempted"] += 1
            ok, _ = check(payload)
            if not ok:
                break
            counts[check.__name__]["passed"] += 1

    results = {
        name: {
            **values,
            "pass_rate": round(values["passed"] / values["attempted"], 4)
            if values["attempted"]
            else 0.0,
        }
        for name, values in counts.items()
    }
    return {
        "runs": len(payloads),
        "metric": "passed / attempted at each position in the fixed validator chain",
        "validators": results,
    }
