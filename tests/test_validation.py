import json

import pytest

from validation import CHAIN, ValidationError, build_metrics, validate


def valid_payload():
    return {
        "severity": 3,
        "source_id": "sensor-01",
        "status": "open",
        "summary": "Temperature anomaly detected",
    }


def test_valid_payload_passes_fixed_chain(tmp_path):
    payload = valid_payload()
    assert validate(payload, quarantine_dir=tmp_path) is payload
    assert [check.__name__ for check in CHAIN] == [
        "no_secrets",
        "no_pii",
        "severity_range",
        "known_source",
        "allowed_status",
    ]


@pytest.mark.parametrize(
    ("field", "value", "rule"),
    [
        ("severity", 6, "severity_range"),
        ("source_id", "unregistered", "known_source"),
        ("status", "blocked", "allowed_status"),
    ],
)
def test_business_rules_quarantine_failures(tmp_path, field, value, rule):
    payload = valid_payload()
    payload[field] = value
    with pytest.raises(ValidationError) as caught:
        validate(payload, quarantine_dir=tmp_path)
    assert caught.value.rule == rule
    quarantined = list(tmp_path.glob("*.json"))
    assert len(quarantined) == 1
    assert json.loads(quarantined[0].read_text(encoding="utf-8"))["failing_rule"] == rule


@pytest.mark.parametrize(
    ("text", "redacted"),
    [
        ("mail person@example.com", "[REDACTED_EMAIL]"),
        ("key sk-" + "A" * 24, "[REDACTED_SECRET]"),
    ],
)
def test_safety_filter_blocks_and_redacts_quarantine(tmp_path, text, redacted):
    payload = valid_payload()
    payload["summary"] = text
    with pytest.raises(ValidationError):
        validate(payload, quarantine_dir=tmp_path)
    record = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert redacted in record["payload_redacted"]["summary"]
    assert text not in json.dumps(record)


def test_token_budget_failure_is_quarantined(tmp_path):
    with pytest.raises(ValidationError) as caught:
        validate(valid_payload(), max_tokens=1, quarantine_dir=tmp_path)
    assert caught.value.rule == "token_budget"
    assert len(list(tmp_path.glob("*.json"))) == 1


def test_metrics_export_shape_for_100_runs(tmp_path):
    payloads = [valid_payload() for _ in range(100)]
    metrics = build_metrics(payloads)
    assert metrics["runs"] == 100
    assert set(metrics["validators"]) == {check.__name__ for check in CHAIN}
    assert all(values["pass_rate"] == 1.0 for values in metrics["validators"].values())
