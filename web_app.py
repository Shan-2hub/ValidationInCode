import json
import tempfile
from pathlib import Path

import streamlit as st

from validation import CHAIN, ValidationError, build_metrics, validate

st.set_page_config(page_title="Validation in Code", page_icon="🛡️", layout="wide")
st.title("Validation in Code")
st.caption("Topic 10 · Guardrails, assertions and output quality gates")

st.markdown(
    "Validate structured application outputs through a fixed, ordered chain of "
    "safety and business-rule checks. Failed data is quarantined and never returned."
)

with st.sidebar:
    st.header("Validation chain")
    for index, check in enumerate(CHAIN, start=1):
        st.write(f"{index}. {check.__name__}")
    st.divider()
    st.caption("This assessment runs locally in the service. It does not need an LLM or API key.")
    st.code("python run.py\npython -m pytest -q", language="bash")

left, right = st.columns([1.25, 0.9], gap="large")

with left:
    st.subheader("Validate a JSON payload")
    examples = {
        "Valid example": {
            "severity": 3,
            "source_id": "sensor-01",
            "status": "open",
            "summary": "Temperature anomaly detected",
        },
        "Business rule failure": {
            "severity": 8,
            "source_id": "sensor-01",
            "status": "open",
            "summary": "Temperature anomaly detected",
        },
        "PII safety block": {
            "severity": 3,
            "source_id": "sensor-01",
            "status": "open",
            "summary": "Contact person@example.com for details",
        },
        "Secret safety block": {
            "severity": 3,
            "source_id": "sensor-01",
            "status": "open",
            "summary": "Credential sk-" + "A" * 24,
        },
        "Unknown source": {
            "severity": 3,
            "source_id": "unknown-sensor",
            "status": "open",
            "summary": "Temperature anomaly detected",
        },
    }
    chosen = st.selectbox("Load an example", list(examples))
    raw_json = st.text_area(
        "JSON input",
        value=json.dumps(examples[chosen], indent=2),
        height=240,
    )
    validate_clicked = st.button("Run validation chain", type="primary", use_container_width=True)

    if validate_clicked:
        try:
            payload = json.loads(raw_json)
            if not isinstance(payload, dict):
                st.error("Input must be a JSON object.")
            else:
                with tempfile.TemporaryDirectory(prefix="validation-quarantine-") as folder:
                    try:
                        accepted = validate(payload, quarantine_dir=Path(folder))
                        st.session_state["validation_result"] = {
                            "status": "passed",
                            "payload": accepted,
                            "checks": [check.__name__ for check in CHAIN],
                        }
                    except ValidationError as error:
                        records = list(Path(folder).glob("*.json"))
                        quarantine_record = (
                            json.loads(records[0].read_text(encoding="utf-8"))
                            if records else None
                        )
                        st.session_state["validation_result"] = {
                            "status": "blocked",
                            "rule": error.rule,
                            "reason": error.reason,
                            "quarantine": quarantine_record,
                        }
        except json.JSONDecodeError as error:
            st.session_state["validation_result"] = {
                "status": "invalid_json",
                "reason": str(error),
            }

    result = st.session_state.get("validation_result")
    if result:
        if result["status"] == "passed":
            st.success("Accepted: all validators passed.")
            st.json(result["payload"])
        elif result["status"] == "blocked":
            st.error(f'Blocked by {result["rule"]}: {result["reason"]}')
            st.write("Redacted quarantine record")
            st.json(result.get("quarantine"))
        else:
            st.error(f'Invalid JSON: {result["reason"]}')

with right:
    st.subheader("Validator metrics")
    metrics_path = Path("evidence/metrics.json")
    if metrics_path.exists():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        st.metric("Measured inputs", metrics["runs"])
        st.caption(metrics["metric"])
        for name, values in metrics["validators"].items():
            st.write(f"**{name}**")
            st.progress(float(values["pass_rate"]))
            st.caption(
                f'{values["passed"]} passed / {values["attempted"]} attempted '
                f'({values["pass_rate"]:.2%})'
            )
    else:
        st.info("Run the assessment to generate evidence/metrics.json.")

st.divider()
tabs = st.tabs(["Implementation", "Test evidence", "Assessment evidence"])
with tabs[0]:
    st.write(
        "The validation chain runs in this order: secret detection, PII detection, "
        "severity range, known source reference, and allowed status. Each check returns "
        "a pass flag and reason. The first failure is quarantined with redaction."
    )
    st.code(
        "from validation import validate\n\n"
        "result = validate({\n"
        '    "severity": 3,\n'
        '    "source_id": "sensor-01",\n'
        '    "status": "open",\n'
        '    "summary": "Temperature anomaly detected"\n'
        "})",
        language="python",
    )
with tabs[1]:
    test_file = Path("evidence/pytest_output.txt")
    if test_file.exists():
        st.code(test_file.read_text(encoding="utf-8"), language="text")
    st.caption("The repository's captured test run reports 11 passing tests.")
with tabs[2]:
    for relative in [
        "traces/valid_output.json",
        "traces/business_rule_failure.json",
        "traces/safety_filter_block.json",
        "evidence/metrics.json",
    ]:
        path = Path(relative)
        if path.exists():
            with st.expander(relative):
                st.code(path.read_text(encoding="utf-8"), language="json")
