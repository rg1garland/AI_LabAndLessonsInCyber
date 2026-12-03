from pathlib import Path
import sys

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from decoylab.environment import SYNTHETIC_PROBE_CADENCE_MS
from decoylab.benchmark import build_benchmark_report
from decoylab.evaluation import evaluate
from decoylab.governance import GRC_CONTROLS, RISK_REGISTER, grc_summary
from decoylab.mappings import SCENARIO_CATALOG
from decoylab.pipeline import run_simulation
from decoylab.storage import (
    ANALYST_DISPOSITIONS,
    DEFAULT_DB,
    RESIDUAL_RISK_LEVELS,
    SCENARIO_REVIEW_DECISIONS,
    load_analyst_dispositions,
    load_events,
    load_findings,
    load_scenario_reviews,
    record_analyst_disposition,
    record_scenario_review,
    save_run,
)

st.set_page_config(page_title="Local Decoy Lab", layout="wide")
st.title("Synthetic Enterprise Decoy Lab")
st.caption("Local-only event simulation. Decoys are virtual resources; no network routes are exposed.")

probe_profile = st.selectbox(
    "Deterministic synthetic probe cadence",
    tuple(SYNTHETIC_PROBE_CADENCE_MS),
)
st.caption(
    "The simulator and detections are fully local and deterministic; no LLM, model service, "
    "or external network request is used. AI-related activity is represented by inert synthetic "
    "audit events and reviewed by deterministic rules and a human."
)

st.subheader("Governance, risk, and compliance")
grc = grc_summary()
grc_columns = st.columns(4)
grc_columns[0].metric("GRC controls", grc["controls_total"])
grc_columns[1].metric("Implemented", grc["implemented"])
grc_columns[2].metric("Partial", grc["partial"])
grc_columns[3].metric("Planned", grc["planned"])
st.dataframe(
    list(GRC_CONTROLS),
    alt="Governance, risk, and compliance control coverage.",
)
st.dataframe(
    list(RISK_REGISTER),
    alt="Synthetic AI and cybersecurity risk register.",
)
st.caption("Framework crosswalk is educational coverage, not an audit or compliance attestation.")

if st.button("Generate a fresh synthetic run"):
    generated, findings = run_simulation(probe_profile=probe_profile)
    save_run(generated, findings)
    st.success(f"Saved {len(generated)} synthetic events and {len(findings)} correlated findings.")

if not DEFAULT_DB.exists():
    st.info("No local run yet. Generate one above or run `decoylab simulate` in a terminal.")
    st.stop()

events = load_events()
findings = load_findings()
metrics = evaluate(events, findings)
dispositions = load_analyst_dispositions()
latest_disposition_by_correlation = {}
for disposition in dispositions:
    latest_disposition_by_correlation.setdefault(
        disposition["correlation_id"], disposition
    )

columns = st.columns(4)
columns[0].metric("Attack catch rate", f"{metrics['catch_rate_pct']}%")
columns[1].metric("Benign false-positive rate", f"{metrics['benign_false_positive_rate_pct']}%")
columns[2].metric("Attack decoy-hit rate", f"{metrics['attack_decoy_hit_rate_pct']}%")
columns[3].metric("Mean rule triage time", f"{metrics['automated_triage_latency_ms_avg']} ms")

st.subheader("Review queue")
st.dataframe(
    [
        {
            "severity": finding.severity,
            "score": finding.risk_score,
            "principal": finding.principal,
            "role": finding.role,
            "status": finding.status,
            "latest_analyst_disposition": latest_disposition_by_correlation.get(
                finding.correlation_id, {}
            ).get("decision", "not reviewed"),
            "rationale": finding.rationale,
            "ATT&CK": ", ".join(finding.attack_ids),
            "ATLAS": ", ".join(finding.atlas_ids),
            "NIST AI RMF": ", ".join(finding.nist_ai_rmf_functions),
        }
        for finding in findings
    ],
    alt="Correlated findings and their current analyst review status.",
)

st.subheader("Human analyst disposition")
st.caption(
    "Use synthetic reviewer labels and synthetic rationale only. Decisions are appended "
    "to local SQLite history; they do not contain or trigger response actions."
)
review_findings = [finding for finding in findings if finding.review_required]
if review_findings:
    finding_by_id = {finding.correlation_id: finding for finding in review_findings}
    with st.form("analyst_disposition_form"):
        selected_correlation_id = st.selectbox(
            "Finding to review",
            tuple(finding_by_id),
            format_func=lambda correlation_id: (
                f"{finding_by_id[correlation_id].principal} | "
                f"{finding_by_id[correlation_id].severity} | {correlation_id[:8]}"
            ),
        )
        decision = st.selectbox(
            "Disposition",
            ("", *ANALYST_DISPOSITIONS),
            format_func=lambda value: value.replace("_", " ").title() if value else "Select a disposition",
        )
        reviewer_label = st.text_input(
            "Synthetic reviewer label",
            max_chars=80,
            placeholder="Exercise analyst 01",
        )
        rationale = st.text_area(
            "Evidence-based rationale (synthetic only)",
            max_chars=1000,
        )
        submitted = st.form_submit_button("Record disposition")
    if submitted:
        if not decision:
            st.error("Select a disposition before saving.")
        elif not reviewer_label.strip():
            st.error("Enter a synthetic reviewer label before saving.")
        elif not rationale.strip():
            st.error("Enter an evidence-based rationale before saving.")
        else:
            record_analyst_disposition(
                selected_correlation_id,
                decision,
                reviewer_label,
                rationale,
            )
            st.success("Disposition saved locally. No containment or account action was performed.")
else:
    st.info("There are no detected findings requiring disposition in this run.")

if dispositions:
    st.subheader("Disposition history")
    st.dataframe(
        dispositions,
        alt="Previously recorded analyst disposition history.",
    )
else:
    st.caption("No analyst dispositions have been recorded for this local database.")

st.subheader("Scenario ownership and review register")
st.caption(
    "Approval records cover fictional training fixtures only. Reviewer labels are not "
    "authenticated identities, and approval is not compliance evidence."
)
scenario_reviews = load_scenario_reviews()
latest_review_by_scenario = {}
for review in scenario_reviews:
    latest_review_by_scenario.setdefault(review["scenario_id"], review)
scenario_register = []
for scenario_id, spec in SCENARIO_CATALOG.items():
    latest_review = latest_review_by_scenario.get(scenario_id)
    if latest_review is None:
        review_status = "pending_owner_review"
        residual_risk_status = "unassessed"
        exception_status = "None recorded"
        reviewed_version = "not reviewed"
    elif latest_review["scenario_version"] != spec["version"]:
        review_status = "stale_review_version"
        residual_risk_status = "unassessed_for_current_version"
        exception_status = "Revalidate for current version"
        reviewed_version = latest_review["scenario_version"]
    else:
        review_status = latest_review["decision"]
        residual_risk_status = latest_review["residual_risk"]
        exception_status = latest_review["exception_note"]
        reviewed_version = latest_review["scenario_version"]
    scenario_register.append(
        {
            "scenario_id": scenario_id,
            "version": spec["version"],
            "owner_role": spec["owner_role"],
            "review_status": review_status,
            "latest_reviewed_version": reviewed_version,
            "residual_risk": residual_risk_status,
            "exception": exception_status,
        }
    )
st.dataframe(
    scenario_register,
    alt="Synthetic scenario ownership and review status.",
)

with st.form("scenario_review_form"):
    scenario_id = st.selectbox("Scenario to review", tuple(SCENARIO_CATALOG))
    scenario_spec = SCENARIO_CATALOG[scenario_id]
    st.caption(
        f"Current version: {scenario_spec['version']} | "
        f"Accountable owner role: {scenario_spec['owner_role']}"
    )
    review_decision = st.selectbox(
        "Scenario review decision",
        ("", *SCENARIO_REVIEW_DECISIONS),
        format_func=lambda value: value.replace("_", " ").title() if value else "Select a decision",
    )
    residual_risk = st.selectbox("Residual risk", RESIDUAL_RISK_LEVELS)
    review_label = st.text_input(
        "Synthetic reviewer label",
        max_chars=80,
        placeholder="Exercise owner 01",
    )
    exception_note = st.text_input(
        "Exception (enter 'None recorded' if none)",
        max_chars=300,
    )
    review_rationale = st.text_area(
        "Review rationale (synthetic only)",
        max_chars=1000,
    )
    scenario_review_submitted = st.form_submit_button("Record scenario review")
if scenario_review_submitted:
    if not review_decision:
        st.error("Select a scenario review decision before saving.")
    elif not review_label.strip():
        st.error("Enter a synthetic reviewer label before saving.")
    elif not exception_note.strip():
        st.error("Record an exception or explicitly enter 'None recorded'.")
    elif not review_rationale.strip():
        st.error("Enter a scenario review rationale before saving.")
    elif review_decision == "approved" and residual_risk == "unassessed":
        st.error("Assess residual risk before approving a scenario.")
    else:
        record_scenario_review(
            scenario_id,
            review_decision,
            review_label,
            residual_risk,
            exception_note,
            review_rationale,
        )
        st.success(
            "Scenario review appended locally. This approves only a synthetic fixture; "
            "no detector or response behavior was changed."
        )
if scenario_reviews:
    st.subheader("Scenario review history")
    st.dataframe(
        scenario_reviews,
        alt="Recorded synthetic scenario review decisions.",
    )

st.subheader("Telemetry")
st.dataframe(
    [event.to_dict() for event in events],
    alt="Synthetic events emitted by the latest simulation run.",
)
st.subheader("Evaluation details")
st.json(metrics)

st.subheader("Multi-seed validation benchmark")
st.caption(
    "This separate synthetic-only benchmark uses 20 seeds, three probe profiles, "
    "and validation-only variations. Its results are not production performance claims."
)
if st.button("Run 20-seed benchmark"):
    with st.spinner("Evaluating synthetic scenario families..."):
        st.session_state["benchmark_report"] = build_benchmark_report()

benchmark_report = st.session_state.get("benchmark_report")
if benchmark_report:
    benchmark_metrics = benchmark_report["metrics"]
    benchmark_columns = st.columns(4)
    benchmark_columns[0].metric(
        "Attack catch rate",
        f"{benchmark_metrics['catch_rate_pct']}%",
    )
    benchmark_columns[1].metric(
        "Benign false-positive rate",
        f"{benchmark_metrics['benign_false_positive_rate_pct']}%",
    )
    benchmark_columns[2].metric(
        "Scenario-family coverage",
        f"{benchmark_metrics['scenario_family_coverage_pct']}%",
    )
    benchmark_columns[3].metric(
        "Review coverage",
        f"{benchmark_metrics['guardrail_review_coverage_pct']}%",
    )
    st.caption(
        f"Detected {benchmark_metrics['detected_scenarios']}/"
        f"{benchmark_metrics['attack_scenarios']} attacks; "
        f"{benchmark_metrics['false_positives']}/"
        f"{benchmark_metrics['benign_scenarios']} benign runs were false positives."
    )
    st.caption(
        f"Pack {benchmark_report['scenario_pack_version']} | "
        f"Rules {benchmark_report['ruleset_version']} | "
        f"Holdouts {benchmark_report['holdout_corpus_version']} | "
        f"{benchmark_report['seeds']['count']} seeds"
    )
    st.dataframe(
        [
            {
                "scenario_family": family,
                "attack_catch_rate_pct": result["attack_catch"]["rate_pct"],
                "attack_samples": result["attack_catch"]["total"],
                "benign_false_positive_rate_pct": result[
                    "benign_false_positive"
                ]["rate_pct"],
                "benign_samples": result["benign_false_positive"]["total"],
            }
            for family, result in benchmark_report["by_scenario_family"].items()
        ],
        alt="Validation benchmark results grouped by scenario family.",
    )
    if benchmark_report["heldout_misses"]:
        st.caption("Missed validation-only attack scenarios:")
        st.dataframe(
            benchmark_report["heldout_misses"],
            alt="Validation-only attack scenarios not detected by current rules.",
        )
    baseline = benchmark_report["regression_baseline"]
    st.caption(
        f"Reviewed baseline comparison: {baseline['status']}; "
        f"acceptance: {baseline.get('baseline_status', 'unclassified')}; "
        f"version matches: {baseline.get('version_match', {})}"
    )
    st.json({
        "attack_catch_rate_95ci_pct": benchmark_metrics[
            "attack_catch_rate_95ci_pct"
        ],
        "benign_fpr_95ci_pct": benchmark_metrics["benign_fpr_95ci_pct"],
        "mean_detected_rule_triage_latency_ms": benchmark_metrics[
            "mean_detected_rule_triage_latency_ms"
        ],
        "p95_detected_rule_triage_latency_ms": benchmark_metrics[
            "p95_detected_rule_triage_latency_ms"
        ],
        "regression_metric_deltas": baseline.get("metric_deltas", {}),
    })
else:
    st.info("Run the multi-seed benchmark to view family-level results and known gaps.")
