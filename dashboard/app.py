import json
from pathlib import Path
import sys

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from decoylab.environment import SYNTHETIC_PROBE_CADENCE_MS
from decoylab.benchmark import build_benchmark_report
from decoylab.detection import ALERT_THRESHOLD
from decoylab.evaluation import evaluate
from decoylab.governance import GRC_CONTROLS, RISK_REGISTER, grc_summary
from decoylab.mappings import SCENARIO_CATALOG
from decoylab.models import Event
from decoylab.pipeline import run_simulation
from decoylab.storage import (
    ANALYST_DISPOSITIONS,
    DEFAULT_DB,
    RESIDUAL_RISK_LEVELS,
    SCENARIO_REVIEW_DECISIONS,
    SOC_ANALYST_ROLES,
    SOC_CASE_ACTIONS,
    SOC_CASE_STATUSES,
    SOC_CUSTOMERS,
    load_analyst_dispositions,
    load_events,
    load_findings,
    load_scenario_reviews,
    load_soc_case_actions,
    record_analyst_disposition,
    record_scenario_review,
    record_soc_case_action,
    save_run,
)


def synthetic_source_ip(event: Event) -> str | None:
    return getattr(event, "source_ip", None)


st.set_page_config(page_title="Local Decoy Lab", layout="wide")
st.title("Synthetic Enterprise Decoy Lab")
st.caption("Local-only event simulation. Decoys are virtual resources; no network routes are exposed.")
st.markdown(
    "**Color key:** :red-badge[Critical] :orange-badge[High] "
    ":yellow-badge[Medium / pending] :blue-badge[Informational] "
    ":green-badge[Approved / monitoring] :gray-badge[Closed / unassessed]"
)
st.caption("Text labels always accompany color; color is a visual aid, not the only status indicator.")

probe_profile = st.selectbox(
    "Deterministic synthetic probe cadence",
    tuple(SYNTHETIC_PROBE_CADENCE_MS),
)
st.caption(
    "These profiles set the interval between synthetic authentication events only: "
    "burst = 250 ms (rapid retry sequence), steady = 1,000 ms (regular retry "
    "sequence), and slow = 3,000 ms (low-and-slow sequence). The steady profile "
    "is not benign baseline traffic. Comparing profiles tests cadence-sensitive "
    "rules and event correlation; no packets or network requests are sent."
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

events_by_correlation = {}
for event in events:
    events_by_correlation.setdefault(event.correlation_id, []).append(event)
decoy_correlation_ids = [
    correlation_id
    for correlation_id, group in events_by_correlation.items()
    if any(event.decoy for event in group)
]
decoy_correlation_ids.sort(
    key=lambda correlation_id: min(
        event.timestamp for event in events_by_correlation[correlation_id]
    )
)

st.subheader("Decoy / honeypot investigation")
st.caption(
    "Choose a decoy interaction to review its correlated actions in timestamp order, "
    "including earlier identity and application events."
)
st.info(
    "No real network IP is captured by this simulator. The synthetic source IPs "
    "below are documentation-only TEST-NET addresses (RFC 5737), assigned by "
    "scenario; they do not identify or attribute a real system or person."
)


def format_decoy_journey(correlation_id: str) -> str:
    first_event = events_by_correlation[correlation_id][0]
    source_ip = synthetic_source_ip(first_event) or "IP not assigned"
    return f"{first_event.scenario_id} | {first_event.principal} | {source_ip}"


if decoy_correlation_ids:
    selected_correlation_id = st.selectbox(
        "Decoy interaction to investigate",
        decoy_correlation_ids,
        format_func=format_decoy_journey,
        key="decoy_journey_selection",
    )
    journey = sorted(
        events_by_correlation[selected_correlation_id],
        key=lambda event: (event.timestamp, event.event_id),
    )
    source_ips = sorted(
        {
            source_ip
            for event in journey
            if (source_ip := synthetic_source_ip(event))
        }
    )
    decoy_hits = [event for event in journey if event.decoy]
    journey_finding = next(
        (
            finding
            for finding in findings
            if finding.correlation_id == selected_correlation_id
        ),
        None,
    )
    journey_columns = st.columns(4)
    journey_columns[0].metric(
        "Synthetic source IP",
        ", ".join(source_ips) if source_ips else "Not assigned",
    )
    journey_columns[1].metric("Synthetic principal", journey[0].principal)
    journey_columns[2].metric("Correlated actions", len(journey))
    journey_columns[3].metric("Decoy interactions", len(decoy_hits))
    if journey_finding:
        st.caption(
            f"Scenario: {journey[0].scenario_id} | "
            f"Finding: {journey_finding.severity} ({journey_finding.risk_score}/100) | "
            f"Status: {journey_finding.status} | "
            f"Correlation ID: {selected_correlation_id}"
        )
    else:
        st.caption(
            f"Scenario: {journey[0].scenario_id} | "
            f"Correlation ID: {selected_correlation_id}"
        )
    st.dataframe(
        [
            {
                "Step": step,
                "Timestamp": event.timestamp,
                "Synthetic source IP": synthetic_source_ip(event) or "Not assigned",
                "Principal": event.principal,
                "Role": event.role,
                "Telemetry source": event.source,
                "Action": event.action.replace("_", " ").title(),
                "Resource": event.resource,
                "Outcome": [event.outcome.replace("_", " ").title()],
                "Decoy signal": ["Decoy hit" if event.decoy else "Standard path"],
                "Recorded details": json.dumps(event.details, sort_keys=True),
            }
            for step, event in enumerate(journey, start=1)
        ],
        hide_index=True,
        column_config={
            "Outcome": st.column_config.MultiselectColumn(
                options=[
                    "Success",
                    "Failure",
                    "Denied",
                    "Flagged",
                    "Observed",
                    "Redirected To Decoy",
                    "Gap Detected",
                ],
                color=[
                    "green",
                    "red",
                    "orange",
                    "orange",
                    "blue",
                    "violet",
                    "red",
                ],
            ),
            "Decoy signal": st.column_config.MultiselectColumn(
                options=["Decoy hit", "Standard path"],
                color=["violet", "gray"],
            ),
        },
        alt="Ordered synthetic actions and decoy evidence for the selected scenario.",
    )
else:
    st.info("The current local run contains no decoy interactions.")

st.subheader("Review queue")
st.dataframe(
    [
        {
            "severity": [finding.severity.title()],
            "score": finding.risk_score,
            "principal": finding.principal,
            "role": finding.role,
            "status": [finding.status.replace("_", " ").title()],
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
    column_config={
        "severity": st.column_config.MultiselectColumn(
            "Severity",
            options=["Informational", "Medium", "High", "Critical"],
            color=["blue", "yellow", "orange", "red"],
        ),
        "status": st.column_config.MultiselectColumn(
            "Review status",
            options=["Monitor", "Pending Review"],
            color=["gray", "orange"],
        ),
    },
    hide_index=True,
    alt="Correlated findings and their current analyst review status.",
)

st.subheader("Human analyst disposition")
st.markdown(
    "- **Human analyst disposition:** classifies a finding as true positive, false "
    "positive, uncertain, or out of scope.\n"
    "- **MSSP/SOC case-action log:** records the synthetic investigation work, "
    "evidence reviewed, handoff, and next step for a finding.\n"
    "- **Scenario ownership/review:** approves or revises a versioned training "
    "scenario and records its residual risk; it is not an incident disposition."
)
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
    disposition_rows = [
        {
            **disposition,
            "decision": [disposition["decision"].replace("_", " ").title()],
        }
        for disposition in dispositions
    ]
    st.dataframe(
        disposition_rows,
        column_config={
            "decision": st.column_config.MultiselectColumn(
                "Analyst classification",
                options=[
                    value.replace("_", " ").title()
                    for value in ANALYST_DISPOSITIONS
                ],
                color=["red", "green", "yellow", "gray"],
            ),
        },
        hide_index=True,
        alt="Previously recorded analyst disposition history.",
    )
else:
    st.caption("No analyst dispositions have been recorded for this local database.")

st.subheader("MSSP / SOC case-action log")
st.caption(
    "Each submission appends one synthetic analyst action linked to a finding. "
    "It records a case/customer label, analyst role, selected event evidence, "
    "rationale, case status, next step, scenario/ruleset versions, and a UTC timestamp."
)
st.warning(
    "This is a local training ledger: analyst labels are not authenticated, "
    "records are not tamper-evident, and customer escalation or response actions "
    "are not actually performed."
)
soc_case_actions = load_soc_case_actions()
case_finding_by_id = {
    finding.correlation_id: finding
    for finding in review_findings
}
if case_finding_by_id:
    selected_case_correlation_id = st.selectbox(
        "Finding for case action",
        tuple(case_finding_by_id),
        format_func=lambda correlation_id: (
            f"{case_finding_by_id[correlation_id].principal} | "
            f"{case_finding_by_id[correlation_id].severity} | "
            f"{correlation_id[:8]}"
        ),
        key="soc_case_finding",
    )
    selected_case_finding = case_finding_by_id[selected_case_correlation_id]
    event_by_id = {event.event_id: event for event in events}

    def format_evidence_event(event_id: str) -> str:
        event = event_by_id[event_id]
        return (
            f"{event.timestamp} | {event.source} | {event.action} | "
            f"{event.resource} | {event_id[:8]}"
        )

    with st.form("mssp_case_action_form"):
        case_reference = st.text_input(
            "Synthetic case reference (required)",
            max_chars=32,
            placeholder="LAB-CASE-001",
        )
        customer_label = st.selectbox("Synthetic customer", SOC_CUSTOMERS)
        analyst_label = st.text_input(
            "Synthetic analyst label (required)",
            max_chars=80,
            placeholder="Analyst 01 (exercise label)",
        )
        analyst_role = st.selectbox("Analyst role", SOC_ANALYST_ROLES)
        case_action = st.selectbox(
            "Action recorded",
            SOC_CASE_ACTIONS,
            format_func=lambda value: value.replace("_", " ").title(),
        )
        case_status = st.selectbox(
            "Case status after action",
            SOC_CASE_STATUSES,
            format_func=lambda value: value.replace("_", " ").title(),
        )
        evidence_event_ids = st.multiselect(
            "Evidence event records reviewed (select at least one)",
            selected_case_finding.event_ids,
            format_func=format_evidence_event,
        )
        action_rationale = st.text_area(
            "Evidence-based action rationale (required)",
            max_chars=1000,
        )
        next_step = st.text_area(
            "Next step or explicit closure note (required)",
            max_chars=500,
            placeholder="Synthetic customer owner to validate the access scope.",
        )
        case_action_submitted = st.form_submit_button("Append case action")
    if case_action_submitted:
        if not case_reference.strip():
            st.error("Enter a synthetic case reference such as LAB-CASE-001.")
        elif not analyst_label.strip():
            st.error("Enter a synthetic analyst label.")
        elif not evidence_event_ids:
            st.error("Select at least one event record reviewed.")
        elif not action_rationale.strip():
            st.error("Enter the evidence-based rationale.")
        elif not next_step.strip():
            st.error("Enter a next step or explicit closure note.")
        else:
            try:
                action_record = record_soc_case_action(
                    case_reference=case_reference,
                    customer_label=customer_label,
                    correlation_id=selected_case_correlation_id,
                    analyst_label=analyst_label,
                    analyst_role=analyst_role,
                    action=case_action,
                    case_status=case_status,
                    evidence_event_ids=evidence_event_ids,
                    rationale=action_rationale,
                    next_step=next_step,
                )
            except ValueError as error:
                st.error(str(error))
            else:
                soc_case_actions.insert(0, action_record)
                st.success(
                    "Synthetic case action appended locally. No real escalation, "
                    "notification, containment, or account change occurred."
                )
else:
    st.info("There are no findings requiring review for a synthetic case action.")

if soc_case_actions:
    soc_action_rows = [
        {
            "Case reference": item["case_reference"],
            "Customer": item["customer_label"],
            "Correlation ID": item["correlation_id"],
            "Scenario": item["scenario_id"],
            "Scenario version": item["scenario_version"],
            "Ruleset version": item["ruleset_version"],
            "Analyst": item["analyst_label"],
            "Analyst role": item["analyst_role"],
            "Action": [
                str(item["action"]).replace("_", " ").title()
            ],
            "Case status": [
                str(item["case_status"]).replace("_", " ").title()
            ],
            "Evidence event IDs": ", ".join(item["evidence_event_ids"]),
            "Rationale": item["rationale"],
            "Next step": item["next_step"],
            "Recorded at (UTC)": item["recorded_at"],
        }
        for item in soc_case_actions
    ]
    st.dataframe(
        soc_action_rows,
        column_config={
            "Action": st.column_config.MultiselectColumn(
                options=[
                    value.replace("_", " ").title()
                    for value in SOC_CASE_ACTIONS
                ],
                color=["blue", "yellow", "orange", "red", "green", "gray"],
            ),
            "Case status": st.column_config.MultiselectColumn(
                options=[
                    value.replace("_", " ").title()
                    for value in SOC_CASE_STATUSES
                ],
                color=["blue", "yellow", "orange", "red", "green", "gray"],
            ),
        },
        hide_index=True,
        alt="Append-only synthetic MSSP and SOC case-action history.",
    )
else:
    st.caption("No MSSP/SOC case actions have been recorded in this local database.")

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
    review_status_labels = {
        "pending_owner_review": "Pending owner review",
        "stale_review_version": "Stale review version",
        "approved": "Approved",
        "needs_revision": "Needs revision",
        "deferred": "Deferred",
    }
    residual_risk_labels = {
        "unassessed": "Unassessed",
        "unassessed_for_current_version": "Unassessed",
        "low": "Low",
        "medium": "Medium",
        "high": "High",
    }
    scenario_register.append(
        {
            "scenario_id": scenario_id,
            "version": spec["version"],
            "owner_role": spec["owner_role"],
            "review_status": [review_status_labels[review_status]],
            "latest_reviewed_version": reviewed_version,
            "residual_risk": [residual_risk_labels[residual_risk_status]],
            "exception": exception_status,
        }
    )
st.dataframe(
    scenario_register,
    column_config={
        "review_status": st.column_config.MultiselectColumn(
            "Review status",
            options=[
                "Pending owner review",
                "Stale review version",
                "Approved",
                "Needs revision",
                "Deferred",
            ],
            color=["yellow", "red", "green", "orange", "gray"],
        ),
        "residual_risk": st.column_config.MultiselectColumn(
            "Residual risk",
            options=["Unassessed", "Low", "Medium", "High"],
            color=["gray", "green", "yellow", "red"],
        ),
    },
    hide_index=True,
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
    scenario_review_rows = [
        {
            **review,
            "decision": [review["decision"].replace("_", " ").title()],
            "residual_risk": [review["residual_risk"].title()],
        }
        for review in scenario_reviews
    ]
    st.dataframe(
        scenario_review_rows,
        column_config={
            "decision": st.column_config.MultiselectColumn(
                "Review decision",
                options=[
                    value.replace("_", " ").title()
                    for value in SCENARIO_REVIEW_DECISIONS
                ],
                color=["green", "orange", "gray"],
            ),
            "residual_risk": st.column_config.MultiselectColumn(
                options=["Unassessed", "Low", "Medium", "High"],
                color=["gray", "green", "yellow", "red"],
            ),
        },
        hide_index=True,
        alt="Recorded synthetic scenario review decisions.",
    )

st.subheader("Telemetry")
telemetry_rows = []
for event in events:
    event_row = event.to_dict()
    event_row["outcome"] = [event.outcome.replace("_", " ").title()]
    event_row["decoy"] = ["Decoy hit" if event.decoy else "Standard path"]
    telemetry_rows.append(event_row)
st.dataframe(
    telemetry_rows,
    column_config={
        "outcome": st.column_config.MultiselectColumn(
            "Outcome",
            options=[
                "Success",
                "Failure",
                "Denied",
                "Flagged",
                "Observed",
                "Redirected To Decoy",
                "Gap Detected",
            ],
            color=[
                "green",
                "red",
                "orange",
                "orange",
                "blue",
                "violet",
                "red",
            ],
        ),
        "decoy": st.column_config.MultiselectColumn(
            "Decoy signal",
            options=["Decoy hit", "Standard path"],
            color=["violet", "gray"],
        ),
    },
    hide_index=True,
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
        st.caption(
            f"Each reason ties the missed scenario's observed synthetic evidence "
            f"to the {ALERT_THRESHOLD}/100 alert threshold. These are documented "
            "coverage gaps, not automatically tuned rules."
        )
        st.dataframe(
            [
                {
                    "Gap": ["Known detection gap"],
                    "Scenario": miss["scenario_id"],
                    "Missed runs": f"{miss['missed_runs']}/{miss['total_runs']}",
                    "Risk score range": (
                        f"{miss['risk_score_min']}-{miss['risk_score_max']}/100"
                    ),
                    "Reason not detected": miss["reason"],
                    "Example evidence event IDs": ", ".join(
                        miss["example_event_ids"]
                    ),
                }
                for miss in benchmark_report["heldout_misses"]
            ],
            column_config={
                "Gap": st.column_config.MultiselectColumn(
                    options=["Known detection gap"],
                    color=["orange"],
                ),
            },
            hide_index=True,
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
