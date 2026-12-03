from dataclasses import replace
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from decoylab.detection import detect
from decoylab.benchmark import build_benchmark_report
from decoylab.environment import SYNTHETIC_SOURCE_IPS
from decoylab.evaluation import evaluate
from decoylab.mappings import SCENARIO_CATALOG
from decoylab.pipeline import run_simulation
from decoylab.simulator import generate_events
from decoylab.storage import (
    load_analyst_dispositions,
    load_events,
    load_findings,
    load_scenario_reviews,
    load_soc_case_actions,
    record_analyst_disposition,
    record_scenario_review,
    record_soc_case_action,
    SOC_ANALYST_ROLES,
    SOC_CUSTOMERS,
    save_run,
)


def test_synthetic_run_detects_all_attack_scenarios_without_benign_alerts():
    events = generate_events(seed=123, start_time=datetime(2026, 1, 1, tzinfo=timezone.utc))
    findings = detect(events)
    metrics = evaluate(events, findings)

    assert len(events) == 26
    assert metrics["attack_scenarios"] == 6
    assert metrics["detected_scenarios"] == 6
    assert metrics["catch_rate_pct"] == 100.0
    assert metrics["benign_scenarios"] == 4
    assert metrics["false_positives"] == 0
    assert metrics["benign_false_positive_rate_pct"] == 0.0
    assert metrics["attack_decoy_hit_rate_pct"] == 83.3
    assert metrics["guardrail_review_coverage_pct"] == 100.0


def test_synthetic_ai_behavior_is_mapped_and_queued_for_human_review():
    events = generate_events(seed=5)
    ai_events = [event for event in events if event.action.startswith("assistant_")]
    finding = next(item for item in detect(events) if item.atlas_ids)

    assert any("AML.T0051" in technique for technique in finding.atlas_ids)
    assert finding.detected is True
    assert finding.review_required is True
    assert finding.status == "pending_review"
    assert finding.nist_ai_rmf_functions == ["Govern", "Map", "Measure", "Manage"]
    assert not ai_events or all(event.ground_truth == "attack" for event in ai_events)


def test_probe_profiles_are_deterministic_and_only_change_cadence():
    start_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    steady = generate_events(seed=6, start_time=start_time, probe_profile="steady")
    burst = generate_events(seed=6, start_time=start_time, probe_profile="burst")
    steady_failures = [
        event for event in steady
        if event.scenario_id == "identity_probe"
        and event.source == "identity"
        and event.outcome == "failure"
    ]
    burst_failures = [
        event for event in burst
        if event.scenario_id == "identity_probe"
        and event.source == "identity"
        and event.outcome == "failure"
    ]

    assert [event.event_id for event in steady] == [event.event_id for event in burst]
    assert [event.cadence_ms for event in steady_failures] == [1000] * 4
    assert [event.cadence_ms for event in burst_failures] == [250] * 4
    assert (
        datetime.fromisoformat(burst_failures[1].timestamp)
        - datetime.fromisoformat(burst_failures[0].timestamp)
    ).total_seconds() == 0.25
    assert all("probe_model" not in event.details for event in burst)


def test_unsupported_probe_profile_is_rejected():
    with pytest.raises(ValueError, match="Unsupported synthetic probe cadence"):
        generate_events(probe_profile="unbounded")


def test_pipeline_runs_rules_and_returns_only_events_and_findings():
    result = run_simulation(seed=9, probe_profile="slow")

    assert len(result) == 2
    events, findings = result
    assert len(events) == 26
    assert len(findings) == 10
    assert all(finding.rationale for finding in findings)


def test_scenarios_are_versioned_and_stay_inside_synthetic_boundaries():
    events = generate_events(seed=19)

    assert {event.scenario_id for event in events} == set(SCENARIO_CATALOG)
    for event in events:
        spec = SCENARIO_CATALOG[event.scenario_id]
        assert event.scenario_version == spec["version"]
        assert event.ground_truth == spec["ground_truth"]
        assert "Authored deterministic training fixture" in spec["provenance"]
        assert "no network" in spec["safety_boundary"]

    service_events = [event for event in events if event.scenario_id == "baseline_service"]
    assert service_events[0].details["owner_status"] == "assigned"
    assert service_events[0].details["expected_cadence"] == "daily"
    assert service_events[0].details["credential_status"] == "active"

    expired_events = [
        event for event in events if event.scenario_id == "service_identity_expired"
    ]
    assert all(event.details["credential_status"] == "expired" for event in expired_events)
    third_party = [
        event for event in events if event.scenario_id == "third_party_scope_anomaly"
    ]
    assert third_party[-1].details["secret_material_present"] is False
    data_decoy = next(event for event in events if event.scenario_id == "synthetic_data_decoy")
    assert data_decoy.details["records_returned"] == 0
    assert data_decoy.details["data_transmitted"] is False


def test_attack_scenarios_use_only_documentation_reserved_synthetic_ips():
    events = generate_events(seed=19)
    test_networks = tuple(
        ip_network(network)
        for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    )

    for event in events:
        expected_ip = SYNTHETIC_SOURCE_IPS.get(event.scenario_id)
        assert event.source_ip == expected_ip
        if expected_ip:
            assert any(ip_address(expected_ip) in network for network in test_networks)

    assert {
        event.scenario_id
        for event in events
        if event.source_ip is not None
    } == set(SYNTHETIC_SOURCE_IPS)


def test_dashboard_shows_ordered_decoy_journey_with_synthetic_ip(tmp_path, monkeypatch):
    events, findings = run_simulation(seed=42)
    save_run(events, findings, tmp_path / "data" / "local" / "telemetry.db")
    monkeypatch.chdir(tmp_path)
    app_path = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"

    app = AppTest.from_file(str(app_path), default_timeout=15).run()
    assert not app.exception
    journey_table = next(
        frame.value
        for frame in app.dataframe
        if "Synthetic source IP" in frame.value.columns
    )
    assert journey_table["Synthetic source IP"].tolist() == ["192.0.2.10"] * 5

    selector = app.selectbox(key="decoy_journey_selection")
    selector.select(selector.options[1]).run()
    assert not app.exception
    journey_table = next(
        frame.value
        for frame in app.dataframe
        if "Synthetic source IP" in frame.value.columns
    )
    assert journey_table["Synthetic source IP"].tolist() == ["198.51.100.20"] * 3
    assert journey_table["Action"].tolist() == [
        "Sign In",
        "Enumerate Resource",
        "Decoy Access",
    ]

    class LegacyEvent(SimpleNamespace):
        def to_dict(self):
            return vars(self)

    legacy_events = [
        LegacyEvent(
            **{
                key: value
                for key, value in event.to_dict().items()
                if key != "source_ip"
            }
        )
        for event in events
    ]
    with patch("decoylab.storage.load_events", return_value=legacy_events):
        legacy_app = AppTest.from_file(str(app_path), default_timeout=15).run()
        assert not legacy_app.exception
        journey_table = next(
            frame.value
            for frame in legacy_app.dataframe
            if "Synthetic source IP" in frame.value.columns
        )
        assert journey_table["Synthetic source IP"].tolist() == ["Not assigned"] * 5
        assert journey_table["Action"].tolist() == ["Sign In"] * 4 + ["Decoy Access"]
        assert journey_table["Decoy signal"].tolist() == ["Standard path"] * 4 + [
            "Decoy hit"
        ]
        assert any(
            "No real network IP is captured" in info.value
            for info in legacy_app.info
        )


def test_rule_output_does_not_depend_on_ground_truth_labels():
    events = generate_events(seed=20)
    relabeled = [
        replace(event, ground_truth="benign" if event.ground_truth == "attack" else "attack")
        for event in events
    ]

    original = detect(events)
    changed = detect(relabeled)

    assert [
        (finding.correlation_id, finding.risk_score, finding.detected, finding.rationale)
        for finding in original
    ] == [
        (finding.correlation_id, finding.risk_score, finding.detected, finding.rationale)
        for finding in changed
    ]


def test_tracked_demo_fixture_matches_fixed_seed_scenarios():
    origin = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = generate_events(seed=42, start_time=origin, probe_profile="steady")
    expected = [{"record_type": "event", **event.to_dict()} for event in events]
    fixture = Path(__file__).resolve().parents[1] / "data" / "sample" / "demo-events.jsonl"
    actual = [json.loads(line) for line in fixture.read_text(encoding="utf-8").splitlines()]

    assert actual == expected


def test_prior_findings_with_advisory_fields_remain_loadable(tmp_path):
    events = generate_events(seed=14)
    findings = detect(events)
    db_path = tmp_path / "lab.sqlite"
    save_run(events, findings, db_path)

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT correlation_id, payload FROM findings LIMIT 1"
        ).fetchone()
        payload = json.loads(row[1])
        payload.update({
            "ai_assist": "legacy_advisory",
            "ai_assessment": "likely_threat",
            "ai_note": "Historical advisory from an earlier project version.",
            "ai_model": "legacy-model",
        })
        connection.execute(
            "UPDATE findings SET payload = ? WHERE correlation_id = ?",
            (json.dumps(payload), row[0]),
        )

    loaded = load_findings(db_path)

    assert len(loaded) == len(findings)
    assert all(not hasattr(finding, "ai_assessment") for finding in loaded)


def test_legacy_event_payloads_load_with_legacy_scenario_metadata(tmp_path):
    events = generate_events(seed=15)
    findings = detect(events)
    db_path = tmp_path / "legacy-event.sqlite"
    save_run(events, findings, db_path)

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT event_id, payload FROM events LIMIT 1"
        ).fetchone()
        payload = json.loads(row[1])
        payload.pop("scenario_id")
        payload.pop("scenario_version")
        payload.pop("source_ip")
        connection.execute(
            "UPDATE events SET payload = ? WHERE event_id = ?",
            (json.dumps(payload), row[0]),
        )

    loaded = load_events(db_path)
    legacy_event = next(event for event in loaded if event.event_id == row[0])

    assert any(event.scenario_id == "legacy" for event in loaded)
    assert any(event.scenario_version == "0" for event in loaded)
    assert legacy_event.source_ip is None


def test_multi_seed_benchmark_reports_families_uncertainty_and_heldout_gaps():
    report = build_benchmark_report(seed_count=2)

    assert report["seeds"]["count"] == 2
    assert report["seeds"]["probe_profiles"] == ["steady", "burst"]
    assert report["sample_counts"]["scenario_runs"] == 34
    assert report["metrics"]["attack_scenarios"] == 22
    assert report["metrics"]["detected_scenarios"] == 16
    assert report["metrics"]["catch_rate_pct"] == 72.7
    assert report["metrics"]["benign_scenarios"] == 12
    assert report["metrics"]["false_positives"] == 0
    assert report["metrics"]["benign_fpr_95ci_pct"] is not None
    assert report["metrics"]["scenario_family_coverage_pct"] == 100.0
    assert report["by_scenario_family"]["ai_assistant"]["attack_catch"]["rate_pct"] == 50.0
    misses = {item["scenario_id"]: item for item in report["heldout_misses"]}
    assert set(misses) == {
        "holdout_ai_policy_gap_only",
        "holdout_identity_low_cadence",
        "holdout_third_party_scope_only",
    }
    assert all(item["missed_runs"] == 2 for item in misses.values())
    assert "failed sign-in(s)" in misses["holdout_identity_low_cadence"]["reason"]
    assert "scope status alone is not currently scored" in misses[
        "holdout_third_party_scope_only"
    ]["reason"]
    assert "permission gap(s)" in misses["holdout_ai_policy_gap_only"]["reason"]
    assert all(item["example_event_ids"] for item in misses.values())
    assert "not estimates of production performance" in report["evidence_scope"]


def test_benchmark_rejects_empty_seed_range():
    with pytest.raises(ValueError, match="seed_count must be at least 1"):
        build_benchmark_report(seed_count=0)


def test_reviewed_benchmark_baseline_matches_current_versions():
    report = build_benchmark_report()
    comparison = report["regression_baseline"]

    assert comparison["status"] == "compared"
    assert comparison["baseline_status"] == "pending_owner_acceptance"
    assert comparison["seed_count_match"] is True
    assert all(comparison["version_match"].values())
    assert all(delta == 0 for delta in comparison["metric_deltas"].values())
    assert all(
        delta is None or all(value in {None, 0.0} for value in delta.values())
        for delta in comparison["family_rate_deltas_percentage_points"].values()
    )


def test_analyst_dispositions_are_local_append_only_and_require_review(tmp_path):
    events = generate_events(seed=26)
    findings = detect(events)
    db_path = tmp_path / "dispositions.sqlite"
    save_run(events, findings, db_path)
    reviewable = next(finding for finding in findings if finding.review_required)
    informational = next(finding for finding in findings if not finding.review_required)

    record_analyst_disposition(
        reviewable.correlation_id,
        "confirmed_true_positive",
        "Exercise analyst 01",
        "Synthetic decoy interaction matched the reviewed scenario.",
        db_path,
    )
    record_analyst_disposition(
        reviewable.correlation_id,
        "needs_more_context",
        "Exercise analyst 02",
        "Second exercise review requested additional context.",
        db_path,
    )

    history = load_analyst_dispositions(db_path, reviewable.correlation_id)
    assert len(history) == 2
    assert history[0]["decision"] == "needs_more_context"
    assert history[1]["decision"] == "confirmed_true_positive"
    assert history[0]["disposition_id"] != history[1]["disposition_id"]

    with pytest.raises(ValueError, match="Only findings requiring human review"):
        record_analyst_disposition(
            informational.correlation_id,
            "confirmed_false_positive",
            "Exercise analyst 01",
            "This informational finding does not require review.",
            db_path,
        )
    with pytest.raises(ValueError, match="synthetic reviewer label is required"):
        record_analyst_disposition(
            reviewable.correlation_id,
            "confirmed_true_positive",
            " ",
            "Synthetic rationale.",
            db_path,
        )


def test_scenario_review_records_owner_version_risk_and_exceptions(tmp_path):
    db_path = tmp_path / "scenario-reviews.sqlite"
    review = record_scenario_review(
        "ai_tool_probe",
        "approved",
        "Exercise owner 01",
        "medium",
        "No exception recorded",
        "The synthetic assistant boundary exercise was reviewed.",
        db_path,
    )

    assert review["scenario_version"] == SCENARIO_CATALOG["ai_tool_probe"]["version"]
    assert review["owner_role"] == "AI system owner"
    record_scenario_review(
        "ai_tool_probe",
        "needs_revision",
        "Exercise owner 02",
        "high",
        "None recorded",
        "The fixture requires an additional policy-boundary review.",
        db_path,
    )
    history = load_scenario_reviews(db_path, "ai_tool_probe")
    assert len(history) == 2
    assert review in history
    assert {item["decision"] for item in history} == {"approved", "needs_revision"}
    with pytest.raises(ValueError, match="requires an assessed residual risk"):
        record_scenario_review(
            "ai_tool_probe",
            "approved",
            "Exercise owner 01",
            "unassessed",
            "None recorded",
            "An approval without risk assessment must be rejected.",
            db_path,
        )
    with pytest.raises(ValueError, match="Unknown scenario ID"):
        record_scenario_review(
            "not_a_catalog_scenario",
            "approved",
            "Exercise owner 01",
            "low",
            "None recorded",
            "Unknown scenario must be rejected.",
            db_path,
        )


def test_soc_case_actions_require_audit_fields_and_append_linked_evidence(tmp_path):
    events = generate_events(seed=32)
    findings = detect(events)
    db_path = tmp_path / "soc-case-actions.sqlite"
    save_run(events, findings, db_path)
    finding = next(item for item in findings if item.review_required)

    action_record = record_soc_case_action(
        case_reference="lab-case-001",
        customer_label=SOC_CUSTOMERS[0],
        correlation_id=finding.correlation_id,
        analyst_label="Exercise analyst 01",
        analyst_role=SOC_ANALYST_ROLES[0],
        action="reviewed_evidence",
        case_status="investigating",
        evidence_event_ids=[finding.event_ids[0]],
        rationale="Reviewed a synthetic authentication event and correlated decoy evidence.",
        next_step="Shift lead to review the synthetic timeline.",
        db_path=db_path,
    )
    second_action = record_soc_case_action(
        case_reference="LAB-CASE-001",
        customer_label=SOC_CUSTOMERS[0],
        correlation_id=finding.correlation_id,
        analyst_label="Exercise analyst 02",
        analyst_role=SOC_ANALYST_ROLES[1],
        action="handed_off_to_incident_response",
        case_status="escalated_to_incident_response",
        evidence_event_ids=[finding.event_ids[-1]],
        rationale="The synthetic decoy interaction warrants a tabletop handoff.",
        next_step="Incident response lead to document a tabletop containment decision.",
        db_path=db_path,
    )
    history = load_soc_case_actions(db_path, finding.correlation_id)
    evidence_event = next(
        event for event in events if event.event_id == finding.event_ids[0]
    )

    assert action_record["case_reference"] == "LAB-CASE-001"
    assert action_record["scenario_id"] == evidence_event.scenario_id
    assert action_record["scenario_version"] == evidence_event.scenario_version
    assert action_record["ruleset_version"] == "1.0.0"
    assert action_record["evidence_event_ids"] == [finding.event_ids[0]]
    assert len(history) == 2
    assert history[0]["action_id"] == second_action["action_id"]
    assert history[1]["action_id"] == action_record["action_id"]
    assert history[0]["analyst_role"] == SOC_ANALYST_ROLES[1]

    with sqlite3.connect(db_path) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE soc_case_actions SET rationale = ? WHERE action_id = ?",
                ("Attempted edit", action_record["action_id"]),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM soc_case_actions WHERE action_id = ?",
                (action_record["action_id"],),
            )

    assert len(load_soc_case_actions(db_path, finding.correlation_id)) == 2

    unrelated_event = next(
        event
        for event in events
        if event.correlation_id != finding.correlation_id
    )
    with pytest.raises(ValueError, match="must belong to the selected finding"):
        record_soc_case_action(
            "LAB-CASE-002",
            SOC_CUSTOMERS[0],
            finding.correlation_id,
            "Exercise analyst 01",
            SOC_ANALYST_ROLES[0],
            "reviewed_evidence",
            "investigating",
            [unrelated_event.event_id],
            "This evidence is deliberately unrelated.",
            "Review the correct scenario evidence.",
            db_path,
        )
    with pytest.raises(ValueError, match="synthetic case reference"):
        record_soc_case_action(
            "REAL-CASE-001",
            SOC_CUSTOMERS[0],
            finding.correlation_id,
            "Exercise analyst 01",
            SOC_ANALYST_ROLES[0],
            "reviewed_evidence",
            "investigating",
            [finding.event_ids[0]],
            "Synthetic rationale.",
            "Synthetic next step.",
            db_path,
        )
    with pytest.raises(ValueError, match="requires case status"):
        record_soc_case_action(
            "LAB-CASE-003",
            SOC_CUSTOMERS[0],
            finding.correlation_id,
            "Exercise analyst 01",
            SOC_ANALYST_ROLES[0],
            "closed_no_action",
            "investigating",
            [finding.event_ids[0]],
            "Synthetic rationale.",
            "Synthetic closure note.",
            db_path,
        )
