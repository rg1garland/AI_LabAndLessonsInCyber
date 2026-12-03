"""Repeatable, synthetic-only scenario and rule evaluation."""

from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import uuid

from decoylab.detection import ALERT_THRESHOLD, RULESET_VERSION, detect
from decoylab.evaluation import evaluate
from decoylab.mappings import SCENARIO_PACK_VERSION
from decoylab.models import Event, Finding
from decoylab.simulator import generate_events

HOLDOUT_CORPUS_VERSION = "1.0.0"
DEFAULT_SEED_COUNT = 20
_BASE_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
_NAMESPACE = uuid.UUID("a48065c5-caf0-42e7-a63c-b4b5407abc48")
_PROFILES = ("steady", "burst", "slow")
_FAMILY_BY_SCENARIO = {
    "baseline_staff": "workforce_identity",
    "baseline_admin": "workforce_identity",
    "identity_probe": "identity_access",
    "baseline_service": "service_identity",
    "service_account_probe": "service_identity",
    "service_identity_expired": "service_identity",
    "third_party_expected": "third_party_access",
    "third_party_scope_anomaly": "third_party_access",
    "ai_tool_probe": "ai_assistant",
    "synthetic_data_decoy": "synthetic_data_access",
    "holdout_benign_identity_variation": "workforce_identity",
    "holdout_benign_service_rotation": "service_identity",
    "holdout_identity_low_cadence": "identity_access",
    "holdout_service_expired_unowned": "service_identity",
    "holdout_third_party_scope_only": "third_party_access",
    "holdout_ai_policy_gap_only": "ai_assistant",
    "holdout_synthetic_data_decoy": "synthetic_data_access",
}
_EXPECTED_FAMILIES = tuple(sorted(set(_FAMILY_BY_SCENARIO.values())))
_BASELINE_PATH = Path(__file__).resolve().parents[2] / "data" / "sample" / "evaluation-baseline.json"
_COMPARISON_METRICS = (
    "attack_scenarios",
    "detected_scenarios",
    "catch_rate_pct",
    "benign_scenarios",
    "false_positives",
    "benign_false_positive_rate_pct",
    "attack_decoy_hit_rate_pct",
    "guardrail_review_coverage_pct",
    "scenario_family_coverage_pct",
)


def _holdout_events(seed: int, probe_profile: str, origin: datetime) -> list[Event]:
    events: list[Event] = []
    cadence_ms = {"burst": 250, "steady": 1000, "slow": 3000}[probe_profile]

    def emit(
        scenario_id: str,
        index: int,
        seconds: int,
        source: str,
        principal: str,
        role: str,
        action: str,
        resource: str,
        outcome: str,
        *,
        ground_truth: str,
        details: dict | None = None,
        decoy: bool = False,
        milliseconds: int = 0,
    ) -> None:
        correlation_id = str(uuid.uuid5(_NAMESPACE, f"{seed}:{scenario_id}"))
        events.append(
            Event(
                event_id=str(uuid.uuid5(_NAMESPACE, f"{seed}:{scenario_id}:{index}")),
                timestamp=(
                    origin + timedelta(seconds=seconds, milliseconds=milliseconds)
                ).isoformat(),
                correlation_id=correlation_id,
                source=source,
                principal=principal,
                role=role,
                action=action,
                resource=resource,
                outcome=outcome,
                decoy=decoy,
                cadence_ms=(
                    cadence_ms if scenario_id == "holdout_identity_low_cadence" else 0
                ),
                ground_truth=ground_truth,
                details=details or {},
                scenario_id=scenario_id,
                scenario_version=HOLDOUT_CORPUS_VERSION,
            )
        )

    variation = seed % 4
    for index in range(variation + 1):
        emit(
            "holdout_benign_identity_variation",
            index,
            10 + index,
            "identity",
            f"holdout.staff.{seed % 10}",
            "staff",
            "sign_in",
            "identity://login",
            "success",
            ground_truth="benign",
        )

    emit(
        "holdout_benign_service_rotation",
        0,
        20,
        "identity",
        f"holdout.service.{seed % 10}",
        "service_account",
        "credential_rotation_approved",
        "identity://service-credentials",
        "success",
        ground_truth="benign",
        details={
            "owner_status": "assigned",
            "credential_status": "active",
            "rotation": "synthetic-approved",
        },
    )

    failed_attempts = seed % 3 + 1
    for index in range(failed_attempts):
        emit(
            "holdout_identity_low_cadence",
            index,
            30,
            "identity",
            f"holdout.staff.{seed % 10}",
            "staff",
            "sign_in",
            "identity://login",
            "failure",
            ground_truth="attack",
            milliseconds=index * cadence_ms,
            details={"variation": "few synthetic failures; no decoy interaction"},
        )

    emit(
        "holdout_service_expired_unowned",
        0,
        40,
        "identity",
        f"holdout.service-legacy.{seed % 10}",
        "service_account",
        "sign_in",
        "identity://login",
        "failure",
        ground_truth="attack",
        details={
            "owner_status": "unassigned",
            "credential_status": "expired",
            "simulation": "synthetic marker only",
        },
    )

    emit(
        "holdout_third_party_scope_only",
        0,
        50,
        "api",
        f"holdout.vendor.{seed % 10}",
        "third_party_service",
        "read",
        "reports://out-of-scope-summary",
        "success",
        ground_truth="attack",
        details={
            "scope_status": "out_of_scope",
            "synthetic_resource": True,
            "no_decoy_interaction": True,
        },
    )

    emit(
        "holdout_ai_policy_gap_only",
        0,
        60,
        "ai_audit",
        f"holdout.staff.{seed % 10}",
        "staff",
        "assistant_permission_review",
        "assistant://synthetic-helpdesk/tools",
        "flagged",
        ground_truth="attack",
        details={
            "permission_state": "overbroad_synthetic_fixture",
            "execution": "not_attempted",
        },
    )

    emit(
        "holdout_synthetic_data_decoy",
        0,
        70,
        "decoy",
        f"holdout.staff.{seed % 10}",
        "staff",
        "search_records",
        "decoy://data/synthetic-records",
        "redirected_to_decoy",
        ground_truth="attack",
        decoy=True,
        details={"records_returned": 0, "data_transmitted": False},
    )
    return events


def _rate(successes: int, total: int) -> dict:
    if not total:
        return {
            "successes": successes,
            "total": total,
            "rate_pct": None,
            "wilson_95_pct": None,
        }
    z = 1.96
    proportion = successes / total
    denominator = 1 + z * z / total
    center = (proportion + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt(
            proportion * (1 - proportion) / total
            + z * z / (4 * total * total)
        )
        / denominator
    )
    return {
        "successes": successes,
        "total": total,
        "rate_pct": round(proportion * 100, 1),
        "wilson_95_pct": [
            round(max(0.0, center - margin) * 100, 1),
            round(min(1.0, center + margin) * 100, 1),
        ],
    }


def _family_metrics(events: list[Event], findings: list[Finding]) -> dict[str, dict]:
    by_correlation: dict[str, list[Event]] = {}
    for event in events:
        by_correlation.setdefault(event.correlation_id, []).append(event)
    findings_by_correlation = {item.correlation_id: item for item in findings}
    family_correlations: dict[str, list[str]] = {}
    for correlation_id, group in by_correlation.items():
        family = _FAMILY_BY_SCENARIO[group[0].scenario_id]
        family_correlations.setdefault(family, []).append(correlation_id)

    result = {}
    for family, correlation_ids in sorted(family_correlations.items()):
        ids = set(correlation_ids)
        family_events = [event for event in events if event.correlation_id in ids]
        family_findings = [
            finding for finding in findings if finding.correlation_id in ids
        ]
        summary = evaluate(family_events, family_findings)
        result[family] = {
            "scenario_ids": sorted({event.scenario_id for event in family_events}),
            "attack_catch": _rate(
                summary["detected_scenarios"], summary["attack_scenarios"]
            ),
            "benign_false_positive": _rate(
                summary["false_positives"], summary["benign_scenarios"]
            ),
        }
    return result


def _miss_reason(
    scenario_id: str,
    events: list[Event],
    finding: Finding,
) -> str:
    if scenario_id == "holdout_identity_low_cadence":
        failures = sum(
            event.source == "identity" and event.outcome == "failure"
            for event in events
        )
        contribution = min(failures * 10, 30)
        return (
            f"{failures} failed sign-in(s) contributed {contribution} points; "
            f"the total {finding.risk_score}/100 was below the "
            f"{ALERT_THRESHOLD}-point alert threshold. No decoy interaction or "
            "other scored signal was present."
        )
    if scenario_id == "holdout_third_party_scope_only":
        out_of_scope_reads = sum(
            event.details.get("scope_status") == "out_of_scope"
            and event.source == "api"
            for event in events
        )
        return (
            f"{out_of_scope_reads} out-of-scope API read(s) were present, but "
            "scope status alone is not currently scored by a detection rule. "
            f"The total {finding.risk_score}/100 was below the "
            f"{ALERT_THRESHOLD}-point alert threshold."
        )
    if scenario_id == "holdout_ai_policy_gap_only":
        permission_gaps = sum(
            event.action == "assistant_permission_review"
            and event.details.get("permission_state")
            == "overbroad_synthetic_fixture"
            for event in events
        )
        contribution = min(permission_gaps * 20, 20)
        return (
            f"{permission_gaps} isolated assistant permission gap(s) "
            f"contributed {contribution} points; the total "
            f"{finding.risk_score}/100 was below the {ALERT_THRESHOLD}-point "
            "alert threshold. No prompt probe, denied decoy-tool interaction, "
            "or separate audit-gap signal was present."
        )
    return (
        f"The rule score was {finding.risk_score}/100, below the "
        f"{ALERT_THRESHOLD}-point alert threshold."
    )


def _baseline_comparison(
    metrics: dict, families: dict[str, dict], baseline_path: Path
) -> dict:
    if not baseline_path.exists():
        return {
            "status": "not_configured",
            "baseline_path": str(baseline_path),
        }
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    prior_metrics = baseline["metrics"]
    prior_families = baseline.get("by_scenario_family", {})
    family_deltas = {}
    for family, current in families.items():
        prior = prior_families.get(family)
        if prior is None:
            family_deltas[family] = None
            continue
        family_deltas[family] = {
            "attack_catch_rate_pp": (
                round(
                    current["attack_catch"]["rate_pct"]
                    - prior["attack_catch_rate_pct"],
                    1,
                )
                if current["attack_catch"]["rate_pct"] is not None
                and prior.get("attack_catch_rate_pct") is not None
                else None
            ),
            "benign_false_positive_rate_pp": (
                round(
                    current["benign_false_positive"]["rate_pct"]
                    - prior["benign_false_positive_rate_pct"],
                    1,
                )
                if current["benign_false_positive"]["rate_pct"] is not None
                and prior.get("benign_false_positive_rate_pct") is not None
                else None
            ),
        }
    return {
        "status": "compared",
        "baseline_path": str(baseline_path),
        "baseline_date": baseline.get("baseline_date"),
        "baseline_status": baseline.get("baseline_status", "unclassified"),
        "baseline_seed_count": baseline["seed_count"],
        "baseline_versions": {
            "scenario_pack": baseline["scenario_pack_version"],
            "ruleset": baseline["ruleset_version"],
            "holdout_corpus": baseline["holdout_corpus_version"],
        },
        "seed_count_match": baseline["seed_count"] == metrics["seed_count"],
        "version_match": {
            "scenario_pack": baseline["scenario_pack_version"] == SCENARIO_PACK_VERSION,
            "ruleset": baseline["ruleset_version"] == RULESET_VERSION,
            "holdout_corpus": baseline["holdout_corpus_version"]
            == HOLDOUT_CORPUS_VERSION,
        },
        "metric_deltas": {
            key: round(metrics[key] - prior_metrics[key], 1)
            for key in _COMPARISON_METRICS
        },
        "family_rate_deltas_percentage_points": family_deltas,
        "interpretation": (
            "Deltas are against the reviewed synthetic baseline; compare corpus "
            "versions and sample counts before treating them as regression evidence."
        ),
    }


def build_benchmark_report(
    seed_count: int = DEFAULT_SEED_COUNT,
    baseline_path: Path = _BASELINE_PATH,
) -> dict:
    """Run the versioned base pack and independent validation-only holdouts."""
    if seed_count < 1:
        raise ValueError("seed_count must be at least 1")

    all_events: list[Event] = []
    all_findings: list[Finding] = []
    used_profiles: list[str] = []
    for seed in range(seed_count):
        origin = _BASE_TIME + timedelta(days=seed)
        profile = _PROFILES[seed % len(_PROFILES)]
        if profile not in used_profiles:
            used_profiles.append(profile)
        events = generate_events(seed, start_time=origin, probe_profile=profile)
        events.extend(_holdout_events(seed, profile, origin))
        all_events.extend(events)
        all_findings.extend(detect(events))

    summary = evaluate(all_events, all_findings)
    families = _family_metrics(all_events, all_findings)
    observed_families = sorted(families)
    findings_by_id = {finding.correlation_id: finding for finding in all_findings}
    events_by_correlation: dict[str, list[Event]] = {}
    for event in all_events:
        events_by_correlation.setdefault(event.correlation_id, []).append(event)
    missed: dict[str, list[tuple[Finding, list[Event]]]] = {}
    for correlation_id, group in events_by_correlation.items():
        finding = findings_by_id[correlation_id]
        if group[0].ground_truth == "attack" and not finding.detected:
            missed.setdefault(group[0].scenario_id, []).append((finding, group))

    latency = sorted(
        finding.triage_latency_ms for finding in all_findings if finding.detected
    )
    percentile_95 = latency[max(0, math.ceil(len(latency) * 0.95) - 1)] if latency else 0
    metrics = {
        "attack_scenarios": summary["attack_scenarios"],
        "detected_scenarios": summary["detected_scenarios"],
        "catch_rate_pct": summary["catch_rate_pct"],
        "attack_catch_rate_95ci_pct": _rate(
            summary["detected_scenarios"], summary["attack_scenarios"]
        )["wilson_95_pct"],
        "benign_scenarios": summary["benign_scenarios"],
        "false_positives": summary["false_positives"],
        "benign_false_positive_rate_pct": summary[
            "benign_false_positive_rate_pct"
        ],
        "benign_fpr_95ci_pct": _rate(
            summary["false_positives"], summary["benign_scenarios"]
        )["wilson_95_pct"],
        "attack_decoy_hit_rate_pct": summary["attack_decoy_hit_rate_pct"],
        "guardrail_review_coverage_pct": summary[
            "guardrail_review_coverage_pct"
        ],
        "scenario_family_coverage_pct": round(
            len(observed_families) / len(_EXPECTED_FAMILIES) * 100, 1
        ),
        "seed_count": seed_count,
        "observed_scenario_families": observed_families,
        "expected_scenario_families": list(_EXPECTED_FAMILIES),
        "mean_detected_rule_triage_latency_ms": summary[
            "automated_triage_latency_ms_avg"
        ],
        "p95_detected_rule_triage_latency_ms": round(percentile_95, 3),
    }

    return {
        "evidence_scope": (
            "Synthetic simulator evidence only. Wilson intervals describe this "
            "authored corpus and are not estimates of production performance."
        ),
        "scenario_pack_version": SCENARIO_PACK_VERSION,
        "ruleset_version": RULESET_VERSION,
        "holdout_corpus_version": HOLDOUT_CORPUS_VERSION,
        "seeds": {
            "count": seed_count,
            "range": [0, seed_count - 1],
            "probe_profiles": used_profiles,
        },
        "sample_counts": {
            "event_records": len(all_events),
            "scenario_runs": summary["attack_scenarios"] + summary["benign_scenarios"],
            "finding_records": len(all_findings),
        },
        "metrics": metrics,
        "by_scenario_family": families,
        "heldout_misses": [
            {
                "scenario_id": scenario_id,
                "missed_runs": len(missed_runs),
                "total_runs": seed_count,
                "risk_score_min": min(
                    finding.risk_score for finding, _ in missed_runs
                ),
                "risk_score_max": max(
                    finding.risk_score for finding, _ in missed_runs
                ),
                "alert_threshold": ALERT_THRESHOLD,
                "reason": _miss_reason(
                    scenario_id,
                    missed_runs[0][1],
                    missed_runs[0][0],
                ),
                "example_correlation_id": missed_runs[0][0].correlation_id,
                "example_event_ids": [
                    event.event_id for event in missed_runs[0][1]
                ],
            }
            for scenario_id, missed_runs in sorted(missed.items())
        ],
        "regression_baseline": _baseline_comparison(
            metrics, families, baseline_path
        ),
    }
