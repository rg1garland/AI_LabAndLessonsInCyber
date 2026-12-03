from collections import defaultdict

from decoylab.models import Event, Finding


def evaluate(events: list[Event], findings: list[Finding]) -> dict[str, float | int]:
    event_groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        event_groups[event.correlation_id].append(event)
    finding_by_id = {finding.correlation_id: finding for finding in findings}

    attack_ids = {
        correlation_id for correlation_id, group in event_groups.items()
        if any(event.ground_truth == "attack" for event in group)
    }
    benign_ids = set(event_groups) - attack_ids
    caught = sum(
        finding_by_id.get(correlation_id) is not None
        and finding_by_id[correlation_id].detected
        for correlation_id in attack_ids
    )
    false_positives = sum(
        finding_by_id.get(correlation_id) is not None
        and finding_by_id[correlation_id].detected
        for correlation_id in benign_ids
    )
    decoy_hits = sum(any(event.decoy for event in event_groups[key]) for key in attack_ids)
    latencies = [
        finding.triage_latency_ms for finding in findings if finding.detected
    ]

    return {
        "attack_scenarios": len(attack_ids),
        "detected_scenarios": caught,
        "catch_rate_pct": round(caught / len(attack_ids) * 100, 1) if attack_ids else 0.0,
        "benign_scenarios": len(benign_ids),
        "false_positives": false_positives,
        "benign_false_positive_rate_pct": (
            round(false_positives / len(benign_ids) * 100, 1) if benign_ids else 0.0
        ),
        "attack_decoy_hit_rate_pct": (
            round(decoy_hits / len(attack_ids) * 100, 1) if attack_ids else 0.0
        ),
        "pending_review": sum(finding.review_required for finding in findings),
        "automated_triage_latency_ms_avg": (
            round(sum(latencies) / len(latencies), 3) if latencies else 0.0
        ),
        "guardrail_review_coverage_pct": (
            round(
                sum(finding.review_required for finding in findings if finding.detected)
                / sum(finding.detected for finding in findings) * 100,
                1,
            )
            if any(finding.detected for finding in findings)
            else 0.0
        ),
    }
