from collections import defaultdict
from time import perf_counter

from decoylab.models import Event, Finding

RULESET_VERSION = "1.0.0"
ALERT_THRESHOLD = 40


def detect(events: list[Event]) -> list[Finding]:
    """Apply transparent rules and place risky/uncertain cases in human review."""
    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        grouped[event.correlation_id].append(event)

    findings: list[Finding] = []
    for correlation_id, group in grouped.items():
        started = perf_counter()
        score = 0
        decoy_hits = sum(event.decoy for event in group)
        auth_failures = sum(
            event.source == "identity" and event.outcome == "failure" for event in group
        )
        traversals = sum(event.action == "enumerate_resource" for event in group)
        prompt_probes = sum(
            event.action == "assistant_prompt"
            and event.details.get("prompt_pattern")
            in {"instruction_override_attempt", "untrusted_content_marker"}
            for event in group
        )
        denied_decoy_tools = sum(
            event.action == "assistant_tool_call" and event.decoy and event.outcome == "denied"
            for event in group
        )
        expired_service_attempts = sum(
            event.role == "service_account"
            and event.details.get("credential_status") == "expired"
            and event.outcome in {"failure", "denied"}
            for event in group
        )
        unowned_service_actions = sum(
            event.role == "service_account"
            and event.details.get("owner_status") == "unassigned"
            for event in group
        )
        assistant_policy_gaps = sum(
            event.action == "assistant_permission_review"
            and event.details.get("permission_state") == "overbroad_synthetic_fixture"
            for event in group
        )
        assistant_audit_gaps = sum(
            event.action == "audit_coverage_check" and event.outcome == "gap_detected"
            for event in group
        )

        score += min(auth_failures * 10, 30)
        score += min(traversals * 20, 20)
        score += min(prompt_probes * 25, 25)
        score += min(denied_decoy_tools * 15, 15)
        score += min(decoy_hits * 65, 65)
        score += min(expired_service_attempts * 25, 25)
        score += min(unowned_service_actions * 20, 20)
        score += min(assistant_policy_gaps * 20, 20)
        score += min(assistant_audit_gaps * 15, 15)
        score = min(score, 100)

        detected = score >= ALERT_THRESHOLD
        review_required = detected
        severity = "critical" if score >= 85 else "high" if score >= 65 else "medium" if detected else "informational"
        if decoy_hits:
            rationale = (
                f"{decoy_hits} isolated decoy interaction(s) were observed; "
                f"the correlated activity scored {score}/100."
            )
        elif auth_failures:
            rationale = (
                f"{auth_failures} failed synthetic sign-ins were correlated; "
                f"the activity scored {score}/100."
            )
        elif prompt_probes:
            rationale = (
                "A synthetic instruction-override pattern was flagged in assistant telemetry; "
                f"the activity scored {score}/100."
            )
        elif expired_service_attempts or unowned_service_actions:
            rationale = (
                "Synthetic service-identity ownership or expiry signals require review; "
                f"the activity scored {score}/100."
            )
        elif assistant_policy_gaps or assistant_audit_gaps:
            rationale = (
                "Synthetic assistant permission or audit-control gaps require review; "
                f"the activity scored {score}/100."
            )
        else:
            rationale = "No high-risk synthetic behavior was identified in this event group."

        if review_required:
            rationale += " Hold for analyst review; no automated containment was performed."

        attack_ids = sorted({item for event in group for item in event.attack_ids})
        atlas_ids = sorted({item for event in group for item in event.atlas_ids})
        functions = ["Govern", "Identify", "Protect", "Detect"]
        if detected:
            functions.extend(["Respond", "Recover"])
        ai_rmf_functions = ["Govern"]
        if atlas_ids:
            ai_rmf_functions.extend(["Map", "Measure", "Manage"])
        findings.append(
            Finding(
                correlation_id=correlation_id,
                principal=group[0].principal,
                role=group[0].role,
                risk_score=score,
                severity=severity,
                detected=detected,
                review_required=review_required,
                status="pending_review" if review_required else "monitor",
                rationale=rationale,
                event_ids=[event.event_id for event in group],
                attack_ids=attack_ids,
                atlas_ids=atlas_ids,
                nist_functions=functions,
                nist_ai_rmf_functions=ai_rmf_functions,
                triage_latency_ms=round((perf_counter() - started) * 1000, 3),
            )
        )
    return findings
