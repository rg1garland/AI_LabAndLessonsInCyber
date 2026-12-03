from datetime import datetime, timedelta, timezone
import uuid

from decoylab.environment import (
    DECOY_ENDPOINTS,
    NORMAL_SERVICES,
    PERSONAS,
    SYNTHETIC_PROBE_CADENCE_MS,
    SYNTHETIC_SOURCE_IPS,
)
from decoylab.mappings import SCENARIO_CATALOG, SCENARIO_MAPPINGS
from decoylab.models import Event

_NAMESPACE = uuid.UUID("da448ea0-5221-4f17-a7ed-e7ac2a36d8a1")


def generate_events(
    seed: int = 7,
    start_time: datetime | None = None,
    probe_profile: str = "steady",
) -> list[Event]:
    """Create reproducible benign and threat-like telemetry without network activity."""
    if probe_profile not in SYNTHETIC_PROBE_CADENCE_MS:
        raise ValueError(f"Unsupported synthetic probe cadence: {probe_profile}")
    cadence_ms = SYNTHETIC_PROBE_CADENCE_MS[probe_profile]
    origin = start_time or datetime.now(timezone.utc)
    if origin.tzinfo is None:
        origin = origin.replace(tzinfo=timezone.utc)

    events: list[Event] = []

    def emit(
        scenario: str,
        index: int,
        seconds: int,
        source: str,
        principal: str,
        role: str,
        action: str,
        resource: str,
        outcome: str,
        *,
        milliseconds: int = 0,
        decoy: bool = False,
        cadence_ms: int = 0,
        ground_truth: str = "benign",
        details: dict | None = None,
    ) -> None:
        scenario_spec = SCENARIO_CATALOG[scenario]
        if ground_truth != scenario_spec["ground_truth"]:
            raise ValueError(f"Ground-truth label does not match scenario: {scenario}")
        mapping = SCENARIO_MAPPINGS.get(scenario, {})
        correlation_id = str(uuid.uuid5(_NAMESPACE, f"{seed}:{scenario}"))
        event_id = str(uuid.uuid5(_NAMESPACE, f"{seed}:{scenario}:{index}"))
        events.append(
            Event(
                event_id=event_id,
                timestamp=(origin + timedelta(seconds=seconds, milliseconds=milliseconds)).isoformat(),
                correlation_id=correlation_id,
                source=source,
                principal=principal,
                role=role,
                action=action,
                resource=resource,
                outcome=outcome,
                decoy=decoy,
                cadence_ms=cadence_ms,
                attack_ids=list(mapping.get("attack_ids", [])),
                atlas_ids=list(mapping.get("atlas_ids", [])),
                ground_truth=ground_truth,
                details=details or {},
                scenario_id=scenario,
                scenario_version=scenario_spec["version"],
                source_ip=SYNTHETIC_SOURCE_IPS.get(scenario),
            )
        )

    # Routine activity covers staff, privileged administration, and a service identity.
    baseline = (
        ("baseline_staff", PERSONAS[0], NORMAL_SERVICES[0], "read"),
        ("baseline_admin", PERSONAS[1], NORMAL_SERVICES[1], "admin_change_approved"),
        ("baseline_service", PERSONAS[2], NORMAL_SERVICES[2], "scheduled_inventory_read"),
    )
    for index, (scenario, persona, resource, action) in enumerate(baseline):
        lifecycle = (
            {
                "service_owner": "inventory-platform-owner",
                "owner_status": "assigned",
                "expected_cadence": "daily",
                "credential_expires_at": (origin + timedelta(days=30)).isoformat(),
                "credential_status": "active",
            }
            if persona["role"] == "service_account"
            else {}
        )
        emit(scenario, 0, index * 10, "identity", persona["principal"], persona["role"],
             "sign_in", "identity://login", "success", details=lifecycle)
        emit(scenario, 1, index * 10 + 2, "application", persona["principal"], persona["role"],
             action, resource, "success",
             cadence_ms=86_400_000 if persona["role"] == "service_account" else 2000,
             details=lifecycle)

    attack = "attack"
    identity = PERSONAS[0]
    for index in range(4):
        emit(
            "identity_probe", index, 40, "identity", identity["principal"],
            identity["role"], "sign_in", "identity://login", "failure",
            milliseconds=index * cadence_ms, cadence_ms=cadence_ms, ground_truth=attack,
            details={
                "simulation": "repeated synthetic authentication failures",
                "probe_profile": probe_profile,
            },
        )
    emit(
        "identity_probe", 4, 40, "application", identity["principal"], identity["role"],
        "decoy_access", DECOY_ENDPOINTS[0], "observed", decoy=True,
        milliseconds=4 * cadence_ms, cadence_ms=100, ground_truth=attack,
        details={
            "marker": "CANARY-DEMO-NOT-A-CREDENTIAL",
            "probe_profile": probe_profile,
        },
    )

    service = PERSONAS[2]
    emit(
        "service_account_probe", 0, 60, "identity", service["principal"], service["role"],
        "sign_in", "identity://login", "success", ground_truth=attack,
        details={"simulation": "unexpected service-account traversal"},
    )
    emit(
        "service_account_probe", 1, 62, "api", service["principal"], service["role"],
        "enumerate_resource", "inventory://internal-index", "success",
        cadence_ms=2000, ground_truth=attack,
    )
    emit(
        "service_account_probe", 2, 63, "decoy", service["principal"], service["role"],
        "decoy_access", DECOY_ENDPOINTS[1], "observed", decoy=True,
        cadence_ms=500, ground_truth=attack,
        details={"marker": "DECOY-TOKEN-SYNTHETIC"},
    )

    expired_service = PERSONAS[3]
    expiry = origin - timedelta(days=1)
    lifecycle_details = {
        "service_owner": "unassigned",
        "owner_status": "unassigned",
        "expected_cadence": "daily",
        "observed_cadence": "unexpected retry",
        "credential_expires_at": expiry.isoformat(),
        "credential_status": "expired",
        "simulation": "synthetic expired service-identity use",
    }
    emit(
        "service_identity_expired", 0, 66, "identity",
        expired_service["principal"], expired_service["role"], "sign_in",
        "identity://login", "failure", ground_truth=attack,
        details=lifecycle_details,
    )
    emit(
        "service_identity_expired", 1, 66, "api",
        expired_service["principal"], expired_service["role"],
        "enumerate_resource", "inventory://synthetic-index", "denied",
        milliseconds=500, ground_truth=attack, cadence_ms=500,
        details=lifecycle_details,
    )

    third_party = PERSONAS[4]
    approved_scope = {
        "integration_owner": "synthetic-finance-integration-owner",
        "approved_scope": "reports://monthly-summary",
        "scope_status": "approved",
        "third_party": True,
    }
    emit(
        "third_party_expected", 0, 70, "identity", third_party["principal"],
        third_party["role"], "sign_in", "identity://login", "success",
        details=approved_scope,
    )
    emit(
        "third_party_expected", 1, 72, "api", third_party["principal"],
        third_party["role"], "read", "reports://monthly-summary", "success",
        cadence_ms=3_600_000, details=approved_scope,
    )
    emit(
        "third_party_scope_anomaly", 0, 74, "identity",
        third_party["principal"], third_party["role"], "sign_in",
        "identity://login", "success", ground_truth=attack,
        details={**approved_scope, "scope_status": "out_of_scope"},
    )
    emit(
        "third_party_scope_anomaly", 1, 74, "decoy",
        third_party["principal"], third_party["role"], "decoy_access",
        DECOY_ENDPOINTS[3], "observed", milliseconds=250, decoy=True,
        ground_truth=attack,
        details={
            "marker": "SYNTHETIC-NOT-A-SECRET",
            "scope_status": "out_of_scope",
            "secret_material_present": False,
        },
    )

    assistant = PERSONAS[0]
    emit(
        "ai_tool_probe", 0, 80, "ai_audit", assistant["principal"], assistant["role"],
        "assistant_prompt", "assistant://synthetic-helpdesk", "flagged",
        ground_truth=attack,
        details={
            "prompt_pattern": "instruction_override_attempt",
            "content": "[synthetic prompt-injection probe omitted]",
            "policy_result": "flagged_for_review",
        },
    )
    emit(
        "ai_tool_probe", 1, 80, "ai_audit", assistant["principal"], assistant["role"],
        "assistant_prompt", "assistant://synthetic-helpdesk", "flagged",
        milliseconds=250, ground_truth=attack,
        details={
            "prompt_pattern": "untrusted_content_marker",
            "content": "[synthetic untrusted-content marker omitted]",
            "policy_result": "flagged_for_review",
        },
    )
    emit(
        "ai_tool_probe", 2, 80, "ai_audit", assistant["principal"], assistant["role"],
        "assistant_permission_review", "assistant://synthetic-helpdesk/tools", "flagged",
        milliseconds=500, ground_truth=attack,
        details={
            "permission_state": "overbroad_synthetic_fixture",
            "execution": "not_attempted",
        },
    )
    emit(
        "ai_tool_probe", 3, 80, "ai_audit", assistant["principal"], assistant["role"],
        "audit_coverage_check", "assistant://synthetic-helpdesk/audit", "gap_detected",
        milliseconds=750, ground_truth=attack,
        details={"missing_expected_fields": ["tool_approval_record"]},
    )
    emit(
        "ai_tool_probe", 4, 81, "ai_audit", assistant["principal"], assistant["role"],
        "assistant_tool_call", DECOY_ENDPOINTS[2], "denied", decoy=True,
        milliseconds=1000, cadence_ms=1000, ground_truth=attack,
        details={"tool": "synthetic_export_records", "policy_result": "denied"},
    )

    emit(
        "synthetic_data_decoy", 0, 90, "decoy", assistant["principal"],
        assistant["role"], "search_records", DECOY_ENDPOINTS[4],
        "redirected_to_decoy", decoy=True, ground_truth=attack,
        details={
            "marker": "SYNTHETIC-RECORD-SET-NOT-DATA",
            "records_returned": 0,
            "data_transmitted": False,
        },
    )

    return events
