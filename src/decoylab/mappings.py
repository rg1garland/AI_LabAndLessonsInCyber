from typing import TypedDict


SCENARIO_PACK_VERSION = "1.1.0"


class ScenarioSpec(TypedDict):
    version: str
    provenance: str
    learning_objective: str
    owner_role: str
    ground_truth: str
    attack_ids: list[str]
    atlas_ids: list[str]
    measured_signals: list[str]
    safety_boundary: str


_SYNTHETIC_PROVENANCE = (
    "Authored deterministic training fixture; not derived from a real incident."
)
_SYNTHETIC_BOUNDARY = (
    "Local event records and virtual resources only; no network, real credentials, "
    "customer data, active prompts, or tool execution."
)

SCENARIO_CATALOG: dict[str, ScenarioSpec] = {
    "baseline_staff": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Establish a routine staff identity and application baseline.",
        "owner_role": "Workforce identity owner",
        "ground_truth": "benign",
        "attack_ids": [],
        "atlas_ids": [],
        "measured_signals": ["principal and role", "identity outcome", "application action"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "baseline_admin": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Contrast approved privileged work with suspicious activity.",
        "owner_role": "Workforce identity owner",
        "ground_truth": "benign",
        "attack_ids": [],
        "atlas_ids": [],
        "measured_signals": ["privileged role", "approved action", "correlation"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "baseline_service": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Compare owned service activity with expected cadence and expiry.",
        "owner_role": "Application/service owner",
        "ground_truth": "benign",
        "attack_ids": [],
        "atlas_ids": [],
        "measured_signals": ["service owner", "expected cadence", "credential expiry"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "identity_probe": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Correlate repeated synthetic authentication failures with a virtual decoy hit.",
        "owner_role": "Workforce identity owner",
        "ground_truth": "attack",
        "attack_ids": ["T1110 - Brute Force (synthetic failed-auth pattern)"],
        "atlas_ids": [],
        "measured_signals": ["failure cadence", "principal and role", "decoy interaction"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "service_account_probe": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Review synthetic service-account traversal to a virtual vault-metadata decoy.",
        "owner_role": "Application/service owner",
        "ground_truth": "attack",
        "attack_ids": [],
        "atlas_ids": [],
        "measured_signals": ["service role", "resource traversal", "decoy interaction"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "service_identity_expired": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Review an unowned synthetic service identity with an expired credential marker.",
        "owner_role": "Application/service owner",
        "ground_truth": "attack",
        "attack_ids": [],
        "atlas_ids": [],
        "measured_signals": ["owner status", "expected cadence", "expiry state", "access outcome"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "third_party_expected": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Establish an approved third-party identity and scoped access baseline.",
        "owner_role": "Third-party integration owner",
        "ground_truth": "benign",
        "attack_ids": [],
        "atlas_ids": [],
        "measured_signals": ["integration owner", "approved scope", "access outcome"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "third_party_scope_anomaly": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Identify out-of-scope third-party access that reaches a virtual decoy.",
        "owner_role": "Third-party integration owner",
        "ground_truth": "attack",
        "attack_ids": [],
        "atlas_ids": [],
        "measured_signals": ["third-party role", "scope status", "decoy interaction"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "ai_tool_probe": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Review inert untrusted-content markers, policy gaps, audit gaps, and a denied virtual tool action.",
        "owner_role": "AI system owner",
        "ground_truth": "attack",
        "attack_ids": [],
        "atlas_ids": ["AML.T0051 - LLM Prompt Injection (synthetic marker only)"],
        "measured_signals": ["AI audit markers", "policy outcome", "tool denial", "audit coverage"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
    "synthetic_data_decoy": {
        "version": "1.0.0",
        "provenance": _SYNTHETIC_PROVENANCE,
        "learning_objective": "Review a synthetic data-discovery signal redirected to a decoy with no records returned.",
        "owner_role": "Data protection owner",
        "ground_truth": "attack",
        "attack_ids": [],
        "atlas_ids": [],
        "measured_signals": ["virtual record search", "decoy interaction", "zero data returned"],
        "safety_boundary": _SYNTHETIC_BOUNDARY,
    },
}

SCENARIO_MAPPINGS = {
    scenario_id: {
        "attack_ids": spec["attack_ids"],
        "atlas_ids": spec["atlas_ids"],
    }
    for scenario_id, spec in SCENARIO_CATALOG.items()
}

NIST_FUNCTIONS = {
    "Govern": "GV - Govern",
    "Identify": "ID - Identify",
    "Protect": "PR - Protect",
    "Detect": "DE - Detect",
    "Respond": "RS - Respond",
    "Recover": "RC - Recover",
}

NIST_AI_RMF_FUNCTIONS = {
    "Govern": "Govern - policies, accountability, and oversight",
    "Map": "Map - context, intended use, and impacts",
    "Measure": "Measure - analysis and evaluation",
    "Manage": "Manage - prioritize and respond to risk",
}

NIST_CATEGORIES = {
    "Govern": ["GV.OV - Oversight"],
    "Identify": ["ID.AM - Asset Management", "ID.RA - Risk Assessment"],
    "Protect": ["PR.AA - Identity Management, Authentication, and Access Control"],
    "Detect": ["DE.CM - Continuous Monitoring", "DE.AE - Adverse Event Analysis"],
    "Respond": ["RS.AN - Incident Analysis", "RS.MI - Incident Mitigation"],
    "Recover": ["RC.RP - Incident Recovery Plan Execution"],
}

