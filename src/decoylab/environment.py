"""Synthetic environment inventory; decoys are separate from normal services."""

PERSONAS = (
    {"principal": "alex.staff", "role": "staff", "kind": "human"},
    {"principal": "morgan.admin", "role": "privileged_admin", "kind": "human"},
    {"principal": "svc.inventory", "role": "service_account", "kind": "service"},
    {"principal": "svc.legacy", "role": "service_account", "kind": "service"},
    {"principal": "vendor.partner_demo", "role": "third_party_service", "kind": "third_party"},
)

NORMAL_SERVICES = (
    "https://intranet.local/directory",
    "https://workplace.local/knowledge",
    "https://inventory.local/catalog",
)

# Virtual resource names only: the simulator does not start listeners or expose routes.
DECOY_ENDPOINTS = (
    "decoy://internal/admin-console",
    "decoy://service/vault-metadata",
    "decoy://assistant/export-records",
    "decoy://third-party/secret-metadata",
    "decoy://data/synthetic-records",
)

# Synthetic markers, not usable credentials or tokens.
CANARY_MARKERS = (
    "CANARY-DEMO-NOT-A-CREDENTIAL",
    "DECOY-TOKEN-SYNTHETIC",
    "SYNTHETIC-NOT-A-SECRET",
)

SYNTHETIC_PROBE_CADENCE_MS = {
    "burst": 250,
    "steady": 1000,
    "slow": 3000,
}

# RFC 5737 documentation-only addresses assigned to synthetic attack scenarios.
SYNTHETIC_SOURCE_IPS = {
    "identity_probe": "192.0.2.10",
    "service_account_probe": "198.51.100.20",
    "service_identity_expired": "203.0.113.30",
    "third_party_scope_anomaly": "192.0.2.40",
    "ai_tool_probe": "198.51.100.50",
    "synthetic_data_decoy": "203.0.113.60",
}
