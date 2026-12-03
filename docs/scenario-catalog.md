# Synthetic scenario catalog

The versioned catalog for generated telemetry lives in
[`src/decoylab/mappings.py`](../src/decoylab/mappings.py). This page is its
reader-friendly summary. The scenario pack is `1.1.0`; every event carries a
scenario ID and scenario version, and CLI run metadata records the pack
version.

All scenarios are deterministic fixtures authored for this project, not
derived from real incidents. They use fictional personas and virtual resource
names only. No network request, real credential, customer record, active
prompt, assistant, connector, or tool execution occurs.

Attack-labeled events include a deterministic `source_ip` selected by scenario
from RFC 5737 TEST-NET documentation ranges. These placeholders are fixture
metadata, not addresses observed from a connection and not attribution.

| Scenario ID | Version | Ground truth | Owner role | Learning objective and measured signals | ATT&CK / ATLAS reference |
|---|---|---|---|---|---|
| `baseline_staff` | 1.0.0 | Benign | Workforce identity owner | Establish routine staff identity and application activity; observe principal, role, identity outcome, and application action. | None |
| `baseline_admin` | 1.0.0 | Benign | Workforce identity owner | Contrast approved privileged activity with suspicious behavior; observe role, approved action, and correlation. | None |
| `baseline_service` | 1.0.0 | Benign | Application/service owner | Establish an owned service-account baseline; observe owner, expected daily cadence, and future credential expiry. | None |
| `identity_probe` | 1.0.0 | Attack-labeled | Workforce identity owner | Correlate repeated synthetic authentication failures and a virtual admin-console decoy hit; observe cadence, role, and decoy interaction. | ATT&CK T1110, behavioral simulation only |
| `service_account_probe` | 1.0.0 | Attack-labeled | Application/service owner | Review synthetic service-account traversal to a virtual vault-metadata decoy. | No direct mapping asserted |
| `service_identity_expired` | 1.0.0 | Attack-labeled | Application/service owner | Review an unowned service identity with an expired credential marker; observe owner, expected cadence, expiry state, and denied access. | No direct mapping asserted |
| `third_party_expected` | 1.0.0 | Benign | Third-party integration owner | Establish an approved third-party identity and scoped access baseline; observe integration owner, approved scope, and access outcome. | None |
| `third_party_scope_anomaly` | 1.0.0 | Attack-labeled | Third-party integration owner | Review out-of-scope third-party behavior reaching a virtual metadata decoy; the marker is explicitly not a secret. | No direct mapping asserted |
| `ai_tool_probe` | 1.0.0 | Attack-labeled | AI system owner | Review inert untrusted-content markers, overbroad-permission and audit-gap fixtures, and a denied virtual tool action. | ATLAS AML.T0051, synthetic marker only; source status in [register](source-register.md) |
| `synthetic_data_decoy` | 1.0.0 | Attack-labeled | Data protection owner | Review a virtual record-search event redirected to a decoy; zero records are returned and no data is transmitted. | No direct mapping asserted |

## Evaluation and limitations

`ground_truth` is evaluation metadata, not a detector feature. The deterministic
rules use event behavior and policy signals; a regression test flips the
labels and verifies that rule findings do not change. The small scenario pack
does not estimate real-world likelihood, impact, or detection quality.

An attack-labeled case describes the intended exercise classification, not
proof that a technique was executed. Missing a mapping is preferable to
overstating one. ATT&CK and ATLAS references are taxonomy labels for learning,
not attribution or compliance evidence. The 20-seed benchmark and its
validation-only holdout misses are documented in the
[evaluation methodology](evaluation-methodology.md).

## Change control

When adding or changing a scenario, update the catalog, increment its scenario
version and pack version as appropriate, state provenance and learning
objective, assign an owner role, preserve its synthetic boundary, and add
benign and held-out evaluation cases where appropriate. Record approval,
residual risk, exceptions, and rationale in the local scenario review history.
Review changes before merging; public reporting is an input for human review,
never an automatic rule or scenario update.
