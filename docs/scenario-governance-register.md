# Scenario ownership and approval register

This register assigns an accountable **role** to each default synthetic
scenario. It does not assert that a real owner approved it. In a clean local
database, every scenario begins as **pending owner review**, with residual
risk **unassessed** and no exception recorded.

| Scenario ID | Accountable owner role | Initial approval state | Initial residual risk | Initial exception state |
|---|---|---|---|---|
| `baseline_staff` | Workforce identity owner | Pending owner review | Unassessed | None recorded |
| `baseline_admin` | Workforce identity owner | Pending owner review | Unassessed | None recorded |
| `identity_probe` | Workforce identity owner | Pending owner review | Unassessed | None recorded |
| `baseline_service` | Application/service owner | Pending owner review | Unassessed | None recorded |
| `service_account_probe` | Application/service owner | Pending owner review | Unassessed | None recorded |
| `service_identity_expired` | Application/service owner | Pending owner review | Unassessed | None recorded |
| `third_party_expected` | Third-party integration owner | Pending owner review | Unassessed | None recorded |
| `third_party_scope_anomaly` | Third-party integration owner | Pending owner review | Unassessed | None recorded |
| `ai_tool_probe` | AI system owner | Pending owner review | Unassessed | None recorded |
| `synthetic_data_decoy` | Data protection owner | Pending owner review | Unassessed | None recorded |

The local dashboard can append a scenario review with the scenario version,
owner role, exercise reviewer label, approval decision, residual-risk rating,
exception note, rationale, and UTC timestamp. It also appends analyst
dispositions for detected findings. Repeated reviews remain in SQLite history;
the current review is the newest record for that scenario.

These records are a lightweight exercise aid, not a tamper-proof audit log:
the database is local, reviewer labels are not authenticated identities, and
there is no access-control or retention service. Use fictional reviewer labels
and synthetic rationale only. Do not enter real names, company details,
incident information, or secrets. No approval changes detection rules or
initiates response actions.

The multi-seed benchmark's validation-only holdouts are kept outside the
default scenario catalog. They are test fixtures, not approved operational
scenarios. Review and version them deliberately before promoting any into the
default pack.
