# Coverage reference

This starter is a synthetic teaching and portfolio lab, not a compliance
attestation or a substitute for production controls.

See the [fictional company playbook](company-playbook.md) for analyst and AI
decision rights, and the [GRC register](grc-matrix.md) for risk owners,
control status, and explicit evidence gaps. Source dates and mapping
confidence are tracked in the [source register](source-register.md).

| Scenario | Telemetry | MITRE ATT&CK / ATLAS | NIST CSF 2.0 functions | NIST AI RMF functions |
|---|---|---|---|
| Benign staff, admin, and scheduled service activity | Identity and application events | None | Govern, Identify, Protect, Detect | Govern |
| Repeated synthetic sign-in failures followed by virtual admin-decoy access | Identity, app, decoy; cadence; principal/role | ATT&CK T1110 (behavioral simulation) | Govern, Identify, Protect, Detect, Respond, Recover | Govern |
| Service-account traversal to a virtual vault-metadata decoy | Identity, API, decoy; service role | No direct mapping asserted | Govern, Identify, Protect, Detect, Respond, Recover | Govern |
| Owned service lifecycle compared with an unowned, expired synthetic identity | Identity, owner, cadence, expiry, access outcome | No direct mapping asserted | Govern, Identify, Protect, Detect, Respond, Recover | Govern |
| Approved third-party access and out-of-scope virtual-decoy interaction | Identity, application scope, decoy | No direct mapping asserted | Govern, Identify, Protect, Detect, Respond, Recover | Govern |
| Synthetic instruction markers, over-permission/audit-gap fixtures, and denied assistant decoy-tool call | AI audit, policy decision, audit coverage, decoy | ATLAS mapping is illustrative; `AML.T0051` needs identifier verification | Govern, Identify, Protect, Detect, Respond, Recover | Govern, Map, Measure, Manage |
| Synthetic record-search event redirected to a data decoy | Application and decoy; zero records returned | No direct mapping asserted | Govern, Identify, Protect, Detect, Respond, Recover | Govern |

| NIST function | Starter coverage | Gap / next exercise |
|---|---|---|
| Govern | Human review policy, source register, owner roles, local review/disposition history, and no-auto-containment rule | Authenticate reviewers and define tamper-evident audit/retention controls for any real deployment |
| Identify | Synthetic persona/service inventory, scenario owners, and GRC risk register | No real asset discovery or dependency inventory |
| Protect | Role context and simulated assistant-tool denial | Add policy tests for least privilege and data minimization |
| Detect | Correlated deterministic rules, decoy signals, multi-seed and held-out results, family metrics, and coverage gaps | Review three known holdout misses before proposing rule changes; no production baseline/drift evaluation |
| Respond | Analyst queue, append-only synthetic dispositions, and safe tabletop playbooks | No authenticated analyst workflow or automated containment |
| Recover | Recovery function tagged in detected case mappings | Add a tabletop recovery exercise and recovery evidence |

NIST labels use the CSF 2.0 function/category names. ATT&CK and ATLAS labels
are scenario mappings, not claims that a real technique was executed.
The AI RMF labels describe this starter's governance and synthetic AI risk
exercise mapping; they are not an AI RMF conformity assessment.
