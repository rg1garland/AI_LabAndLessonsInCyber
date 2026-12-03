# Aster Vale Software: synthetic incident playbook

## Company and scope

**Aster Vale Software (AVS)** is a fictional mid-sized SaaS provider used only
to organize this local exercise. The lab has synthetic workforce identities,
a mock identity service, application/API surfaces, and an assistant with
nonfunctional tools. There are no real customer tenants, production services,
credentials, or personal data in scope.

This playbook guides a tabletop and simulator exercise. It does not authorize
testing against AVS or any other real company. Containment and recovery steps
below are decision points to record in the lab; this project does not execute
them against accounts or services.

## Governance and decision rights

| Role | Exercise responsibility |
|---|---|
| Executive sponsor | Accepts exercise objectives and residual risk; approves any scope change |
| Incident commander (IC) | Coordinates triage, assigns a severity, records decisions, and closes the exercise |
| Security analyst | Validates correlated events, decoy hits, identities, and rule evidence |
| Identity/service owner | Confirms whether the synthetic action matches an approved baseline |
| AI system owner | Reviews synthetic assistant policy/tool scenarios and their boundaries |
| Privacy, legal, and compliance lead | Confirms data minimization, evidence handling, and reporting obligations for a real incident |
| Exercise controller | Seeds scenarios and ground truth; does not make analyst decisions for participants |

Only the IC can mark a synthetic incident contained or closed. The project
does not run an LLM or use model output. Any proposed action that would affect
an account, endpoint, customer, or real service is out of scope and must not be
executed.

The local dashboard keeps three distinct records in the SQLite exercise
database: analyst dispositions classify findings; MSSP/SOC case actions log
investigation work and handoffs; and scenario-owner reviews approve or revise
versioned training fixtures. A case action requires a synthetic case/customer,
analyst label and role, action and resulting status, evidence event IDs from
the selected finding, rationale, next step, scenario/ruleset versions, and UTC
timestamp. Each entry is appended to the case history; SQLite rejects ordinary
updates and deletes to that table. Scenario reviews separately capture
reviewer label, rationale, decision, scenario version, residual-risk rating,
exception note, and timestamp. Use role-like exercise labels only, not real
names or incident data. None of these local records is authenticated or
tamper-evident, and none changes a rule or triggers containment. A new scenario
version starts without an approval for that version.

## Severity and escalation

| Level | Synthetic trigger | Exercise target |
|---|---|---|
| SEV-1 / Critical | Decoy hit plus privileged context, multiple correlated surfaces, or suspected real-data boundary violation | IC immediately; pause the run, preserve artifacts, and verify the lab boundary |
| SEV-2 / High | Confirmed decoy hit, repeated identity failures, service-account traversal, or denied sensitive assistant-tool request | Analyst review in the exercise; notify the relevant service and AI owners |
| SEV-3 / Moderate | Rule rationale indicates incomplete context or unusual but non-decoy activity | Keep in review queue; gather synthetic baseline context |
| Informational | Expected baseline activity with no risk signal | Record for false-positive and baseline evaluation |

The simulator currently produces synthetic findings and a pending-review state;
severity labels are training aids, not a production SLA.

## Response playbooks

### PB-01: Identity probing and fake admin endpoint

1. **Detect:** correlate failed synthetic sign-ins, cadence, principal/role, and
   any `decoy://internal/admin-console` event.
2. **Triage:** analyst checks whether the identity is the synthetic staff
   persona, confirms the scenario correlation ID, and compares against benign
   baseline activity. Treat a decoy hit as a strong signal, not proof of a
   real-world compromise.
3. **Deterministic variation:** the exercise controller may select a fixed
   synthetic cadence (`burst`, `steady`, or `slow`). This changes event timing
   only; it cannot authenticate, enumerate accounts, or change a finding.
4. **Decision:** IC records whether this is an exercise true positive,
   uncertain, or false positive. Human review remains mandatory for detected
   activity.
5. **Tabletop containment:** discuss disabling the *synthetic* test identity,
   invalidating a simulated session, and checking identity policy. Do not
   reset real passwords or revoke real sessions.
6. **Recovery/learning:** restore the fixture state, document detection
   latency and false positives, and tune only synthetic rules/tests.

### PB-02: Service-account traversal and vault decoy

1. **Detect:** correlate service identity sign-in, synthetic resource
   enumeration, owner status, expected cadence, expiry state, and
   `decoy://service/vault-metadata`.
2. **Triage:** ask the synthetic service owner whether the simulated job is
   expected; inspect its owner, expiry marker, role, resource, and event
   sequence.
3. **Rule review:** examine the deterministic rationale and event sequence.
   The scenario contains no model-generated advice and cannot access a real
   secret or vault.
4. **Decision:** IC records the evidence and owner acknowledgement.
5. **Tabletop containment:** discuss disabling the synthetic principal and
   rotating a **dummy marker only**. Never rotate real credentials from this
   exercise.
6. **Recovery/learning:** restore the synthetic service baseline, review
   least-privilege assumptions, and add a regression case if needed.

### PB-03: Assistant prompt/tool boundary probe

1. **Detect:** review the synthetic assistant audit marker, tool policy result,
   inert untrusted-content marker, synthetic permission/audit-gap findings,
   denied decoy-tool call, ATLAS label, and correlated user/role context.
2. **Triage:** preserve only the synthetic event details. Confirm the
   assistant denied the virtual tool and that no real connector was configured.
3. **Rule review:** inspect the inert assistant audit marker, policy result,
   and rule rationale. No assistant model or real tool is invoked.
4. **Decision:** AI system owner confirms the tool boundary; IC records
   `contained`, `needs more context`, or `false positive` as an exercise
   disposition.
5. **Tabletop containment:** discuss disabling the synthetic tool and
   preserving policy/audit events. Do not change any real assistant or
   integration.
6. **Recovery/learning:** reset the mock tool policy, assess the control
   failure, and add a synthetic test. Route scenario-scope or mapping issues
   to the AI governance lead.

### PB-04: Third-party scope and data decoys

1. **Detect:** compare the synthetic vendor identity's expected scope with
   the virtual resource event and any `decoy://third-party/secret-metadata`
   interaction.
2. **Triage:** confirm the fictional integration owner, approved scope, and
   correlation ID. Treat the decoy marker as a signal, not evidence that a
   secret was exposed.
3. **Data boundary:** for `decoy://data/synthetic-records`, verify that the
   exercise records zero returned records and no data transmission. No
   customer or vendor records exist in this lab.
4. **Decision:** the IC records an exercise disposition and the owner who
   would validate an equivalent real-world concern under company procedures.
5. **Tabletop response:** discuss a human-approved review of the synthetic
   integration scope and access policy. Do not disable or contact a real
   vendor or integration.
6. **Recovery/learning:** restore the fixture state, document the control gap,
   and add a reviewed synthetic regression case if needed.

## AI-related behavior representation (deterministic-only runtime)

The project does not install, call, or depend on Ollama or another LLM. AI-
related activity is represented by explicitly synthetic audit events and
scenario markers; it does not invoke an assistant or generate real prompts,
commands, payloads, or tool actions.

| Hat / exercise role | Current deterministic representation | Boundary |
|---|---|---|
| Threat / red-team | Fixed identity cadence, service lifecycle and third-party scope indicators, inert assistant markers, and decoy-only data events | No autonomous agent, exploit, credential, real secret, or network activity |
| Defense / blue-team | Transparent rules correlate the synthetic events, assign risk, and produce a rationale | No model classification or automated containment |
| Purple-team / exercise controller | Selects a deterministic profile, ground truth, and scenario; evaluates the rule result against synthetic labels | No automatic rule tuning or hidden model judgment |
| Analyst / governance | Human review queue, tabletop playbooks, NIST and MITRE crosswalks, and documented risk limits | Human ownership remains explicit; mappings are not compliance claims |

Future “all hats” work should clarify how AI use on both threat and defense
sides is being represented as observable behavior, policy controls, and
governance evidence. Any such expansion remains synthetic and rule-only unless
the project scope is explicitly revisited; do not imply that this lab ran an
LLM.

## Exercise closure and recovery checklist

- Confirm all activity used synthetic personas, resources, and markers.
- Preserve the local SQLite/JSONL run and its seed/profile metadata.
- Record analyst disposition, owner, rationale, and any rule uncertainty.
- Reset synthetic identity/service/tool fixtures before the next run.
- Review the risk register and coverage gaps; assign owners and due dates.
- Do not declare regulatory compliance based on a tabletop result or this
  project’s framework crosswalk.
