# Local Decoy Lab

A 100%-local, zero-paid-cost Python project for demonstrating synthetic
enterprise threat activity and defensive telemetry. It models routine staff,
privileged-admin, and service-account behavior alongside simulated probes of
isolated decoys. The lab correlates identity, application/API, AI audit, and
decoy records; maps them to MITRE ATT&CK/ATLAS and NIST CSF 2.0; and queues
high-risk cases for human review.

**Safety boundary:** no real systems, identities, or secrets are used. The
decoys are virtual resource names handled by an in-process simulator; this
simulator opens no listening ports, scans nothing, and sends no probes to
services. The optional Streamlit dashboard binds to `127.0.0.1` and is
reachable only from the local machine by default. The project is deterministic
and rule-only: it does not install, call, or depend on Ollama or another LLM.
AI-related threat behavior appears only as inert synthetic audit events and
scenario markers; detections and triage are performed by transparent rules and
human review.

## Architecture

```mermaid
flowchart LR
    P[ Synthetic staff / admin / service personas ] --> S[ Deterministic local scenario simulator ]
    S --> I[ Identity telemetry ]
    S --> A[ App / API telemetry ]
    S --> AI[ Synthetic AI audit markers ]
    S --> D[ Isolated virtual decoy resources ]
    D -->|decoy hit + correlation ID| C[ Rule correlation and risk scoring ]
    I --> C
    A --> C
    AI --> C
    C -->|uncertain or detected| H[ Human review queue ]
    C --> DB[ SQLite + JSONL ]
    DB --> UI[ Local Streamlit dashboard ]
    H -->|human-approved scenario feedback| S
    H --> G[ Fictional company GRC register + playbooks ]
```

## Repository layout

```text
dashboard/              Streamlit local dashboard
data/sample/            Reviewed synthetic fixtures and evaluation baseline
data/local/             Generated SQLite and JSONL output (git-ignored)
docs/demo-walkthrough.md Static portfolio demo walkthrough
docs/evaluation-methodology.md  Multi-seed, holdout, and regression methodology
docs/company-playbook.md Fictional company incident playbooks and AI guardrails
docs/scenario-governance-register.md  Scenario owner roles and initial review state
docs/source-register.md  Dated source confidence and review schedule
docs/coverage.md         ATT&CK / ATLAS / NIST mapping and coverage gaps
docs/learning-path.md    AI and cybersecurity lessons from entry to senior level
docs/grc-matrix.md       GRC risk register, crosswalk, and coverage gaps
docs/scenario-catalog.md Versioned scenarios, objectives, mappings, and safety limits
docs/roadmap.md          Deterministic demo and evidence-led adaptation milestones
docs/lessons-learned.md  Hardware constraint and deployment decisions
docs/industry-outlook-and-project-scope.md  Video summary, workforce themes, and safe project goals
src/decoylab/           Simulator, deterministic rules, storage, and CLI
tests/                  Focused pipeline tests
```

## Zero-Cost Local Setup

Python 3.10+ is the only core runtime requirement. The rule engine, simulator,
SQLite storage, and CLI use the standard library. The dashboard and tests are
free optional Python packages. No model, API key, Ollama installation, account,
or runtime internet access is required.

### Windows (PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m decoylab.cli simulate
python -m decoylab.cli metrics
python -m decoylab.cli benchmark
python -m pytest
streamlit run dashboard/app.py
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m decoylab.cli simulate
python -m decoylab.cli metrics
python -m decoylab.cli benchmark
python -m pytest
streamlit run dashboard/app.py
```

The CLI stores local output under `data/local/telemetry.db` and
`data/local/latest.jsonl`; both are ignored by Git. Add `--seed 42` to make
the synthetic event IDs reproducible. Timestamps are generated at run time.
The dashboard can create another local synthetic run, show the multi-seed
benchmark, and append synthetic analyst dispositions, MSSP/SOC case actions,
and scenario-owner reviews to SQLite. Case actions require a synthetic case
and customer, analyst label and role, action and case status, evidence event
IDs linked to the finding, rationale, next step, scenario/ruleset versions,
and a UTC timestamp. SQLite triggers reject ordinary updates/deletes to this
ledger, but anyone with control of the local database can still alter or
replace it. Reviewer labels are unauthenticated and the history is not
tamper-evident; do not enter real names or incident data.

### Deterministic scenario variation

The simulator supports three fixed synthetic authentication retry cadences.
They change only timestamps between generated identity-failure events; they
never contact a service or model:

```powershell
python -m decoylab.cli simulate --probe-profile burst --seed 42
```

* `burst` (250 ms) represents tightly grouped retries and tests whether rapid
  repetition is easy to correlate.
* `steady` (1,000 ms) represents evenly spaced retries; it is not benign
  baseline activity and provides a regular comparison interval.
* `slow` (3,000 ms) represents a low-and-slow sequence and checks whether
  cadence-sensitive rules still surface spaced events.

The profiles make timing effects easy to compare without real traffic. Scenario
IDs and behavior are reproducible for a given seed and profile; timestamps
start at run time. Invalid profiles are rejected rather than silently replaced.

## What the starter simulates

* **Benign baseline:** ordinary staff, approved privileged activity, and a
  scheduled service-account read with synthetic ownership, cadence, and
  expiry metadata.
* **Identity probe:** repeated synthetic authentication failures followed by
  a virtual admin-console decoy interaction.
* **Service probe:** synthetic service-account traversal followed by a
  virtual vault-metadata decoy interaction.
* **Service lifecycle:** an unowned synthetic service identity with an
  expired-credential marker and denied access, contrasted with its benign
  owned baseline.
* **Third-party access:** approved scoped activity and a separate
  out-of-scope interaction with a virtual metadata decoy. The marker is not a
  credential or secret.
* **AI/tool probe:** inert instruction-override and untrusted-content
  markers, synthetic over-permission and audit-gap findings, and a denied
  virtual assistant-tool action. No active prompt or tool action is generated.
* **Data decoy:** a virtual record-search event redirected to a decoy; no
  records are returned or transmitted.
* **Defense:** deterministic rules correlate telemetry, explain findings, and
  place detected cases in human review; no automated containment occurs.

### AI usage represented, not executed (“all hats”)

The project does not run an AI model. The threat-side “hat” is represented by
predetermined synthetic behavior markers; the defense-side “hat” is represented
by deterministic rules, decoys, and tabletop controls. The exercise controller
and analyst roles define ground truth, review findings, and document
governance. The versioned [scenario catalog](docs/scenario-catalog.md) records
each scenario's objective, provenance, mappings, and safety boundary. This
representation does not add LLM execution. See the
[company playbook](docs/company-playbook.md) and [roadmap](docs/roadmap.md).

Every event carries a timestamp, event and correlation IDs, scenario ID and
version, source, principal, role, action, resource, outcome, cadence, decoy
flag, technique mappings, ground-truth label, and (for attack scenarios) a
synthetic source IP. Ground truth is used only for evaluation, not by detection
rules. Canary markers are intentionally non-secret strings.

The dashboard's **Decoy / honeypot investigation** view orders all events in
the selected correlation group, so learners can follow the synthetic action
path to a decoy hit and inspect its recorded details. Source IPs are assigned
from RFC 5737 TEST-NET documentation ranges; they are not captured from a
network connection and cannot identify or attribute a real system or person.
This project collects no real attacker IPs, geolocation, or network traffic.
Generate a fresh local run to populate the enriched fields in older local data.

## Example output

With the included balanced scenario set, a typical run reports:

```json
{
  "events": 26,
  "findings": 10,
  "metrics": {
    "attack_scenarios": 6,
    "detected_scenarios": 6,
    "catch_rate_pct": 100.0,
    "benign_scenarios": 4,
    "false_positives": 0,
    "benign_false_positive_rate_pct": 0.0,
    "attack_decoy_hit_rate_pct": 83.3,
    "pending_review": 6,
    "guardrail_review_coverage_pct": 100.0
  }
}
```

The `findings` count includes benign informational groups. These are
demonstration-set results, not production detection claims. Automated triage
latency is measured for local rule evaluation; it is not analyst response or
incident-resolution time.

See the [static demo walkthrough](docs/demo-walkthrough.md) for a synthetic
event fixture, analyst interpretation steps, and the limits of the sample.

## Evaluation and guardrails

The evaluation reports scenario-level attack catch rate, benign false-positive
rate, attack decoy-hit rate, pending reviews, and mean rule-triage processing
time. `guardrail_review_coverage_pct` measures detected cases requiring a person;
the current policy queues every detected scenario, while benign scenarios
remain informational. AI-related events are deterministic fixtures; no model
advisories are generated. Detection metrics measure only the documented rules
against the small synthetic scenario set.

Run `python -m decoylab.cli benchmark` for a 20-seed evaluation that rotates
synthetic probe cadences and evaluates separate validation-only variations.
The benchmark reports Wilson intervals, results by scenario family, review
coverage, local rule-processing latency, and deltas against the versioned
[evaluation baseline](data/sample/evaluation-baseline.json). It currently
detects 160/220 attack-labeled scenario runs (72.7%) and records 0/120 benign
false positives. The held-out suite also exposes missed low-cadence identity,
third-party scope-only, and isolated assistant-permission cases. This is
deliberate evidence of rule coverage gaps—not a claim of production performance.
Repeated seeds are controlled fixture variations, not independent incidents;
the intervals are descriptive only. The recorded baseline is pending maintainer
acceptance. See the [evaluation methodology](docs/evaluation-methodology.md)
for definitions, caveats, and the human review required before changing a rule
or baseline.

The benchmark explains the three recurring holdout misses rather than only
counting them: low-cadence identity failures score 10–30, scope-only
third-party access currently scores 0, and an isolated assistant permission
gap scores 20. Each remains below the 40-point alert threshold; the benchmark
also shows example event/correlation IDs for investigation. These are known
coverage gaps, not automatically tuned rules.

### Understanding the three review workflows

* **Human analyst disposition** classifies one detected finding (true
  positive, false positive, needs more context, or out of scope).
* **MSSP/SOC case-action log** records the investigation activity and
  operational handoff for that finding, including selected evidence and the
  next step. Multiple analysts can append actions to the same synthetic case.
* **Scenario ownership/review register** approves or revises a versioned
  training fixture and records residual risk and exceptions; it does not
  decide whether a finding is a true incident.

These are separate local exercise records. None authenticates a real analyst,
changes detector rules, performs containment, or constitutes a production
audit record.

### Detection design: deterministic rules

| Path | Input | Output | Authority |
|---|---|---|---|
| Correlated synthetic identity, API, AI-audit, and decoy events | Risk score, severity, rationale, and pending-review status | Sole detector; controls the review queue |
| Fixed scenario profile and seed | Reproducible synthetic event sequence and timing | Simulation only; cannot issue network or service actions |

`python -m decoylab.cli metrics` evaluates the stored synthetic run. No model
output or external inference endpoint is involved.

## Governance, risk, and compliance

The fictional Aster Vale Software playbook defines decision rights, escalation
levels, analyst/AI boundaries, and tabletop identity, service-account, and
assistant-tool response steps. Its GRC register tracks control status, risk
owners, residual risks, evidence, and explicit gaps. The crosswalk covers NIST
CSF 2.0 and NIST AI RMF 1.0; framework labels organize the exercise but do not
represent compliance or certification.

See [docs/company-playbook.md](docs/company-playbook.md),
[docs/grc-matrix.md](docs/grc-matrix.md), the
[scenario governance register](docs/scenario-governance-register.md),
[dated source register](docs/source-register.md), the
[industry outlook and project scope](docs/industry-outlook-and-project-scope.md),
and the dashboard's GRC section.

## Learning path

The [AI and Cybersecurity Learning Path](docs/learning-path.md) provides
example-based lessons across AI-related threats, defenses, and investigations;
AI security and secure development; enterprise mitigations; and GRC. It is
organized from entry-level through senior-level, includes a focused AI
security lesson with role-specific review guidance, a social-engineering
lesson covering authorized awareness and external campaign response, and an
enterprise cost/workforce evaluation lesson comparing LLM contracts,
entry-level hiring/training, and hybrid options. The guide uses GitHub Mermaid
visuals, a linked table of contents, and worked synthetic scenarios with
answers and explanations at every level; readers do not need to invent a
scenario. Exercises use synthetic evidence only and do not require or run an
LLM.

## MITRE / NIST / telemetry coverage

| Surface or scenario | Telemetry | MITRE mapping | NIST CSF 2.0 functions | NIST AI RMF functions |
|---|---|---|---|---|
| Baseline staff/admin/service | Identity + application | None | Govern, Identify, Protect, Detect | Govern |
| Synthetic repeated auth failures | Identity + cadence + principal/role | ATT&CK T1110 (simulated behavior) | Govern, Identify, Protect, Detect, Respond, Recover | Govern |
| Service-account traversal / decoy | Identity + API + decoy | No direct mapping asserted | Govern, Identify, Protect, Detect, Respond, Recover | Govern |
| Service identity ownership / expiry | Identity + owner + cadence + expiry | No direct mapping asserted | Govern, Identify, Protect, Detect, Respond, Recover | Govern |
| Approved third-party access | Identity + scoped application activity | None | Govern, Identify, Protect, Detect | Govern |
| Out-of-scope third-party decoy interaction | Identity + scope + decoy | No direct mapping asserted | Govern, Identify, Protect, Detect, Respond, Recover | Govern |
| Assistant content/tool boundary | AI audit + policy result + audit coverage + decoy | ATLAS AML.T0051 (synthetic marker only) | Govern, Identify, Protect, Detect, Respond, Recover | Govern, Map, Measure, Manage |
| Synthetic record-search decoy | Application + decoy | No direct mapping asserted | Govern, Identify, Protect, Detect, Respond, Recover | Govern |

Mappings are illustrative behavior labels, not evidence that a real-world
technique was carried out. NIST AI RMF labels are a starter risk-exercise
mapping, not a conformity assessment. See [docs/coverage.md](docs/coverage.md)
for the function/category matrix and explicit coverage gaps.

## Resume-ready bullets

* Built a zero-cost, locally runnable Python cyber range that generates
  correlated synthetic identity, application, AI-tool, and decoy telemetry
  across staff, privileged, and service-account personas.
* Implemented measurable rule-based triage and inert honeypot interactions,
  achieving **100% catch rate and 0% benign false positives** on the included
  six attack-labeled and four benign synthetic scenarios in the demonstration
  set (not production performance).
* Mapped simulated signals to MITRE ATT&CK/ATLAS and NIST CSF 2.0, with
  a human-review queue and no automated containment for uncertain/high-impact
  findings.
* Delivered SQLite/JSONL evidence, a Streamlit analyst dashboard, focused
  tests, and deterministic AI-related threat/defense telemetry with transparent
  rule detections and human review; no LLM runtime or external model service is
  required.

## Limitations and next steps

This is a portfolio-grade simulator, not a deployable honeypot, a compliance
assessment, or a production SOC platform. The next safe extensions are richer
synthetic scenario variants, analyst disposition capture, “all hats” AI
behavior representation, rule-quality baselines, and tabletop
response/recovery exercises. See the
[industry outlook and project scope](docs/industry-outlook-and-project-scope.md)
for recommended priorities, and the [project roadmap](docs/roadmap.md) for
delivery steps. A prior live LLM run was followed by a laptop crash of unknown
cause; the project has since removed LLM runtime paths. See
[lessons learned](docs/lessons-learned.md). Do not rerun that workload on the
laptop. Keep generated data synthetic and the decoys isolated.
