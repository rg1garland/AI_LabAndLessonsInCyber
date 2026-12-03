# AI and Cybersecurity Learning Path

This learning path is for people exploring how AI and large language models
(LLMs) intersect with cybersecurity, secure AI development, enterprise
mitigations, and governance, risk, and compliance (GRC). It progresses from
entry-level concepts to senior-level design and oversight.

The lessons are designed around this repository's local, deterministic lab.
They do not require a model, paid service, or external target. AI threat and
defense examples are discussed as concepts or represented by inert synthetic
events; the project does not execute attacks, prompts, tools, or model
inference.

## Contents

- [How to use the path](#how-to-use-the-path)
- [Entry-level — understand](#entry-level--understand-the-concepts)
  - [Entry 1: AI in cyber threats, defense, and investigations](#entry-1-ai-in-cyber-threats-defense-and-investigations)
  - [Entry 2: Social engineering and corporate response](#entry-2-social-engineering-and-corporate-response)
  - [Entry 3: AI security basics](#entry-3-ai-security-basics)
  - [Entry 4: Enterprise controls](#entry-4-enterprise-controls)
  - [Entry 5: GRC foundations](#entry-5-grc-foundations)
- [Intermediate — map and apply](#intermediate--map-and-apply)
  - [Intermediate 1: Threat mapping and investigation](#intermediate-1-threat-mapping-and-investigation)
  - [Intermediate 2: AI security controls](#intermediate-2-ai-security-controls)
  - [Intermediate 3: Enterprise mitigations](#intermediate-3-enterprise-mitigations)
  - [Intermediate 4: GRC and framework mapping](#intermediate-4-grc-and-framework-mapping)
  - [Intermediate 5: Cost and workforce comparison](#intermediate-5-cost-and-workforce-comparison)
- [Advanced — test and investigate](#advanced--test-and-investigate)
  - [Advanced 1: Multi-source incident investigation](#advanced-1-multi-source-incident-investigation)
  - [Advanced 2: AI security evaluation](#advanced-2-ai-security-evaluation)
  - [Advanced 3: Secure enterprise architecture](#advanced-3-secure-enterprise-architecture)
  - [Advanced 4: GRC assurance and cost sensitivity](#advanced-4-grc-assurance-and-cost-sensitivity)
- [Senior-level — design and govern](#senior-level--design-and-govern)
  - [Senior 1: Threat and investigation strategy](#senior-1-threat-and-investigation-strategy)
  - [Senior 2: AI security program design](#senior-2-ai-security-program-design)
  - [Senior 3: Enterprise architecture and mitigation](#senior-3-enterprise-architecture-and-mitigation)
  - [Senior 4: GRC leadership and workforce oversight](#senior-4-grc-leadership-and-workforce-oversight)
- [Focus lesson: AI security in your cybersecurity role](#focus-lesson-ai-security-in-your-cybersecurity-role)
- [Focus lesson: social engineering and AI-shaped campaigns](#focus-lesson-social-engineering-and-ai-shaped-campaigns)
- [Focus lesson: enterprise AI cost and workforce evaluation](#focus-lesson-enterprise-ai-cost-and-workforce-evaluation)
- [Visuals and topology diagrams](#visuals-and-topology-diagrams)
  - [AI security review](#visual-ai-security-review-from-inventory-to-evidence)
  - [Social engineering response](#visual-safe-awareness-and-external-campaign-response)
  - [Cost and workforce decision](#visual-compare-options-through-one-decision-process)
  - [Assistant request topology](#assistant-request-topology)
  - [Threat, defense, and investigation loop](#visual-threat-defense-and-investigation-loop)
  - [Secure AI-enabled development](#visual-secure-ai-enabled-development)
  - [GRC and control evidence](#visual-grc-and-control-evidence)
- [Suggested capstone](#suggested-capstone)
- [Further reading](#further-reading)

Every lesson below provides a fully written synthetic scenario, a question to
consider, and a worked answer with the reasoning. The answer keys are included
so learners can follow the material without inventing a scenario or consulting
an instructor. Try the question first, then compare your reasoning with the
answer. All identities, organizations, events, and figures in these cases are
fictional.

## How to use the path

Each level advances across four core strands:

1. **AI in cyber threats, defense, and investigations**
2. **AI security and secure development of AI-enabled cyber capabilities**
3. **Enterprise development and mitigations**
4. **Cybersecurity and AI governance, risk, and compliance**

Social engineering and cost/workforce decisions are cross-cutting topics that
appear at multiple levels.

Read each prewritten scenario, pause at its question, then compare your
reasoning with the worked answer and explanation. No lesson requires you to
invent a scenario. Where a prompt asks for a design or decision, a sample
answer is provided as a reference, not the only valid enterprise choice.
Levels describe a learning sequence, not job
titles or formal credentials. Use the existing [company playbook](company-playbook.md),
[coverage matrix](coverage.md), and [GRC register](grc-matrix.md) as reference
materials.

```mermaid
flowchart LR
    subgraph E["Entry-level: understand"]
        direction TB
        E1["Threats, defense,<br/>investigations"]
        E2["AI security"]
        E3["Enterprise controls"]
        E4["GRC foundations"]
    end
    subgraph I["Intermediate: apply"]
        direction TB
        I1["Threat mapping"]
        I2["AI security controls"]
        I3["Secure requirements"]
        I4["Framework mapping"]
    end
    subgraph A["Advanced: evaluate"]
        direction TB
        A1["Investigate evidence"]
        A2["Evaluate controls"]
        A3["Secure architecture"]
        A4["Assure and report"]
    end
    subgraph S["Senior-level: govern"]
        direction TB
        S1["Threat strategy"]
        S2["Assurance program"]
        S3["Enterprise design"]
        S4["Leadership oversight"]
    end
    E1 --> I1 --> A1 --> S1
    E2 --> I2 --> A2 --> S2
    E3 --> I3 --> A3 --> S3
    E4 --> I4 --> A4 --> S4
```

Each row is a learning strand; read left to right as increasing responsibility:
explain concepts, apply frameworks, evaluate controls, then set enterprise
direction and accountable oversight.

**Text alternative:** Each of the four strands progresses independently from
entry-level understanding through intermediate application and advanced
evaluation to senior governance.

## Entry-Level — Understand the concepts

**Goal:** Explain the basic terms, actors, boundaries, and risks without
assuming that a simulation proves a real attack or that AI output is correct.

| Lesson | Example and activity | Evidence of learning |
|---|---|---|
| [AI/LLMs in cyber threats, defense, and investigations](#entry-1-ai-in-cyber-threats-defense-and-investigations) | Follow the same synthetic evidence through three role perspectives. | Evidence-versus-assumption table. |
| [Social engineering awareness](#entry-2-social-engineering-and-corporate-response) | Review an unexpected supplier-change report and choose a safe verification path. | Verification and reporting decision. |
| [AI security and AI-enabled development](#entry-3-ai-security-basics) | Review a fictional assistant's data boundary and read-only mock tool. | Protected assets and security boundary. |
| [Enterprise development and mitigations](#entry-4-enterprise-controls) | Trace a synthetic service identity through authorization and logging. | Control-to-evidence trace. |
| [GRC foundations](#entry-5-grc-foundations) | Record an assistant permission issue as a fictional risk. | Risk statement, owner, and treatment. |

**Check your understanding:** Can you describe what is synthetic, what was
observed, what remains uncertain, and who is accountable for a decision?

### Entry 1: AI in cyber threats, defense, and investigations

**Scenario:** In the fictional Aster Vale lab, synthetic logs show three
failed sign-ins for `alex.staff`, followed by a request to a virtual admin
decoy. A separate AI-audit event contains an inert "untrusted content" marker.
The detector raises a finding. No model or real service was involved.

**Question:** What can a threat researcher, defender, and investigator each
conclude? Which claims are evidence, and which are not?

**Worked answer and explanation:**

| Perspective | Supported conclusion | Do not conclude |
|---|---|---|
| Threat research | The scenario represents repeated authentication failures, a decoy interaction, and an AI-related audit marker. These are useful behaviors to model and map. | That an AI attacker performed them, that a live prompt was used, or that a real account was targeted. |
| Defense | The detector correlated the synthetic failures and decoy event and queued a finding for review. The decoy interaction is a high-value signal in this authored lab. | That the event proves compromise or that the detector would catch equivalent production activity. |
| Investigation | The event sequence, timestamps, role, scenario ID, and correlation ID support a reproducible synthetic timeline. | Attribution to a person, organization, or real source IP; the IP is a documentation-range placeholder. |

**Why:** AI can assist in research, defense, or investigation, but an AI
capability being discussed is not evidence that AI was used in a particular
incident. Keep observed telemetry, hypotheses, and conclusions separate.

### Entry 2: Social engineering and corporate response

**Scenario:** A fictional employee reports a message asking for a supplier's
payment destination to be changed before the end of the day. The message claims
that a manager approved it. No original message or sender identity is provided
to the learner.

**Question:** Is the request verified? What should the employee and security
team do before any payment change?

**Worked answer and explanation:** The request is **unverified**, not
automatically fraudulent or legitimate. Pause the change; use a previously
known supplier contact method and the established finance approval workflow;
report the request through the approved security channel; and preserve
relevant context under policy. The analyst should record what the employee
actually observed and ask the finance/process owner to validate the request.

**Why:** Urgency and an authority claim are risk signals, not proof. Verify
identity and business intent out of band. Do not reply using details supplied
in the unverified request, and do not write or send a simulated lure as part
of this lesson.

### Entry 3: AI security basics

**Scenario:** A fictional internal help assistant summarizes approved public
handbook pages. Its audit record shows a user asking for a restricted
personnel fixture; policy denies the request. The tool identity is supposed
to have handbook-only access.

**Question:** What worked, what must be verified, and what should remain under
human authority?

**Worked answer and explanation:** The recorded policy denial is positive
evidence that a control blocked this synthetic request. Verify the tool
identity's actual authorization independently of the assistant's response,
confirm that the audit contains the user, role, requested resource, decision,
and timestamp, and check whether any data was returned. Keep access changes,
employment decisions, and incident conclusions with authorized people.

**Why:** A model response saying "denied" is not sufficient proof that
authorization was enforced. The trusted enforcement point should check
permissions outside the model, default to denial, and emit an auditable
decision.

### Entry 4: Enterprise controls

**Scenario:** A scheduled synthetic inventory job reads its approved catalog
each morning. A second fixture uses an unassigned, expired service identity
and receives a denied result. Both have service-account role labels.

**Question:** What differentiates the approved baseline from the risky event,
and which controls/evidence should an enterprise owner inspect?

**Worked answer and explanation:** The baseline has an assigned owner,
approved resource scope, active credential marker, and expected daily
cadence. The second fixture is unassigned and expired, and its access is
denied. Review ownership, expiry/rotation, least-privilege scope, and the
denial log; route the identity to its fictional service owner. Do not try the
identity or credential against a real system.

**Why:** A service identity needs lifecycle ownership and a defined purpose,
not only a successful authentication pattern. The synthetic events illustrate
control evidence; they do not prove a real service is configured correctly.

### Entry 5: GRC foundations

**Scenario:** A fictional assistant audit review finds that one tool's
synthetic permission fixture is broader than its documented handbook-only
purpose. No access attempt or data disclosure occurred in the scenario.

**Question:** Write a risk statement and identify a suitable owner, treatment,
and evidence.

**Worked answer and explanation:** Example: "If the assistant tool retains
broader permissions than its approved handbook purpose, a future
authorization error could expose restricted information; the impact could
include confidentiality and trust harm." Assign the AI system owner and
identity/tool owner jointly. Treatment: reduce permissions to the approved
scope, enforce authorization outside the assistant, and test both allowed
and denied requests. Evidence: approved role matrix, configuration/change
record, and test/audit results. Record residual risk and a review date.

**Why:** A risk entry explains a plausible cause and impact without claiming a
disclosure happened. GRC links accountability and evidence to treatment; a
framework label by itself is not proof of control effectiveness.

## Intermediate — Map and apply

**Goal:** Use security taxonomies and basic controls to explain a scenario,
review evidence, and identify gaps.

| Lesson | Example and activity | Evidence of learning |
|---|---|---|
| [AI-related threat behavior and investigation](#intermediate-1-threat-mapping-and-investigation) | Map inert AI audit markers and decoy evidence without treating mapping as proof. | Evidence-linked ATT&CK/ATLAS annotation. |
| [AI security controls](#intermediate-2-ai-security-controls) | Review authorization, logging, data minimization, and human approval. | Control state and test evidence. |
| [Enterprise development and mitigations](#intermediate-3-enterprise-mitigations) | Turn a trust-boundary issue into secure requirements. | Risk/control/test trace. |
| [GRC framework mapping](#intermediate-4-grc-and-framework-mapping) | Map synthetic evidence to NIST functions and name a gap. | Crosswalk with limits. |
| [Cost and workforce comparison](#intermediate-5-cost-and-workforce-comparison) | Compare AI contract, trained entry-level role, and hybrid using fictional figures. | Explained decision under stated assumptions. |

**Check your understanding:** Can another learner reproduce your reasoning
from the cited synthetic evidence without relying on an AI-generated answer?

### Intermediate 1: Threat mapping and investigation

**Scenario:** The fictional lab records an inert assistant
instruction-override marker, a denied virtual tool call, and a decoy event.
The rules correlate them under one scenario ID. No prompt is sent to a model.

**Question:** What can be mapped to ATT&CK or ATLAS, and what should the
mapping note say?

**Worked answer and explanation:** Treat the events as **synthetic behaviors
that resemble a documented category**, not proof of a technique being carried
out. Record the event IDs, correlation ID, observed actions/outcomes, source
and version of the mapping, and the explicit caveat "synthetic marker only;
no model or tool executed." If a taxonomy fit is uncertain, mark it "candidate
mapping—review required" or leave it unmapped.

**Why:** Taxonomies help organize hypotheses and coverage. They do not
establish attribution, intent, or execution, and a mapping can be wrong even
when the underlying event is accurately recorded.

### Intermediate 2: AI security controls

**Scenario:** A fictional assistant can retrieve handbook content. Its
authorization service correctly denies a request for a restricted synthetic
personnel resource. The audit event records user role and denial but omits
which policy version made the decision.

**Question:** Mark controls as pass, gap, or not tested. What is the next
verification step?

**Worked answer and explanation:** The explicit denial is a **pass for this
test case only**. Policy-version provenance is a **gap**. Whether allowed
handbook retrieval is correctly scoped is **not tested** by the denied case.
Add a test for an authorized handbook lookup and confirm its result remains
within scope; record the policy version for both decisions.

**Why:** One negative test cannot establish that legitimate access works or
that all restricted access is denied. Tests should cover allowed and denied
paths, record provenance, and avoid using real sensitive content.

### Intermediate 3: Enterprise mitigations

**Scenario:** A feature design proposes letting a summarization assistant
request a mock "export" action. A policy check exists, but the design has not
assigned an owner for approving the request or specified what happens if the
authorization service is unavailable.

**Question:** Name two requirements and a test for each.

**Worked answer and explanation:** (1) Enforce least privilege and
resource-specific authorization in a trusted service outside the model; test
that a permitted synthetic resource is allowed and an out-of-scope resource
is denied. (2) Fail closed if authorization is unavailable and require human
approval for any consequential export; test the unavailable-policy path and
verify that no export occurs. Log policy version, identity, decision, and
correlation ID.

**Why:** Model intent or a natural-language refusal is not an authorization
boundary. Requirements need an owner and observable test evidence.

### Intermediate 4: GRC and framework mapping

**Scenario:** A synthetic review finds missing policy-version provenance on
an assistant denial event. No data was disclosed. The system owner has
assigned a remediation date.

**Question:** Which governance/risk functions are relevant, and what would
count as evidence of closure?

**Worked answer and explanation:** At a high level, use NIST CSF 2.0
**Govern** for ownership and decision rights, **Identify** for the system and
risk context, and **Detect** for auditability and monitoring. NIST AI RMF
**Map** helps document intended use and context; **Measure** supports testing
whether provenance is present; **Manage** covers the chosen treatment and
follow-up. Evidence of closure could be a reviewed schema/change record plus
synthetic tests showing the policy version in both allow and deny audit
events.

**Why:** Function labels organize the work; they do not certify compliance.
Keep the evidence, owner, due date, and residual-risk acceptance together.

### Intermediate 5: Cost and workforce comparison

**Scenario:** A fictional team must produce 1,000 first-draft summaries per
month from non-sensitive synthetic alerts. For a planning exercise, assume:
hosted model contract and usage cost $2,000/month plus $1,000/month for
review; a trained entry-level analyst costs $5,000/month fully loaded and
has capacity for 1,000 drafts; a hybrid option costs $2,000 for the service
plus $2,500 for analyst review and exception handling. All options meet the
same quality bar in this simplified example.

**Question:** Which option is cheapest on the stated monthly direct cost?
What important factors are missing?

**Worked answer and explanation:** The hybrid is $4,500/month, the
contract-plus-review option is $3,000/month, and the role is $5,000/month.
On the **stated direct cost only**, the contract option is lowest. Do not
recommend it yet: this example omits integration, security/privacy review,
supplier terms, overages, rework, ramp time, staff learning and advancement,
exception rates, resilience, and how the contract handles data and audit
rights. Comparable quality and throughput are assumptions, not measured
facts.

**Why:** A cost comparison is only meaningful with a common service level
and full costs. The figures are fictional teaching inputs, not market prices
or a claim that one worker and one model are interchangeable.

## Advanced — Test and investigate

**Goal:** Correlate signals, evaluate control behavior, and communicate the
limits of test results.

| Lesson | Example and activity | Evidence of learning |
|---|---|---|
| [AI in cyber investigations](#advanced-1-multi-source-incident-investigation) | Correlate identity, application, AI-audit, decoy, and business-process evidence. | Timeline with fact/inference distinction. |
| [AI security evaluation](#advanced-2-ai-security-evaluation) | Evaluate catches, misses, benign cases, and review requirements. | Bounded evaluation finding. |
| [Secure enterprise development](#advanced-3-secure-enterprise-architecture) | Design trust boundaries, identity, tools, audit, and recovery. | Secure reference topology. |
| [GRC assurance](#advanced-4-grc-assurance-and-cost-sensitivity) | Assess evidence gaps, residual risk, and cost/workforce sensitivity. | Prioritized assurance decision. |

**Check your understanding:** Can you explain which conclusions are supported by
the test, which are uncertain, and what additional evidence is needed?

### Advanced 1: Multi-source incident investigation

**Scenario:** A fictional case contains: (1) three failed synthetic sign-ins
for one staff persona; (2) a successful read of an ordinary mock endpoint;
(3) an inert AI-audit permission-gap marker; and (4) a later denied request
to a decoy assistant tool. All events share a correlation ID. The detector
scores the group above threshold and queues it for review.

**Question:** Write the supported finding, one hypothesis, one uncertainty,
and the next evidence to check.

**Worked answer and explanation:**

- **Observation:** The four event types and outcomes are recorded in the
  same synthetic correlation group; the tool request was denied; no real
  model or data source was involved.
- **Hypothesis:** The authored scenario represents an identity-and-tool
  boundary probe that merits analyst review.
- **Uncertainty:** The events do not prove a real user, hostile intent,
  compromise, or that equivalent production telemetry would be detected.
- **Next check:** Confirm timestamps, event IDs, role/policy context, denial
  evidence, and whether the synthetic test returned any data; compare with
  approved baseline and preserve the run/version metadata.

**Why:** A disciplined investigation separates what records say from what an
analyst infers. A decoy interaction increases investigative value but is not
attribution or proof of a real breach.

### Advanced 2: AI security evaluation

**Scenario:** In the included 20-seed synthetic benchmark, rules detect 160
of 220 attack-labeled runs and flag 0 of 120 benign runs. A held-out
scope-only third-party read scores 0; an isolated assistant permission gap
scores 20 against a 40-point threshold. Every detected case is queued for
human review.

**Question:** What can you report, and what must not be claimed?

**Worked answer and explanation:** Report a 72.7% catch rate and 0% observed
benign false-positive rate **for this authored synthetic corpus**, with its
sample counts, versions, and known missed cases. Note that detected findings
require human review. Do not claim production accuracy, a reliable real-world
false-positive rate, full ATT&CK/ATLAS coverage, or compliance. Propose
reviewing scope-only and isolated permission-gap logic as candidates, then
evaluate any change against benign regressions before adopting it.

**Why:** Synthetic seeds are controlled variations, not independent
real-world incidents. The benchmark is useful for finding gaps in its own
scenarios; it does not estimate operational performance.

### Advanced 3: Secure enterprise architecture

**Scenario:** A fictional employee asks an AI-enabled support tool to locate
a handbook answer. The assistant may read only approved handbook content.
An independent policy service authorizes retrieval; a reviewer must approve
any action that changes an account. Telemetry must support investigation.

**Question:** Which components should sit in the request path, and where
should authorization and human review occur?

**Worked answer and explanation:** Authenticate the user; classify and
minimize the request; send only approved context to the assistant; have a
trusted service enforce user- and resource-scoped authorization before
retrieval; log identity, resource, policy version, decision, timestamp, and
correlation ID; return the handbook answer. Keep account changes outside the
assistant's authority and require a human approval gate plus a separately
authorized service action. If authorization or audit fails, deny the
retrieval/action and alert the owner.

**Why:** The model can help interpret or summarize but should not be the
security control. Authorization, action execution, and high-impact approval
must have explicit trusted owners.

#### Assistant request topology

```mermaid
flowchart LR
    U["Employee"] --> I["Identity and request scope"]
    I --> A["Assistant<br/>approved context only"]
    A --> P["External policy<br/>authorization service"]
    P --> D["Scoped handbook retrieval"]
    A --> L["Audit events<br/>and correlation ID"]
    P --> L
    A --> H["Human approval<br/>for account changes"]
    H --> X["Separately authorized action"]
    P -. "deny on failure" .-> N["No retrieval or action"]
```

**Text alternative:** The employee authenticates first; the assistant's
retrieval is gated by external authorization, while audit records capture
the decision. Account changes require a separate human approval and
authorized action path; authorization failure denies the request.

### Advanced 4: GRC assurance and cost sensitivity

**Scenario:** A fictional proposal says an AI summary tool will save
analysts 30% of their time. The only evidence is a short demo; privacy,
supplier, and review costs are not estimated. The team has no measured
baseline for accepted summaries or correction time.

**Question:** Is the benefit claim ready for approval? Name the minimum
evidence and owners needed.

**Worked answer and explanation:** No. Treat 30% as an unverified claim.
Establish a task baseline, quality/acceptance criteria, review and correction
time, exception rate, and a bounded pilot using approved non-sensitive data.
Have the business owner define value; finance validate full cost; security,
privacy, procurement, and legal review data handling and contract terms; and
the workforce/learning owner measure workload, training, and entry-level
skill effects. Set a stop/review date and keep consequential decisions human
owned.

**Why:** Time saved is not the same as accepted work or net benefit. GRC
assurance requires traceable claims, owners, evidence, and explicit
uncertainty.

## Senior-Level — Design and govern

**Goal:** Set a proportionate enterprise approach that connects threat
understanding, engineering controls, investigations, and accountable risk
decisions.

| Lesson | Example and activity | Evidence of learning |
|---|---|---|
| [Threat and investigation strategy](#senior-1-threat-and-investigation-strategy) | Govern how claims about AI-enabled activity enter intelligence and detection. | Intelligence acceptance and review policy. |
| [AI security program design](#senior-2-ai-security-program-design) | Define assurance, accountability, and escalation for AI-enabled cyber capabilities. | Program decision record. |
| [Enterprise architecture and mitigation strategy](#senior-3-enterprise-architecture-and-mitigation) | Choose a resilient, least-privilege reference design. | Architecture decision with owners and measures. |
| [GRC leadership and oversight](#senior-4-grc-leadership-and-workforce-oversight) | Decide how to govern risk, evidence, cost, and workforce impact. | Leadership brief with stop/review criteria. |

**Check your understanding:** Can leadership trace each material risk to an
accountable owner, a tested or explicitly untested control, and a recorded
decision?

### Senior 1: Threat and investigation strategy

**Scenario:** An intelligence note claims that a recent rise in polished
supplier impersonation proves a specific campaign used generative AI. It
cites one unsourced social-media post. No incident artifact or independent
corroboration is attached.

**Question:** Should the claim drive a new detection rule or executive
statement? What process should follow?

**Worked answer and explanation:** No. Mark the claim **low confidence and
unverified**; do not attribute AI use or change rules from it. Request
provenance and corroboration, distinguish observed reporting from research,
demonstration, and forecast, and record the collection date, analyst,
confidence, and review date. If the behavior itself matters, write a
non-attributive hypothesis and test it using a bounded synthetic scenario;
have detection engineering assess expected false positives and an accountable
owner approve any rule change.

**Why:** Leadership decisions and detection logic need a traceable evidence
basis. AI attribution cannot be inferred from polished content.

### Senior 2: AI security program design

**Scenario:** A fictional SOC proposes an AI assistant that summarizes
alerts, enriches cases from approved internal data, and can recommend
containment. The proposed launch has no approved-use policy, no model/tool
inventory, and no human sign-off design.

**Question:** What are the minimum launch gates and which decisions must
remain human owned?

**Worked answer and explanation:** Do not approve production use until an
owner and intended use are documented; data sources and supplier/model
dependencies are reviewed; permissions are least-privilege and enforced
outside the model; logging, retention, privacy, and incident handling are
defined; allowed/denied behavior is evaluated; and fallback, rollback, and
change review are tested. The assistant may provide a draft summary or
recommendation, but incident severity, attribution, containment, external
notification, and other consequential actions require authorized human
decision and documented approval.

**Why:** Assurance covers the full system lifecycle and decisions—not just
model output quality. Launch gates should have named accountable owners and
reusable evidence.

### Senior 3: Enterprise architecture and mitigation

**Scenario:** Two fictional designs are under review. Design A gives one
shared assistant identity broad access to identity, HR, and finance tools.
Design B separates read-only retrieval by data domain and routes high-impact
changes through the normal approval workflow. Both log correlation IDs.

**Question:** Which design has the stronger default boundary, and what
trade-offs and tests should the architecture decision capture?

**Worked answer and explanation:** Design B has the stronger least-privilege
boundary because access is scoped by domain and high-impact actions retain an
independent approval process. Record the added integration and operational
complexity, ownership of each policy boundary, logging/privacy controls,
failure behavior, supplier dependencies, and recovery path. Test that each
identity can access only its approved synthetic resources, unauthorized
requests are denied, policy outages fail safely, audit records are
correlatable, and rollback restores the prior known-good configuration.

**Why:** Centralized broad access creates a larger impact if a control fails.
The decision still needs feasibility, resilience, and evidence—not simply a
claim that the more segmented design is always cheaper or risk-free.

### Senior 4: GRC leadership and workforce oversight

**Scenario:** A fictional leadership team sees a proposal to adopt a hosted
AI service for first-draft security reports and reduce entry-level hiring.
The supplier quote is known, but review effort, data terms, productivity,
report quality, mentorship effects, and employee workload are unknown.

**Question:** What should leadership approve now, and what should it defer?

**Worked answer and explanation:** Approve only a bounded, reversible
evaluation using approved synthetic or otherwise authorized data, if the
appropriate owners agree. Do not approve workforce reduction or broad
production access based on a quote alone. Require a common task/quality
baseline; fully loaded contract, integration, review, and exit costs;
security/privacy/procurement review; measures of accepted work and
correction burden; workforce and entry-level learning impacts; a risk owner;
and explicit stop, rollback, and reassessment criteria.

**Why:** A leadership decision must consider cost, quality, accountability,
work environment, and future skills together. Contract cost alone cannot
establish business value or justify a staffing decision.

## Focus lesson: AI security in your cybersecurity role

**Audience:** Intermediate core, adaptable for entry-level through
senior-level learners.  
**Suggested time:** 60–90 minutes.  
**Purpose:** Practice reviewing the security of an AI-enabled system and
turning observations into role-appropriate controls, evidence, and decisions.

### Learning outcomes

By the end of the lesson, learners should be able to:

- Identify the system owner, intended use, data, model/provider dependencies,
  users, and connected tools.
- Recognize important trust boundaries and security signals without treating
  an AI-generated answer or synthetic marker as verified fact.
- Apply relevant security checks within their cybersecurity role and escalate
  risks to the accountable owner.
- Record a control gap with an owner, evidence requirement, and human decision
  boundary.

### What to look for

Review the whole AI-enabled service, not just the model. Ask these questions
during design review, monitoring, or an investigation:

| Review area | Questions to ask | Example evidence |
|---|---|---|
| Purpose and ownership | What is the approved use? Who owns the service, data, model/provider, and connected tools? Which actions are out of scope? | System inventory, use approval, named owners, and prohibited-use list |
| Data and privacy | What data can enter, be retrieved, retained, or leave the service? Is it classified, minimized, protected, and handled under an approved retention policy? | Data-flow diagram, access policy, retention decision, and privacy review |
| Inputs and trust boundaries | Which inputs are untrusted, including user content and retrieved documents? Can untrusted content influence a consequential decision or tool request? | Threat model, input-source labels, and safe test cases using inert fixtures |
| Identity and tool permissions | Which identity acts for each user or service? Are tool permissions narrow, authorized outside the model, and denied by default? | Role/permission matrix, authorization checks, and denied-action audit events |
| Outputs and human oversight | Could an incorrect or manipulated output affect access, money, safety, or customer data? Where must a qualified person verify or approve the action? | Approval workflow, decision log, and documented fallback |
| Telemetry and investigation | Can responders correlate user, role, system/model version, policy decision, tool action, timestamp, and outcome? Are sensitive inputs redacted and logs access-controlled? | Event schema, correlation IDs, logging/retention policy, and incident procedure |
| Supply chain and lifecycle | Are model/provider versions, dependencies, configuration changes, and owners known? How are updates reviewed, evaluated, rolled back, or retired? | Version inventory, change record, evaluation results, and rollback plan |

These are review prompts, not a claim that one checklist guarantees security.
Use applicable organizational policies and qualified privacy, legal, safety,
and security review.

### Visual: AI security review from inventory to evidence

The review moves from defining scope to checking boundaries and permissions,
then asks how activity is observed and who owns the resulting decision.
**Text alternative:** Scope and ownership lead to asset/data inventory, input
boundaries, permissions, telemetry, human decision, and evidence; reassessment
loops back when the system changes.

```mermaid
flowchart LR
    S["Scope and owner"] --> A["Assets and data"]
    A --> B["Inputs and trust boundaries"]
    B --> P["Identity and tool permissions"]
    P --> T["Telemetry and investigation"]
    T --> H["Human decision and response"]
    H --> E["Evidence, risk owner,<br/>and review date"]
    E -. "reassess on change" .-> S
```

### How to apply it in cybersecurity roles

| Role | Apply the lesson by | Record or produce |
|---|---|---|
| SOC analyst / detection engineer | Correlate identity, application, AI-audit, and tool-policy events. Check expected behavior and benign context; treat a decoy hit or AI marker as a lead to investigate, not proof by itself. | Event timeline, rule rationale, benign comparison, and uncertainty |
| Incident responder | Establish scope and preserve relevant evidence under the organization's handling and retention rules. Coordinate with system, privacy, and legal owners; keep containment decisions human-authorized. | Incident notes, evidence provenance, decision owner, and recovery checklist |
| Threat-intelligence analyst | Separate reporting, research, demonstrations, and forecasts. Track source quality and confidence; use ATT&CK/ATLAS mappings as labels, not proof of execution. | Dated source note, confidence, mapping caveat, and review date |
| Application security / secure development | Threat-model data flows and tool boundaries. Require server-side authorization, least privilege, safe failure, logging, and tests for allowed and denied behavior. | Threat model, security requirements, and test evidence |
| AI system owner / security architect | Maintain the service and dependency inventory, approve use and access, set monitoring and change controls, and define rollback and retirement criteria. | Ownership record, permission matrix, change approval, and recovery plan |
| GRC, privacy, or risk practitioner | Identify impact and applicable obligations, assign control and risk owners, review data handling and suppliers, and track residual risk without asserting compliance from a mapping. | Risk-register entry, evidence gap, approval, and next review date |

### Safe lab exercise

Use the fictional Aster Vale assistant scenario: it processes synthetic
internal documents and has a nonfunctional virtual read-only lookup tool. The
lab's synthetic audit trail includes a denied tool request and policy result;
no live assistant, model, prompt, connector, or external service is involved.

1. List the protected assets, owners, and trust boundaries.
2. Separate observed event fields from assumptions about intent or impact.
3. Identify one control that worked, one evidence gap, and one residual risk.
4. Choose the relevant cybersecurity roles and state who must review or
   approve a consequential response.
5. Map the learning evidence to suitable MITRE and NIST references, clearly
   labeling mappings as educational rather than proof or certification.

### Worked answers from different cybersecurity roles

The same facts lead to different role responsibilities. These role answers
are complementary, not competing interpretations.

**Scenario A — SOC analyst:** The synthetic timeline shows a staff identity,
an inert assistant permission marker, and a denied virtual tool request.

**Answer:** Record the identity, role, timestamps, policy outcome, event IDs,
and correlation ID. State that the denied tool request is observed and merits
review; do not conclude that restricted data was returned or that an attacker
used AI. Compare with the expected baseline and hand off to the AI system
owner if policy context is missing.

**Explanation:** Analysts establish evidence and uncertainty before making
claims about intent, attribution, or impact.

**Scenario B — application security reviewer:** A design document says the
assistant "will not call restricted tools," but the only control described
is a model instruction.

**Answer:** Mark authorization enforcement as **not demonstrated**. Require
an independent server-side policy check, least-privilege tool identity,
default-deny behavior, tests for allowed and denied synthetic resources, and
audit records with policy version. Do not accept the instruction text as an
access-control mechanism.

**Explanation:** The trusted service must enforce permissions regardless of
what the model says. This is a design gap, not evidence that a real disclosure
occurred.

**Deliverable:** A one-page review with an event timeline, one risk/control
entry, named owners, and a tabletop next step. Do not use real prompts,
credentials, data, systems, or attack activity.

**Adapt by level:** Entry-level learners identify assets and explain the
trust boundary. Intermediate learners complete the checklist and role
handoffs. Advanced learners propose safe test cases and evidence measures.
Senior-level learners set ownership, risk acceptance, escalation, and review
cadence.

## Focus lesson: social engineering and AI-shaped campaigns

**Audience:** Entry-level awareness through senior-level program oversight.  
**Suggested time:** 60–90 minutes.  
**Purpose:** Understand how social engineering affects organizations, discuss
how AI may change campaign characteristics, and choose safe, role-appropriate
prevention and response measures.

### Distinguish the campaign types

- **Authorized corporate awareness campaign:** A company-approved education
  exercise with written scope, accountable owners, privacy safeguards, a
  reporting path, and a learning objective. Use synthetic scenarios; do not
  collect real passwords or shame individual employees.
- **External hostile campaign:** Unapproved activity that attempts to
  manipulate people or business processes. Treat reports as leads for
  investigation, preserve evidence under policy, and verify sensitive requests
  using a trusted channel.

  An organization may also consider AI for defensive awareness work, such as
  drafting general educational material or summarizing de-identified, aggregate
  reporting themes. Require approved tools, human review, privacy safeguards,
  and fairness checks; do not use AI to score or punish individual employees.
  This project does not generate campaign messages or run awareness tests.

Both can involve impersonation, urgency, authority, familiarity, or unusual
requests. A polished message is not proof of legitimacy, and a spelling error
is not a reliable stand-alone detection method.

### What AI may change, and what remains uncertain

AI-enabled capabilities may be considered in threat models for summarizing
public context, adapting language or tone, producing content variations, or
supporting more interactive, cross-channel impersonation. Future planning
scenarios may also consider synthetic voice or video. These are capabilities
to assess, not proof that a particular campaign used AI or a forecast that all
campaigns will become more convincing.

When presenting current trends, label each claim as an observed incident,
research result, demonstration, or forecast; record its source, date, and
confidence. Do not treat generated content, a polished message, or an AI
classifier's score as attribution evidence.

### Defensive signals and actions

| Look for | Safer response |
|---|---|
| An unusual request to change payment details, share sensitive data, bypass an approval, or act urgently | Pause the transaction and verify through an independently known company channel and required approval process |
| A familiar identity using a new channel, new device, unexpected thread, or unusual request | Confirm identity out of band using established contact details, not the contact information in the request |
| A message whose requested action conflicts with the person's role or normal process | Route it to the process owner and security reporting channel; preserve relevant context |
| A request involving an attachment, link, sign-in, or unexpected tool action | Follow company reporting and endpoint procedures; do not enter credentials or investigate by interacting with suspicious content |
| Repeated reports or a pattern across email, collaboration, voice, or service channels | Correlate reports and identity/application telemetry; involve incident response and relevant business owners |

Use layered controls: clear reporting and verification processes, phishing-
resistant authentication where appropriate, protected email and collaboration
services, dual approval for high-impact transactions, and practiced incident
escalation. Awareness training supports these controls; it should not make
employees the only line of defense.

### Visual: safe awareness and external-campaign response

The diagram distinguishes a governed internal exercise from response to a
suspected external campaign. Both should produce learning and control
improvements, but only through authorized, human-reviewed processes.
**Text alternative:** An approved internal exercise leads to learning and
control review. A suspected external campaign is independently verified,
triaged by a person, and then reviewed for control improvements.

```mermaid
flowchart LR
    I["Authorized internal awareness<br/>approved scope and synthetic scenario"] --> L["Learning and reporting<br/>no credential collection"]
    X["Suspected external campaign<br/>employee report or security signal"] --> V["Independent identity<br/>and process verification"]
    V --> R["Human-led triage<br/>preserve evidence under policy"]
    L --> C["Review controls<br/>and improve procedures"]
    R --> C
    C --> O["Owners, follow-up,<br/>and measured outcomes"]
```

### Safe exercise and role handoffs

Use a fictional case: an employee reports an unexpected request to change a
supplier's payment instructions. The scenario contains no real message,
identity, address, link, or company data.

1. List which parts are known from the report and which remain unverified.
2. Name the independent verification route and transaction-control owner.
3. Identify which synthetic identity, application, or reporting telemetry
   would help an analyst correlate the case.
4. Decide who in security, finance, legal/privacy, and leadership should be
   consulted under the fictional playbook.
5. For an internal awareness exercise, specify approval, scope, data
   minimization, employee support, and non-punitive learning metrics.

### Worked scenarios and answer key

**Scenario A — authorized corporate awareness:** A fictional security
awareness owner proposes a short, synthetic exercise for a defined group.
The draft plan has written sponsor approval and a reporting channel, but it
does not say what data is collected or how employees can get help.

**Question:** Is the exercise ready to run?

**Answer:** Not yet. Keep it in planning until the owner records scope,
minimum data collected, access and retention limits, employee support and
accommodation path, a non-punitive learning objective, and who reviews the
results. Never collect passwords. Report only appropriate aggregate learning
measures and delete or retain records according to the approved plan.

**Explanation:** An internal campaign is authorized only within its
governance and privacy boundaries. Approval to teach does not automatically
approve every data-collection choice.

**Scenario B — suspected external supplier impersonation:** A fictional
employee reports an unexpected request to alter supplier payment details.
The sender's identity and approval are not independently verified.

**Question:** What should happen before any change, and what should the
analyst state?

**Answer:** Pause the payment change; independently verify with the known
supplier contact and finance approver; route the report through the approved
security channel; and preserve relevant evidence under policy. State that
the request is **unverified** and that urgency/identity claims are signals,
not proof. Do not interact with suspicious links or rely on contact details
in the request.

**Explanation:** Business-process verification and dual approval reduce
reliance on message appearance. This response is the same whether or not AI
was involved; polished language does not establish AI use.

**Role application:** Employees verify and report; SOC analysts correlate and
triage; incident responders coordinate evidence and decisions; finance and
service owners validate business requests; security-awareness owners measure
learning through measures such as reporting and verification quality, not
click rates alone; GRC and privacy reviewers check scope, fairness, and data
handling.

**Deliverable:** A one-page tabletop record with evidence versus assumptions,
verification path, control owners, response decision, and learning metric.
Do not generate or send phishing messages, impersonate real people, collect
credentials, or target real organizations.

## Focus lesson: enterprise AI cost and workforce evaluation

**Audience:** Security leaders, procurement, finance, HR/learning, GRC, and
technical teams evaluating enterprise AI use.  
**Suggested time:** 60–90 minutes.  
**Purpose:** Compare an LLM contract, hiring and training entry-level staff,
including recent graduates or other entry-level candidates, and a hybrid
option for a defined body of work. This is a task-level evaluation, not an
assumption that a model and a person are interchangeable.

This is an individual learning exercise, not enterprise procurement or
workforce advice. It uses fictional or explicitly stated assumptions; do not
use its conclusions for a real enterprise decision without review by the
relevant finance, procurement, HR, security, and business owners.

### Define the decision before comparing costs

Choose a bounded task and an equivalent service level, such as preparing a
first draft of a summary from synthetic security alerts. Keep decisions about
incident severity, attribution, employee action, or customer impact with
authorized people. Record the expected quality, turnaround time, volume,
privacy constraints, and review requirement before comparing options.

Compare at least these options:

1. **LLM contract:** A paid hosted or enterprise model service with
   integration, oversight, and contractual controls.
2. **Entry-level role and training:** A person hired for the work, with
   onboarding, mentoring, tools, quality review, and a realistic learning
   period.
3. **Hybrid:** AI assistance for bounded, reviewable subtasks plus a trained
   employee who validates outputs, handles exceptions, and builds domain
   knowledge.

### Total-cost worksheet

Use company quotes, compensation bands, usage measurements, and finance/HR
assumptions for the selected period. Do not substitute generic internet
estimates for local, approved figures.

| Cost or outcome | LLM contract | Entry-level hire and training | Hybrid |
|---|---|---|---|
| Direct recurring cost | Contract, seats, usage, overages, support, and renewal terms | Compensation, benefits, recruiting, and retention | Contract and usage plus compensation and benefits |
| Setup and ramp | Integration, security review, evaluation, and workflow change | Recruiting time, onboarding, mentorship, tools, and time to proficiency | Both setup paths plus coordination |
| Ongoing quality work | Human review, correction, escalation, and model-change evaluation | Supervision, peer review, continuing training, and workload coverage | Clear assignment of review, exception handling, and skill development |
| Risk and governance | Privacy/security review, supplier assurance, data terms, audit rights, lock-in, and exit | Access control, training, supervision, retention, and key-person continuity | Combined controls plus explicit human/AI decision boundaries |
| Work environment | Changes to task mix, monitoring, pace, and escalation volume | Mentorship, role clarity, manageable workload, and career path | Possible workload and skill gains, but risk of unclear accountability |
| Measured outcome | Accepted work items, quality, latency, and failure/rework rate | Same acceptance and quality measures, plus demonstrated capability growth | Same outcome measures plus review burden and knowledge transfer |

**Illustrative formulas:**

```text
LLM total cost = contract + usage/overages + integration + evaluation
                + security/privacy + human review/rework + exit costs

Role total cost = compensation/benefits + recruiting + onboarding/training
                  + mentoring/supervision + tools + expected turnover costs

Cost per accepted task = total cost for the period / quality-accepted tasks
```

Include risk and quality in the decision, not just cost per task. If a financial
model includes expected loss, document the source and uncertainty of its
probability and impact assumptions; do not invent precise risk-reduction
percentages.

### Assess the work-environment effects

Ask employees and managers how the proposed change affects workload, job
quality, decision authority, monitoring, privacy, accessibility, error
correction, mentoring, and entry-level career pathways. Identify tasks that
will be removed, augmented, or newly created. Include training and transition
time, and decide how staff will challenge incorrect outputs or report
automation-related problems.

Do not evaluate a role solely as a salary line or use AI output volume as a
proxy for business value. Entry-level roles can build institutional knowledge
and future expertise; any claimed benefit or displacement should be assessed
against the organization's actual goals, evidence, and people impacts.

### Visual: compare options through one decision process

**Text alternative:** Define the task and quality bar, compare contract,
hire/train, and hybrid options, calculate full cost, review security/privacy,
assess workforce impacts, and make a human decision with a reversible review
loop.

```mermaid
flowchart LR
    W["Define work,<br/>quality, and volume"] --> O["Compare contract,<br/>hire/train, and hybrid"]
    O --> C["Calculate full cost<br/>and cost per accepted task"]
    C --> R["Review security,<br/>privacy, and uncertainty"]
    R --> P["Assess workload,<br/>skills, and career paths"]
    P --> D["Human decision,<br/>pilot, and review"]
    D --> W
```

### Decision exercise

Use the synthetic alert-summary task above and fill the worksheet for a
common 12-month period. Use actual internal quotes and approved labor-cost
assumptions only if conducting a real company evaluation; in this lesson,
leave unknown values blank and mark assumptions.

1. Measure the current task volume, quality criteria, review time, and
   exception rate.
2. Estimate each option's full cost, ramp time, rework, and security review.
3. Test low, expected, and high usage/volume cases; examine how overages,
   review burden, and employee learning time affect the result.
4. Record impacts on staff workload, mentorship, skills, privacy, and
   accountability.
5. Recommend a time-bounded, reversible pilot or explain why no option is
   justified yet. Define a human owner and stop/review criteria.

### Worked cost scenario and answer key

**Scenario:** For a fictional 12-month evaluation, a team estimates 1,000
report drafts each month. Option A is a service contract at $2,000/month plus
$1,000/month analyst review. Option B is a trained entry-level analyst at
$5,000/month fully loaded. Option C is a hybrid service at $2,000/month plus
$2,500/month for analyst review and exceptions. These fictional estimates
exclude setup, supplier review, rework, and learning value; assume equal
accepted quality only for the arithmetic.

**Question:** What is the annual direct cost for each option, and what is a
responsible provisional conclusion?

**Answer:** A is $36,000/year ($3,000 × 12); B is $60,000/year; C is
$54,000/year. Under the deliberately incomplete assumptions, A has the
lowest listed direct cost. That is not enough to choose it. First estimate
integration, security/privacy and procurement review, variable usage,
correction and exception time, service continuity, data terms, and the
analyst-training/mentorship benefits or costs. Measure accepted reports and
quality using comparable work, then use a time-bounded, reversible pilot
before a broader decision.

**Explanation:** Arithmetic is answerable from the case; the procurement
decision is not, because material costs, quality evidence, and workforce
effects are unknown. Do not treat the illustrative figures as market prices
or a staffing recommendation.

**Deliverable:** A short decision memo with assumptions, option comparison,
uncertainties, workforce impacts, risk owners, and measures for reassessment.
Do not claim that a contract will replace a role or that hiring is more
cost-effective without comparable task evidence.

**Level adaptation:** Entry-level learners identify direct and training
costs. Intermediate learners complete the option worksheet. Advanced learners
run sensitivity and quality comparisons. Senior-level learners set decision
rights, workforce principles, contract guardrails, and review criteria.

## Visuals and topology diagrams

These diagrams support the worked scenarios where a flow or trust boundary is
easier to understand visually. Every diagram has a text alternative nearby;
the curriculum and answers remain usable if Mermaid rendering is unavailable.

- [AI security review](#visual-ai-security-review-from-inventory-to-evidence)
- [Social engineering response](#visual-safe-awareness-and-external-campaign-response)
- [Cost and workforce decision](#visual-compare-options-through-one-decision-process)
- [Secure assistant request topology](#assistant-request-topology)
- [Threat, defense, and investigation loop](#visual-threat-defense-and-investigation-loop)
- [Secure AI-enabled development](#visual-secure-ai-enabled-development)
- [GRC and control evidence](#visual-grc-and-control-evidence)

## Visual: threat, defense, and investigation loop

This diagram shows the learning boundary: research informs a synthetic
scenario, the local rules produce evidence for a human investigation, and
lessons are reviewed before any change. Intelligence does not update rules
automatically.

```mermaid
flowchart LR
    R["Human-reviewed research<br/>and threat hypotheses"] --> S["Synthetic scenario<br/>and inert audit markers"]
    S --> T["Local identity, app,<br/>AI-audit, and decoy telemetry"]
    T --> D["Deterministic rules<br/>and documented rationale"]
    D --> H["Human investigation<br/>and disposition"]
    H --> P["Tabletop response<br/>and recovery decisions"]
    P --> L["Evaluation, lessons,<br/>and approved change"]
    L -. "reviewed updates only" .-> R
```

The project does not run the threat behavior against a target, execute an
assistant action, or automatically contain an incident.
**Text alternative:** Human-reviewed research informs a synthetic scenario.
Local telemetry feeds deterministic rules, which provide evidence for a human
investigation and tabletop response; reviewed evaluation may inform later
changes, but never changes rules automatically.

## Visual: secure AI-enabled development

The flow applies secure-development thinking to a fictional AI-enabled cyber
product. It is a teaching model, not an implemented model-serving pipeline in
this repository.

```mermaid
flowchart LR
    G["Scope, owners,<br/>and acceptable use"] --> M["Threat model<br/>assets and trust boundaries"]
    M --> C["Design controls<br/>identity, data, tools"]
    C --> B["Build and review<br/>dependencies and changes"]
    B --> V["Validate<br/>security and misuse cases"]
    V --> D["Deploy with limits<br/>and human authority"]
    D --> O["Monitor, investigate,<br/>and recover"]
    O --> G
    V -. "failed checks" .-> M
```

For each transition, learners should ask what is authorized, what is logged,
who can approve a consequential action, and how the system fails safely.
**Text alternative:** Scope and ownership lead through threat modeling,
security controls, build/review, validation, and bounded deployment into
monitoring and recovery. Failed checks return to threat modeling.

## Visual: GRC and control evidence

This diagram connects risk governance to the NIST AI RMF and cybersecurity
functions used in the project. Framework mapping is an educational crosswalk,
not a compliance determination.

```mermaid
flowchart TB
    GOV["Governance and oversight<br/>risk appetite, roles, approvals"] --> ID["Identify / Map<br/>assets, context, impacts"]
    GOV --> PRO["Protect / Manage<br/>policies and mitigations"]
    GOV --> DET["Detect / Measure<br/>telemetry and evaluation"]
    ID --> PRO
    PRO --> DET
    DET --> RESP["Respond / Manage<br/>human-reviewed decisions"]
    RESP --> REC["Recover / Improve<br/>lessons and evidence"]
    REC --> GOV
    E["Evidence: owner, source,<br/>test result, limitation"] --> ID
    E --> PRO
    E --> DET
    E --> RESP
    E --> REC
```

The learner should be able to trace a risk to its owner, treatment, evidence,
residual risk, and next review date.
**Text alternative:** Governance directs identify/map, protect/manage, and
detect/measure work; detected risks receive human-reviewed response, recovery
feeds lessons back to governance, and evidence supports each stage.

## Suggested capstone

Use this fully specified case; no scenario authoring is required.

**Scenario:** In fictional Aster Vale Software telemetry, a synthetic
third-party service identity reads an in-scope report, then reads an
out-of-scope synthetic resource and reaches a virtual metadata decoy. Events
share a correlation ID. The benchmark includes a separate scope-only variant
that scores below the rule threshold. No vendor, customer, credential, or
real service is involved.

**Question:** Prepare a concise case record covering the evidence, mapping
limits, detector behavior, response decision, owner, and residual risk.

**Worked capstone answer:**

1. **Scope:** Synthetic third-party identity and virtual resources only; no
   network activity or real data.
2. **Observation:** Cite the event IDs and order for the in-scope read,
   out-of-scope read, and decoy interaction. Preserve scenario, ruleset, and
   correlation metadata.
3. **Hypothesis:** The authored sequence represents an access-scope anomaly
   that warrants review. It does not prove a real compromise or vendor intent.
4. **Mapping:** Use only a reviewed, behavior-appropriate ATT&CK/ATLAS
   mapping; write "no direct mapping asserted" if the catalog does not support
   one. NIST functions are a governance crosswalk, not certification.
5. **Detection:** Report the actual rule score and whether it crossed the
   threshold. Explain that the separate scope-only holdout is not scored by
   the current rule and remains a coverage gap; do not silently tune it.
6. **Decision:** Keep the case in human review, ask the fictional integration
   owner to validate the synthetic scope, and discuss containment only as a
   tabletop action. Do not disable or contact a real vendor.
7. **Governance:** Record the exercise owner, evidence IDs, rationale,
   residual risk, next step, and review date.

**Why this is a strong answer:** It links conclusions to evidence, identifies
the benchmark miss instead of overstating coverage, and keeps any response
human-authorized and inside the fictional lab.

Use the [local setup](../README.md#zero-cost-local-setup) to generate the
synthetic evidence. A successful capstone is clear and reproducible; it does
not claim production detection performance, compliance, or real-world
execution.

## Further reading

These public references are optional reading; the lesson activities themselves
remain local and can be completed without an account or paid service.
See the project's [source and evidence register](source-register.md) for
confidence, verification status, and scheduled review dates.

- [MITRE ATT&CK](https://attack.mitre.org/) — adversary behavior knowledge base.
- [MITRE ATT&CK T1566: Phishing](https://attack.mitre.org/techniques/T1566/) — phishing as a social-engineering behavior taxonomy.
- [MITRE ATLAS](https://atlas.mitre.org/) — AI-system threat knowledge base.
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework).
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework).
- [NIST AI 600-1: Generative AI Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf).
- [NIST SP 800-50 Rev. 1: Building a Cybersecurity and Privacy Learning Program](https://csrc.nist.gov/pubs/sp/800/50/r1/final).
- [NIST Secure Software Development Framework](https://csrc.nist.gov/Projects/ssdf).
- [OWASP GenAI Security Project](https://genai.owasp.org/).

Use the source material as a starting point. Record publication dates and
verify that guidance is still current before using it for an enterprise
decision.
