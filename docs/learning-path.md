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

## How to use the path

Each level has four strands:

1. **AI in cyber threats, defense, and investigations**
2. **AI security and secure development of AI-enabled cyber capabilities**
3. **Enterprise development and mitigations**
4. **Cybersecurity and AI governance, risk, and compliance**

Read the example, complete the activity using synthetic information, and
produce the listed evidence. Levels describe a learning sequence, not job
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
| AI/LLMs in cyber threats, defense, and investigations | Compare three role cards: threat-side research or content adaptation, defense-side alert prioritization, and investigator-side timeline summarization. Review the same small synthetic alert set and label each claim as evidence or assumption; do not create an operational lure or attack. | A short note distinguishing possible AI assistance from verified facts. |
| Social engineering awareness | Identify impersonation, urgency, unusual process requests, and mismatched communication channels without relying on spelling mistakes as the main clue. | A safe verification and reporting checklist. |
| AI security and AI-enabled cyber development | Draw the boundary around a fictional assistant, its input sources, data, and a read-only mock tool. Identify what the assistant must not access or decide. | A simple trust-boundary diagram and a list of protected assets. |
| Enterprise development and mitigations | Trace one synthetic user action through identity, an application event, and a log. Identify where authentication, least privilege, and audit records fit. | A one-page control sketch naming the owner and evidence for each control. |
| GRC foundations | Turn “a virtual assistant tool might expose a restricted fixture” into a risk statement with likelihood, impact, owner, and one treatment. Introduce the idea that an AI adoption decision can also affect workload and entry-level learning opportunities. | One clearly labeled, fictional risk-register entry. |

**Check your understanding:** Can you describe what is synthetic, what was
observed, what remains uncertain, and who is accountable for a decision?

## Intermediate — Map and apply

**Goal:** Use security taxonomies and basic controls to explain a scenario,
review evidence, and identify gaps.

| Lesson | Example and activity | Evidence of learning |
|---|---|---|
| AI-related threat behavior and investigation | Inspect the inert instruction-override marker and denied virtual-tool event in a lab run. Map the behavior to a relevant ATLAS label and distinguish the label from proof of execution. Compare this with a fictional social-engineering report without drafting a message or targeting a person. | A scenario annotation with source events, correlation ID, ground truth, and mapping caveat. |
| AI security controls | Use a checklist to review data boundaries, tool permissions, output handling, logging, and human approval for the fictional assistant. Do not construct or run attack prompts. | A control checklist showing pass, gap, or not tested, with evidence. |
| Enterprise development and mitigations | For a fictional AI-enabled feature, translate trust boundaries into requirements: least privilege, explicit authorization, safe failure, auditability, and a human approval point for consequential actions. | A concise threat model with one testable mitigation per risk. |
| GRC framework mapping | Map a synthetic risk and its control evidence to relevant NIST CSF 2.0 and NIST AI RMF functions. Compare LLM contract, entry-level hire/training, and hybrid options using equivalent tasks and full-cost categories. | A crosswalk row and a cost worksheet with explicit assumptions and an identified evidence gap. |

**Check your understanding:** Can another learner reproduce your reasoning
from the cited synthetic evidence without relying on an AI-generated answer?

## Advanced — Test and investigate

**Goal:** Correlate signals, evaluate control behavior, and communicate the
limits of test results.

| Lesson | Example and activity | Evidence of learning |
|---|---|---|
| AI in cyber investigations | Correlate synthetic identity, application, AI-audit, and decoy events. Separate observations, hypotheses, and analyst conclusions; note missing context and preserve the run's provenance. Include a fictional report of a suspicious business request and identify independent verification steps. | An incident timeline and a concise analyst rationale linked to event IDs. |
| AI security evaluation | Compare expected controls with deterministic scenario outcomes, including benign cases. Review false positives, missed cases, and human-review requirements; do not treat test labels as production efficacy. | A test report with scope, results, limitations, and follow-up cases. |
| Secure enterprise development | Design a reference flow for an AI-enabled service with data minimization, scoped identities, tool authorization, audit logging, monitoring, rollback, and human approval for high-impact actions. | A system diagram and security acceptance criteria. |
| GRC assurance | Review the scenario's control owner, evidence, approval, residual risk, and exception path. Compare cost-per-accepted-task assumptions and assess effects on workload, review duties, and training. | An evidence-gap assessment and a sensitivity analysis with prioritized owners. |

**Check your understanding:** Can you explain which conclusions are supported by
the test, which are uncertain, and what additional evidence is needed?

## Senior-Level — Design and govern

**Goal:** Set a proportionate enterprise approach that connects threat
understanding, engineering controls, investigations, and accountable risk
decisions.

| Lesson | Example and activity | Evidence of learning |
|---|---|---|
| Threat and investigation strategy | Build a source-reviewed view of AI-related cyber behaviors, including social-engineering scenarios, while separating observed reporting, research, demonstrations, and forecasts. Define how analysts will validate claims and avoid converting uncertain intelligence into automatic rules. | A dated intelligence note with provenance, confidence, review date, and decision owner. |
| AI security program design | Define assurance boundaries for an AI-enabled cyber capability: approved use, prohibited actions, testing, logging, human authority, incident escalation, and retirement criteria. | A concise assurance plan and explicit risk-acceptance decision points. |
| Enterprise architecture and mitigation strategy | Compare architecture options for identity, data access, tool permissions, supplier dependencies, monitoring, resilience, and recovery. Prioritize controls by risk and operational feasibility. | An architecture decision record with trade-offs, owners, and validation measures. |
| GRC leadership and oversight | Present a fictional portfolio risk to leadership. Select meaningful indicators, define escalation thresholds, document residual risk, and compare AI contract and workforce-development options, including effects on entry-level pathways and staff workload. | A board-ready one-page risk brief that avoids compliance or performance overclaims. |

**Check your understanding:** Can leadership trace each material risk to an
accountable owner, a tested or explicitly untested control, and a recorded
decision?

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

**Deliverable:** A short decision memo with assumptions, option comparison,
uncertainties, workforce impacts, risk owners, and measures for reassessment.
Do not claim that a contract will replace a role or that hiring is more
cost-effective without comparable task evidence.

**Level adaptation:** Entry-level learners identify direct and training
costs. Intermediate learners complete the option worksheet. Advanced learners
run sensitivity and quality comparisons. Senior-level learners set decision
rights, workforce principles, contract guardrails, and review criteria.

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

Choose one included synthetic scenario and produce a small, reviewable case
package:

1. State the learning objective, scope, and safety boundary.
2. Describe the threat hypothesis without creating an operational attack.
3. Link the synthetic events and distinguish observation from inference.
4. Map relevant ATT&CK/ATLAS and NIST functions, noting mapping limits.
5. Explain the deterministic rule result, benign comparison, and uncertainty.
6. Recommend a human-reviewed tabletop decision and recovery step.
7. Record the control owner, evidence, residual risk, and next action.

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
