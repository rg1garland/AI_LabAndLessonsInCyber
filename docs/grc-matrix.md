# Governance, risk, and compliance (GRC) register

This is a fictional-company control crosswalk for the local exercise. It is
not legal advice, audit evidence, certification, or a claim of compliance.
Organizations must map applicable obligations to their own scope and obtain
qualified review.

## Framework alignment

| Control area | NIST CSF 2.0 | NIST AI RMF 1.0 | Project evidence | Status / gap |
|---|---|---|---|---|
| Ownership, policy, oversight | GV.RR, GV.PO, GV.OV | Govern | [Company playbook](company-playbook.md), local analyst dispositions and scenario-review history | Implemented as local exercise evidence; reviewer labels are not authenticated and the database is not tamper-evident |
| Source governance | GV.OV | Govern, Map | [Dated source register](source-register.md) with confidence and review dates | ATLAS technique detail page and some inaccessible references need revalidation |
| Asset and scenario context | ID.AM, ID.RA | Map | Synthetic persona/service inventory and risk register | Synthetic inventory only; no enterprise asset discovery |
| Identity and tool boundaries | PR.AA, PR.DS | Govern, Map, Manage | Role context, virtual decoys, denied tool event | No real IAM or connector enforcement |
| Service identity lifecycle | ID.AM, PR.AA, DE.CM | Map, Measure, Manage | Synthetic owner, expected-cadence, expiry, and denied-access markers | Does not validate real identity inventory or credentials |
| Third-party access scope | GV.SC, PR.AA, DE.AE | Govern, Map, Manage | Approved virtual scope compared with a synthetic decoy interaction | No real supplier, contract, or integration is assessed |
| Decoy data and audit boundaries | PR.DS, DE.CM, DE.AE | Map, Measure, Manage | Zero-record data decoy, inert AI audit markers, and synthetic policy/audit gaps | No records or secrets are stored or transmitted |
| Telemetry and risk evaluation | DE.CM, DE.AE | Measure | Correlation rules, ground truth, multi-seed benchmark and family-level results | Synthetic evidence only; no production baseline or drift evaluation |
| Deterministic detection evaluation | DE.AE, GV.OV | Measure | [Versioned benchmark](evaluation-methodology.md), held-out variations, Wilson intervals, regression baseline | Three measured holdout misses remain; intervals do not generalize to production |
| Scenario ownership and approval | GV.RR, GV.OV | Govern, Map, Manage | [Scenario governance register](scenario-governance-register.md) and local versioned review history | Clean installs start pending; synthetic reviewer labels are not authenticated approval |
| Incident analysis and mitigation | RS.AN, RS.MI | Manage | Review queue, append-only analyst dispositions, and tabletop playbooks | No automated containment; local dispositions are not a tamper-proof audit trail |
| Recovery and improvement | RC.RP, ID.IM | Manage | Recovery checklist and lessons-learned steps | Recovery is tabletop-only; no restoration test |
| Compliance evidence | GV.OV | Govern | Source register, versioned scenario reviews, SQLite/JSONL telemetry and control register | No evidence retention/access policy, authenticated approval, independent audit, or conformity assessment |
| AI scenario representation and oversight | GV.OV, GV.PO | Govern, Map, Measure, Manage | Synthetic AI-related audit events, deterministic rules, human review, and documented boundaries | “All hats” behavior taxonomy and expanded evidence are future work; no model is run |

## Risk register

| ID | Risk | Inherent | Residual | Owner | Treatment / evidence |
|---|---|---:|---:|---|---|
| R-01 | Identity probing is missed or mis-triaged | High | Medium | Identity service owner | Benchmark records a low-cadence miss; review the threshold and cadence evidence before any rule change |
| R-02 | Unowned, expired, or over-scoped service identity is mis-triaged | High | Medium | Application/service owner | Review synthetic owner, cadence, expiry, and access signals; no actual service access |
| R-03 | Assistant prompt/tool boundary is misused | High | Medium | AI system owner | Benchmark records an isolated permission-gap miss; preserve synthetic audit evidence and review policy |
| R-04 | Synthetic AI behavior is mistaken for execution by a real model | Medium | Low | AI governance lead | Label scenarios as deterministic fixtures; document what was and was not executed |
| R-05 | Real sensitive data is imported into the lab | High | Low | Lab owner | Synthetic-only policy, ignored local storage, and fixture review |
| R-06 | Fixed scenarios give a misleading impression of detection coverage | Medium | Medium | Detection engineering lead | Maintain a versioned multi-seed baseline and separate holdouts; publish measured misses and limitations |
| R-07 | A synthetic third-party scope marker is mistaken for a real supplier compromise or is missed without a decoy hit | Medium | Medium | Third-party integration owner | Benchmark records a scope-only miss; label the fixture, preserve virtual scope, and review before any rule change |
| R-08 | Decoy-only data events are mistaken for actual data exposure | Medium | Low | Data protection owner | Record zero returned data and no transmission; explain the fixture boundary in findings |

Risk ratings are qualitative exercise assumptions. Residual risk is not
independently validated.

## Coverage gaps and accountable follow-up

| Gap | Owner | Next evidence to produce |
|---|---|---|
| Local analyst dispositions are not authenticated or tamper-evident | Incident commander | For a real deployment, define identity, authorization, retention, integrity protection, and audit review |
| No expanded “all hats” AI-behavior taxonomy | AI governance lead | Define threat, defense, analyst, and governance representations using inert synthetic events and controls |
| Low-cadence identity, scope-only third-party, and isolated AI permission holdouts are missed | Detection engineering lead | Review each miss, propose a bounded rule only with owner approval, and rerun regression tests |
| ATLAS `AML.T0051` detail page returned 404 during source review | AI governance lead | Recheck the canonical technique page and current version semantics at the scheduled source review |
| No production-grade evidence retention or access review | Compliance lead | Define retention, access, export, and audit requirements for a real deployment |
| Recovery is tabletop-only | Service owner | Run a synthetic restore exercise and retain recovery evidence |
| No compliance mapping beyond the starter crosswalk | Legal/compliance lead | Identify applicable regulations and contractual obligations; obtain formal review |
