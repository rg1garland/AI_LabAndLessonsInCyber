# Project roadmap

The roadmap prioritizes a reliable, $0, local demonstration. All current
simulation remains synthetic and local. The project does not use or depend on
Ollama or any other LLM; AI-related activity is represented by deterministic
scenario data, rules, tabletop decisions, and governance evidence.

The decision to remove local model inference followed the laptop crash
observation documented in [lessons learned](lessons-learned.md). The cause is
unknown; the project is not moving inference to a VM.

## 0. Stabilize the deterministic portfolio demo

- [x] Smoke-test the default rule-only CLI in the existing project virtual
  environment using temporary local output paths.
- [x] Start the dashboard from the existing project virtual environment,
  bind it to loopback, and confirm it responds; stop it after the smoke test.
- [x] Give dashboard tables useful accessible names and verify the live app
  renders without deprecated dataframe API warnings.
- [ ] Repeat both checks from a fresh virtual environment on a resource-
  constrained machine; existing-environment smoke tests are not a substitute.
- [x] Save a small, reviewed synthetic example and a static walkthrough for
  resume viewers; keep all user-generated local data out of tracked fixtures.
- [x] Document that scenario IDs and behavior are reproducible by seed while
  wall-clock timestamps may vary.
- [x] Verify the CLI and dashboard contain no model selection, model endpoint,
  or inference step.
- [x] Keep setup and runtime costs at $0; no hosted inference or VM is needed.
- [ ] Confirm intended GitHub owner/repository and publication authorization
  before publishing; do not publish from this workspace without approval.

## 1. Define AI representation across “all hats”

The [industry outlook and project scope](industry-outlook-and-project-scope.md)
records the source research and rationale. Define the teaching objective and
evidence for each role before expanding the simulator:

- [x] **Threat / red-team:** represent AI-assisted threat behaviors with
  predetermined synthetic sequences and inert audit markers only. Do not
  generate prompts, payloads, commands, credentials, or network activity.
- [x] **Defense / blue-team:** show how deterministic rules, policy checks,
  decoys, and playbooks detect or constrain those signals. No model output
  changes alerts or initiates response.
- [x] **Purple-team / exercise controller:** author and replay the scenario,
  keep ground truth separate from detection logic, and measure detection and
  false-positive behavior.
- [x] **Analyst and governance roles:** preserve human review, ownership,
  provenance, uncertainty, control evidence, and residual-risk tracking.
- [x] Record for each scenario what is simulated, what is measured, what is
  outside the lab boundary, and which ATT&CK / ATLAS / NIST mapping is
  illustrative rather than proof of execution or compliance.

This “all hats” work defines how the project represents AI use; it does not
reintroduce a live LLM dependency. Revisit runtime model use only if the owner
explicitly changes the scope in a later decision.

## 2. Broaden the synthetic scenario packs

- [x] Add benign and suspicious synthetic service-identity lifecycle cases,
  including ownership, expected cadence, and expiry signals.
- [x] Represent synthetic third-party access and secret-exposure indicators
  without creating or using real credentials.
- [x] Add assistant/tool-boundary cases for over-permission, denied actions,
  untrusted-content markers, and audit gaps; no active assistant or connector.
- [x] Represent data discovery or exfiltration only as interactions with
  synthetic decoy records; do not generate or transmit data.
- [x] Version each scenario with provenance, intended learning objective,
  ground truth, ATT&CK / ATLAS references, and a stated safety boundary.

The initial `1.0.0` pack contains ten scenarios: six attack-labeled and four
benign. Current pack version `1.1.0` adds accountable owner roles as governance
metadata without changing event behavior. A default seeded run generates 26
synthetic events and ten findings. These counts describe the fixture only;
the separate benchmark in section 3 provides broader, still simulator-specific
regression evidence.

## 3. Make evaluation meaningful before changing detections

- [x] Evaluate deterministic rules across multiple seeds, benign variations,
  and held-out synthetic scenarios.
- [x] Report catch rate, benign false-positive rate, coverage, uncertainty in
  the evidence, review coverage, latency, and performance by scenario family.
- [x] Track regression results between scenario-pack and rule versions.
- [x] Label all results as simulator-specific. Do not imply production
  detection quality or real-world attack coverage.

The [evaluation methodology](evaluation-methodology.md) defines the benchmark
and limitations. Its recorded 20-seed reference baseline is in
[`data/sample/evaluation-baseline.json`](../data/sample/evaluation-baseline.json).

## 4. Strengthen governance and operational visibility

- [x] Maintain a dated, attributable source register with confidence and
  review/expiry dates; distinguish observed behavior from demonstrations and
  forecasts.
- [x] Treat public reports and feeds as review inputs, never as automatic rule
  changes.
- [x] Track scenario ownership, approvals, residual risk, exceptions, and
  analyst dispositions.
- [x] Review the NIST CSF 2.0 and AI RMF crosswalk as an educational exercise;
  document gaps and avoid compliance or certification claims.
- [x] Keep lessons learned current when project scope or hardware assumptions
  change.

The [source register](source-register.md) documents source confidence and
revalidation dates. The [scenario governance register](scenario-governance-register.md)
defines owner roles and pending initial approvals; the local dashboard records
versioned review and analyst-disposition history. These records are exercise
evidence, not authenticated or tamper-proof enterprise audit records.

## 5. Build and validate the learning path

The [AI and Cybersecurity Learning Path](learning-path.md) organizes
linked, worked example lessons from entry-level through senior-level. Each
lesson includes a fixed synthetic scenario and explained answer; the focus
lessons include distinct role, awareness, and cost/workforce perspectives.
All eight Mermaid diagrams have concise text alternatives and have been
reviewed locally for clear flow and short labels; GitHub desktop/mobile
rendering remains unverified. Keep examples synthetic and aligned with the
deterministic-only project boundary.

- [ ] Check each Mermaid diagram in GitHub desktop and mobile views; rendering
  has not been verified before publication.
- [x] Provide concise text alternatives so lessons remain understandable if a
  diagram does not render.
- [x] Review diagram readability and accessibility; add static, accessible
  alternatives if GitHub rendering is unavailable or insufficient.
- [x] Add reviewed synthetic worksheets or fixtures only when they improve a
  specific lesson objective; exclude real data and operational attack content.
- [x] Keep social-engineering campaign exercises authorized, synthetic,
  non-punitive, and free of credential collection or message-delivery tooling.
- [x] Record that finance, procurement, HR, and security reviewers are
  unavailable for this individual learning project; keep the worksheet
  educational and require stakeholder review before any real enterprise use.
- [x] Recheck public references for this update and record the source and review
  date when lessons are updated.
- [x] Validate that each lesson has a learning objective, safe example,
  learner-produced evidence, and clear limitations on what the lab proves.
- [x] Add a linked contents section and worked answer keys so learners can
  follow fixed scenarios without having to author their own.

## Operating cadence

Review sources periodically, batch routine scenario reviews, and expedite only
well-supported high-impact changes. Every accepted scenario or rule change
should be attributable, tested against the existing baseline and held-out
cases, human-approved, and reversible. This supports continuous learning
without claiming real-time adaptation or autonomous model behavior.
