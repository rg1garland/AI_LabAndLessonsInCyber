# Lessons learned

## Live LLM workload was not a suitable project dependency

- **Observation:** During the first live run with Ollama and `qwen2.5:3b`, the
  laptop crashed. The model was loaded locally, and the exercise made several
  inference requests for the attacker simulator, defender advisories, and
  shadow detector. We do not have system telemetry proving which resource or
  request caused the crash, so record this as an operational correlation, not
  a confirmed root cause.
- **Impact:** A resume/demo project must not depend on the presenter's laptop
  having sufficient CPU, RAM, or GPU/VRAM to run local inference.
- **Decision (2026-12-02):** Remove Ollama and all other LLM runtime paths from
  this project. Make the current deliverable fully local, deterministic, and
  rule-only. Do not move inference to a VM or retry the prior multi-role
  workload.
- **Representation plan:** Keep AI-related threat and defense concepts as
  clearly labeled synthetic telemetry, deterministic detection rules,
  tabletop decisions, and governance evidence. Define the future “all hats”
  representation before expanding those scenarios; do not claim that a model
  was used.
- **Demo path:** Keep the rule-only simulation, saved synthetic examples, and
  local dashboard as the reliable portfolio experience. No hosted model or
  always-on VM is required.
- **Machine state:** This decision removes model use from the project; it does
  not uninstall Ollama from the user's computer. No project code will contact
  it.
- **Existing local artifacts:** Ignored files under `data/local/` from earlier
  runs are preserved, not part of the application workflow, and may contain
  historical model-era records. New code does not load shadow detections or
  contact a model. Keep these local artifacts out of publication; do not
  delete them automatically.

## Evaluation and governance are versioned, but remain synthetic

- **Evidence (2026-12-02):** The rule-only benchmark evaluates 20 deterministic
  seeds across three synthetic cadence profiles and a separate holdout pack.
  It reports scenario-family rates and Wilson intervals, and records three
  repeatable misses: low-cadence identity failures, third-party scope-only
  access, and an isolated assistant permission gap.
- **Decision:** Preserve these misses as explicit coverage gaps. Do not
  silently tune rules or claim the benchmark generalizes to a production
  environment.
- **Governance boundary:** The dashboard can append scenario-owner reviews and
  analyst dispositions to local SQLite. Reviewer labels are synthetic and
  unauthenticated; the database is not tamper-evident, an enterprise audit
  system, or evidence of regulatory compliance.
