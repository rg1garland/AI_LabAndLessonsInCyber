# Synthetic evaluation methodology

The benchmark checks the fixed rule set against the versioned simulator pack
and a separate validation-only holdout corpus. It uses no external services,
real telemetry, model inference, or network activity.

## Run it

From the project root, with the project virtual environment active:

```powershell
python -m decoylab.cli benchmark
python -m decoylab.cli benchmark --seeds 50 --output data/local/benchmark.json
```

The default evaluates seeds `0` through `19`, rotating through the `steady`,
`burst`, and `slow` synthetic identity-probe profiles. The holdout corpus adds
benign identity/service variations and five attack-labeled variations per
seed. It is not part of the default simulator pack and is not used to change
rule behavior. Scenario IDs remain separate from rule inputs.

## Measures and limits

| Measure | Definition | Limitation |
|---|---|---|
| Attack catch rate | Detected attack-labeled correlation groups / all attack-labeled groups | Measures only these authored scenarios. |
| Benign false-positive rate | Detected benign groups / all benign groups | A zero observed rate does not establish zero real-world risk. |
| 95% Wilson interval | Binomial interval for the observed scenario-group rate | Repeated seeds are controlled fixture variations, not independent real incidents; interval is descriptive, not a production confidence claim. |
| Scenario-family coverage | Represented families / the six expected families | Describes test-corpus breadth, not ATT&CK coverage or detector effectiveness. |
| Review coverage | Detected findings requiring human review / detected findings | The current policy queues every detected finding. |
| Rule triage latency | Local rule-processing time for detected findings | Not analyst response time; sensitive to local hardware and runtime noise. |
| Family metrics | Catch and false-positive rates, with sample counts, for each represented family | Small per-family samples remain uncertain. |

The current 20-seed baseline has 220 attack-labeled and 120 benign scenario
runs. It detects 160/220 attacks (72.7%) and has 0/120 benign false positives.
The Wilson intervals are 66.5–78.2% for catch rate and 0–3.1% for benign false
positives. These results intentionally surface three holdout gaps:

* `holdout_identity_low_cadence`: a few authentication failures without a
  decoy signal remain below the current rule threshold.
* `holdout_third_party_scope_only`: out-of-scope access without another
  correlated risk signal is not detected.
* `holdout_ai_policy_gap_only`: an isolated synthetic assistant permission
  gap is not enough to cross the current alert threshold.

Do not tune rules against these cases without review. Treat them as recorded
coverage gaps and add any future rule only after documenting its rationale,
owner, expected false-positive impact, and regression results.

## Versioning and regression review

The report records the scenario-pack, ruleset, and holdout-corpus versions.
`data/sample/evaluation-baseline.json` is the recorded 20-seed reference;
the project owner should review and accept it before treating it as approved.
Reports compare headline and family rates with that baseline and state whether
the versions match. The comparison is descriptive; check sample counts and
corpus versions before interpreting a delta.

When scenario semantics change, update `SCENARIO_PACK_VERSION`; when rule
logic or thresholds change, update `RULESET_VERSION`; when holdout cases
change, update `HOLDOUT_CORPUS_VERSION`. Review the benchmark output and
update the baseline fixture only as a deliberate, human-approved action.
Never use benchmark output to automatically alter a detector or response.

All metrics are simulator-specific. They do not prove production detection
quality, real-world attack coverage, NIST compliance, or incident-response
readiness.
