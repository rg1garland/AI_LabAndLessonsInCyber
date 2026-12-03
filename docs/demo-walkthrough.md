# Static demo walkthrough

This short walkthrough is for portfolio viewers and learners. It uses only
fixed, synthetic records from the local simulator. The sample is an
event-only fixture; it does not contain real identities, credentials, user
data, network traffic, or active prompts.

## Run the demo locally

From the project root, activate the virtual environment and run:

```powershell
python -m decoylab.cli simulate --seed 42 --probe-profile steady
streamlit run dashboard/app.py
```

The CLI creates the local SQLite database and JSONL output under `data/local/`.
The dashboard reads that local run and displays events, deterministic findings,
the human-review queue, and demonstration metrics. It can also run the separate
multi-seed benchmark and append synthetic analyst dispositions or scenario
reviews to local SQLite. Nothing is sent to a service. For setup instructions,
see the [README](../README.md#zero-cost-local-setup).

## Inspect the reviewed fixture

The fixed-time sample is [`data/sample/demo-events.jsonl`](../data/sample/demo-events.jsonl).
It contains 26 `event` records generated with seed `42`; timestamps are fixed
to make the tracked example stable. Each record includes a scenario ID and
version. See the [scenario catalog](scenario-catalog.md) for provenance,
objectives, mappings, and safety boundaries. A fresh CLI run uses its runtime
timestamps, while event IDs and scenario behavior are reproducible for the
same seed and profile.

| Synthetic activity | What to notice |
|---|---|
| Staff, privileged admin, and scheduled service baseline | Successful identity and application events form three benign correlated groups. |
| Repeated identity failures and virtual admin-console decoy | The event sequence records a fixed synthetic cadence and a decoy interaction; no authentication is attempted against a real service. |
| Service-account traversal and virtual vault-metadata decoy | The sequence is synthetic. No real vault, credential, or secret is accessed. |
| Owned service baseline and expired/unowned service identity | Compare owner, expected cadence, expiry marker, and the synthetic denied access. No credential is created or used. |
| Approved and out-of-scope third-party access | Compare the approved virtual scope with a decoy interaction; the marker explicitly contains no secret material. |
| AI audit and assistant boundary markers | Review inert instruction/untrusted-content markers, over-permission and audit-gap findings, and a denied virtual tool call; nothing is executed. |
| Synthetic record-search decoy | `records_returned` is zero and `data_transmitted` is false; no record data is generated or transferred. |

Events sharing a `correlation_id` belong to one synthetic scenario. The
`ground_truth` field is benchmark metadata for evaluation, not a feature used
by the detector. Rule-based findings are generated separately from the event
records.

## What the results mean

For the included balanced scenario set, the current rules detect the six
attack-labeled scenarios and leave the four benign groups undetected. The
attack decoy-hit rate is 83.3%; the service-identity expiry case is detected
without a decoy hit. These are results on a small, fixed fixture—not evidence of
production detection quality, real-world attack coverage, or compliance.
MITRE and NIST labels are educational mappings, not claims that a technique
was carried out or a control was independently assessed.

`triage_latency_ms` is local rule-processing time, not analyst response time.
Detected findings require human review. The lab has no automatic containment,
network listener, scanning, or external target.

## Suggested viewer exercise

1. Pick one benign and one attack-labeled correlation group.
2. List observable facts separately from assumptions about intent.
3. Identify the rule rationale and the evidence that prompted human review.
4. Describe one safe tabletop response and one evidence or coverage gap.
5. Explain what this small sample cannot establish.

Keep generated runs in the Git-ignored `data/local/` directory. Only reviewed,
synthetic fixtures belong in `data/sample/`.
