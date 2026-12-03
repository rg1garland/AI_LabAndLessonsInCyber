import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from decoylab.benchmark import DEFAULT_SEED_COUNT, build_benchmark_report
from decoylab.environment import SYNTHETIC_PROBE_CADENCE_MS
from decoylab.evaluation import evaluate
from decoylab.mappings import SCENARIO_PACK_VERSION
from decoylab.pipeline import run_simulation
from decoylab.storage import (
    DEFAULT_DB,
    load_events,
    load_findings,
    save_run,
)


def _write_jsonl(
    path: Path, events: list, findings: list, run_metadata: dict
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as output:
        output.write(json.dumps({
            "record_type": "run",
            "created_at": datetime.now(timezone.utc).isoformat(),
            **run_metadata,
        }) + "\n")
        for event in events:
            output.write(json.dumps({"record_type": "event", **event.to_dict()}) + "\n")
        for finding in findings:
            output.write(json.dumps({"record_type": "finding", **finding.to_dict()}) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the synthetic local decoy lab.")
    commands = parser.add_subparsers(dest="command", required=True)

    simulate = commands.add_parser("simulate", help="Generate synthetic telemetry and findings.")
    simulate.add_argument("--seed", type=int, default=7)
    simulate.add_argument("--db", type=Path, default=DEFAULT_DB)
    simulate.add_argument("--jsonl", type=Path, default=Path("data/local/latest.jsonl"))
    simulate.add_argument(
        "--probe-profile",
        choices=tuple(SYNTHETIC_PROBE_CADENCE_MS),
        default="steady",
        help="Select a deterministic cadence for synthetic authentication events.",
    )

    metrics = commands.add_parser("metrics", help="Evaluate the stored synthetic run.")
    metrics.add_argument("--db", type=Path, default=DEFAULT_DB)

    benchmark = commands.add_parser(
        "benchmark",
        help="Evaluate multiple seeds and validation-only synthetic scenarios.",
    )
    benchmark.add_argument("--seeds", type=int, default=DEFAULT_SEED_COUNT)
    benchmark.add_argument(
        "--output",
        type=Path,
        help="Optionally write the full benchmark report to a local JSON file.",
    )

    args = parser.parse_args()
    if args.command == "simulate":
        events, findings = run_simulation(
            seed=args.seed,
            probe_profile=args.probe_profile,
        )
        save_run(events, findings, args.db)
        metrics = evaluate(events, findings)
        run_metadata = {
            "seed": args.seed,
            "probe_profile": args.probe_profile,
            "scenario_pack_version": SCENARIO_PACK_VERSION,
        }
        _write_jsonl(args.jsonl, events, findings, run_metadata)
        print(json.dumps({
            "events": len(events),
            "findings": len(findings),
            "db": str(args.db),
            "jsonl": str(args.jsonl),
            "metrics": metrics,
            "probe_profile": args.probe_profile,
        }, indent=2))
    elif args.command == "metrics":
        events = load_events(args.db)
        findings = load_findings(args.db)
        metrics = evaluate(events, findings)
        print(json.dumps(metrics, indent=2))
    else:
        if args.seeds < 1:
            parser.error("--seeds must be at least 1")
        report = build_benchmark_report(seed_count=args.seeds)
        output = json.dumps(report, indent=2)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output + "\n", encoding="utf-8")
        print(output)


if __name__ == "__main__":
    main()
