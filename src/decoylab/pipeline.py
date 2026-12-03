from decoylab.detection import detect
from decoylab.models import Event, Finding
from decoylab.simulator import generate_events


def run_simulation(
    seed: int = 7,
    probe_profile: str = "steady",
) -> tuple[list[Event], list[Finding]]:
    """Run deterministic synthetic scenarios and rule-based detection."""
    events = generate_events(seed=seed, probe_profile=probe_profile)
    findings = detect(events)
    return events, findings
