from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class Event:
    event_id: str
    timestamp: str
    correlation_id: str
    source: str
    principal: str
    role: str
    action: str
    resource: str
    outcome: str
    decoy: bool
    cadence_ms: int
    attack_ids: list[str] = field(default_factory=list)
    atlas_ids: list[str] = field(default_factory=list)
    ground_truth: str = "benign"
    details: dict[str, Any] = field(default_factory=dict)
    scenario_id: str = "legacy"
    scenario_version: str = "0"
    source_ip: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    correlation_id: str
    principal: str
    role: str
    risk_score: int
    severity: str
    detected: bool
    review_required: bool
    status: str
    rationale: str
    event_ids: list[str]
    attack_ids: list[str]
    atlas_ids: list[str]
    nist_functions: list[str]
    nist_ai_rmf_functions: list[str]
    triage_latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value)
