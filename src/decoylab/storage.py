import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
import uuid

from decoylab.mappings import SCENARIO_CATALOG
from decoylab.detection import RULESET_VERSION
from decoylab.models import Event, Finding

DEFAULT_DB = Path("data/local/telemetry.db")
ANALYST_DISPOSITIONS = (
    "confirmed_true_positive",
    "confirmed_false_positive",
    "needs_more_context",
    "out_of_scope",
)
SCENARIO_REVIEW_DECISIONS = ("approved", "needs_revision", "deferred")
RESIDUAL_RISK_LEVELS = ("unassessed", "low", "medium", "high")
SOC_CUSTOMERS = ("Aster Vale Demo Tenant", "Northstar Retail Demo Tenant")
SOC_ANALYST_ROLES = (
    "MSSP Tier 1 Analyst",
    "MSSP Tier 2 Analyst",
    "SOC Shift Lead",
)
SOC_CASE_ACTIONS = (
    "reviewed_evidence",
    "requested_customer_validation",
    "escalated_to_customer",
    "handed_off_to_incident_response",
    "continued_monitoring",
    "closed_no_action",
)
SOC_CASE_STATUSES = (
    "open",
    "investigating",
    "awaiting_customer",
    "escalated_to_incident_response",
    "monitoring",
    "closed",
)
_SOC_ACTION_STATUS_REQUIREMENTS = {
    "requested_customer_validation": "awaiting_customer",
    "escalated_to_customer": "awaiting_customer",
    "handed_off_to_incident_response": "escalated_to_incident_response",
    "continued_monitoring": "monitoring",
    "closed_no_action": "closed",
}


def initialize(db_path: Path = DEFAULT_DB) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS events "
            "(event_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, correlation_id TEXT NOT NULL, "
            "ground_truth TEXT NOT NULL, payload TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS findings "
            "(correlation_id TEXT PRIMARY KEY, status TEXT NOT NULL, risk_score INTEGER NOT NULL, "
            "payload TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS analyst_dispositions "
            "(disposition_id TEXT PRIMARY KEY, correlation_id TEXT NOT NULL, "
            "decision TEXT NOT NULL CHECK (decision IN "
            "('confirmed_true_positive', 'confirmed_false_positive', "
            "'needs_more_context', 'out_of_scope')), "
            "reviewer_label TEXT NOT NULL CHECK (length(trim(reviewer_label)) > 0), "
            "rationale TEXT NOT NULL CHECK (length(trim(rationale)) > 0), "
            "recorded_at TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS scenario_reviews "
            "(review_id TEXT PRIMARY KEY, scenario_id TEXT NOT NULL, "
            "scenario_version TEXT NOT NULL, owner_role TEXT NOT NULL, "
            "decision TEXT NOT NULL CHECK (decision IN "
            "('approved', 'needs_revision', 'deferred')), "
            "reviewer_label TEXT NOT NULL CHECK (length(trim(reviewer_label)) > 0), "
            "residual_risk TEXT NOT NULL CHECK (residual_risk IN "
            "('unassessed', 'low', 'medium', 'high')), "
            "exception_note TEXT NOT NULL CHECK (length(trim(exception_note)) > 0), "
            "rationale TEXT NOT NULL CHECK (length(trim(rationale)) > 0), "
            "recorded_at TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS soc_case_actions "
            "(action_id TEXT PRIMARY KEY, case_reference TEXT NOT NULL, "
            "customer_label TEXT NOT NULL, correlation_id TEXT NOT NULL, "
            "scenario_id TEXT NOT NULL, scenario_version TEXT NOT NULL, "
            "ruleset_version TEXT NOT NULL, analyst_label TEXT NOT NULL, "
            "analyst_role TEXT NOT NULL, action TEXT NOT NULL, "
            "case_status TEXT NOT NULL, evidence_event_ids TEXT NOT NULL, "
            "rationale TEXT NOT NULL, next_step TEXT NOT NULL, recorded_at TEXT NOT NULL, "
            "CHECK (length(trim(case_reference)) > 0), "
            "CHECK (length(trim(analyst_label)) > 0), "
            "CHECK (length(trim(rationale)) > 0), "
            "CHECK (length(trim(next_step)) > 0))"
        )
        connection.execute(
            "CREATE TRIGGER IF NOT EXISTS soc_case_actions_no_update "
            "BEFORE UPDATE ON soc_case_actions BEGIN "
            "SELECT RAISE(ABORT, 'SOC case-action history is append-only'); END"
        )
        connection.execute(
            "CREATE TRIGGER IF NOT EXISTS soc_case_actions_no_delete "
            "BEFORE DELETE ON soc_case_actions BEGIN "
            "SELECT RAISE(ABORT, 'SOC case-action history is append-only'); END"
        )


def save_run(
    events: list[Event],
    findings: list[Finding],
    db_path: Path = DEFAULT_DB,
) -> None:
    initialize(db_path)
    with sqlite3.connect(db_path) as connection:
        connection.executemany(
            "INSERT OR REPLACE INTO events VALUES (?, ?, ?, ?, ?)",
            [
                (event.event_id, event.timestamp, event.correlation_id,
                 event.ground_truth, json.dumps(event.to_dict()))
                for event in events
            ],
        )
        connection.executemany(
            "INSERT OR REPLACE INTO findings VALUES (?, ?, ?, ?)",
            [
                (finding.correlation_id, finding.status, finding.risk_score,
                 json.dumps(finding.to_dict()))
                for finding in findings
            ],
        )


def load_events(db_path: Path = DEFAULT_DB) -> list[Event]:
    initialize(db_path)
    with sqlite3.connect(db_path) as connection:
        rows = connection.execute("SELECT payload FROM events ORDER BY timestamp, event_id").fetchall()
    return [Event(**json.loads(row[0])) for row in rows]


def load_findings(db_path: Path = DEFAULT_DB) -> list[Finding]:
    initialize(db_path)
    with sqlite3.connect(db_path) as connection:
        rows = connection.execute(
            "SELECT payload FROM findings ORDER BY risk_score DESC, correlation_id"
        ).fetchall()
    legacy_advisory_fields = {"ai_assist", "ai_assessment", "ai_note", "ai_model"}
    findings = []
    for row in rows:
        payload = json.loads(row[0])
        for field in legacy_advisory_fields:
            payload.pop(field, None)
        findings.append(Finding(**payload))
    return findings


def record_analyst_disposition(
    correlation_id: str,
    decision: str,
    reviewer_label: str,
    rationale: str,
    db_path: Path = DEFAULT_DB,
) -> dict[str, str]:
    if decision not in ANALYST_DISPOSITIONS:
        raise ValueError(f"Unsupported analyst disposition: {decision}")
    if not reviewer_label.strip():
        raise ValueError("A synthetic reviewer label is required.")
    if not rationale.strip():
        raise ValueError("A rationale is required.")

    initialize(db_path)
    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT payload FROM findings WHERE correlation_id = ?",
            (correlation_id,),
        ).fetchone()
        if row is None:
            raise ValueError("The requested finding does not exist in this local run.")
        finding_payload = json.loads(row[0])
        if not finding_payload.get("review_required", False):
            raise ValueError("Only findings requiring human review can receive a disposition.")

        disposition = {
            "disposition_id": uuid.uuid4().hex,
            "correlation_id": correlation_id,
            "decision": decision,
            "reviewer_label": reviewer_label.strip(),
            "rationale": rationale.strip(),
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        connection.execute(
            "INSERT INTO analyst_dispositions VALUES (?, ?, ?, ?, ?, ?)",
            tuple(disposition.values()),
        )
    return disposition


def load_analyst_dispositions(
    db_path: Path = DEFAULT_DB,
    correlation_id: str | None = None,
) -> list[dict[str, str]]:
    initialize(db_path)
    columns = (
        "disposition_id",
        "correlation_id",
        "decision",
        "reviewer_label",
        "rationale",
        "recorded_at",
    )
    query = (
        "SELECT disposition_id, correlation_id, decision, reviewer_label, "
        "rationale, recorded_at FROM analyst_dispositions"
    )
    parameters: tuple[str, ...] = ()
    if correlation_id is not None:
        query += " WHERE correlation_id = ?"
        parameters = (correlation_id,)
    query += " ORDER BY recorded_at DESC, disposition_id DESC"
    with sqlite3.connect(db_path) as connection:
        rows = connection.execute(query, parameters).fetchall()
    return [dict(zip(columns, row)) for row in rows]


def record_soc_case_action(
    case_reference: str,
    customer_label: str,
    correlation_id: str,
    analyst_label: str,
    analyst_role: str,
    action: str,
    case_status: str,
    evidence_event_ids: list[str],
    rationale: str,
    next_step: str,
    db_path: Path = DEFAULT_DB,
) -> dict[str, str | list[str]]:
    case_reference = case_reference.strip().upper()
    if not re.fullmatch(r"LAB-CASE-[A-Z0-9]+(?:-[A-Z0-9]+)*", case_reference):
        raise ValueError("Use a synthetic case reference such as LAB-CASE-001.")
    if customer_label not in SOC_CUSTOMERS:
        raise ValueError("Select a configured synthetic customer.")
    if analyst_role not in SOC_ANALYST_ROLES:
        raise ValueError("Select a supported synthetic SOC analyst role.")
    if action not in SOC_CASE_ACTIONS:
        raise ValueError("Select a supported SOC case action.")
    if case_status not in SOC_CASE_STATUSES:
        raise ValueError("Select a supported SOC case status.")
    required_status = _SOC_ACTION_STATUS_REQUIREMENTS.get(action)
    if required_status and case_status != required_status:
        raise ValueError(
            f"The selected action requires case status '{required_status}'."
        )
    analyst_label = analyst_label.strip()
    rationale = rationale.strip()
    next_step = next_step.strip()
    if not analyst_label:
        raise ValueError("A synthetic analyst label is required.")
    if not rationale:
        raise ValueError("An evidence-based rationale is required.")
    if not next_step:
        raise ValueError("A next step or explicit closure note is required.")
    reviewed_ids = list(dict.fromkeys(event_id.strip() for event_id in evidence_event_ids))
    if not reviewed_ids or any(not event_id for event_id in reviewed_ids):
        raise ValueError("Select at least one evidence event to record.")

    initialize(db_path)
    with sqlite3.connect(db_path) as connection:
        finding_row = connection.execute(
            "SELECT payload FROM findings WHERE correlation_id = ?",
            (correlation_id,),
        ).fetchone()
        if finding_row is None:
            raise ValueError("The selected finding does not exist in this local run.")
        finding_payload = json.loads(finding_row[0])
        finding_event_ids = finding_payload.get("event_ids", [])
        if not set(reviewed_ids).issubset(finding_event_ids):
            raise ValueError(
                "Evidence events must belong to the selected finding."
            )
        first_event_row = connection.execute(
            "SELECT payload FROM events WHERE event_id = ? AND correlation_id = ?",
            (finding_event_ids[0], correlation_id),
        ).fetchone()
        if first_event_row is None:
            raise ValueError("The selected finding has no stored scenario evidence.")
        first_event = json.loads(first_event_row[0])
        recorded_at = datetime.now(timezone.utc).isoformat()
        action_record: dict[str, str | list[str]] = {
            "action_id": uuid.uuid4().hex,
            "case_reference": case_reference,
            "customer_label": customer_label,
            "correlation_id": correlation_id,
            "scenario_id": first_event.get("scenario_id", "legacy"),
            "scenario_version": first_event.get("scenario_version", "0"),
            "ruleset_version": RULESET_VERSION,
            "analyst_label": analyst_label,
            "analyst_role": analyst_role,
            "action": action,
            "case_status": case_status,
            "evidence_event_ids": reviewed_ids,
            "rationale": rationale,
            "next_step": next_step,
            "recorded_at": recorded_at,
        }
        connection.execute(
            "INSERT INTO soc_case_actions VALUES "
            "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                action_record["action_id"],
                action_record["case_reference"],
                action_record["customer_label"],
                action_record["correlation_id"],
                action_record["scenario_id"],
                action_record["scenario_version"],
                action_record["ruleset_version"],
                action_record["analyst_label"],
                action_record["analyst_role"],
                action_record["action"],
                action_record["case_status"],
                json.dumps(action_record["evidence_event_ids"]),
                action_record["rationale"],
                action_record["next_step"],
                action_record["recorded_at"],
            ),
        )
    return action_record


def load_soc_case_actions(
    db_path: Path = DEFAULT_DB,
    correlation_id: str | None = None,
) -> list[dict[str, str | list[str]]]:
    initialize(db_path)
    columns = (
        "action_id",
        "case_reference",
        "customer_label",
        "correlation_id",
        "scenario_id",
        "scenario_version",
        "ruleset_version",
        "analyst_label",
        "analyst_role",
        "action",
        "case_status",
        "evidence_event_ids",
        "rationale",
        "next_step",
        "recorded_at",
    )
    query = (
        "SELECT action_id, case_reference, customer_label, correlation_id, "
        "scenario_id, scenario_version, ruleset_version, analyst_label, "
        "analyst_role, action, case_status, evidence_event_ids, rationale, "
        "next_step, recorded_at FROM soc_case_actions"
    )
    parameters: tuple[str, ...] = ()
    if correlation_id is not None:
        query += " WHERE correlation_id = ?"
        parameters = (correlation_id,)
    query += " ORDER BY recorded_at DESC, action_id DESC"
    with sqlite3.connect(db_path) as connection:
        rows = connection.execute(query, parameters).fetchall()
    actions: list[dict[str, str | list[str]]] = []
    for row in rows:
        action_record = dict(zip(columns, row))
        action_record["evidence_event_ids"] = json.loads(
            action_record["evidence_event_ids"]
        )
        actions.append(action_record)
    return actions


def record_scenario_review(
    scenario_id: str,
    decision: str,
    reviewer_label: str,
    residual_risk: str,
    exception_note: str,
    rationale: str,
    db_path: Path = DEFAULT_DB,
) -> dict[str, str]:
    if scenario_id not in SCENARIO_CATALOG:
        raise ValueError(f"Unknown scenario ID: {scenario_id}")
    if decision not in SCENARIO_REVIEW_DECISIONS:
        raise ValueError(f"Unsupported scenario review decision: {decision}")
    if residual_risk not in RESIDUAL_RISK_LEVELS:
        raise ValueError(f"Unsupported residual risk level: {residual_risk}")
    if decision == "approved" and residual_risk == "unassessed":
        raise ValueError("An approved scenario requires an assessed residual risk.")
    if not reviewer_label.strip():
        raise ValueError("A synthetic reviewer label is required.")
    if not exception_note.strip():
        raise ValueError("Record an exception or explicitly enter 'None recorded'.")
    if not rationale.strip():
        raise ValueError("A review rationale is required.")

    spec = SCENARIO_CATALOG[scenario_id]
    review = {
        "review_id": uuid.uuid4().hex,
        "scenario_id": scenario_id,
        "scenario_version": spec["version"],
        "owner_role": spec["owner_role"],
        "decision": decision,
        "reviewer_label": reviewer_label.strip(),
        "residual_risk": residual_risk,
        "exception_note": exception_note.strip(),
        "rationale": rationale.strip(),
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    initialize(db_path)
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "INSERT INTO scenario_reviews VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                review["review_id"],
                review["scenario_id"],
                review["scenario_version"],
                review["owner_role"],
                review["decision"],
                review["reviewer_label"],
                review["residual_risk"],
                review["exception_note"],
                review["rationale"],
                review["recorded_at"],
            ),
        )
    return review


def load_scenario_reviews(
    db_path: Path = DEFAULT_DB,
    scenario_id: str | None = None,
) -> list[dict[str, str]]:
    initialize(db_path)
    columns = (
        "review_id",
        "scenario_id",
        "scenario_version",
        "owner_role",
        "decision",
        "reviewer_label",
        "residual_risk",
        "exception_note",
        "rationale",
        "recorded_at",
    )
    query = (
        "SELECT review_id, scenario_id, scenario_version, owner_role, decision, "
        "reviewer_label, residual_risk, exception_note, rationale, recorded_at "
        "FROM scenario_reviews"
    )
    parameters: tuple[str, ...] = ()
    if scenario_id is not None:
        query += " WHERE scenario_id = ?"
        parameters = (scenario_id,)
    query += " ORDER BY recorded_at DESC, review_id DESC"
    with sqlite3.connect(db_path) as connection:
        rows = connection.execute(query, parameters).fetchall()
    return [dict(zip(columns, row)) for row in rows]
