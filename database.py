"""SQLite persistence layer for incident reports, triage results, and human confirmation."""

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import config


def get_utc_timestamp() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _connect(db_path: Optional[str] = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """Create the incidents table if it does not already exist."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_code TEXT UNIQUE NOT NULL,
                channel TEXT NOT NULL,
                reporter_name TEXT NOT NULL,
                reporter_contact TEXT NOT NULL,
                submitted_at TEXT NOT NULL,
                original_report TEXT NOT NULL,
                redacted_report TEXT NOT NULL,
                secrets_detected INTEGER NOT NULL DEFAULT 0,
                redaction_count INTEGER NOT NULL DEFAULT 0,
                redaction_findings TEXT NOT NULL DEFAULT '[]',
                ai_summary TEXT NOT NULL,
                affected_service TEXT NOT NULL,
                symptoms TEXT NOT NULL,
                start_time TEXT NOT NULL,
                user_impact TEXT NOT NULL,
                suggested_severity TEXT NOT NULL,
                severity_reason TEXT NOT NULL,
                confirmed_severity TEXT,
                confirmation_status TEXT NOT NULL DEFAULT 'Pending Confirmation',
                confirmed_by TEXT,
                confirmed_at TEXT,
                confirmation_notes TEXT,
                is_security_incident INTEGER NOT NULL DEFAULT 0,
                escalation_flags TEXT NOT NULL DEFAULT '[]',
                recommended_team TEXT NOT NULL,
                secondary_teams TEXT NOT NULL DEFAULT '[]',
                routing_reason TEXT NOT NULL,
                ai_mode TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _generate_incident_code(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT COALESCE(MAX(id), 0) + 1 AS next_id FROM incidents").fetchone()
    next_id = int(row["next_id"]) if row else 1
    return f"INC-{next_id:04d}"


def save_incident(record: Dict[str, Any], db_path: Optional[str] = None) -> int:
    """Insert a new incident record and return its integer row ID."""
    init_db(db_path)
    submitted_at = record.get("submitted_at") or get_utc_timestamp()

    with _connect(db_path) as conn:
        incident_code = record.get("incident_code") or _generate_incident_code(conn)
        cursor = conn.execute(
            """
            INSERT INTO incidents (
                incident_code, channel, reporter_name, reporter_contact, submitted_at,
                original_report, redacted_report, secrets_detected, redaction_count, redaction_findings,
                ai_summary, affected_service, symptoms, start_time, user_impact,
                suggested_severity, severity_reason, confirmed_severity, confirmation_status,
                confirmed_by, confirmed_at, confirmation_notes,
                is_security_incident, escalation_flags, recommended_team, secondary_teams,
                routing_reason, ai_mode
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?
            )
            """,
            (
                incident_code,
                record["channel"],
                record["reporter_name"],
                record["reporter_contact"],
                submitted_at,
                record["original_report"],
                record["redacted_report"],
                int(bool(record.get("secrets_detected", False))),
                int(record.get("redaction_count", 0)),
                json.dumps(record.get("redaction_findings", [])),
                record["ai_summary"],
                record["affected_service"],
                record["symptoms"],
                record["start_time"],
                record["user_impact"],
                record["suggested_severity"],
                record["severity_reason"],
                record.get("confirmed_severity"),
                record.get("confirmation_status", "Pending Confirmation"),
                record.get("confirmed_by"),
                record.get("confirmed_at"),
                record.get("confirmation_notes"),
                int(bool(record.get("is_security_incident", False))),
                json.dumps(record.get("escalation_flags", [])),
                record["recommended_team"],
                json.dumps(record.get("secondary_teams", [])),
                record["routing_reason"],
                record.get("ai_mode", "Gemini AI"),
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def confirm_incident_severity(
    incident_id: int,
    confirmed_severity: str,
    confirmed_by: str,
    confirmation_notes: str,
    escalation_flags: List[str],
    db_path: Optional[str] = None,
) -> None:
    """Record human confirmation of severity without altering original_report or submitted_at."""
    confirmed_at = get_utc_timestamp()
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE incidents
            SET confirmed_severity = ?,
                confirmation_status = 'Confirmed',
                confirmed_by = ?,
                confirmed_at = ?,
                confirmation_notes = ?,
                escalation_flags = ?
            WHERE id = ?
            """,
            (
                confirmed_severity,
                confirmed_by.strip() or "On-Call Reviewer",
                confirmed_at,
                confirmation_notes.strip(),
                json.dumps(escalation_flags),
                incident_id,
            ),
        )
        conn.commit()


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    item = dict(row)
    item["secrets_detected"] = bool(item["secrets_detected"])
    item["is_security_incident"] = bool(item["is_security_incident"])
    item["redaction_findings"] = json.loads(item["redaction_findings"] or "[]")
    item["escalation_flags"] = json.loads(item["escalation_flags"] or "[]")
    item["secondary_teams"] = json.loads(item["secondary_teams"] or "[]")
    return item


def get_incident_by_id(incident_id: int, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetch a single incident by ID."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return _row_to_dict(row) if row else None


def list_incidents(
    severity_filter: str = "ALL",
    security_only: bool = False,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return incidents newest-first, optionally filtered by severity or security flag."""
    init_db(db_path)
    query = "SELECT * FROM incidents WHERE 1=1"
    params: List[Any] = []

    if severity_filter != "ALL":
        query += " AND COALESCE(confirmed_severity, suggested_severity) = ?"
        params.append(severity_filter)

    if security_only:
        query += " AND is_security_incident = 1"

    query += " ORDER BY id DESC"

    with _connect(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [_row_to_dict(row) for row in rows]
