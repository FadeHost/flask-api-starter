
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time

from pathlib import Path
from typing import Any

from .security import get_connection


# ==========================================================
# L9 SCANNER - INSPECTION SESSIONS
# Consent-based, scoped, time-limited inspection reporting.
# ==========================================================

CODE_LIFETIME = 15 * 60
SESSION_LIFETIME = 4 * 60 * 60
MAX_EVENTS_PER_SESSION = 5000
MAX_EVENT_BYTES = 16_000

ALLOWED_EVENT_TYPES = {
    "scan_started",
    "scan_progress",
    "module_started",
    "module_completed",
    "finding",
    "scan_completed",
    "scan_cancelled",
    "scan_error",
}

ALLOWED_SEVERITIES = {
    "info",
    "low",
    "medium",
    "high",
    "critical",
    "unknown",
}


# ==========================================================
# DATABASE
# ==========================================================

def initialize_inspection_database(data_dir: str | Path) -> None:
    with get_connection(data_dir) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS inspections (
                id TEXT PRIMARY KEY,
                code_hash TEXT NOT NULL UNIQUE,
                session_hash TEXT UNIQUE,
                staff_license_id INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                code_expires_at INTEGER NOT NULL,
                session_expires_at INTEGER,
                consent_at INTEGER,
                status TEXT NOT NULL DEFAULT 'waiting',
                last_sequence INTEGER NOT NULL DEFAULT 0
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_inspections_staff
            ON inspections(staff_license_id, created_at)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS inspection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inspection_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(inspection_id, sequence),
                FOREIGN KEY(inspection_id)
                    REFERENCES inspections(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_inspection_events
            ON inspection_events(inspection_id, sequence)
        """)


# ==========================================================
# HELPERS
# ==========================================================

def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _new_code() -> str:
    # 12 characters, grouped for easier manual entry.
    raw = secrets.token_hex(6).upper()
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def _inspection_id() -> str:
    return secrets.token_urlsafe(18)


def _public_inspection(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "status": row["status"],
        "created_at": row["created_at"],
        "consent_at": row["consent_at"],
        "session_expires_at": row["session_expires_at"],
        "last_sequence": row["last_sequence"],
    }


def _validate_payload(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None

    try:
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        return None

    if len(encoded.encode("utf-8")) > MAX_EVENT_BYTES:
        return None

    return payload


def _clean_event_payload(event_type: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    """
    Accept only explicitly defined, non-secret event fields.
    Do not transmit arbitrary environment data, credentials,
    tokens, browser data, or unrelated personal files.
    """

    if event_type not in ALLOWED_EVENT_TYPES:
        return None

    clean: dict[str, Any] = {}

    if event_type in {"scan_progress", "module_started", "module_completed"}:
        module = payload.get("module")
        message = payload.get("message")
        progress = payload.get("progress")

        if isinstance(module, str):
            clean["module"] = module[:80]

        if isinstance(message, str):
            clean["message"] = message[:300]

        if isinstance(progress, (int, float)) and not isinstance(progress, bool):
            clean["progress"] = max(0, min(100, float(progress)))

    elif event_type == "finding":
        title = payload.get("title")
        description = payload.get("description")
        severity = payload.get("severity")
        category = payload.get("category")
        confidence = payload.get("confidence")
        evidence = payload.get("evidence")

        if not isinstance(title, str) or not title.strip():
            return None

        if not isinstance(description, str):
            return None

        if severity not in ALLOWED_SEVERITIES:
            severity = "unknown"

        clean["title"] = title[:180]
        clean["description"] = description[:1200]
        clean["severity"] = severity

        if isinstance(category, str):
            clean["category"] = category[:80]

        if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
            clean["confidence"] = max(0, min(100, float(confidence)))

        # Evidence must be a short, explicitly selected technical summary.
        # Do not put complete files, memory dumps, or arbitrary paths here.
        if isinstance(evidence, str):
            clean["evidence"] = evidence[:1000]

    elif event_type in {"scan_error"}:
        message = payload.get("message")
        if isinstance(message, str):
            clean["message"] = message[:500]

    elif event_type in {"scan_started", "scan_completed", "scan_cancelled"}:
        summary = payload.get("summary")
        if isinstance(summary, dict):
            allowed_summary = {}

            for key in ("modules_completed", "findings_total", "duration_seconds"):
                value = summary.get(key)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    allowed_summary[key] = max(0, min(1_000_000, value))

            clean["summary"] = allowed_summary

    return clean


# ==========================================================
# STAFF - CREATE INSPECTION
# ==========================================================

def create_inspection(
    data_dir: str | Path,
    staff_license_id: int,
) -> dict[str, Any]:

    if (
        not isinstance(staff_license_id, int)
        or isinstance(staff_license_id, bool)
        or staff_license_id <= 0
    ):
        raise ValueError("Invalid Staff license.")

    now = int(time.time())
    code = _new_code()
    inspection_id = _inspection_id()

    with get_connection(data_dir) as connection:
        connection.execute("""
            INSERT INTO inspections (
                id,
                code_hash,
                staff_license_id,
                created_at,
                code_expires_at,
                status
            )
            VALUES (?, ?, ?, ?, ?, 'waiting')
        """, (
            inspection_id,
            _hash(code),
            staff_license_id,
            now,
            now + CODE_LIFETIME,
        ))

    return {
        "id": inspection_id,
        "code": code,
        "status": "waiting",
        "created_at": now,
        "code_expires_at": now + CODE_LIFETIME,
    }


# ==========================================================
# PORTABLE - REDEEM CODE AFTER CONSENT
# ==========================================================

def redeem_inspection_code(
    data_dir: str | Path,
    code: str,
    consent: bool,
) -> dict[str, Any]:

    if consent is not True:
        return {"ok": False, "error": "CONSENT_REQUIRED"}

    if not isinstance(code, str):
        return {"ok": False, "error": "INVALID_CODE"}

    normalized = code.strip().upper()

    if len(normalized) != 14:
        return {"ok": False, "error": "INVALID_CODE"}

    now = int(time.time())
    session_token = secrets.token_urlsafe(36)

    with get_connection(data_dir) as connection:
        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute("""
            SELECT *
            FROM inspections
            WHERE code_hash = ?
        """, (_hash(normalized),)).fetchone()

        if row is None:
            connection.rollback()
            return {"ok": False, "error": "CODE_NOT_FOUND"}

        if row["status"] != "waiting":
            connection.rollback()
            return {"ok": False, "error": "CODE_ALREADY_USED"}

        if row["code_expires_at"] <= now:
            connection.execute("""
                UPDATE inspections
                SET status = 'expired'
                WHERE id = ?
            """, (row["id"],))
            connection.commit()
            return {"ok": False, "error": "CODE_EXPIRED"}

        session_expires_at = now + SESSION_LIFETIME

        connection.execute("""
            UPDATE inspections
            SET session_hash = ?,
                consent_at = ?,
                session_expires_at = ?,
                status = 'running'
            WHERE id = ?
        """, (
            _hash(session_token),
            now,
            session_expires_at,
            row["id"],
        ))

        connection.commit()

    return {
        "ok": True,
        "inspection_id": row["id"],
        "session_token": session_token,
        "session_expires_at": session_expires_at,
        "message": "Consent recorded. Inspection session created.",
    }


# ==========================================================
# PORTABLE - APPEND EVENT
# ==========================================================

def append_inspection_event(
    data_dir: str | Path,
    inspection_id: str,
    session_token: str,
    sequence: int,
    event_type: str,
    payload: Any,
) -> dict[str, Any]:

    if not isinstance(inspection_id, str) or not 8 <= len(inspection_id) <= 100:
        return {"ok": False, "error": "INVALID_INSPECTION"}

    if not isinstance(session_token, str) or not 20 <= len(session_token) <= 200:
        return {"ok": False, "error": "INVALID_SESSION"}

    if (
        not isinstance(sequence, int)
        or isinstance(sequence, bool)
        or sequence <= 0
    ):
        return {"ok": False, "error": "INVALID_SEQUENCE"}

    if not isinstance(event_type, str):
        return {"ok": False, "error": "INVALID_EVENT_TYPE"}

    valid_payload = _validate_payload(payload)
    if valid_payload is None:
        return {"ok": False, "error": "INVALID_PAYLOAD"}

    clean_payload = _clean_event_payload(event_type, valid_payload)
    if clean_payload is None:
        return {"ok": False, "error": "EVENT_NOT_ALLOWED"}

    now = int(time.time())

    with get_connection(data_dir) as connection:
        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute("""
            SELECT *
            FROM inspections
            WHERE id = ?
        """, (inspection_id,)).fetchone()

        if row is None:
            connection.rollback()
            return {"ok": False, "error": "INSPECTION_NOT_FOUND"}

        if row["status"] != "running":
            connection.rollback()
            return {"ok": False, "error": "INSPECTION_NOT_RUNNING"}

        if row["session_expires_at"] is None or row["session_expires_at"] <= now:
            connection.execute("""
                UPDATE inspections
                SET status = 'expired'
                WHERE id = ?
            """, (inspection_id,))
            connection.commit()
            return {"ok": False, "error": "SESSION_EXPIRED"}

        if not secrets.compare_digest(
            row["session_hash"] or "",
            _hash(session_token),
        ):
            connection.rollback()
            return {"ok": False, "error": "INVALID_SESSION"}

        if sequence != row["last_sequence"] + 1:
            connection.rollback()
            return {
                "ok": False,
                "error": "INVALID_SEQUENCE",
                "expected_sequence": row["last_sequence"] + 1,
            }

        if sequence > MAX_EVENTS_PER_SESSION:
            connection.rollback()
            return {"ok": False, "error": "EVENT_LIMIT_REACHED"}

        connection.execute("""
            INSERT INTO inspection_events (
                inspection_id,
                sequence,
                event_type,
                payload_json,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            inspection_id,
            sequence,
            event_type,
            json.dumps(clean_payload, ensure_ascii=False),
            now,
        ))

        new_status = row["status"]

        if event_type == "scan_completed":
            new_status = "completed"
        elif event_type == "scan_cancelled":
            new_status = "cancelled"
        elif event_type == "scan_error":
            new_status = "error"

        connection.execute("""
            UPDATE inspections
            SET last_sequence = ?,
                status = ?
            WHERE id = ?
        """, (sequence, new_status, inspection_id))

        connection.commit()

    return {
        "ok": True,
        "inspection_id": inspection_id,
        "sequence": sequence,
        "status": new_status,
        "received_at": now,
    }


# ==========================================================
# STAFF / OWNER - LIST INSPECTIONS
# ==========================================================

def list_inspections(
    data_dir: str | Path,
    staff_license_id: int | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:

    limit = max(1, min(int(limit), 200))

    with get_connection(data_dir) as connection:
        if staff_license_id is None:
            rows = connection.execute("""
                SELECT *
                FROM inspections
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,)).fetchall()
        else:
            rows = connection.execute("""
                SELECT *
                FROM inspections
                WHERE staff_license_id = ?
                ORDER BY created_at DESC
                LIMIT ?
            """, (staff_license_id, limit)).fetchall()

    return [_public_inspection(row) for row in rows]


# ==========================================================
# STAFF / OWNER - READ EVENTS
# ==========================================================

def get_inspection_events(
    data_dir: str | Path,
    inspection_id: str,
    staff_license_id: int | None = None,
    after_sequence: int = 0,
    limit: int = 250,
) -> dict[str, Any] | None:

    if not isinstance(inspection_id, str):
        return None

    after_sequence = max(0, int(after_sequence))
    limit = max(1, min(int(limit), 500))

    with get_connection(data_dir) as connection:
        if staff_license_id is None:
            inspection = connection.execute("""
                SELECT *
                FROM inspections
                WHERE id = ?
            """, (inspection_id,)).fetchone()
        else:
            inspection = connection.execute("""
                SELECT *
                FROM inspections
                WHERE id = ? AND staff_license_id = ?
            """, (inspection_id, staff_license_id)).fetchone()

        if inspection is None:
            return None

        rows = connection.execute("""
            SELECT sequence, event_type, payload_json, created_at
            FROM inspection_events
            WHERE inspection_id = ? AND sequence > ?
            ORDER BY sequence ASC
            LIMIT ?
        """, (
            inspection_id,
            after_sequence,
            limit,
        )).fetchall()

    events = []

    for row in rows:
        try:
            payload = json.loads(row["payload_json"])
        except (ValueError, TypeError):
            payload = {}

        events.append({
            "sequence": row["sequence"],
            "type": row["event_type"],
            "payload": payload,
            "created_at": row["created_at"],
        })

    return {
        "inspection": _public_inspection(inspection),
        "events": events,
        "next_sequence": (
            events[-1]["sequence"]
            if events
            else after_sequence
        ),
    }
