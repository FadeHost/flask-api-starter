
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time

from pathlib import Path
from typing import Any

from .security import get_connection


CODE_TTL = 15 * 60
SESSION_TTL = 4 * 60 * 60
MAX_EVENTS = 5000

ALLOWED_EVENTS = {
    "scan_started",
    "module_started",
    "module_completed",
    "scan_completed",
    "scan_cancelled",
    "scan_error",
    "finding",
    "findings_summary",
    "report_saved",
    "report_error",
}


# ==========================================================
# DATABASE
# ==========================================================

def initialize_inspection_database(data_dir: str | Path) -> None:
    with get_connection(data_dir) as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS inspections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                staff_license_id INTEGER NOT NULL DEFAULT 0,
                owner_username TEXT,
                code_hash TEXT,
                code_expires_at INTEGER,
                session_token_hash TEXT,
                session_expires_at INTEGER,
                status TEXT NOT NULL DEFAULT 'created',
                consent_at INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_sequence INTEGER NOT NULL DEFAULT 0
            )
        """)

        # Migración segura para instalaciones anteriores.
        columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(inspections)"
            ).fetchall()
        }

        if "owner_username" not in columns:
            db.execute(
                "ALTER TABLE inspections ADD COLUMN owner_username TEXT"
            )

        db.execute("""
            CREATE TABLE IF NOT EXISTS inspection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inspection_id INTEGER NOT NULL,
                sequence INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(inspection_id, sequence),
                FOREIGN KEY(inspection_id)
                    REFERENCES inspections(id)
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_inspections_staff
            ON inspections(staff_license_id, created_at DESC)
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_inspections_owner
            ON inspections(owner_username, created_at DESC)
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_inspection_events
            ON inspection_events(inspection_id, sequence)
        """)


# ==========================================================
# HELPERS
# ==========================================================

def _hash(value: str) -> str:
    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


def _inspection_dict(row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "staff_license_id": row["staff_license_id"],
        "owner_username": row["owner_username"],
        "status": row["status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "last_sequence": row["last_sequence"],
    }


# ==========================================================
# CREATE INSPECTIONS
# ==========================================================

def create_inspection(
    data_dir: str | Path,
    staff_license_id: int
) -> dict[str, Any]:
    """
    Crea un expediente propiedad de una licencia Staff.
    Se conserva esta función para compatibilidad.
    """

    now = int(time.time())

    raw_code = "-".join(
        secrets.token_hex(2).upper()
        for _ in range(3)
    )

    with get_connection(data_dir) as db:

        cursor = db.execute("""
            INSERT INTO inspections (
                staff_license_id,
                owner_username,
                code_hash,
                code_expires_at,
                created_at,
                updated_at
            )
            VALUES (?, NULL, ?, ?, ?, ?)
        """, (
            int(staff_license_id),
            _hash(raw_code),
            now + CODE_TTL,
            now,
            now,
        ))

        inspection_id = cursor.lastrowid

    return {
        "id": inspection_id,
        "code": raw_code,
        "expires_in": CODE_TTL,
        "status": "created",
        "owner_type": "staff",
    }


def create_owner_inspection(
    data_dir: str | Path,
    owner_username: str
) -> dict[str, Any]:
    """
    Crea un expediente propiedad exclusiva del Owner autenticado.
    """

    if not isinstance(owner_username, str) or not owner_username.strip():
        raise ValueError("INVALID_OWNER")

    owner_username = owner_username.strip()

    now = int(time.time())

    raw_code = "-".join(
        secrets.token_hex(2).upper()
        for _ in range(3)
    )

    with get_connection(data_dir) as db:

        cursor = db.execute("""
            INSERT INTO inspections (
                staff_license_id,
                owner_username,
                code_hash,
                code_expires_at,
                created_at,
                updated_at
            )
            VALUES (0, ?, ?, ?, ?, ?)
        """, (
            owner_username,
            _hash(raw_code),
            now + CODE_TTL,
            now,
            now,
        ))

        inspection_id = cursor.lastrowid

    return {
        "id": inspection_id,
        "code": raw_code,
        "expires_in": CODE_TTL,
        "status": "created",
        "owner_type": "owner",
    }


# ==========================================================
# REDEEM CODE
# ==========================================================

def redeem_inspection_code(
    data_dir: str | Path,
    code: str,
    consent: bool
) -> dict[str, Any] | None:

    if not consent or not isinstance(code, str):
        return None

    code = code.strip().upper()

    if not code:
        return None

    now = int(time.time())

    session = secrets.token_urlsafe(36)

    with get_connection(data_dir) as db:

        row = db.execute("""
            SELECT *
            FROM inspections
            WHERE code_hash = ?
              AND code_expires_at >= ?
              AND status = 'created'
        """, (
            _hash(code),
            now,
        )).fetchone()

        if row is None:
            return None

        cursor = db.execute("""
            UPDATE inspections
            SET
                code_hash = NULL,
                code_expires_at = NULL,
                session_token_hash = ?,
                session_expires_at = ?,
                status = 'running',
                consent_at = ?,
                updated_at = ?
            WHERE id = ?
              AND status = 'created'
        """, (
            _hash(session),
            now + SESSION_TTL,
            now,
            now,
            row["id"],
        ))

        if cursor.rowcount != 1:
            return None

        return {
            "inspection_id": row["id"],
            "session_token": session,
            "expires_in": SESSION_TTL,
        }


# ==========================================================
# EVENT PAYLOAD FILTER
# ==========================================================

def _clean_payload(payload: Any) -> dict[str, Any]:

    if not isinstance(payload, dict):
        return {}

    clean: dict[str, Any] = {}

    scalar_fields = {
        "message",
        "progress",
        "status",
        "module",
        "finding_count",
        "error_count",
        "engine_version",
    }

    for key in scalar_fields:

        if key not in payload:
            continue

        value = payload.get(key)

        if isinstance(value, (str, int, float, bool)) or value is None:

            if isinstance(value, str):
                value = value[:500]

            clean[key] = value

    # Resumen de clasificación.
    summary = payload.get("summary")

    if isinstance(summary, dict):

        clean["summary"] = {
            key: max(0, min(100000, int(value)))
            for key, value in summary.items()
            if key in {"green", "yellow", "red", "total"}
            and isinstance(value, (int, float))
        }

    # Hallazgo individual.
    finding = payload.get("finding")

    if isinstance(finding, dict):

        level = str(
            finding.get("level", "yellow")
        ).lower()

        if level in {"yellow", "red"}:

            clean["finding"] = {
                "level": level,
                "code": str(
                    finding.get("code", "")
                )[:80],
                "title": str(
                    finding.get("title", "Hallazgo")
                )[:160],
                "description": str(
                    finding.get("description", "")
                )[:500],
                "path": str(
                    finding.get("path", "")
                )[:1000],
                "confidence": str(
                    finding.get("confidence", "")
                )[:30],
            }

    if "progress" in clean:

        if isinstance(clean["progress"], (int, float)):

            clean["progress"] = max(
                0,
                min(100, clean["progress"])
            )

    return clean


# ==========================================================
# APPEND EVENT
# ==========================================================

def append_inspection_event(
    data_dir: str | Path,
    inspection_id: int,
    session_token: str,
    sequence: int,
    event_type: str,
    payload: Any,
) -> tuple[bool, str]:

    if event_type not in ALLOWED_EVENTS:
        return False, "INVALID_EVENT_TYPE"

    if not isinstance(sequence, int) or sequence < 1:
        return False, "INVALID_SEQUENCE"

    if not isinstance(session_token, str) or not session_token:
        return False, "INVALID_SESSION"

    now = int(time.time())

    with get_connection(data_dir) as db:

        row = db.execute("""
            SELECT *
            FROM inspections
            WHERE id = ?
        """, (
            inspection_id,
        )).fetchone()

        if row is None:
            return False, "INVALID_SESSION"

        stored_hash = row["session_token_hash"]

        if not stored_hash:
            return False, "INVALID_SESSION"

        if stored_hash != _hash(session_token):
            return False, "INVALID_SESSION"

        if row["session_expires_at"] is None:
            return False, "SESSION_EXPIRED"

        if row["session_expires_at"] < now:
            return False, "SESSION_EXPIRED"

        if sequence != row["last_sequence"] + 1:
            return False, "SEQUENCE_MISMATCH"

        count = db.execute("""
            SELECT COUNT(*)
            FROM inspection_events
            WHERE inspection_id = ?
        """, (
            inspection_id,
        )).fetchone()[0]

        if count >= MAX_EVENTS:
            return False, "EVENT_LIMIT_REACHED"

        clean_payload = _clean_payload(payload)

        db.execute("""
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
            json.dumps(
                clean_payload,
                ensure_ascii=False
            ),
            now,
        ))

        status = row["status"]

        if event_type == "scan_completed":
            status = "completed"

        elif event_type == "scan_cancelled":
            status = "cancelled"

        elif event_type == "scan_error":
            status = "error"

        db.execute("""
            UPDATE inspections
            SET
                last_sequence = ?,
                updated_at = ?,
                status = ?
            WHERE id = ?
        """, (
            sequence,
            now,
            status,
            inspection_id,
        ))

    return True, "OK"


# ==========================================================
# LIST STAFF INSPECTIONS
# ==========================================================

def list_inspections(
    data_dir: str | Path,
    staff_license_id: int | None = None,
    limit: int = 100
) -> list[dict[str, Any]]:

    limit = max(
        1,
        min(int(limit), 200)
    )

    if staff_license_id is None:
        return []

    with get_connection(data_dir) as db:

        rows = db.execute("""
            SELECT *
            FROM inspections
            WHERE staff_license_id = ?
              AND owner_username IS NULL
            ORDER BY created_at DESC
            LIMIT ?
        """, (
            int(staff_license_id),
            limit,
        )).fetchall()

    return [
        _inspection_dict(row)
        for row in rows
    ]


# ==========================================================
# LIST OWNER INSPECTIONS
# ==========================================================

def list_owner_inspections(
    data_dir: str | Path,
    owner_username: str,
    limit: int = 100
) -> list[dict[str, Any]]:

    limit = max(
        1,
        min(int(limit), 200)
    )

    if not isinstance(owner_username, str) or not owner_username.strip():
        return []

    owner_username = owner_username.strip()

    with get_connection(data_dir) as db:

        rows = db.execute("""
            SELECT *
            FROM inspections
            WHERE owner_username = ?
            ORDER BY created_at DESC
            LIMIT ?
        """, (
            owner_username,
            limit,
        )).fetchall()

    return [
        _inspection_dict(row)
        for row in rows
    ]


# ==========================================================
# INSPECTION OWNERSHIP
# ==========================================================

def get_inspection_owner(
    data_dir: str | Path,
    inspection_id: int
) -> dict[str, Any] | None:

    with get_connection(data_dir) as db:

        row = db.execute("""
            SELECT
                id,
                staff_license_id,
                owner_username
            FROM inspections
            WHERE id = ?
        """, (
            inspection_id,
        )).fetchone()

    if row is None:
        return None

    return {
        "id": row["id"],
        "staff_license_id": row["staff_license_id"],
        "owner_username": row["owner_username"],
    }


# ==========================================================
# GET EVENTS
# ==========================================================

def get_inspection_events(
    data_dir: str | Path,
    inspection_id: int
) -> list[dict[str, Any]]:

    with get_connection(data_dir) as db:

        rows = db.execute("""
            SELECT
                sequence,
                event_type,
                payload_json,
                created_at
            FROM inspection_events
            WHERE inspection_id = ?
            ORDER BY sequence
        """, (
            inspection_id,
        )).fetchall()

    events = []

    for row in rows:

        try:
            payload = json.loads(row["payload_json"])
        except (TypeError, ValueError):
            payload = {}

        events.append({
            "sequence": row["sequence"],
            "type": row["event_type"],
            "payload": payload,
            "created_at": row["created_at"],
        })

    return events
