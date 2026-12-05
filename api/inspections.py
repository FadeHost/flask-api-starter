
from __future__ import annotations

import hashlib
import json
import secrets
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


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def initialize_inspection_database(data_dir: str | Path):
    with get_connection(data_dir) as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS inspections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                staff_license_id INTEGER,
                owner_id TEXT,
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

        columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(inspections)"
            ).fetchall()
        }

        if "owner_id" not in columns:
            db.execute(
                "ALTER TABLE inspections ADD COLUMN owner_id TEXT"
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
            ON inspections(owner_id, created_at DESC)
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_inspection_events
            ON inspection_events(inspection_id, sequence)
        """)


def _create(data_dir, staff_license_id=None, owner_id=None):

    now = int(time.time())

    code = "-".join(
        secrets.token_hex(2).upper()
        for _ in range(3)
    )

    with get_connection(data_dir) as db:

        cur = db.execute("""
            INSERT INTO inspections (
                staff_license_id,
                owner_id,
                code_hash,
                code_expires_at,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            staff_license_id,
            owner_id,
            _hash(code),
            now + CODE_TTL,
            now,
            now
        ))

        inspection_id = cur.lastrowid

    return {
        "id": inspection_id,
        "code": code,
        "expires_in": CODE_TTL,
        "status": "created"
    }


def create_inspection(data_dir, staff_license_id):
    return _create(
        data_dir,
        staff_license_id=int(staff_license_id)
    )


def create_owner_inspection(data_dir, owner_id):
    return _create(
        data_dir,
        owner_id=str(owner_id)
    )


def redeem_inspection_code(data_dir, code, consent):

    if not consent or not isinstance(code, str):
        return None

    now = int(time.time())
    session = secrets.token_urlsafe(36)

    with get_connection(data_dir) as db:

        row = db.execute("""
            SELECT *
            FROM inspections
            WHERE code_hash=?
              AND code_expires_at>=?
              AND status='created'
        """, (
            _hash(code.strip().upper()),
            now
        )).fetchone()

        if row is None:
            return None

        updated = db.execute("""
            UPDATE inspections
            SET code_hash=NULL,
                code_expires_at=NULL,
                session_token_hash=?,
                session_expires_at=?,
                status='running',
                consent_at=?,
                updated_at=?
            WHERE id=? AND status='created'
        """, (
            _hash(session),
            now + SESSION_TTL,
            now,
            now,
            row["id"]
        ))

        if updated.rowcount != 1:
            return None

        return {
            "inspection_id": row["id"],
            "session_token": session,
            "expires_in": SESSION_TTL
        }


def _clean_payload(payload: Any) -> dict:

    if not isinstance(payload, dict):
        return {}

    clean = {}

    for key in (
        "message",
        "progress",
        "status",
        "module",
        "finding_count",
        "error_count",
        "engine_version"
    ):

        value = payload.get(key)

        if isinstance(value, (str, int, float, bool)) or value is None:

            if isinstance(value, str):
                value = value[:500]

            clean[key] = value

    progress = clean.get("progress")

    if isinstance(progress, (int, float)):
        clean["progress"] = max(
            0,
            min(100, progress)
        )

    summary = payload.get("summary")

    if isinstance(summary, dict):

        clean["summary"] = {
            key: max(0, min(100000, int(value)))
            for key, value in summary.items()
            if key in {"green", "yellow", "red", "total"}
            and isinstance(value, (int, float))
        }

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

    return clean


def append_inspection_event(
    data_dir,
    inspection_id,
    session_token,
    sequence,
    event_type,
    payload
):

    if event_type not in ALLOWED_EVENTS:
        return False, "INVALID_EVENT_TYPE"

    if not isinstance(sequence, int) or sequence < 1:
        return False, "INVALID_SEQUENCE"

    now = int(time.time())

    with get_connection(data_dir) as db:

        row = db.execute("""
            SELECT *
            FROM inspections
            WHERE id=?
        """, (inspection_id,)).fetchone()

        if (
            row is None
            or not row["session_token_hash"]
            or row["session_token_hash"] != _hash(
                str(session_token)
            )
        ):
            return False, "INVALID_SESSION"

        if row["session_expires_at"] < now:
            return False, "SESSION_EXPIRED"

        if sequence != row["last_sequence"] + 1:
            return False, "SEQUENCE_MISMATCH"

        count = db.execute("""
            SELECT COUNT(*)
            FROM inspection_events
            WHERE inspection_id=?
        """, (inspection_id,)).fetchone()[0]

        if count >= MAX_EVENTS:
            return False, "EVENT_LIMIT_REACHED"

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
                _clean_payload(payload),
                ensure_ascii=False
            ),
            now
        ))

        status = row["status"]

        if event_type in {
            "scan_completed",
            "scan_cancelled",
            "scan_error"
        }:

            status = {
                "scan_completed": "completed",
                "scan_cancelled": "cancelled",
                "scan_error": "error"
            }[event_type]

        db.execute("""
            UPDATE inspections
            SET last_sequence=?,
                updated_at=?,
                status=?
            WHERE id=?
        """, (
            sequence,
            now,
            status,
            inspection_id
        ))

    return True, "OK"


def list_inspections(
    data_dir,
    staff_license_id=None,
    owner_id=None,
    limit=100
):

    limit = max(1, min(int(limit), 200))

    with get_connection(data_dir) as db:

        if owner_id is not None:

            rows = db.execute("""
                SELECT *
                FROM inspections
                WHERE owner_id=?
                ORDER BY created_at DESC
                LIMIT ?
            """, (
                str(owner_id),
                limit
            )).fetchall()

        elif staff_license_id is not None:

            rows = db.execute("""
                SELECT *
                FROM inspections
                WHERE staff_license_id=?
                ORDER BY created_at DESC
                LIMIT ?
            """, (
                int(staff_license_id),
                limit
            )).fetchall()

        else:
            return []

    return [
        {
            "id": row["id"],
            "staff_license_id": row["staff_license_id"],
            "owner_id": row["owner_id"],
            "status": row["status"],
            "consent": row["consent_at"] is not None,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "last_sequence": row["last_sequence"]
        }
        for row in rows
    ]


def get_inspection_events(data_dir, inspection_id):

    with get_connection(data_dir) as db:

        rows = db.execute("""
            SELECT sequence, event_type, payload_json, created_at
            FROM inspection_events
            WHERE inspection_id=?
            ORDER BY sequence
        """, (inspection_id,)).fetchall()

    return [
        {
            "sequence": row["sequence"],
            "type": row["event_type"],
            "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"]
        }
        for row in rows
    ]
