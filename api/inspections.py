from __future__ import annotations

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
    "scan_started", "module_started", "module_completed",
    "scan_completed", "scan_cancelled", "scan_error",
    "finding", "report_saved", "report_error",
}


def initialize_inspection_database(data_dir: str | Path) -> None:
    with get_connection(data_dir) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS inspections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            staff_license_id INTEGER NOT NULL,
            code_hash TEXT,
            code_expires_at INTEGER,
            session_token_hash TEXT,
            session_expires_at INTEGER,
            status TEXT NOT NULL DEFAULT 'created',
            consent_at INTEGER,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            last_sequence INTEGER NOT NULL DEFAULT 0
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS inspection_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            inspection_id INTEGER NOT NULL,
            sequence INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            UNIQUE(inspection_id, sequence),
            FOREIGN KEY(inspection_id) REFERENCES inspections(id)
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_inspections_staff ON inspections(staff_license_id, created_at DESC)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_inspection_events ON inspection_events(inspection_id, sequence)")


def _hash(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def create_inspection(data_dir: str | Path, staff_license_id: int) -> dict[str, Any]:
    now = int(time.time())
    raw_code = "-".join(secrets.token_hex(2).upper() for _ in range(3))
    with get_connection(data_dir) as db:
        cur = db.execute("""INSERT INTO inspections
            (staff_license_id, code_hash, code_expires_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)""",
            (staff_license_id, _hash(raw_code), now + CODE_TTL, now, now))
        inspection_id = cur.lastrowid
    return {"id": inspection_id, "code": raw_code, "expires_in": CODE_TTL, "status": "created"}


def redeem_inspection_code(data_dir: str | Path, code: str, consent: bool) -> dict[str, Any] | None:
    if not consent or not isinstance(code, str):
        return None
    now = int(time.time())
    session = secrets.token_urlsafe(36)
    with get_connection(data_dir) as db:
        row = db.execute("""SELECT * FROM inspections
            WHERE code_hash=? AND code_expires_at>=? AND status='created'""",
            (_hash(code.strip().upper()), now)).fetchone()
        if row is None:
            return None
        db.execute("""UPDATE inspections SET code_hash=NULL, code_expires_at=NULL,
            session_token_hash=?, session_expires_at=?, status='running', consent_at=?, updated_at=?
            WHERE id=? AND status='created'""",
            (_hash(session), now + SESSION_TTL, now, now, row['id']))
        return {"inspection_id": row['id'], "session_token": session, "expires_in": SESSION_TTL}


def _clean_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    allowed = {"message", "progress", "status", "module", "finding_count", "error_count", "engine_version", "summary"}
    clean = {}
    for key in allowed:
        value = payload.get(key)
        if isinstance(value, (str, int, float, bool)) or value is None:
            if isinstance(value, str):
                value = value[:500]
            clean[key] = value
        elif key == "summary" and isinstance(value, dict):
            clean[key] = {
                str(k)[:40]: max(0, min(100000, int(v)))
                for k, v in value.items()
                if k in {"green", "yellow", "red", "total"} and isinstance(v, (int, float))
            }
        elif key == "finding" and isinstance(value, dict):
            level = str(value.get("level", "yellow")).lower()
            if level not in {"yellow", "red"}:
                continue
            clean[key] = {
                "level": level,
                "code": str(value.get("code", ""))[:80],
                "title": str(value.get("title", "Hallazgo"))[:160],
                "description": str(value.get("description", ""))[:500],
                "path": str(value.get("path", ""))[:1000],
                "confidence": str(value.get("confidence", ""))[:30],
            }
    if "progress" in clean and isinstance(clean["progress"], (int, float)):
        clean["progress"] = max(0, min(100, clean["progress"]))
    return clean


def append_inspection_event(data_dir: str | Path, inspection_id: int, session_token: str,
                            sequence: int, event_type: str, payload: Any) -> tuple[bool, str]:
    if event_type not in ALLOWED_EVENTS:
        return False, "INVALID_EVENT_TYPE"
    if not isinstance(sequence, int) or sequence < 1:
        return False, "INVALID_SEQUENCE"
    import json
    now = int(time.time())
    with get_connection(data_dir) as db:
        row = db.execute("SELECT * FROM inspections WHERE id=?", (inspection_id,)).fetchone()
        if row is None or not row['session_token_hash'] or row['session_token_hash'] != _hash(session_token):
            return False, "INVALID_SESSION"
        if row['session_expires_at'] < now:
            return False, "SESSION_EXPIRED"
        if sequence != row['last_sequence'] + 1:
            return False, "SEQUENCE_MISMATCH"
        count = db.execute("SELECT COUNT(*) FROM inspection_events WHERE inspection_id=?", (inspection_id,)).fetchone()[0]
        if count >= MAX_EVENTS:
            return False, "EVENT_LIMIT_REACHED"
        db.execute("INSERT INTO inspection_events (inspection_id, sequence, event_type, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
                   (inspection_id, sequence, event_type, json.dumps(_clean_payload(payload), ensure_ascii=False), now))
        status = row['status']
        if event_type in {"scan_completed", "scan_cancelled", "scan_error"}:
            status = "completed" if event_type == "scan_completed" else ("cancelled" if event_type == "scan_cancelled" else "error")
        db.execute("UPDATE inspections SET last_sequence=?, updated_at=?, status=? WHERE id=?", (sequence, now, status, inspection_id))
    return True, "OK"


def list_inspections(data_dir: str | Path, staff_license_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 200))
    with get_connection(data_dir) as db:
        if staff_license_id is None:
            rows = db.execute("SELECT * FROM inspections ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        else:
            rows = db.execute("SELECT * FROM inspections WHERE staff_license_id=? ORDER BY created_at DESC LIMIT ?", (staff_license_id, limit)).fetchall()
    return [{"id": r['id'], "staff_license_id": r['staff_license_id'], "status": r['status'], "created_at": r['created_at'], "updated_at": r['updated_at'], "last_sequence": r['last_sequence']} for r in rows]


def get_inspection_events(data_dir: str | Path, inspection_id: int) -> list[dict[str, Any]]:
    import json
    with get_connection(data_dir) as db:
        rows = db.execute("SELECT sequence,event_type,payload_json,created_at FROM inspection_events WHERE inspection_id=? ORDER BY sequence", (inspection_id,)).fetchall()
    return [{"sequence": r['sequence'], "type": r['event_type'], "payload": json.loads(r['payload_json']), "created_at": r['created_at']} for r in rows]
