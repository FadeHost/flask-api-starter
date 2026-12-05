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
    "scan_started", "module_started", "module_completed",
    "scan_completed", "scan_cancelled", "scan_error",
    "finding", "findings_summary", "report_saved", "report_error",
}


def initialize_inspection_database(data_dir: str | Path) -> None:
    with get_connection(data_dir) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS inspections (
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
        )""")
        columns = {row[1] for row in db.execute("PRAGMA table_info(inspections)").fetchall()}
        if "owner_username" not in columns:
            db.execute("ALTER TABLE inspections ADD COLUMN owner_username TEXT")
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
        db.execute("CREATE INDEX IF NOT EXISTS idx_inspections_owner ON inspections(owner_username, created_at DESC)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_inspection_events ON inspection_events(inspection_id, sequence)")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _new_code() -> str:
    return "-".join(secrets.token_hex(2).upper() for _ in range(3))


def create_inspection(data_dir: str | Path, staff_license_id: int) -> dict[str, Any]:
    now = int(time.time())
    raw_code = _new_code()
    with get_connection(data_dir) as db:
        cur = db.execute(
            "INSERT INTO inspections (staff_license_id, owner_username, code_hash, code_expires_at, created_at, updated_at) VALUES (?, NULL, ?, ?, ?, ?)",
            (int(staff_license_id), _hash(raw_code), now + CODE_TTL, now, now),
        )
        inspection_id = cur.lastrowid
    return {"id": inspection_id, "code": raw_code, "expires_in": CODE_TTL, "status": "created"}


def create_owner_inspection(data_dir: str | Path, owner_username: str) -> dict[str, Any]:
    if not isinstance(owner_username, str) or not owner_username.strip():
        raise ValueError("OWNER_REQUIRED")
    now = int(time.time())
    raw_code = _new_code()
    with get_connection(data_dir) as db:
        cur = db.execute(
            "INSERT INTO inspections (staff_license_id, owner_username, code_hash, code_expires_at, created_at, updated_at) VALUES (0, ?, ?, ?, ?, ?)",
            (owner_username.strip(), _hash(raw_code), now + CODE_TTL, now, now),
        )
        inspection_id = cur.lastrowid
    return {"id": inspection_id, "code": raw_code, "expires_in": CODE_TTL, "status": "created"}


def redeem_inspection_code(data_dir: str | Path, code: str, consent: bool) -> dict[str, Any] | None:
    if consent is not True or not isinstance(code, str) or not code.strip():
        return None
    now = int(time.time())
    session = secrets.token_urlsafe(36)
    with get_connection(data_dir) as db:
        row = db.execute(
            "SELECT * FROM inspections WHERE code_hash=? AND code_expires_at>=? AND status='created'",
            (_hash(code.strip().upper()), now),
        ).fetchone()
        if row is None:
            return None
        changed = db.execute(
            "UPDATE inspections SET code_hash=NULL, code_expires_at=NULL, session_token_hash=?, session_expires_at=?, status='running', consent_at=?, updated_at=? WHERE id=? AND status='created'",
            (_hash(session), now + SESSION_TTL, now, now, row["id"]),
        ).rowcount
        if not changed:
            return None
        return {"inspection_id": row["id"], "session_token": session, "expires_in": SESSION_TTL}


def _clean_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    clean: dict[str, Any] = {}
    for key in ("message", "progress", "status", "module", "finding_count", "error_count",
                "process_count", "file_count", "hashes_generated", "valid_signatures",
                "analyzed_files", "anomaly_observations", "engine_version"):
        value = payload.get(key)
        if isinstance(value, (str, int, float, bool)) or value is None:
            clean[key] = value[:500] if isinstance(value, str) else value
    summary = payload.get("summary")
    if isinstance(summary, dict):
        clean_summary = {
            key: max(0, min(100000, int(value)))
            for key, value in summary.items()
            if key in {"green", "yellow", "red", "total"} and isinstance(value, (int, float))
        }
        items = summary.get("green_items", [])
        if isinstance(items, list):
            safe_items = []
            for item in items[:500]:
                if not isinstance(item, dict) or str(item.get("level", "")).lower() != "green":
                    continue
                safe_items.append({
                    "level": "green",
                    "code": str(item.get("code", ""))[:80],
                    "title": str(item.get("title", "Archivo revisado"))[:160],
                    "description": str(item.get("description", ""))[:300],
                    "path": str(item.get("path", ""))[:1000],
                    "confidence": str(item.get("confidence", "INFORMATIVO"))[:30],
                })
            clean_summary["green_items"] = safe_items
            clean_summary["green_items_truncated"] = bool(summary.get("green_items_truncated")) or len(items) > 500
        clean["summary"] = clean_summary
    finding = payload.get("finding")
    if isinstance(finding, dict):
        level = str(finding.get("level", "yellow")).lower()
        if level in {"green", "yellow", "red"}:
            clean["finding"] = {
                "level": level,
                "code": str(finding.get("code", ""))[:80],
                "title": str(finding.get("title", "Hallazgo"))[:160],
                "description": str(finding.get("description", ""))[:500],
                "path": str(finding.get("path", ""))[:1000],
                "confidence": str(finding.get("confidence", ""))[:30],
            }
    if isinstance(clean.get("progress"), (int, float)):
        clean["progress"] = max(0, min(100, clean["progress"]))
    return clean


def append_inspection_event(data_dir: str | Path, inspection_id: int, session_token: str,
                            sequence: int, event_type: str, payload: Any) -> tuple[bool, str]:
    if event_type not in ALLOWED_EVENTS:
        return False, "INVALID_EVENT_TYPE"
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        return False, "INVALID_SEQUENCE"
    if not isinstance(session_token, str) or not session_token:
        return False, "INVALID_SESSION"
    now = int(time.time())
    with get_connection(data_dir) as db:
        row = db.execute("SELECT * FROM inspections WHERE id=?", (inspection_id,)).fetchone()
        if row is None or not row["session_token_hash"] or row["session_token_hash"] != _hash(session_token):
            return False, "INVALID_SESSION"
        if not row["session_expires_at"] or row["session_expires_at"] < now:
            return False, "SESSION_EXPIRED"
        if sequence != row["last_sequence"] + 1:
            return False, "SEQUENCE_MISMATCH"
        count = db.execute("SELECT COUNT(*) FROM inspection_events WHERE inspection_id=?", (inspection_id,)).fetchone()[0]
        if count >= MAX_EVENTS:
            return False, "EVENT_LIMIT_REACHED"
        db.execute(
            "INSERT INTO inspection_events (inspection_id, sequence, event_type, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (inspection_id, sequence, event_type, json.dumps(_clean_payload(payload), ensure_ascii=False), now),
        )
        status = row["status"]
        if event_type in {"scan_completed", "scan_cancelled", "scan_error"}:
            status = {"scan_completed": "completed", "scan_cancelled": "cancelled", "scan_error": "error"}[event_type]
        db.execute("UPDATE inspections SET last_sequence=?, updated_at=?, status=? WHERE id=?", (sequence, now, status, inspection_id))
    return True, "OK"


def list_inspections(data_dir: str | Path, staff_license_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
    if staff_license_id is None:
        return []
    limit = max(1, min(int(limit), 200))
    with get_connection(data_dir) as db:
        rows = db.execute(
            "SELECT * FROM inspections WHERE staff_license_id=? AND owner_username IS NULL ORDER BY created_at DESC LIMIT ?",
            (int(staff_license_id), limit),
        ).fetchall()
    return [_inspection_summary(row) for row in rows]


def list_owner_inspections(data_dir: str | Path, owner_username: str, limit: int = 100) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 200))
    with get_connection(data_dir) as db:
        rows = db.execute(
            "SELECT * FROM inspections WHERE owner_username=? ORDER BY created_at DESC LIMIT ?",
            (owner_username, limit),
        ).fetchall()
    return [_inspection_summary(row) for row in rows]


def _inspection_summary(row) -> dict[str, Any]:
    return {
        "id": row["id"], "staff_license_id": row["staff_license_id"],
        "owner_username": row["owner_username"], "status": row["status"],
        "created_at": row["created_at"], "updated_at": row["updated_at"],
        "last_sequence": row["last_sequence"],
    }


def get_inspection_owner(data_dir: str | Path, inspection_id: int) -> dict[str, Any] | None:
    with get_connection(data_dir) as db:
        row = db.execute("SELECT staff_license_id, owner_username FROM inspections WHERE id=?", (inspection_id,)).fetchone()
    return dict(row) if row else None


def get_inspection_events(data_dir: str | Path, inspection_id: int) -> list[dict[str, Any]]:
    with get_connection(data_dir) as db:
        rows = db.execute(
            "SELECT sequence,event_type,payload_json,created_at FROM inspection_events WHERE inspection_id=? ORDER BY sequence",
            (inspection_id,),
        ).fetchall()
    return [{"sequence": row["sequence"], "type": row["event_type"], "payload": json.loads(row["payload_json"]), "created_at": row["created_at"]} for row in rows]


def revoke_inspection(
    data_dir: str | Path,
    inspection_id: int,
    *,
    staff_license_id: int | None = None,
    owner_username: str | None = None,
) -> tuple[bool, str]:
    """Desactiva un código aún no canjeado, respetando el propietario."""
    if (staff_license_id is None) == (owner_username is None):
        return False, "INVALID_OWNER_SCOPE"
    with get_connection(data_dir) as db:
        row = db.execute("SELECT * FROM inspections WHERE id=?", (int(inspection_id),)).fetchone()
        if row is None:
            return False, "INSPECTION_NOT_FOUND"
        if staff_license_id is not None:
            if row["owner_username"] is not None or int(row["staff_license_id"]) != int(staff_license_id):
                return False, "FORBIDDEN"
        else:
            if row["owner_username"] != owner_username:
                return False, "FORBIDDEN"
        if row["status"] != "created" or not row["code_hash"]:
            return False, "CODE_ALREADY_USED_OR_NOT_ACTIVE"
        db.execute(
            "UPDATE inspections SET status='revoked', code_hash=NULL, code_expires_at=NULL, updated_at=? WHERE id=? AND status='created'",
            (int(time.time()), int(inspection_id)),
        )
    return True, "REVOKED"
