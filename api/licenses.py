
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
import hmac

from pathlib import Path
from typing import Any

from .security import get_connection


# ==========================================================
# L9 SCANNER - LICENSE MANAGER
# ==========================================================

LICENSE_DURATIONS = {
    "24h": 24 * 60 * 60,
    "7d": 7 * 24 * 60 * 60,
    "30d": 30 * 24 * 60 * 60,
    "60d": 60 * 24 * 60 * 60,
    "90d": 90 * 24 * 60 * 60,
    "365d": 365 * 24 * 60 * 60,
    "permanent": None,
}


# ==========================================================
# DATABASE
# ==========================================================

def initialize_license_database(data_dir: str | Path) -> None:
    with get_connection(data_dir) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS licenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_hash TEXT NOT NULL UNIQUE,
                key_prefix TEXT NOT NULL,
                license_type TEXT NOT NULL,
                duration_seconds INTEGER,
                created_at INTEGER NOT NULL,
                created_by TEXT NOT NULL,
                activated_at INTEGER,
                expires_at INTEGER,
                device_hash TEXT,
                status TEXT NOT NULL DEFAULT 'active'
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_licenses_status
            ON licenses(status)
        """)


# ==========================================================
# HELPERS
# ==========================================================

def _hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _validate_device_id(device_id: str) -> bool:
    return (
        isinstance(device_id, str)
        and 20 <= len(device_id) <= 128
        and device_id.isascii()
    )


def _license_result(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "type": row["license_type"],
        "status": row["status"],
        "created_at": row["created_at"],
        "activated_at": row["activated_at"],
        "expires_at": row["expires_at"],
        "device_bound": row["device_hash"] is not None,
    }


# ==========================================================
# CREATE LICENSE
# ==========================================================

def create_license(
    data_dir: str | Path,
    license_type: str,
    created_by: str
) -> dict[str, Any]:

    if not isinstance(license_type, str) or license_type not in LICENSE_DURATIONS:
        raise ValueError("Invalid license type.")

    if not isinstance(created_by, str) or not created_by or len(created_by) > 100:
        raise ValueError("Invalid creator.")

    raw_key = "L9-" + secrets.token_urlsafe(32)
    key_hash = _hash_value(raw_key)
    key_prefix = raw_key[:11]

    now = int(time.time())
    duration = LICENSE_DURATIONS[license_type]

    with get_connection(data_dir) as connection:
        cursor = connection.execute("""
            INSERT INTO licenses (
                key_hash,
                key_prefix,
                license_type,
                duration_seconds,
                created_at,
                created_by
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            key_hash,
            key_prefix,
            license_type,
            duration,
            now,
            created_by
        ))

        license_id = cursor.lastrowid

    return {
        "id": license_id,
        "key": raw_key,
        "type": license_type,
        "created_at": now,
        "status": "active",
        "message": "Save this key now. It cannot be retrieved again."
    }


# ==========================================================
# ACTIVATE LICENSE
# Expiration starts on first activation.
# Resetting the device never extends expiration.
# ==========================================================

def activate_license(
    data_dir: str | Path,
    license_key: str,
    device_id: str
) -> dict[str, Any]:

    if not isinstance(license_key, str):
        return {"ok": False, "error": "INVALID_LICENSE"}

    license_key = license_key.strip()

    if not 20 <= len(license_key) <= 100:
        return {"ok": False, "error": "INVALID_LICENSE"}

    if not _validate_device_id(device_id):
        return {"ok": False, "error": "INVALID_DEVICE_ID"}

    key_hash = _hash_value(license_key)
    device_hash = _hash_value(device_id)
    now = int(time.time())

    connection = get_connection(data_dir)

    try:
        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute("""
            SELECT *
            FROM licenses
            WHERE key_hash = ?
        """, (key_hash,)).fetchone()

        if row is None:
            connection.rollback()
            return {"ok": False, "error": "LICENSE_NOT_FOUND"}

        if row["status"] != "active":
            connection.rollback()
            return {"ok": False, "error": "LICENSE_REVOKED"}

        # --------------------------------------------------
        # FIRST ACTIVATION
        # Bind the device and start the expiration countdown.
        # --------------------------------------------------

        if row["activated_at"] is None:
            duration = row["duration_seconds"]

            expires_at = (
                now + duration
                if duration is not None
                else None
            )

            connection.execute("""
                UPDATE licenses
                SET activated_at = ?,
                    expires_at = ?,
                    device_hash = ?
                WHERE id = ?
            """, (
                now,
                expires_at,
                device_hash,
                row["id"]
            ))

        # --------------------------------------------------
        # EXISTING LICENSE
        # Preserve original expiration and enforce binding.
        # --------------------------------------------------

        else:
            # Always check expiration first.
            if (
                row["expires_at"] is not None
                and row["expires_at"] <= now
            ):
                connection.rollback()
                return {
                    "ok": False,
                    "error": "LICENSE_EXPIRED"
                }

            # Owner reset the device binding.
            # Allow exactly this activation to bind a new device.
            if row["device_hash"] is None:
                connection.execute("""
                    UPDATE licenses
                    SET device_hash = ?
                    WHERE id = ?
                """, (
                    device_hash,
                    row["id"]
                ))

            # A different device is not allowed without a reset.
            elif row["device_hash"] != device_hash:
                connection.rollback()
                return {
                    "ok": False,
                    "error": "DEVICE_MISMATCH"
                }

        connection.commit()

        updated = connection.execute("""
            SELECT *
            FROM licenses
            WHERE id = ?
        """, (row["id"],)).fetchone()

        return {
            "ok": True,
            "license": _license_result(updated)
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ==========================================================
# LIST LICENSES
# ==========================================================

def list_licenses(
    data_dir: str | Path,
    limit: int = 100
) -> list[dict[str, Any]]:

    limit = max(1, min(int(limit), 500))

    with get_connection(data_dir) as connection:
        rows = connection.execute("""
            SELECT *
            FROM licenses
            ORDER BY created_at DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [
        {
            **_license_result(row),
            "key_prefix": row["key_prefix"],
            "created_by": row["created_by"],
        }
        for row in rows
    ]


# ==========================================================
# REVOKE LICENSE
# ==========================================================

def revoke_license(
    data_dir: str | Path,
    license_id: int
) -> bool:

    with get_connection(data_dir) as connection:
        cursor = connection.execute("""
            UPDATE licenses
            SET status = 'revoked'
            WHERE id = ? AND status = 'active'
        """, (license_id,))

    return cursor.rowcount > 0


# ==========================================================
# RESET DEVICE BINDING
# Does not restart or extend the expiration countdown.
# ==========================================================

def reset_device_binding(
    data_dir: str | Path,
    license_id: int
) -> bool:

    with get_connection(data_dir) as connection:
        cursor = connection.execute("""
            UPDATE licenses
            SET device_hash = NULL
            WHERE id = ? AND status = 'active'
        """, (license_id,))

    return cursor.rowcount > 0


# ==========================================================
# VALIDATE STAFF SESSION
# Checks the license against the database on every request.
# ==========================================================

def validate_license_session(
    data_dir: str | Path,
    license_id: int,
    device_hash: str
) -> dict[str, Any]:

    if (
        not isinstance(license_id, int)
        or isinstance(license_id, bool)
        or license_id <= 0
    ):
        return {"ok": False, "error": "INVALID_LICENSE"}

    if not isinstance(device_hash, str) or len(device_hash) != 64:
        return {"ok": False, "error": "INVALID_DEVICE_ID"}

    now = int(time.time())

    with get_connection(data_dir) as connection:
        row = connection.execute("""
            SELECT *
            FROM licenses
            WHERE id = ?
        """, (license_id,)).fetchone()

    if row is None:
        return {"ok": False, "error": "LICENSE_NOT_FOUND"}

    if row["status"] != "active":
        return {"ok": False, "error": "LICENSE_REVOKED"}

    if (
        row["expires_at"] is not None
        and row["expires_at"] <= now
    ):
        return {"ok": False, "error": "LICENSE_EXPIRED"}

    if row["device_hash"] is None:
        return {"ok": False, "error": "LICENSE_NOT_ACTIVATED"}

    if not hmac.compare_digest(row["device_hash"], device_hash):
        return {"ok": False, "error": "DEVICE_MISMATCH"}

    return {
        "ok": True,
        "license": _license_result(row)
    }

