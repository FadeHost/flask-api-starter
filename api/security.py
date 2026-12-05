
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time

from pathlib import Path
from typing import Any


# ==========================================================
# L9 SCANNER - SECURITY CORE
# ==========================================================

TOKEN_LIFETIME = 60 * 60  # 1 hora
LOGIN_WINDOW = 15 * 60    # 15 minutos
MAX_LOGIN_ATTEMPTS = 5


# ==========================================================
# DATABASE
# ==========================================================

def get_database_path(data_dir: str | Path) -> Path:
    directory = Path(data_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "l9scanner.sqlite3"


def get_connection(data_dir: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(
        get_database_path(data_dir),
        timeout=10
    )
    connection.row_factory = sqlite3.Row
    return connection


def initialize_security_database(data_dir: str | Path) -> None:
    with get_connection(data_dir) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL,
                attempted_at INTEGER NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_login_attempts
            ON login_attempts(fingerprint, attempted_at)
        """)


# ==========================================================
# PASSWORD VERIFICATION
# Compatible with the existing scrypt hash format.
# ==========================================================

def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        algorithm, n, r, p, salt_hex, expected_hex = (
            encoded_hash.split("$")
        )

        if algorithm != "scrypt":
            return False

        n = int(n)
        r = int(r)
        p = int(p)

        if (n, r, p) != (32768, 8, 1):
            return False

        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)

        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=67108864
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError, MemoryError):
        return False


def verify_owner_credentials(
    username: str,
    password: str
) -> bool:
    configured_username = os.environ.get("OWNER_USERNAME", "")
    configured_hash = os.environ.get("OWNER_PASSWORD_HASH", "")

    if not configured_username or not configured_hash:
        return False

    username_valid = hmac.compare_digest(
        username.encode("utf-8"),
        configured_username.encode("utf-8")
    )

    password_valid = verify_password(password, configured_hash)

    return username_valid and password_valid


# ==========================================================
# LOGIN RATE LIMITING
# ==========================================================

def get_client_fingerprint(remote_address: str) -> str:
    return hashlib.sha256(
        remote_address.encode("utf-8")
    ).hexdigest()


def login_is_allowed(
    data_dir: str | Path,
    fingerprint: str
) -> tuple[bool, int]:
    now = int(time.time())
    cutoff = now - LOGIN_WINDOW

    with get_connection(data_dir) as connection:
        connection.execute(
            "DELETE FROM login_attempts WHERE attempted_at < ?",
            (cutoff,)
        )

        row = connection.execute("""
            SELECT COUNT(*) AS total, MIN(attempted_at) AS first_attempt
            FROM login_attempts
            WHERE fingerprint = ? AND attempted_at >= ?
        """, (fingerprint, cutoff)).fetchone()

    total = row["total"]

    if total < MAX_LOGIN_ATTEMPTS:
        return True, 0

    retry_after = max(
        1,
        LOGIN_WINDOW - (now - row["first_attempt"])
    )

    return False, retry_after


def register_failed_login(
    data_dir: str | Path,
    fingerprint: str
) -> None:
    with get_connection(data_dir) as connection:
        connection.execute("""
            INSERT INTO login_attempts (fingerprint, attempted_at)
            VALUES (?, ?)
        """, (fingerprint, int(time.time())))


def clear_login_attempts(
    data_dir: str | Path,
    fingerprint: str
) -> None:
    with get_connection(data_dir) as connection:
        connection.execute(
            "DELETE FROM login_attempts WHERE fingerprint = ?",
            (fingerprint,)
        )


# ==========================================================
# SIGNED ACCESS TOKENS
# ==========================================================

def _encode_base64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _decode_base64(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def create_owner_token() -> str:
    secret = os.environ.get("SECRET_KEY", "")

    if len(secret) < 32:
        raise RuntimeError("SECRET_KEY is missing or too short.")

    now = int(time.time())

    payload = {
        "sub": os.environ["OWNER_USERNAME"],
        "role": "owner",
        "iat": now,
        "exp": now + TOKEN_LIFETIME
    }

    encoded_payload = _encode_base64(
        json.dumps(
            payload,
            separators=(",", ":")
        ).encode("utf-8")
    )

    signature = hmac.new(
        secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256
    ).digest()

    return encoded_payload + "." + _encode_base64(signature)


def verify_access_token(token: str) -> dict[str, Any] | None:
    secret = os.environ.get("SECRET_KEY", "")

    if len(secret) < 32:
        return None

    try:
        encoded_payload, encoded_signature = token.split(".", 1)

        expected_signature = hmac.new(
            secret.encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256
        ).digest()

        supplied_signature = _decode_base64(encoded_signature)

        if not hmac.compare_digest(
            expected_signature,
            supplied_signature
        ):
            return None

        payload = json.loads(
            _decode_base64(encoded_payload).decode("utf-8")
        )

        if payload.get("role") != "owner":
            return None

        if not isinstance(payload.get("exp"), int):
            return None

        if payload["exp"] <= int(time.time()):
            return None

        if payload.get("sub") != os.environ.get("OWNER_USERNAME"):
            return None

        return payload

    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeDecodeError,
        json.JSONDecodeError
    ):
        return None


# ==========================================================
# STAFF SESSIONS - LICENSE BASED
# ==========================================================

def create_staff_token(license_id: int, device_id: str) -> str:
    """Create a signed session token for a licensed Staff device."""
    secret = os.environ.get("SECRET_KEY", "")

    if len(secret) < 32:
        raise RuntimeError("SECRET_KEY is missing or too short.")

    if not isinstance(license_id, int) or license_id <= 0:
        raise ValueError("Invalid license ID.")

    if not isinstance(device_id, str) or not device_id:
        raise ValueError("Invalid device ID.")

    now = int(time.time())
    device_hash = hashlib.sha256(
        device_id.encode("utf-8")
    ).hexdigest()

    payload = {
        "sub": f"license:{license_id}",
        "role": "staff",
        "license_id": license_id,
        "device_hash": device_hash,
        "iat": now,
        "exp": now + TOKEN_LIFETIME
    }

    encoded_payload = _encode_base64(
        json.dumps(
            payload,
            separators=(",", ":")
        ).encode("utf-8")
    )

    signature = hmac.new(
        secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256
    ).digest()

    return encoded_payload + "." + _encode_base64(signature)


def verify_staff_token(token: str) -> dict[str, Any] | None:
    """Verify a Staff session token without accepting Owner tokens."""
    secret = os.environ.get("SECRET_KEY", "")

    if len(secret) < 32 or not isinstance(token, str):
        return None

    try:
        encoded_payload, encoded_signature = token.split(".", 1)

        expected_signature = hmac.new(
            secret.encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256
        ).digest()

        supplied_signature = _decode_base64(encoded_signature)

        if not hmac.compare_digest(
            expected_signature,
            supplied_signature
        ):
            return None

        payload = json.loads(
            _decode_base64(encoded_payload).decode("utf-8")
        )

        if payload.get("role") != "staff":
            return None

        license_id = payload.get("license_id")

        if (
            not isinstance(license_id, int)
            or isinstance(license_id, bool)
            or license_id <= 0
        ):
            return None

        if payload.get("sub") != f"license:{license_id}":
            return None

        if not isinstance(payload.get("device_hash"), str):
            return None

        if len(payload["device_hash"]) != 64:
            return None

        if not isinstance(payload.get("exp"), int):
            return None

        if payload["exp"] <= int(time.time()):
            return None

        return payload

    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeDecodeError,
        json.JSONDecodeError
    ):
        return None

