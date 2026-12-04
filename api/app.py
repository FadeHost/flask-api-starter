
from __future__ import annotations

import sqlite3

from functools import wraps

from flask import Flask, jsonify, request, g
from werkzeug.exceptions import HTTPException

from .storage import Counter, resolve_data_dir

from .security import (
    initialize_security_database,
    verify_owner_credentials,
    create_owner_token,
    verify_access_token,
    get_client_fingerprint,
    login_is_allowed,
    register_failed_login,
    clear_login_attempts,
    create_staff_token,
    verify_staff_token,
)

from .licenses import (
    initialize_license_database,
    create_license,
    activate_license,
    list_licenses,
    revoke_license,
    reset_device_binding,
    validate_license_session,
)

from .inspections import (
    initialize_inspection_database,
    create_inspection,
    redeem_inspection_code,
    append_inspection_event,
    list_inspections,
    get_inspection_events,
)


def create_app(data_dir: str | None = None) -> Flask:
    app = Flask(__name__)

    app.config["DATA_DIR"] = resolve_data_dir(data_dir)

    counter = Counter(app.config["DATA_DIR"])

    initialize_security_database(app.config["DATA_DIR"])
    initialize_license_database(app.config["DATA_DIR"])
    initialize_inspection_database(app.config["DATA_DIR"])

    # ------------------------------------------------------
    # AUTHORIZATION
    # ------------------------------------------------------

    def owner_required(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            authorization = request.headers.get("Authorization", "")
            parts = authorization.split(" ", 1)

            if len(parts) != 2 or parts[0].lower() != "bearer":
                return jsonify({
                    "ok": False,
                    "error": "AUTHENTICATION_REQUIRED"
                }), 401

            token_payload = verify_access_token(parts[1])

            if token_payload is None:
                return jsonify({
                    "ok": False,
                    "error": "INVALID_OR_EXPIRED_TOKEN"
                }), 401

            g.owner = token_payload
            return function(*args, **kwargs)

        return wrapper

    def staff_required(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            authorization = request.headers.get("Authorization", "")
            parts = authorization.split(" ", 1)

            if len(parts) != 2 or parts[0].lower() != "bearer":
                return jsonify({
                    "ok": False,
                    "error": "AUTHENTICATION_REQUIRED"
                }), 401

            token_payload = verify_staff_token(parts[1])

            if token_payload is None:
                return jsonify({
                    "ok": False,
                    "error": "INVALID_OR_EXPIRED_SESSION"
                }), 401

            validation = validate_license_session(
                app.config["DATA_DIR"],
                token_payload["license_id"],
                token_payload["device_hash"]
            )

            if not validation.get("ok"):
                return jsonify(validation), 403

            g.staff = token_payload
            g.staff_license = validation["license"]

            return function(*args, **kwargs)

        return wrapper

    def get_json_body():
        payload = request.get_json(silent=True)
        return payload if isinstance(payload, dict) else None

    def parse_limit(default: int = 100, maximum: int = 200) -> int | None:
        try:
            value = int(request.args.get("limit", str(default)))
        except (TypeError, ValueError):
            return None

        if value < 1:
            return None

        return min(value, maximum)

    # ------------------------------------------------------
    # GENERAL
    # ------------------------------------------------------

    @app.get("/")
    def index():
        return jsonify({
            "name": "L9 Scanner API",
            "version": "1.1.0",
            "status": "online",
            "routes": [
                "GET /health",
                "POST /api/auth/login",
                "GET /api/auth/me",
                "POST /api/licenses/activate",
                "GET /api/staff/me",
                "GET /api/licenses/validate",
                "POST /api/owner/licenses",
                "GET /api/owner/licenses",
                "POST /api/owner/licenses/<id>/revoke",
                "POST /api/owner/licenses/<id>/reset-device",
                "POST /api/inspections",
                "POST /api/inspections/redeem",
                "POST /api/inspections/<id>/events",
                "GET /api/staff/inspections",
                "GET /api/owner/inspections",
                "GET /api/inspections/<id>/events",
            ]
        })

    @app.get("/health")
    def health():
        return jsonify({
            "ok": True,
            "service": "L9 Scanner API"
        })

    # ------------------------------------------------------
    # OWNER LOGIN
    # ------------------------------------------------------

    @app.post("/api/auth/login")
    def owner_login():
        payload = get_json_body()

        if payload is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_REQUEST"
            }), 400

        username = payload.get("username")
        password = payload.get("password")

        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or not username
            or not password
            or len(username) > 100
            or len(password) > 1024
        ):
            return jsonify({
                "ok": False,
                "error": "INVALID_CREDENTIALS"
            }), 400

        fingerprint = get_client_fingerprint(
            request.remote_addr or "unknown"
        )

        allowed, retry_after = login_is_allowed(
            app.config["DATA_DIR"],
            fingerprint
        )

        if not allowed:
            response = jsonify({
                "ok": False,
                "error": "TOO_MANY_ATTEMPTS",
                "retry_after": retry_after
            })
            response.status_code = 429
            response.headers["Retry-After"] = str(retry_after)
            return response

        if not verify_owner_credentials(username, password):
            register_failed_login(
                app.config["DATA_DIR"],
                fingerprint
            )

            return jsonify({
                "ok": False,
                "error": "INVALID_CREDENTIALS"
            }), 401

        clear_login_attempts(
            app.config["DATA_DIR"],
            fingerprint
        )

        try:
            token = create_owner_token()
        except (RuntimeError, KeyError):
            app.logger.exception("Owner token configuration error")

            return jsonify({
                "ok": False,
                "error": "SERVER_AUTH_CONFIGURATION_ERROR"
            }), 500

        return jsonify({
            "ok": True,
            "token": token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "owner": {
                "username": username,
                "role": "owner"
            }
        })

    # ------------------------------------------------------
    # OWNER SESSION
    # ------------------------------------------------------

    @app.get("/api/auth/me")
    @owner_required
    def owner_session():
        return jsonify({
            "ok": True,
            "owner": {
                "username": g.owner["sub"],
                "role": "owner"
            },
            "expires_at": g.owner["exp"]
        })

    # ------------------------------------------------------
    # STAFF LICENSE ACTIVATION
    # ------------------------------------------------------

    @app.post("/api/licenses/activate")
    def license_activation():
        payload = get_json_body()

        if payload is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_REQUEST"
            }), 400

        device_id = payload.get("device_id", "")

        result = activate_license(
            app.config["DATA_DIR"],
            payload.get("key", ""),
            device_id
        )

        if not result.get("ok"):
            return jsonify(result), 400

        try:
            session_token = create_staff_token(
                result["license"]["id"],
                device_id
            )

        except (RuntimeError, ValueError):
            app.logger.exception("Staff session creation failed")

            return jsonify({
                "ok": False,
                "error": "STAFF_SESSION_CREATION_FAILED"
            }), 500

        result["session_token"] = session_token
        result["token_type"] = "Bearer"
        result["session_expires_in"] = 3600

        return jsonify(result)

    # ------------------------------------------------------
    # STAFF SESSION
    # ------------------------------------------------------

    @app.get("/api/staff/me")
    @staff_required
    def staff_session():
        return jsonify({
            "ok": True,
            "staff": {
                "role": "staff",
                "license_id": g.staff_license["id"],
                "license_type": g.staff_license["type"],
                "license_status": g.staff_license["status"],
                "expires_at": g.staff_license["expires_at"],
            },
            "expires_at": g.staff["exp"]
        })

    # ------------------------------------------------------
    # STAFF ACCESS VALIDATION
    # ------------------------------------------------------

    @app.get("/api/licenses/validate")
    @staff_required
    def validate_staff_access():
        return jsonify({
            "ok": True,
            "valid": True,
            "license": {
                "id": g.staff_license["id"],
                "type": g.staff_license["type"],
                "status": g.staff_license["status"],
                "expires_at": g.staff_license["expires_at"]
            }
        })

    # ------------------------------------------------------
    # OWNER CREATE LICENSE
    # ------------------------------------------------------

    @app.post("/api/owner/licenses")
    @owner_required
    def owner_create_license():
        payload = get_json_body()

        if payload is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_REQUEST"
            }), 400

        try:
            result = create_license(
                app.config["DATA_DIR"],
                payload.get("type"),
                g.owner["sub"]
            )

        except ValueError:
            return jsonify({
                "ok": False,
                "error": "INVALID_LICENSE_TYPE"
            }), 400

        except sqlite3.IntegrityError:
            app.logger.exception("License creation failed")

            return jsonify({
                "ok": False,
                "error": "LICENSE_CREATION_FAILED"
            }), 500

        return jsonify({
            "ok": True,
            "license": result
        }), 201

    # ------------------------------------------------------
    # OWNER LIST LICENSES
    # ------------------------------------------------------

    @app.get("/api/owner/licenses")
    @owner_required
    def owner_list_licenses():
        limit = parse_limit(default=100, maximum=500)

        if limit is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_LIMIT"
            }), 400

        result = list_licenses(
            app.config["DATA_DIR"],
            limit
        )

        return jsonify({
            "ok": True,
            "licenses": result,
            "total": len(result)
        })

    # ------------------------------------------------------
    # OWNER REVOKE LICENSE
    # ------------------------------------------------------

    @app.post("/api/owner/licenses/<int:license_id>/revoke")
    @owner_required
    def owner_revoke_license(license_id):
        revoked = revoke_license(
            app.config["DATA_DIR"],
            license_id
        )

        if not revoked:
            return jsonify({
                "ok": False,
                "error": "LICENSE_NOT_FOUND_OR_ALREADY_REVOKED"
            }), 404

        return jsonify({
            "ok": True,
            "message": "License revoked."
        })

    # ------------------------------------------------------
    # OWNER RESET DEVICE
    # ------------------------------------------------------

    @app.post("/api/owner/licenses/<int:license_id>/reset-device")
    @owner_required
    def owner_reset_device(license_id):
        reset = reset_device_binding(
            app.config["DATA_DIR"],
            license_id
        )

        if not reset:
            return jsonify({
                "ok": False,
                "error": "LICENSE_NOT_FOUND_OR_REVOKED"
            }), 404

        return jsonify({
            "ok": True,
            "message": "Device binding reset."
        })

    # ------------------------------------------------------
    # STAFF - CREATE INSPECTION
    # ------------------------------------------------------

    @app.post("/api/inspections")
    @staff_required
    def staff_create_inspection():
        try:
            result = create_inspection(
                app.config["DATA_DIR"],
                g.staff_license["id"]
            )
        except (ValueError, sqlite3.IntegrityError):
            app.logger.exception("Inspection creation failed")
            return jsonify({
                "ok": False,
                "error": "INSPECTION_CREATION_FAILED"
            }), 500

        return jsonify({
            "ok": True,
            "inspection": result
        }), 201

    # ------------------------------------------------------
    # PORTABLE - REDEEM CODE AFTER EXPLICIT CONSENT
    # ------------------------------------------------------

    @app.post("/api/inspections/redeem")
    def portable_redeem_inspection():
        payload = get_json_body()

        if payload is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_REQUEST"
            }), 400

        code = payload.get("code")
        consent = payload.get("consent")

        if consent is not True:
            return jsonify({
                "ok": False,
                "error": "CONSENT_REQUIRED"
            }), 400

        result = redeem_inspection_code(
            app.config["DATA_DIR"],
            code,
            consent
        )

        if not result.get("ok"):
            return jsonify(result), 400

        return jsonify(result), 200

    # ------------------------------------------------------
    # PORTABLE - RECEIVE INSPECTION EVENT
    # ------------------------------------------------------

    @app.post("/api/inspections/<string:inspection_id>/events")
    def portable_append_event(inspection_id):
        payload = get_json_body()

        if payload is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_REQUEST"
            }), 400

        result = append_inspection_event(
            app.config["DATA_DIR"],
            inspection_id,
            payload.get("session_token"),
            payload.get("sequence"),
            payload.get("type"),
            payload.get("payload"),
        )

        if not result.get("ok"):
            error = result.get("error", "EVENT_REJECTED")

            status = 400
            if error in {
                "INVALID_SESSION",
                "INSPECTION_NOT_FOUND",
            }:
                status = 401
            elif error in {
                "INSPECTION_NOT_RUNNING",
                "SESSION_EXPIRED",
                "EVENT_LIMIT_REACHED",
            }:
                status = 409

            return jsonify(result), status

        return jsonify(result), 201

    # ------------------------------------------------------
    # STAFF - LIST OWN INSPECTIONS
    # ------------------------------------------------------

    @app.get("/api/staff/inspections")
    @staff_required
    def staff_list_inspections():
        limit = parse_limit(default=100, maximum=200)

        if limit is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_LIMIT"
            }), 400

        result = list_inspections(
            app.config["DATA_DIR"],
            staff_license_id=g.staff_license["id"],
            limit=limit,
        )

        return jsonify({
            "ok": True,
            "inspections": result,
            "total": len(result)
        })

    # ------------------------------------------------------
    # OWNER - LIST ALL INSPECTIONS
    # ------------------------------------------------------

    @app.get("/api/owner/inspections")
    @owner_required
    def owner_list_inspections():
        limit = parse_limit(default=100, maximum=200)

        if limit is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_LIMIT"
            }), 400

        result = list_inspections(
            app.config["DATA_DIR"],
            staff_license_id=None,
            limit=limit,
        )

        return jsonify({
            "ok": True,
            "inspections": result,
            "total": len(result)
        })

    # ------------------------------------------------------
    # STAFF / OWNER - READ INSPECTION EVENTS
    # ------------------------------------------------------

    @app.get("/api/inspections/<string:inspection_id>/events")
    def read_inspection_events(inspection_id):
        authorization = request.headers.get("Authorization", "")
        parts = authorization.split(" ", 1)

        if len(parts) != 2 or parts[0].lower() != "bearer":
            return jsonify({
                "ok": False,
                "error": "AUTHENTICATION_REQUIRED"
            }), 401

        token = parts[1]

        try:
            after_sequence = int(request.args.get("after", "0"))
            limit = int(request.args.get("limit", "250"))
        except (TypeError, ValueError):
            return jsonify({
                "ok": False,
                "error": "INVALID_PAGINATION"
            }), 400

        after_sequence = max(0, after_sequence)
        limit = max(1, min(limit, 500))

        # Owner may read any inspection.
        owner_payload = verify_access_token(token)

        if owner_payload is not None:
            result = get_inspection_events(
                app.config["DATA_DIR"],
                inspection_id,
                staff_license_id=None,
                after_sequence=after_sequence,
                limit=limit,
            )

            if result is None:
                return jsonify({
                    "ok": False,
                    "error": "INSPECTION_NOT_FOUND"
                }), 404

            return jsonify({
                "ok": True,
                **result
            })

        # Staff may read only inspections assigned to their license.
        staff_payload = verify_staff_token(token)

        if staff_payload is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_OR_EXPIRED_TOKEN"
            }), 401

        validation = validate_license_session(
            app.config["DATA_DIR"],
            staff_payload["license_id"],
            staff_payload["device_hash"]
        )

        if not validation.get("ok"):
            return jsonify(validation), 403

        result = get_inspection_events(
            app.config["DATA_DIR"],
            inspection_id,
            staff_license_id=validation["license"]["id"],
            after_sequence=after_sequence,
            limit=limit,
        )

        if result is None:
            # Do not reveal whether another Staff owns this inspection.
            return jsonify({
                "ok": False,
                "error": "INSPECTION_NOT_FOUND"
            }), 404

        return jsonify({
            "ok": True,
            **result
        })

    # ------------------------------------------------------
    # ORIGINAL VISIT COUNTER
    # ------------------------------------------------------

    @app.get("/api/visits")
    def visits():
        return jsonify({
            "visits": counter.bump(),
            "storedIn": str(app.config["DATA_DIR"])
        })

    # ------------------------------------------------------
    # ERROR HANDLERS
    # ------------------------------------------------------

    @app.errorhandler(HTTPException)
    def http_error(error: HTTPException):
        return jsonify({
            "ok": False,
            "error": error.description,
            "path": request.path
        }), error.code

    @app.errorhandler(Exception)
    def unexpected_error(error: Exception):
        app.logger.exception("Unexpected API error")

        return jsonify({
            "ok": False,
            "error": "INTERNAL_SERVER_ERROR"
        }), 500

    return app
