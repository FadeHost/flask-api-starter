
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
)

from .licenses import (
    initialize_license_database,
    create_license,
    activate_license,
    list_licenses,
    revoke_license,
    reset_device_binding,
)


def create_app(data_dir: str | None = None) -> Flask:
    app = Flask(__name__)

    app.config["DATA_DIR"] = resolve_data_dir(data_dir)

    counter = Counter(app.config["DATA_DIR"])

    initialize_security_database(app.config["DATA_DIR"])
    initialize_license_database(app.config["DATA_DIR"])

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

    def get_json_body():
        payload = request.get_json(silent=True)
        return payload if isinstance(payload, dict) else None

    # ------------------------------------------------------
    # GENERAL
    # ------------------------------------------------------

    @app.get("/")
    def index():
        return jsonify({
            "name": "L9 Scanner API",
            "version": "1.0.0",
            "status": "online",
            "routes": [
                "GET /health",
                "POST /api/auth/login",
                "GET /api/auth/me",
                "POST /api/licenses/activate",
                "POST /api/owner/licenses",
                "GET /api/owner/licenses",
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
    # CLIENT LICENSE ACTIVATION
    # ------------------------------------------------------

    @app.post("/api/licenses/activate")
    def license_activation():
        payload = get_json_body()

        if payload is None:
            return jsonify({
                "ok": False,
                "error": "INVALID_REQUEST"
            }), 400

        result = activate_license(
            app.config["DATA_DIR"],
            payload.get("key", ""),
            payload.get("device_id", "")
        )

        if not result.get("ok"):
            return jsonify(result), 400

        return jsonify(result)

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
        try:
            limit = int(request.args.get("limit", "100"))
        except ValueError:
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
