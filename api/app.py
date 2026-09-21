"""The API itself.

It is built here and started in ``main.py``, so a test can exercise the real
routes with nothing listening on a port.
"""

from __future__ import annotations

import os

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from .storage import Counter, resolve_data_dir


def create_app(data_dir: str | None = None) -> Flask:
    app = Flask(__name__)
    app.config["DATA_DIR"] = resolve_data_dir(data_dir)
    counter = Counter(app.config["DATA_DIR"])

    @app.get("/")
    def index():
        return jsonify(
            {
                "name": "flask-api-starter",
                "docs": "https://github.com/FadeHost/flask-api-starter",
                "url": os.environ.get("APP_URL"),
                "routes": ["GET /health", "GET /api/hello", "POST /api/echo", "GET /api/visits"],
            }
        )

    # A health check that means something: it answers only once the app is
    # really able to serve. Point an uptime monitor at it.
    @app.get("/health")
    def health():
        return jsonify({"ok": True})

    @app.get("/api/hello")
    def hello():
        return jsonify({"hello": (request.args.get("name") or "world")[:60]})

    @app.post("/api/echo")
    def echo():
        return jsonify({"youSent": request.get_json(silent=True)})

    # Proof that /data survives a redeploy: this number keeps going up when
    # you push a change, and starts over if you write it anywhere else.
    @app.get("/api/visits")
    def visits():
        return jsonify({"visits": counter.bump(), "storedIn": str(app.config["DATA_DIR"])})

    # Errors as JSON, because an API that answers HTML when something breaks
    # is no fun to call.
    @app.errorhandler(HTTPException)
    def http_error(error: HTTPException):
        return jsonify({"error": error.description, "path": request.path}), error.code

    @app.errorhandler(Exception)
    def unexpected_error(error: Exception):
        # The detail stays in the log, where it cannot leak a path or a token
        # to whoever is calling.
        app.logger.exception(error)
        return jsonify({"error": "Something went wrong."}), 500

    return app
