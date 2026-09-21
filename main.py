"""Start the API.

The app itself is in ``api/app.py``; this file is what FadeHost runs.
"""

from __future__ import annotations

import os

from waitress import serve

from api.app import create_app

PORT = int(os.environ.get("PORT", "8080"))

app = create_app()

if __name__ == "__main__":
    print(f"[api] listening on {PORT}", flush=True)
    print(f"[api] keeping files in {app.config['DATA_DIR']}", flush=True)
    if os.environ.get("APP_URL"):
        print(f"[api] public address {os.environ['APP_URL']}", flush=True)

    # 0.0.0.0, because the web address reaches this container from outside it.
    # waitress rather than Flask's own server, which is not meant for this.
    serve(app, host="0.0.0.0", port=PORT, threads=4, _quiet=True)
