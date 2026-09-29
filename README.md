# Flask API starter

[![Deploy to FadeHost](https://fadehost.com/deploy-button.svg)](https://laplace.fadehost.com/register?intent=app&repo=https://github.com/FadeHost/flask-api-starter)

[![Deploy on FadeHost](https://img.shields.io/badge/deploy%20on-FadeHost-0ea5e9?style=flat-square)](https://laplace.fadehost.com/bots?new=1)

A small Flask API to start your own from. It is deliberately short: two
dependencies, four example routes, and the handful of things a hosted app has
to get right.

What is in it, and why:

- **Listens on `PORT`, on `0.0.0.0`.** The port is injected; binding to
  localhost would make the app unreachable through its web address.
- **Served by waitress, not the development server.** Flask's own server warns
  you not to use it for real, and it is right.
- **A `/health` route** that answers only once the app can really serve, for
  an uptime monitor to watch.
- **`/data` for anything worth keeping.** The app folder is wiped and cloned
  again on every redeploy; the volume is not. The visit counter proves it.
- **JSON errors.** A 404 and an unhandled exception both answer JSON, and a
  500 never hands its traceback to the caller.
- **An app factory,** so the tests exercise the real routes with a temporary
  data directory and nothing listening on a port.

## Deploy on FadeHost

1. Fork this repository, or press **Use this template** on GitHub.
2. In the [FadeHost panel](https://laplace.fadehost.com/bots), choose **Host an
   app**, paste your repository, and pick the **App** kind.
3. Turn on the web address. Your API answers at
   `https://yourname.fadehost.app`.

Push to your repository and FadeHost redeploys it. It runs `python main.py`
and installs `requirements.txt` by itself.

## Routes

| Route | What it does |
|---|---|
| `GET /` | what this app is, and the routes it has |
| `GET /health` | `{ ok: true }` |
| `GET /api/hello?name=…` | `{ hello: "…" }` |
| `POST /api/echo` | gives back the JSON you sent |
| `GET /api/visits` | a counter kept on the volume, to show it survives a redeploy |

## Environment variables

| Variable | What it is |
|---|---|
| `PORT` | The port to listen on. FadeHost sets this for you. |
| `APP_URL` | The public address, when the web address is on. FadeHost sets this too. |
| `DATA_DIR` | Where to keep files. Defaults to `/data`, or `./data` when there is no `/data`. |

## Run it locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python main.py      # http://localhost:8080
.venv/bin/python -m pytest
```

Python 3.11 or newer.

## Where to go from here

Delete the example routes and put yours in `api/app.py`. Keep `/health`, keep
the `0.0.0.0` bind, and keep anything you cannot afford to lose under `/data`.

Built and maintained by [FadeHost](https://fadehost.com). MIT licensed.
