"""The one thing that is not obvious about a hosted app: where to put files.

The app directory is wiped and cloned again on every redeploy. ``/data`` is a
volume that stays. Anything you want to keep goes there.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


def resolve_data_dir(preferred: str | None = None) -> Path:
    """A writable directory: ``/data`` on FadeHost, ``./data`` anywhere else."""
    for candidate in (preferred, os.environ.get("DATA_DIR"), "/data", "data"):
        if not candidate:
            continue

        path = Path(candidate)
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".writable"
            probe.touch()
            probe.unlink()
            return path
        except OSError:
            continue

    raise RuntimeError("No writable data directory.")


class Counter:
    """A number on disk, to show that the volume survives a redeploy."""

    def __init__(self, data_dir: Path | str) -> None:
        self.path = Path(data_dir) / "visits.json"

    def read(self) -> int:
        try:
            with self.path.open(encoding="utf-8") as handle:
                value = json.load(handle).get("visits")
                return int(value) if isinstance(value, int) else 0
        except (OSError, ValueError, TypeError):
            return 0

    def bump(self) -> int:
        visits = self.read() + 1

        # Write beside the file and rename, so a crash halfway through never
        # leaves a half-written file where a whole one used to be.
        handle = tempfile.NamedTemporaryFile(
            "w", dir=self.path.parent, delete=False, encoding="utf-8", suffix=".tmp"
        )
        try:
            json.dump({"visits": visits}, handle)
            handle.close()
            os.replace(handle.name, self.path)
        except BaseException:
            handle.close()
            Path(handle.name).unlink(missing_ok=True)
            raise

        return visits
