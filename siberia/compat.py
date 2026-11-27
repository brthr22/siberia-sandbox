"""Helpers that keep the code running on Python 3.7 (Astra Linux 1.7)."""
from __future__ import annotations

from pathlib import Path


def unlink_quiet(path: Path) -> None:
    """Path.unlink(missing_ok=True) needs Python 3.8."""
    try:
        path.unlink()
    except FileNotFoundError:
        pass
