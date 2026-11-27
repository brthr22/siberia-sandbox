"""Hashes, file type, entropy."""
from __future__ import annotations

import hashlib
import math
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

CHUNK = 1 << 20


def hashes(path: Path) -> dict[str, str]:
    algos = {"md5": hashlib.md5(), "sha1": hashlib.sha1(),
             "sha256": hashlib.sha256(), "sha512": hashlib.sha512()}
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):  # no walrus: Python 3.7 (Astra 1.7)
            for h in algos.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in algos.items()}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return round(-sum(c / total * math.log2(c / total) for c in Counter(data).values()), 3)


def file_type(path: Path) -> dict[str, str]:
    def run(*args: str) -> str:
        try:
            res = subprocess.run(["file", "-b", *args, str(path)], capture_output=True,
                                 text=True, timeout=15, check=False)
            return res.stdout.strip()
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"unknown ({exc.__class__.__name__})"
    return {"description": run(), "mime": run("--mime-type")}


def classify(path: Path, head: bytes, mime: str) -> str:
    """Coarse kind used to pick analyzers and the execution method."""
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"#!"):
        line = head.split(b"\n", 1)[0].lower()
        if b"python" in line:
            return "python"
        if b"perl" in line:
            return "perl"
        return "shell"
    suffix = path.suffix.lower()
    by_suffix = {".sh": "shell", ".bash": "shell", ".py": "python", ".pl": "perl"}
    if suffix in by_suffix:
        return by_suffix[suffix]
    if mime.startswith("text/"):
        return "text"
    return "data"


def basic_info(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    ftype = file_type(path)
    return {
        "size": len(data),
        "hashes": hashes(path),
        "type": ftype,
        "kind": classify(path, data[:4096], ftype["mime"]),
        "entropy": entropy(data),
    }
