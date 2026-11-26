"""YARA scanning via the system `yara` binary (no compile-time deps)."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

TIMEOUT = 60


def scan(target: Path, rules_dir: Path) -> dict[str, Any]:
    yara = shutil.which("yara")
    if yara is None:
        return {"error": "yara binary not found", "matches": []}
    rule_files = sorted(p for p in rules_dir.glob("**/*.yar*") if p.is_file())
    if not rule_files:
        return {"error": f"no rules in {rules_dir}", "matches": []}
    matches: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    for rule_file in rule_files:
        try:
            res = subprocess.run([yara, "-w", "-m", "-s", str(rule_file), str(target)],
                                 capture_output=True, text=True, timeout=TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            errors.append(f"{rule_file.name}: timeout")
            continue
        if res.returncode != 0 and res.stderr:
            errors.append(f"{rule_file.name}: {res.stderr.strip()[:200]}")
        _parse(res.stdout, rule_file.name, matches)
    return {"matches": list(matches.values()), "errors": errors}


def _parse(stdout: str, source: str, matches: dict[str, dict[str, Any]]) -> None:
    current: dict[str, Any] | None = None
    for line in stdout.splitlines():
        if not line.startswith("0x") and " [" in line:
            name, rest = line.split(" [", 1)
            meta = rest.rsplit("] ", 1)[0]
            current = {"rule": name.strip(), "source": source, "meta": _meta(meta), "strings": []}
            matches[current["rule"]] = current
        elif line.startswith("0x") and current is not None and len(current["strings"]) < 20:
            current["strings"].append(line[:200])


OCTAL_RE = re.compile(r"(?:\\[0-7]{3})+")


def _unescape(value: str) -> str:
    """yara CLI prints non-ASCII meta bytes as \\ooo octal escapes; restore UTF-8."""
    return OCTAL_RE.sub(lambda m: bytes(int(o, 8) for o in m.group()[1:].split("\\"))
                        .decode("utf-8", "replace"), value)


def _meta(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in raw.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = _unescape(v.strip().strip('"'))
    return out
