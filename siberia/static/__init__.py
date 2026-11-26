"""Static analysis entry point."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import basic, elf, pe, script, strings_iocs, yara_scan

SCRIPT_KINDS = {"shell", "python", "perl", "text"}


def run_static(path: Path, rules_dir: Path) -> dict[str, Any]:
    info = basic.basic_info(path)
    data = path.read_bytes()
    report: dict[str, Any] = {"info": info, "strings": strings_iocs.analyze(data)}
    kind = info["kind"]
    if kind == "elf":
        report["elf"] = elf.analyze(path)
    elif kind == "pe":
        report["pe"] = pe.analyze(path)
    if kind in SCRIPT_KINDS:
        report["script"] = script.analyze(data)
    report["yara"] = yara_scan.scan(path, rules_dir)
    return report
