"""PE (Windows) static analysis — PE samples are not executed on Astra."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUSPICIOUS_APIS = {
    "VirtualAllocEx": "remote memory allocation (injection)",
    "WriteProcessMemory": "process injection",
    "CreateRemoteThread": "process injection",
    "NtUnmapViewOfSection": "process hollowing",
    "SetWindowsHookExA": "keylogging / hooking",
    "SetWindowsHookExW": "keylogging / hooking",
    "GetAsyncKeyState": "keylogging",
    "IsDebuggerPresent": "anti-debug",
    "CheckRemoteDebuggerPresent": "anti-debug",
    "CryptEncrypt": "encryption",
    "BCryptEncrypt": "encryption",
    "URLDownloadToFileA": "download",
    "URLDownloadToFileW": "download",
    "InternetOpenUrlA": "network",
    "WinExec": "execution",
    "ShellExecuteA": "execution",
    "ShellExecuteW": "execution",
    "RegSetValueExA": "registry persistence",
    "RegSetValueExW": "registry persistence",
    "AdjustTokenPrivileges": "privilege escalation",
}


def analyze(path: Path) -> dict[str, Any]:
    try:
        import pefile
    except ImportError:
        return {"error": "pefile not installed"}
    try:
        pe = pefile.PE(str(path), fast_load=False)
    except pefile.PEFormatError as exc:
        return {"error": f"malformed PE: {exc}"}
    try:
        ts = pe.FILE_HEADER.TimeDateStamp
        imports: list[str] = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode(errors="ignore")
            for imp in entry.imports:
                if imp.name:
                    imports.append(f"{dll}!{imp.name.decode(errors='ignore')}")
        api_names = {i.split("!", 1)[1] for i in imports}
        sections = [{
            "name": s.Name.rstrip(b"\x00").decode(errors="ignore"),
            "vsize": s.Misc_VirtualSize, "rsize": s.SizeOfRawData,
            "entropy": round(s.get_entropy(), 3),
        } for s in pe.sections]
        return {
            "machine": hex(pe.FILE_HEADER.Machine),
            "compile_time": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "is_dll": pe.is_dll(),
            "imphash": pe.get_imphash(),
            "sections": sections,
            "imports": imports[:500],
            "suspicious_imports": {a: SUSPICIOUS_APIS[a] for a in sorted(api_names) if a in SUSPICIOUS_APIS},
            "high_entropy_sections": [s["name"] for s in sections if s["entropy"] > 7.2],
        }
    finally:
        pe.close()
