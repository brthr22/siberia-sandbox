"""ELF structure analysis (pyelftools)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .basic import entropy

SUSPICIOUS_SYMBOLS = {
    "ptrace": "anti-debug / injection",
    "prctl": "process name masquerade",
    "execve": "process execution",
    "fork": "daemonize / spawn",
    "setsid": "daemonize",
    "daemon": "daemonize",
    "socket": "network",
    "connect": "network",
    "bind": "listening socket",
    "listen": "listening socket",
    "inet_addr": "network",
    "gethostbyname": "DNS",
    "getaddrinfo": "DNS",
    "unlink": "self-delete / file removal",
    "chmod": "permission change",
    "setuid": "privilege change",
    "setgid": "privilege change",
    "dlopen": "dynamic loading",
    "mprotect": "memory protection change",
    "memfd_create": "fileless execution",
    "init_module": "kernel module load",
    "kill": "process kill",
    "system": "shell command execution",
    "popen": "shell command execution",
    "EVP_EncryptInit_ex": "encryption (OpenSSL)",
    "AES_set_encrypt_key": "encryption (OpenSSL)",
}

PACKER_MARKERS = {
    b"UPX!": "UPX",
    b"$Info: This file is packed with the UPX": "UPX",
    b"MPRESS": "MPRESS",
    b"ELFCRYPT": "ELFCrypt",
    b"Ezuri": "Ezuri",
}


def detect_packers(data: bytes) -> list[str]:
    return sorted({name for marker, name in PACKER_MARKERS.items() if marker in data})


def analyze(path: Path) -> dict[str, Any]:
    try:
        from elftools.common.exceptions import ELFError
        from elftools.elf.dynamic import DynamicSection
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
    except ImportError:
        return {"error": "pyelftools not installed"}

    data = path.read_bytes()
    result: dict[str, Any] = {"packers": detect_packers(data)}
    try:
        with path.open("rb") as fh:
            elf = ELFFile(fh)
            result["header"] = {
                "class": elf.elfclass,
                "machine": elf.header["e_machine"],
                "type": elf.header["e_type"],
                "entry": hex(elf.header["e_entry"]),
                "endianness": "little" if elf.little_endian else "big",
                "osabi": elf.header["e_ident"]["EI_OSABI"],
            }
            sections = []
            imported: set[str] = set()
            needed: list[str] = []
            for sec in elf.iter_sections():
                body = sec.data() if sec["sh_type"] != "SHT_NOBITS" else b""
                sections.append({"name": sec.name, "type": sec["sh_type"],
                                 "size": sec["sh_size"], "entropy": entropy(body)})
                if isinstance(sec, SymbolTableSection):
                    for sym in sec.iter_symbols():
                        if sym.name and sym["st_shndx"] == "SHN_UNDEF":
                            imported.add(sym.name.split("@")[0])
                if isinstance(sec, DynamicSection):
                    needed += [t.needed for t in sec.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            result["sections"] = sections
            result["libraries"] = needed
            result["imports"] = sorted(imported)[:500]
            result["statically_linked"] = not needed and not any(
                s["name"] == ".interp" for s in sections)
            result["stripped"] = not any(s["name"] == ".symtab" for s in sections)
            result["no_sections"] = len(sections) <= 1
            result["suspicious_imports"] = {
                name: SUSPICIOUS_SYMBOLS[name] for name in sorted(imported) if name in SUSPICIOUS_SYMBOLS}
            result["high_entropy_sections"] = [
                s["name"] for s in sections if s["entropy"] > 7.2 and s["size"] > 1024]
    except (ELFError, ValueError, KeyError, OSError) as exc:
        result["error"] = f"malformed ELF: {exc}"
    return result


def runnable_on_host(elf_info: dict[str, Any]) -> bool:
    header = elf_info.get("header") or {}
    return header.get("machine") in {"EM_X86_64", "EM_386"}
