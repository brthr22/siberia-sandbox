"""Parse raw auditd records (key=siberia) into normalized behavior events."""
from __future__ import annotations

import ipaddress
import re
import socket
import struct
from collections import defaultdict
from typing import Any

HEADER_RE = re.compile(r"^type=(\w+) msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)$")
FIELD_RE = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")
ARCH_64, ARCH_32 = "c000003e", "40000003"

SYSCALLS_64 = {
    2: "open", 42: "connect", 44: "sendto", 49: "bind", 56: "clone", 57: "fork", 58: "vfork",
    59: "execve", 62: "kill", 82: "rename", 83: "mkdir", 85: "creat", 87: "unlink",
    88: "symlink", 90: "chmod", 101: "ptrace", 105: "setuid", 106: "setgid", 157: "prctl",
    175: "init_module", 257: "openat", 258: "mkdirat", 263: "unlinkat", 264: "renameat",
    266: "symlinkat", 268: "fchmodat", 313: "finit_module", 316: "renameat2",
    319: "memfd_create", 322: "execveat", 435: "clone3",
}
SYSCALLS_32 = {
    2: "fork", 5: "open", 10: "unlink", 11: "execve", 15: "chmod", 23: "setuid", 26: "ptrace",
    37: "kill", 38: "rename", 39: "mkdir", 102: "socketcall", 120: "clone", 190: "vfork",
    295: "openat", 301: "unlinkat",
}
O_WRITE_MASK = 0x1 | 0x2 | 0x40 | 0x200  # WRONLY | RDWR | CREAT | TRUNC


def _value(raw: str) -> str:
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw != "(null)" and len(raw) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", raw or "x"):
        try:
            return bytes.fromhex(raw).replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except ValueError:
            return raw
    return raw


def _fields(body: str) -> dict[str, str]:
    return {k: v for k, v in FIELD_RE.findall(body)}


def decode_sockaddr(hexstr: str) -> dict[str, Any]:
    try:
        raw = bytes.fromhex(hexstr)
        family = struct.unpack("<H", raw[:2])[0]
        if family == socket.AF_INET:
            return {"family": "inet", "ip": socket.inet_ntoa(raw[4:8]),
                    "port": struct.unpack("!H", raw[2:4])[0]}
        if family == socket.AF_INET6:
            return {"family": "inet6", "ip": str(ipaddress.IPv6Address(raw[8:24])),
                    "port": struct.unpack("!H", raw[2:4])[0]}
        if family == socket.AF_UNIX:
            return {"family": "unix", "path": raw[2:].split(b"\x00")[0].decode(errors="replace")}
        return {"family": str(family)}
    except (ValueError, struct.error, OSError):
        return {"family": "invalid"}


def group_events(raw_text: str) -> list[list[tuple[str, float, dict[str, str]]]]:
    grouped: dict[str, list[tuple[str, float, dict[str, str]]]] = defaultdict(list)
    order: list[str] = []
    for line in raw_text.splitlines():
        m = HEADER_RE.match(line.strip())
        if not m:
            continue
        rtype, ts, serial, body = m.groups()
        key = f"{ts}:{serial}"
        if key not in grouped:
            order.append(key)
        grouped[key].append((rtype, float(ts), _fields(body)))
    return [grouped[k] for k in order]


def _abs(path: str, cwd: str) -> str:
    if not path or path.startswith("/"):
        return path
    return f"{cwd.rstrip('/')}/{path}" if cwd else path


def normalize(records: list[tuple[str, float, dict[str, str]]]) -> dict[str, Any] | None:
    syscall_rec = next((r for r in records if r[0] == "SYSCALL"), None)
    if syscall_rec is None:
        return None
    _, ts, sc = syscall_rec
    table = SYSCALLS_64 if sc.get("arch") == ARCH_64 else SYSCALLS_32
    try:
        name = table.get(int(sc.get("syscall", "-1")), f"sys_{sc.get('syscall')}")
    except ValueError:
        name = "unknown"
    event: dict[str, Any] = {
        "ts": ts, "syscall": name, "success": sc.get("success") == "yes",
        "exit": sc.get("exit"), "pid": int(sc.get("pid", 0)), "ppid": int(sc.get("ppid", 0)),
        "comm": _value(sc.get("comm", "")), "exe": _value(sc.get("exe", "")),
        "a": [sc.get(f"a{i}", "0") for i in range(4)],
    }
    cwd, paths = "", []
    for rtype, _, f in records:
        if rtype == "CWD":
            cwd = _value(f.get("cwd", ""))
        elif rtype == "PATH":
            paths.append({"name": _value(f.get("name", "")), "nametype": f.get("nametype", "")})
        elif rtype == "EXECVE":
            argc = int(f.get("argc", "0") or 0)
            event["argv"] = [_value(f.get(f"a{i}", "")) for i in range(min(argc, 64))]
        elif rtype == "SOCKADDR":
            event["sockaddr"] = decode_sockaddr(f.get("saddr", ""))
        elif rtype == "PROCTITLE":
            event["proctitle"] = _value(f.get("proctitle", ""))[:500]
    event["paths"] = [{**p, "name": _abs(p["name"], cwd)} for p in paths if p["name"]]
    event["cwd"] = cwd
    return _classify(event)


def _hex(v: str) -> int:
    try:
        return int(v, 16)
    except ValueError:
        return 0


def _classify(e: dict[str, Any]) -> dict[str, Any]:
    name = e["syscall"]
    target = next((p["name"] for p in e["paths"] if p["nametype"] not in ("PARENT",)), "")
    if not target and e["paths"]:
        target = e["paths"][0]["name"]  # failed create: audit only records the PARENT dir
    if name in ("execve", "execveat"):
        e["kind"] = "exec"
        e["target"] = target or (e.get("argv") or [""])[0]
    elif name in ("open", "openat", "creat"):
        flags = _hex(e["a"][2] if name == "openat" else e["a"][1])
        e["kind"] = "file_write" if name == "creat" or flags & O_WRITE_MASK else "file_read"
        e["target"] = target
    elif name in ("unlink", "unlinkat"):
        e["kind"], e["target"] = "file_delete", target
    elif name in ("rename", "renameat", "renameat2"):
        e["kind"] = "file_rename"
        e["target"] = " -> ".join(p["name"] for p in e["paths"] if p["nametype"] in ("DELETE", "CREATE"))
    elif name in ("chmod", "fchmodat"):
        e["kind"], e["target"] = "file_chmod", target
        e["mode"] = oct(_hex(e["a"][2] if name == "fchmodat" else e["a"][1]))
    elif name in ("mkdir", "mkdirat", "symlink", "symlinkat"):
        e["kind"], e["target"] = "file_create", target
    elif name in ("connect", "sendto", "bind"):
        e["kind"] = {"connect": "net_connect", "sendto": "net_send", "bind": "net_bind"}[name]
    elif name in ("clone", "clone3", "fork", "vfork"):
        e["kind"] = "spawn"
        exit_code = str(e["exit"] or "")
        e["child"] = int(exit_code) if exit_code.isdigit() else 0  # audit logs exit in decimal
    elif name == "kill":
        e["kind"], e["signal"], e["target_pid"] = "kill", _hex(e["a"][1]), _hex(e["a"][0])
    else:
        e["kind"] = name
    return e


def parse(raw_text: str, start_ts: float, end_ts: float) -> list[dict[str, Any]]:
    events = []
    for records in group_events(raw_text):
        if not records or not (start_ts - 1 <= records[0][1] <= end_ts + 5):
            continue
        ev = normalize(records)
        if ev is not None:
            events.append(ev)
    events.sort(key=lambda x: x["ts"])
    return events
