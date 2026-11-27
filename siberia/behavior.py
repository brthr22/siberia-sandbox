"""Turn normalized audit events into a readable behavior summary."""
from __future__ import annotations

from typing import Any

NOISE_PREFIXES = (
    "/usr/lib/", "/lib/", "/lib64/", "/usr/lib64/", "/etc/ld.so.cache", "/usr/share/locale",
    "/usr/lib/locale", "/usr/share/zoneinfo", "/etc/localtime", "/proc/self/maps",
    "/dev/null", "/dev/tty", "/usr/share/terminfo", "/etc/nsswitch.conf", "/etc/gai.conf",
    "/usr/lib/python3", "/usr/local/lib/python3", "/etc/ld.so.preload_absent",
)
FAKE_IP = "10.66.0.1"


def _noise(path: str) -> bool:
    return not path or path.startswith(NOISE_PREFIXES) or "__pycache__" in path


def process_tree(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    procs: dict[int, dict[str, Any]] = {}
    for e in events:
        if e["kind"] == "exec" and e["success"]:
            node = procs.setdefault(e["pid"], {"pid": e["pid"], "ppid": e["ppid"], "children": []})
            node.update(exe=e.get("target") or e["exe"], argv=e.get("argv", []), ts=e["ts"])
            node.setdefault("execs", []).append(" ".join(e.get("argv", []))[:300])
    for e in events:
        if e["kind"] == "spawn" and e.get("child") and e["child"] not in procs:
            procs[e["child"]] = {"pid": e["child"], "ppid": e["pid"], "children": [],
                                 "exe": e["exe"], "argv": [], "ts": e["ts"], "forked": True}
    roots = []
    for node in procs.values():
        parent = procs.get(node["ppid"])
        if parent is node or (parent and parent.get("ppid") == node["pid"]):
            parent = None  # pid reuse could form a cycle; break it
        (parent["children"] if parent else roots).append(node)
    for node in procs.values():
        node["children"].sort(key=lambda n: n.get("ts", 0))
    return sorted(roots, key=lambda n: n.get("ts", 0))


def _uniq(items: list[Any], limit: int = 300) -> list[Any]:
    seen, out = set(), []
    for it in items:
        key = repr(it)
        if key not in seen:
            seen.add(key)
            out.append(it)
        if len(out) >= limit:
            break
    return out


def summarize(dynamic: dict[str, Any]) -> dict[str, Any]:
    events = dynamic.get("events", [])
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for e in events:
        by_kind.setdefault(e["kind"], []).append(e)

    def targets(kind: str, success_only: bool = False) -> list[str]:
        return _uniq([e["target"] for e in by_kind.get(kind, [])
                      if not _noise(e.get("target", "")) and (e["success"] or not success_only)])

    connects = []
    for e in by_kind.get("net_connect", []) + by_kind.get("net_send", []):
        sa = e.get("sockaddr") or {}
        if sa.get("family") in ("inet", "inet6") and sa.get("ip") not in (FAKE_IP, "127.0.0.1"):
            connects.append({"ip": sa["ip"], "port": sa["port"], "comm": e["comm"],
                             "syscall": e["syscall"]})
    binds = [{**(e.get("sockaddr") or {}), "comm": e["comm"]} for e in by_kind.get("net_bind", [])
             if (e.get("sockaddr") or {}).get("family") in ("inet", "inet6")]
    net = dynamic.get("network", [])
    return {
        "event_count": len(events),
        "process_tree": process_tree(events),
        "commands": _uniq([" ".join(e.get("argv", []))[:400] for e in by_kind.get("exec", [])]),
        "files_written": targets("file_write"),
        "files_read": targets("file_read", success_only=False),
        "files_deleted": targets("file_delete"),
        "files_renamed": targets("file_rename"),
        "files_chmod": _uniq([f"{e['target']} {e.get('mode', '')}" for e in by_kind.get("file_chmod", [])
                              if not _noise(e.get("target", ""))]),
        "failed_writes": _uniq([e["target"] for e in by_kind.get("file_write", [])
                                if not e["success"] and not _noise(e.get("target", ""))]),
        "connections": _uniq(connects),
        "binds": _uniq(binds),
        "dns": _uniq([n["qname"] for n in net if n.get("proto") == "dns"]),
        "http": [{**n["http"], "dst": n.get("dst"), "dport": n.get("dport")}
                 for n in net if n.get("proto") == "http"][:200],
        "tls": _uniq([{"sni": n.get("sni"), "dst": n.get("dst"), "dport": n.get("dport")}
                      for n in net if n.get("proto") == "tls"]),
        "raw_tcp": [n for n in net if n.get("proto") == "tcp"][:100],
        "kills": _uniq([{"pid": e["target_pid"], "signal": e["signal"], "comm": e["comm"]}
                        for e in by_kind.get("kill", [])]),
        "ptrace": len(by_kind.get("ptrace", [])),
        "prctl_setname": [e for e in by_kind.get("prctl", []) if e["a"][0] in ("f", "0xf", "F")],
        "setuid": [e["a"][0] for e in by_kind.get("setuid", [])],
        "modules": len(by_kind.get("init_module", [])) + len(by_kind.get("finit_module", [])),
        "memfd": len(by_kind.get("memfd_create", [])),
        "forks": len(by_kind.get("spawn", [])),
    }
