"""Dependency-free PCAP reader: per-flow stats and DNS queries (CAPE-style network tab)."""
from __future__ import annotations

import socket
import struct
from collections import OrderedDict
from pathlib import Path
from typing import Any, Iterator

LINKTYPE_ETHERNET, LINKTYPE_SLL, LINKTYPE_SLL2, LINKTYPE_RAW = 1, 113, 276, 101
MAX_PACKETS = 200_000
MAX_FLOWS = 500


def _packets(path: Path) -> Iterator[tuple[float, int, bytes]]:
    with path.open("rb") as fh:
        header = fh.read(24)
        if len(header) < 24:
            return
        magic = header[:4]
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                  b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
        if endian is None:
            raise ValueError("not a pcap file")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        for _ in range(MAX_PACKETS):
            rec = fh.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(endian + "IIII", rec)
            data = fh.read(incl)
            yield sec + frac / (1e9 if nano else 1e6), linktype, data


def _ip_payload(linktype: int, frame: bytes) -> bytes | None:
    if linktype == LINKTYPE_ETHERNET and len(frame) >= 14:
        ethertype, off = struct.unpack("!H", frame[12:14])[0], 14
    elif linktype == LINKTYPE_SLL and len(frame) >= 16:
        ethertype, off = struct.unpack("!H", frame[14:16])[0], 16
    elif linktype == LINKTYPE_SLL2 and len(frame) >= 20:
        ethertype, off = struct.unpack("!H", frame[0:2])[0], 20
    elif linktype == LINKTYPE_RAW:
        return frame
    else:
        return None
    return frame[off:] if ethertype in (0x0800, 0x86DD) else None


def _parse_ip(pkt: bytes) -> tuple[str, str, int, bytes] | None:
    if not pkt:
        return None
    version = pkt[0] >> 4
    if version == 4 and len(pkt) >= 20:
        ihl = (pkt[0] & 0x0F) * 4
        return socket.inet_ntoa(pkt[12:16]), socket.inet_ntoa(pkt[16:20]), pkt[9], pkt[ihl:]
    if version == 6 and len(pkt) >= 40:
        return (socket.inet_ntop(socket.AF_INET6, pkt[8:24]), socket.inet_ntop(socket.AF_INET6, pkt[24:40]),
                pkt[6], pkt[40:])
    return None


def _dns_name(data: bytes, off: int) -> tuple[str, int]:
    labels, jumped, end = [], False, off
    for _ in range(64):
        if off >= len(data):
            break
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                break
            if not jumped:
                end = off + 2
            off, jumped = ((ln & 0x3F) << 8) | data[off + 1], True
            continue
        labels.append(data[off + 1:off + 1 + ln].decode(errors="replace"))
        off += ln + 1
    return ".".join(labels), (end if jumped else off)


def _dns(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 12:
        return None
    flags, qd, an = struct.unpack("!HHH", payload[2:8])
    if qd < 1:
        return None
    name, off = _dns_name(payload, 12)
    qtype = struct.unpack("!H", payload[off:off + 2])[0] if off + 2 <= len(payload) else 0
    answers = []
    off += 4
    for _ in range(min(an, 20)):
        _, off = _dns_name(payload, off)
        if off + 10 > len(payload):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", payload[off:off + 10])
        rdata = payload[off + 10:off + 10 + rdlen]
        if rtype == 1 and rdlen == 4:
            answers.append(socket.inet_ntoa(rdata))
        off += 10 + rdlen
    return {"qname": name, "qtype": qtype, "response": bool(flags & 0x8000), "answers": answers}


def analyze(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.stat().st_size <= 24:
        return {"flows": [], "dns": [], "packets": 0}
    flows: OrderedDict[tuple, dict[str, Any]] = OrderedDict()
    dns: list[dict[str, Any]] = []
    count = 0
    try:
        for ts, linktype, frame in _packets(path):
            count += 1
            ip = _parse_ip(_ip_payload(linktype, frame) or b"")
            if ip is None:
                continue
            src, dst, proto, l4 = ip
            sport = dport = 0
            pname = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}.get(proto, str(proto))
            if proto in (6, 17) and len(l4) >= 4:
                sport, dport = struct.unpack("!HH", l4[:4])
            if proto == 17 and 53 in (sport, dport) and len(l4) > 8:
                rec = _dns(l4[8:])
                if rec and len(dns) < 500:
                    dns.append({"ts": round(ts, 3), **rec})
            key = (pname, src, sport, dst, dport)
            flow = flows.get(key) or flows.get((pname, dst, dport, src, sport))
            if flow is None:
                if len(flows) >= MAX_FLOWS:
                    continue
                flow = flows[key] = {"proto": pname, "src": src, "sport": sport, "dst": dst, "dport": dport,
                                     "packets": 0, "bytes": 0, "first": round(ts, 3), "last": round(ts, 3)}
            flow["packets"] += 1
            flow["bytes"] += len(frame)
            flow["last"] = round(ts, 3)
    except (ValueError, struct.error, OSError) as exc:
        return {"flows": list(flows.values()), "dns": dns, "packets": count, "error": str(exc)}
    return {"flows": list(flows.values()), "dns": dns, "packets": count}
