"""FakeNet: answers DNS with a sinkhole IP and accepts any TCP flow.

Runs inside the analysis netns:  python3 -m siberia.dynamic.fakenet --log FILE
Every event is one JSON line: {"ts", "proto", "event", ...}.
"""
from __future__ import annotations

import argparse
import json
import socket
import socketserver
import struct
import threading
import time
from typing import Any

FAKE_IP = "10.66.0.1"
TCP_PORT = 8888
SO_ORIGINAL_DST = 80
READ_LIMIT = 8192
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ")

_lock = threading.Lock()
_log_path = "/dev/stdout"


def emit(event: dict[str, Any]) -> None:
    line = json.dumps({"ts": round(time.time(), 3), **event}, ensure_ascii=False)
    with _lock, open(_log_path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def parse_dns_qname(data: bytes) -> tuple[str, int, int]:
    """Return (qname, qtype, offset_after_question)."""
    labels, i = [], 12
    while i < len(data) and data[i] != 0:
        ln = data[i]
        labels.append(data[i + 1:i + 1 + ln].decode(errors="replace"))
        i += ln + 1
    qtype = struct.unpack("!H", data[i + 1:i + 3])[0] if i + 3 <= len(data) else 0
    return ".".join(labels), qtype, i + 5


def dns_answer(query: bytes) -> bytes:
    qname, qtype, end = parse_dns_qname(query)
    header = query[:2] + b"\x81\x80" + query[4:6] + (b"\x00\x01" if qtype == 1 else b"\x00\x00") + b"\x00\x00\x00\x00"
    body = query[12:end]
    if qtype == 1:
        body += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(FAKE_IP)
    return header + body


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        if len(data) < 17:
            return
        qname, qtype, _ = parse_dns_qname(data)
        emit({"proto": "dns", "event": "query", "qname": qname, "qtype": qtype,
              "src": self.client_address[0]})
        sock.sendto(dns_answer(data), self.client_address)


def original_dst(conn: socket.socket) -> tuple[str, int]:
    try:
        raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port = struct.unpack("!H", raw[2:4])[0]
        return socket.inet_ntoa(raw[4:8]), port
    except OSError:
        return "unknown", 0


def parse_tls_sni(data: bytes) -> str:
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return ""
        i = 43
        i += 1 + data[i]                                  # session id
        i += 2 + struct.unpack("!H", data[i:i + 2])[0]    # cipher suites
        i += 1 + data[i]                                  # compression
        end = i + 2 + struct.unpack("!H", data[i:i + 2])[0]
        i += 2
        while i + 4 <= end:
            etype, elen = struct.unpack("!HH", data[i:i + 4])
            if etype == 0:
                nlen = struct.unpack("!H", data[i + 7:i + 9])[0]
                return data[i + 9:i + 9 + nlen].decode(errors="replace")
            i += 4 + elen
    except (IndexError, struct.error):
        return ""
    return ""


def parse_http(data: bytes) -> dict[str, Any]:
    head = data.split(b"\r\n\r\n", 1)[0].decode(errors="replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()[:300]
    return {"method": parts[0], "path": parts[1] if len(parts) > 1 else "",
            "host": headers.get("host", ""), "user_agent": headers.get("user-agent", ""),
            "headers": headers}


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        dst_ip, dst_port = original_dst(conn)
        conn.settimeout(5)
        try:
            data = conn.recv(READ_LIMIT)
        except OSError:
            data = b""
        event: dict[str, Any] = {"proto": "tcp", "event": "flow", "dst": dst_ip,
                                 "dport": dst_port, "bytes": len(data)}
        if data.startswith(HTTP_METHODS):
            event.update(proto="http", http=parse_http(data))
            body = b"<html><body>OK</body></html>"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        elif data[:1] == b"\x16":
            event.update(proto="tls", sni=parse_tls_sni(data))
        else:
            event["head_hex"] = data[:64].hex()
            event["head_text"] = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:200])
        emit(event)


class ThreadedUDP(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    global _log_path
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True)
    args = parser.parse_args()
    _log_path = args.log
    servers = [ThreadedUDP((FAKE_IP, 53), DNSHandler), ThreadedTCP((FAKE_IP, TCP_PORT), TCPHandler)]
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    emit({"proto": "fakenet", "event": "ready"})
    threading.Event().wait()


if __name__ == "__main__":
    main()
