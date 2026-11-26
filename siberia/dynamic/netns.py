"""Isolated network namespace with every outbound flow redirected to FakeNet."""
from __future__ import annotations

import logging
import subprocess

log = logging.getLogger("siberia.netns")

FAKE_IP = "10.66.0.1"
FAKE_TCP_PORT = 8888
FAKE_DNS_PORT = 53


def _run(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(list(args), capture_output=True, text=True, timeout=30, check=False)
    if check and res.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed: {res.stderr.strip()}")
    return res


class NetNamespace:
    """Context manager: `with NetNamespace("sib12") as ns: ns.exec_prefix()`."""

    def __init__(self, name: str) -> None:
        if not name.isalnum() or len(name) > 12:
            raise ValueError(f"bad netns name {name!r}")
        self.name = name

    def exec_prefix(self) -> list[str]:
        return ["ip", "netns", "exec", self.name]

    def _ns(self, *args: str) -> None:
        _run("ip", "netns", "exec", self.name, *args)

    def __enter__(self) -> "NetNamespace":
        _run("ip", "netns", "delete", self.name, check=False)
        _run("ip", "netns", "add", self.name)
        try:
            self._ns("ip", "link", "set", "lo", "up")
            self._ns("ip", "link", "add", "sib0", "type", "dummy")
            self._ns("ip", "addr", "add", f"{FAKE_IP}/24", "dev", "sib0")
            self._ns("ip", "link", "set", "sib0", "up")
            self._ns("ip", "route", "add", "default", "dev", "sib0")
            self._ns("iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "!", "-d", "127.0.0.0/8",
                     "-j", "DNAT", "--to-destination", f"{FAKE_IP}:{FAKE_TCP_PORT}")
            self._ns("iptables", "-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", "53",
                     "-j", "DNAT", "--to-destination", f"{FAKE_IP}:{FAKE_DNS_PORT}")
        except Exception:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *_exc: object) -> None:
        res = _run("ip", "netns", "delete", self.name, check=False)
        if res.returncode != 0:
            log.warning("netns %s cleanup failed: %s", self.name, res.stderr.strip())
