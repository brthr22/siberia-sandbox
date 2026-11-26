"""String extraction and IOC mining."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

MIN_LEN = 5
MAX_STRINGS = 3000

ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LEN)
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LEN)

IOC_PATTERNS: dict[str, re.Pattern[str]] = {
    "url": re.compile(r"\b(?:https?|ftp|tcp|udp|stratum\+tcp)://[^\s\"'<>`]{4,}", re.I),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "domain": re.compile(r"\b(?=[a-z0-9-]{1,63}\.)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                         r"(?:com|net|org|ru|su|io|xyz|top|info|biz|cn|tk|cc|me|onion|online|site|"
                         r"club|pw|ws|in|de|uk|us|co|tv|рф)\b", re.I),
    "email": re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b", re.I),
    "btc_wallet": re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "xmr_wallet": re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"),
    "unix_path": re.compile(r"(?<![\w.])/(?:etc|tmp|var|dev/shm|usr|root|home|proc|lib|bin|sbin|"
                            r"boot|run)/[\w./-]{2,}"),
}

SUSPICIOUS_TOKENS = {
    "persistence": ["crontab", "/etc/cron", "systemctl enable", "/etc/systemd/system",
                    "rc.local", "/etc/init.d", ".bashrc", ".profile", "ld.so.preload",
                    "authorized_keys"],
    "recon": ["uname -a", "/etc/passwd", "/etc/shadow", "whoami", "ifconfig", "ip addr",
              "/proc/cpuinfo", "lscpu", "hostname"],
    "evasion": ["TracerPid", "LD_PRELOAD", "ptrace", "/proc/self/status", "history -c",
                "unset HISTFILE", "chattr", "rm -rf /var/log", "iptables -F", "setenforce 0"],
    "miner": ["stratum+tcp", "xmrig", "cryptonight", "randomx", "donate-level", "nicehash",
              "minexmr", "supportxmr"],
    "network": ["wget ", "curl ", "/dev/tcp/", "nc -e", "busybox", "tftp", "socat"],
    "ddos": ["HTTPFLOOD", "UDPFLOOD", "SYNFLOOD", "attack_", "killer_", "scanner_"],
    "crypto_ransom": ["encrypt", ".locked", "ransom", "bitcoin", "your files"],
}


def extract_strings(data: bytes) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for rx, enc in ((ASCII_RE, "ascii"), (UTF16_RE, "utf-16le")):
        for m in rx.finditer(data):
            s = m.group().decode(enc, errors="ignore").strip()
            if s and s not in seen:
                seen.add(s)
                found.append(s)
                if len(found) >= MAX_STRINGS:
                    return found
    return found


def _public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast
                or ip.is_unspecified or ip.is_link_local)


def mine_iocs(strings: list[str]) -> dict[str, list[str]]:
    blob = "\n".join(strings)
    out: dict[str, list[str]] = {}
    for name, rx in IOC_PATTERNS.items():
        values = sorted({m.group().rstrip(".,;)") for m in rx.finditer(blob)})
        if name == "ipv4":
            values = [v for v in values if _public_ip(v)]
        if values:
            out[name] = values[:200]
    return out


def suspicious_tokens(strings: list[str]) -> dict[str, list[str]]:
    blob = "\n".join(strings).lower()
    hits: dict[str, list[str]] = {}
    for category, tokens in SUSPICIOUS_TOKENS.items():
        matched = [t for t in tokens if t.lower() in blob]
        if matched:
            hits[category] = matched
    return hits


def analyze(data: bytes) -> dict[str, Any]:
    strings = extract_strings(data)
    return {
        "count": len(strings),
        "sample": strings[:400],
        "iocs": mine_iocs(strings),
        "suspicious": suspicious_tokens(strings),
    }
