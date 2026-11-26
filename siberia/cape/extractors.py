"""CAPE-style family tagging and malware config extraction for Linux threats."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable

MAX_SCAN_BYTES = 8 << 20
URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s\"'<>`|;)]{4,200}", re.I)
STRATUM_RE = re.compile(r"stratum\+(?:tcp|ssl|tls)://[^\s\"'<>`]{4,200}", re.I)
XMR_WALLET_RE = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
SSH_KEY_RE = re.compile(r"ssh-(?:rsa|ed25519|dss) [A-Za-z0-9+/=]{20,}(?: [^\s\"']{1,64})?")
CRED_PAIR_RE = re.compile(rb"\b(root|admin|support|user|guest|default|ubnt)\x00+([\x20-\x7e]{3,20})\x00")

# signature id -> family label (when no YARA family rule matched)
BEHAVIOR_FAMILIES = {"miner": "CoinMiner", "ransom_like": "Ransomware", "kernel_module": "Rootkit",
                     "net_scan": "Botnet.Scanner"}


def families(static: dict[str, Any], signatures: list[dict[str, Any]],
             dropped: list[dict[str, Any]]) -> list[str]:
    found: list[str] = []
    for match in static.get("yara", {}).get("matches", []):
        fam = match.get("meta", {}).get("family")
        if fam:
            found.append(fam)
    for item in dropped:
        found += item.get("families", [])
    for sig in signatures:
        fam = BEHAVIOR_FAMILIES.get(sig["id"])
        if fam:
            found.append(fam)
    return sorted(set(found), key=found.index)


# ------------------------------------------------------------ extractors
def _xmrig(text: str, blobs: list[dict[str, Any]]) -> dict[str, Any] | None:
    pools = sorted(set(STRATUM_RE.findall(text)))
    wallets = sorted(set(XMR_WALLET_RE.findall(text)))
    for blob in blobs:  # xmrig config.json dropped on disk
        try:
            cfg = json.loads(blob["text"])
        except (ValueError, TypeError):
            continue
        if isinstance(cfg, dict) and isinstance(cfg.get("pools"), list):
            for pool in cfg["pools"]:
                if isinstance(pool, dict):
                    pools += [str(pool.get("url", ""))] if pool.get("url") else []
                    wallets += [str(pool.get("user", ""))] if pool.get("user") else []
    if not pools and not wallets:
        return None
    return {"family": "XMRig", "type": "miner", "pools": sorted(set(pools))[:20],
            "wallets": sorted(set(w for w in wallets if w))[:10]}


def _downloader(text: str, _blobs: list[dict[str, Any]]) -> dict[str, Any] | None:
    cmds = re.findall(r"(?:curl|wget|tftp|ftpget)[^\n;|&]{0,200}", text)
    urls = sorted({u for c in cmds for u in URL_RE.findall(c)})
    if not urls:
        return None
    return {"family": "Downloader", "type": "dropper", "payload_urls": urls[:30]}


def _ssh_backdoor(text: str, _blobs: list[dict[str, Any]]) -> dict[str, Any] | None:
    keys = sorted(set(SSH_KEY_RE.findall(text)))
    if not keys or "authorized_keys" not in text:
        return None
    return {"family": "SSHBackdoor", "type": "persistence", "public_keys": [k[:120] for k in keys[:5]]}


def _mirai_creds(raw: bytes, _blobs: list[dict[str, Any]]) -> dict[str, Any] | None:
    pairs = sorted({(u.decode(), p.decode()) for u, p in CRED_PAIR_RE.findall(raw)})
    if len(pairs) < 3:
        return None
    return {"family": "Mirai-like", "type": "bruteforce_table",
            "credentials": [f"{u}:{p}" for u, p in pairs[:40]]}


TEXT_EXTRACTORS: list[Callable[[str, list[dict[str, Any]]], dict[str, Any] | None]] = [
    _xmrig, _downloader, _ssh_backdoor]


def _load_blobs(task_dir: Path, dropped: list[dict[str, Any]]) -> list[dict[str, Any]]:
    blobs = []
    for item in dropped:
        sha = item.get("sha256")
        path = task_dir / "dropped" / sha if sha else None
        if path and path.is_file() and path.stat().st_size <= 1 << 20:
            blobs.append({"path": item["path"], "text": path.read_text(errors="replace")})
    return blobs


def extract_configs(sample: Path, task_dir: Path, dropped: list[dict[str, Any]],
                    network: list[dict[str, Any]]) -> list[dict[str, Any]]:
    raw = sample.read_bytes()[:MAX_SCAN_BYTES]
    blobs = _load_blobs(task_dir, dropped)
    text = "\n".join([raw.decode("latin-1"), *(b["text"] for b in blobs),
                      *(n.get("head_text", "") for n in network)])
    configs = []
    for extractor in TEXT_EXTRACTORS:
        cfg = extractor(text, blobs)
        if cfg:
            configs.append(cfg)
    creds = _mirai_creds(raw, blobs)
    if creds:
        configs.append(creds)
    return configs
