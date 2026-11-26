"""Script (shell / python / perl) heuristics."""
from __future__ import annotations

import base64
import re
from typing import Any

PATTERNS: dict[str, tuple[str, str]] = {
    "download_exec": (r"(curl|wget)[^\n|;]*\|\s*(ba)?sh", "download piped into shell"),
    "reverse_shell": (r"/dev/tcp/|nc\s+(-\w+\s+)*-e\s|bash\s+-i\s*>&|socat\s+.*exec", "reverse shell"),
    "base64_exec": (r"base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh|exec\(\s*base64", "base64 payload executed"),
    "eval_obf": (r"\beval\s*\(|\bexec\s*\(\s*(compile|__import__)", "dynamic code evaluation"),
    "cron_persist": (r"crontab\s|/etc/cron", "cron persistence"),
    "systemd_persist": (r"/etc/systemd/system/|systemctl\s+enable", "systemd persistence"),
    "ssh_persist": (r"authorized_keys", "SSH key persistence"),
    "history_wipe": (r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null", "history wiping"),
    "log_wipe": (r"rm\s+-rf?\s+/var/log|>\s*/var/log/", "log tampering"),
    "firewall_off": (r"iptables\s+-F|ufw\s+disable|setenforce\s+0", "firewall / MAC disabling"),
    "chmod_exec": (r"chmod\s+(\+x|7[0-7]{2})", "makes file executable"),
    "miner": (r"xmrig|stratum\+tcp|--donate-level", "cryptominer"),
    "kill_competitors": (r"pkill|killall|kill\s+-9", "kills processes"),
    "hidden_dir": (r"/(tmp|dev/shm|var/tmp)/\.", "hidden directory in temp"),
    "astra_tamper": (r"astra-(digsig|mic|ptrace|modeswitch)-?\w*|parsec", "Astra security tooling touched"),
}

B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def decode_blobs(text: str, limit: int = 10) -> list[str]:
    decoded = []
    for m in B64_RE.finditer(text):
        try:
            raw = base64.b64decode(m.group(), validate=True)
        except ValueError:
            continue
        sample = raw[:400].decode("utf-8", errors="ignore")
        if sum(ch.isprintable() for ch in sample) > 0.8 * max(1, len(sample)):
            decoded.append(sample)
        if len(decoded) >= limit:
            break
    return decoded


def analyze(data: bytes) -> dict[str, Any]:
    text = data.decode("utf-8", errors="ignore")
    hits = []
    for name, (rx, desc) in PATTERNS.items():
        matches = [m.group()[:160] for m in re.finditer(rx, text, re.I)][:5]
        if matches:
            hits.append({"id": name, "description": desc, "matches": matches})
    return {
        "lines": text.count("\n") + 1,
        "interpreter": text.split("\n", 1)[0][2:].strip() if text.startswith("#!") else "",
        "patterns": hits,
        "decoded_base64": decode_blobs(text),
    }
