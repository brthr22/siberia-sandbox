"""Behavioral and static signatures mapped to MITRE ATT&CK, plus scoring."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable

MINER_PORTS = {3333, 4444, 5555, 7777, 9999, 14444, 14433, 45700, 20580}
SUSPICIOUS_UA = re.compile(r"curl|wget|python|go-http|mozilla/4\.0|^$|bot|zgrab", re.I)


@dataclass(frozen=True)
class Signature:
    id: str
    title: str
    severity: int            # 1 info .. 5 critical
    mitre: tuple[str, ...]
    check: Callable[[dict[str, Any], dict[str, Any], dict[str, Any]], list[str]]


def _match(items: list[str], pattern: str, limit: int = 10) -> list[str]:
    rx = re.compile(pattern, re.I)
    return [i for i in items if rx.search(i)][:limit]


def _writes(b: dict[str, Any]) -> list[str]:
    return b.get("files_written", []) + b.get("failed_writes", []) + b.get("files_renamed", [])


def _cmds(b: dict[str, Any]) -> list[str]:
    return b.get("commands", [])


def _sample_path(meta: dict[str, Any]) -> str:
    return f"/sandbox/{meta.get('filename', '')}"


SIGNATURES: list[Signature] = [
    Signature("persist_cron", "Закрепление через cron", 4, ("T1053.003",),
              lambda s, b, m: _match(_writes(b), r"/etc/cron|/var/spool/cron|/etc/anacrontab")
              + _match(_cmds(b), r"\bcrontab\b")),
    Signature("persist_systemd", "Закрепление через systemd-юнит", 4, ("T1543.002",),
              lambda s, b, m: _match(_writes(b), r"/systemd/(system|user)/|\.service$|\.timer$")
              + _match(_cmds(b), r"systemctl\s+(enable|daemon-reload)")),
    Signature("persist_shell_rc", "Модификация профилей оболочки", 3, ("T1546.004",),
              lambda s, b, m: _match(_writes(b), r"\.bashrc|\.bash_profile|\.profile|/etc/profile|/etc/bash\.bashrc")),
    Signature("persist_ssh", "Подкладывание SSH-ключа", 5, ("T1098.004",),
              lambda s, b, m: _match(_writes(b), r"authorized_keys")),
    Signature("persist_initd", "Закрепление через rc.local / init.d", 4, ("T1037.004",),
              lambda s, b, m: _match(_writes(b), r"/etc/rc\.local|/etc/init\.d/|/etc/rc\d\.d/")),
    Signature("ld_preload", "Перехват загрузчика (ld.so.preload)", 5, ("T1574.006",),
              lambda s, b, m: _match(_writes(b), r"/etc/ld\.so\.preload")),
    Signature("cred_shadow", "Чтение хешей паролей", 4, ("T1003.008",),
              lambda s, b, m: _match(b.get("files_read", []), r"/etc/(g?shadow)$")),
    Signature("cred_files", "Поиск учётных данных и ключей", 3, ("T1552.001", "T1552.004"),
              lambda s, b, m: _match(b.get("files_read", []), r"\.ssh/id_|\.bash_history|\.aws/|\.docker/config|wallet")),
    Signature("disc_system", "Сбор информации о системе", 1, ("T1082",),
              lambda s, b, m: _match(b.get("files_read", []), r"/proc/cpuinfo|/etc/os-release|/proc/version|/etc/issue")
              + _match(_cmds(b), r"\b(uname|lscpu|hostnamectl|dmidecode)\b")),
    Signature("disc_astra", "Проверка, что система — Astra Linux", 2, ("T1082", "T1497.001"),
              lambda s, b, m: _match(b.get("files_read", []), r"/etc/astra_version|/etc/astra|/etc/parsec|/etc/digsig")
              + _match(_cmds(b), r"astra-")),
    Signature("disc_network", "Разведка сетевой конфигурации", 1, ("T1016",),
              lambda s, b, m: _match(_cmds(b), r"\b(ifconfig|ip (a|addr|route)|route|netstat|ss -)\b")
              + _match(b.get("files_read", []), r"/proc/net/(route|tcp|arp)")),
    Signature("disc_user", "Определение текущего пользователя", 1, ("T1033",),
              lambda s, b, m: _match(_cmds(b), r"\b(whoami|id|who|w)\b(\s|$)")),
    Signature("anti_debug", "Антиотладка (TracerPid / ptrace)", 3, ("T1622",),
              lambda s, b, m: _match(b.get("files_read", []), r"/proc/self/status$")
              + (["ptrace() вызван %d раз" % b["ptrace"]] if b.get("ptrace") else [])),
    Signature("masquerade", "Подмена имени процесса (prctl)", 3, ("T1036.004",),
              lambda s, b, m: [f"pid {e['pid']} {e['comm']}" for e in b.get("prctl_setname", [])][:10]),
    Signature("self_delete", "Самоудаление файла", 4, ("T1070.004",),
              lambda s, b, m: [p for p in b.get("files_deleted", []) if p == _sample_path(m)]),
    Signature("log_tamper", "Зачистка логов и истории", 4, ("T1070.002", "T1070.003"),
              lambda s, b, m: _match(_writes(b) + b.get("files_deleted", []), r"/var/log/|\.bash_history|wtmp|btmp|lastlog")
              + _match(_cmds(b), r"history\s+-c|unset\s+HISTFILE")),
    Signature("drop_exec_tmp", "Запуск файла из временного каталога", 4, ("T1105", "T1059.004"),
              lambda s, b, m: _match(_cmds(b), r"^(\S*/)?(tmp|var/tmp|dev/shm)/")
              + _match(b.get("files_chmod", []), r"^/(tmp|var/tmp|dev/shm)/")),
    Signature("hidden_files", "Создание скрытых файлов", 2, ("T1564.001",),
              lambda s, b, m: _match(_writes(b), r"/\.[^/]+$|/\.[^/]+/")),
    Signature("download_tool", "Загрузка через curl/wget/tftp", 3, ("T1105",),
              lambda s, b, m: _match(_cmds(b), r"\b(curl|wget|tftp|ftpget|busybox\s+wget)\b")),
    Signature("shell_exec", "Выполнение команд оболочки", 2, ("T1059.004",),
              lambda s, b, m: _match(_cmds(b), r"^(\S*/)?(ba|da|z)?sh\s+-c\s")),
    Signature("c2_connect", "Исходящие соединения во внешнюю сеть", 2, ("T1071",),
              lambda s, b, m: [f"{c['ip']}:{c['port']} ({c['comm']})" for c in b.get("connections", [])
                               if c["port"] != 53][:15]),
    Signature("c2_http", "HTTP-обращения к C2", 3, ("T1071.001",),
              lambda s, b, m: [f"{h.get('method')} {h.get('host')}{h.get('path')}" for h in b.get("http", [])][:15]),
    Signature("suspicious_ua", "Нетипичный User-Agent", 2, ("T1071.001",),
              lambda s, b, m: [h.get("user_agent") or "<пусто>" for h in b.get("http", [])
                               if SUSPICIOUS_UA.search(h.get("user_agent", ""))][:5]),
    Signature("dns_many", "Много DNS-запросов (DGA?)", 3, ("T1568.002",),
              lambda s, b, m: b.get("dns", [])[:15] if len(b.get("dns", [])) >= 15 else []),
    Signature("net_scan", "Сканирование сети", 4, ("T1046",),
              lambda s, b, m: [f"{len({c['ip'] for c in b.get('connections', [])})} уникальных адресов"]
              if len({c["ip"] for c in b.get("connections", [])}) >= 20 else []),
    Signature("bind_shell", "Открытие слушающего порта", 3, ("T1571",),
              lambda s, b, m: [f"{x.get('ip')}:{x.get('port')} ({x.get('comm')})" for x in b.get("binds", [])][:10]),
    Signature("miner", "Криптомайнер", 5, ("T1496",),
              lambda s, b, m: [f"{c['ip']}:{c['port']}" for c in b.get("connections", []) if c["port"] in MINER_PORTS][:5]
              + s.get("strings", {}).get("suspicious", {}).get("miner", [])
              + s.get("strings", {}).get("iocs", {}).get("xmr_wallet", [])[:2]),
    Signature("kill_procs", "Завершение чужих процессов", 3, ("T1489", "T1562.001"),
              lambda s, b, m: [f"pid {k['pid']} sig {k['signal']}" for k in b.get("kills", []) if k["signal"] == 9][:10]
              + _match(_cmds(b), r"\b(pkill|killall)\b")),
    Signature("privesc", "Попытка повышения привилегий", 4, ("T1548.001", "T1548.003"),
              lambda s, b, m: (["setuid(0)"] if "0" in b.get("setuid", []) else [])
              + _match(_cmds(b), r"\b(sudo|su|pkexec|doas)\b")),
    Signature("kernel_module", "Загрузка модуля ядра (руткит?)", 5, ("T1547.006", "T1014"),
              lambda s, b, m: [f"{b['modules']} попыток"] if b.get("modules") else _match(_cmds(b), r"\b(insmod|modprobe)\b")),
    Signature("fileless", "Бесфайловое выполнение (memfd)", 4, ("T1620",),
              lambda s, b, m: [f"memfd_create x{b['memfd']}"] if b.get("memfd") else []),
    Signature("astra_tamper", "Вмешательство в защиту Astra (ЗПС, МКЦ, parsec)", 5, ("T1562.001",),
              lambda s, b, m: _match(_cmds(b), r"astra-(digsig|mic|ptrace|ulimits|modeswitch|nochmodx|interpreters)")
              + _match(_writes(b), r"/etc/(parsec|digsig)")),
    Signature("firewall_off", "Отключение межсетевого экрана", 4, ("T1562.004",),
              lambda s, b, m: _match(_cmds(b), r"iptables\s+(-F|--flush|-P\s+\w+\s+ACCEPT)|ufw\s+disable|nft\s+flush")),
    Signature("fork_storm", "Массовое порождение процессов", 2, ("T1499",),
              lambda s, b, m: [f"{b['forks']} fork/clone"] if b.get("forks", 0) >= 200 else []),
    Signature("ransom_like", "Массовое переименование файлов (шифровальщик?)", 5, ("T1486",),
              lambda s, b, m: [f"{ext} x{n}" for ext, n in Counter(
                  r.rsplit(".", 1)[-1] for r in b.get("files_renamed", []) if "." in r).items() if n >= 10][:3]),
    Signature("packed", "Упакованный / обфусцированный бинарник", 2, ("T1027.002",),
              lambda s, b, m: s.get("elf", {}).get("packers", [])
              + [f"секция {x} энтропия >7.2" for x in s.get("elf", {}).get("high_entropy_sections", [])]),
    Signature("static_elf", "Статически слинкованный stripped ELF", 1, ("T1027",),
              lambda s, b, m: ["static + stripped"] if s.get("elf", {}).get("statically_linked")
              and s.get("elf", {}).get("stripped") else []),
    Signature("script_patterns", "Опасные конструкции в скрипте", 3, ("T1059",),
              lambda s, b, m: [p["description"] for p in s.get("script", {}).get("patterns", [])]),
    Signature("pe_injection", "PE: API для внедрения в процессы", 3, ("T1055",),
              lambda s, b, m: [a for a, d in s.get("pe", {}).get("suspicious_imports", {}).items() if "inject" in d]),
]


def _yara_hits(static: dict[str, Any]) -> list[dict[str, Any]]:
    hits = []
    for match in static.get("yara", {}).get("matches", []):
        meta = match.get("meta", {})
        try:
            sev = max(1, min(5, int(meta.get("severity", 3))))
        except ValueError:
            sev = 3
        hits.append({"id": f"yara:{match['rule']}", "title": meta.get("description", match["rule"]),
                     "severity": sev, "mitre": [t for t in meta.get("mitre", "").split() if t],
                     "evidence": match.get("strings", [])[:5], "source": "yara"})
    return hits


def evaluate(static: dict[str, Any], behavior: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    hits = []
    for sig in SIGNATURES:
        try:
            evidence = [str(e) for e in sig.check(static, behavior, meta) if e]
        except (KeyError, TypeError, ValueError) as exc:
            evidence, hits = [], hits + [{"id": f"error:{sig.id}", "title": f"Ошибка сигнатуры: {exc}",
                                          "severity": 0, "mitre": [], "evidence": [], "source": "engine"}]
        if evidence:
            hits.append({"id": sig.id, "title": sig.title, "severity": sig.severity,
                         "mitre": list(sig.mitre), "evidence": evidence[:15], "source": "behavior"})
    hits += _yara_hits(static)
    return sorted(hits, key=lambda h: -h["severity"])


SEVERITY_WEIGHT = {0: 0.0, 1: 0.3, 2: 0.8, 3: 1.5, 4: 2.5, 5: 4.0}


def score(hits: list[dict[str, Any]]) -> tuple[float, str]:
    total = min(10.0, round(sum(SEVERITY_WEIGHT.get(h["severity"], 0) for h in hits), 1))
    if total >= 5:
        return total, "malicious"
    if total >= 2:
        return total, "suspicious"
    return total, "clean"
