"""Minimal MITRE ATT&CK catalogue for the techniques SIBERIA signatures emit."""
from __future__ import annotations

TACTIC_ORDER = [
    ("TA0002", "Выполнение"), ("TA0003", "Закрепление"), ("TA0004", "Повышение привилегий"),
    ("TA0005", "Обход защиты"), ("TA0006", "Учётные данные"), ("TA0007", "Разведка"),
    ("TA0011", "Управление (C2)"), ("TA0040", "Воздействие"),
]

# technique -> (name, tactic)
TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1059": ("Command and Scripting Interpreter", "TA0002"),
    "T1059.004": ("Unix Shell", "TA0002"),
    "T1620": ("Reflective Code Loading", "TA0005"),
    "T1053.003": ("Scheduled Task: Cron", "TA0003"),
    "T1543.002": ("Systemd Service", "TA0003"),
    "T1546.004": ("Unix Shell Configuration Modification", "TA0003"),
    "T1098.004": ("SSH Authorized Keys", "TA0003"),
    "T1037.004": ("RC Scripts", "TA0003"),
    "T1547.006": ("Kernel Modules and Extensions", "TA0003"),
    "T1574.006": ("Dynamic Linker Hijacking", "TA0003"),
    "T1548.001": ("Setuid and Setgid", "TA0004"),
    "T1548.003": ("Sudo and Sudo Caching", "TA0004"),
    "T1055": ("Process Injection", "TA0004"),
    "T1014": ("Rootkit", "TA0005"),
    "T1027": ("Obfuscated Files or Information", "TA0005"),
    "T1027.002": ("Software Packing", "TA0005"),
    "T1036.004": ("Masquerade Task or Service", "TA0005"),
    "T1070.002": ("Clear Linux or Mac System Logs", "TA0005"),
    "T1070.003": ("Clear Command History", "TA0005"),
    "T1070.004": ("File Deletion", "TA0005"),
    "T1497.001": ("System Checks", "TA0005"),
    "T1562.001": ("Disable or Modify Tools", "TA0005"),
    "T1562.004": ("Disable or Modify System Firewall", "TA0005"),
    "T1564.001": ("Hidden Files and Directories", "TA0005"),
    "T1622": ("Debugger Evasion", "TA0005"),
    "T1003.008": ("/etc/passwd and /etc/shadow", "TA0006"),
    "T1552.001": ("Credentials In Files", "TA0006"),
    "T1552.004": ("Private Keys", "TA0006"),
    "T1016": ("System Network Configuration Discovery", "TA0007"),
    "T1033": ("System Owner/User Discovery", "TA0007"),
    "T1046": ("Network Service Discovery", "TA0007"),
    "T1082": ("System Information Discovery", "TA0007"),
    "T1071": ("Application Layer Protocol", "TA0011"),
    "T1071.001": ("Web Protocols", "TA0011"),
    "T1105": ("Ingress Tool Transfer", "TA0011"),
    "T1568.002": ("Domain Generation Algorithms", "TA0011"),
    "T1571": ("Non-Standard Port", "TA0011"),
    "T1486": ("Data Encrypted for Impact", "TA0040"),
    "T1489": ("Service Stop", "TA0040"),
    "T1496": ("Resource Hijacking", "TA0040"),
    "T1498": ("Network Denial of Service", "TA0040"),
    "T1499": ("Endpoint Denial of Service", "TA0040"),
}


def tactic_matrix(technique_ids: list[str]) -> dict[str, list[tuple[str, str]]]:
    matrix: dict[str, list[tuple[str, str]]] = {tid: [] for tid, _ in TACTIC_ORDER}
    for tech in technique_ids:
        name, tactic = TECHNIQUES.get(tech, (tech, "TA0002"))
        matrix.setdefault(tactic, []).append((tech, name))
    return matrix
