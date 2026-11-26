/*
   SIBERIA SANDBOX — baseline Linux rules.
   meta.severity: 1..5, meta.mitre: space-separated ATT&CK IDs.
*/

rule SIB_UPX_Packed_ELF
{
    meta:
        description = "ELF упакован UPX"
        severity = 2
        mitre = "T1027.002"
    strings:
        $upx1 = "UPX!"
        $upx2 = "$Info: This file is packed with the UPX"
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule SIB_Mirai_Like
{
    meta:
        family = "Mirai"
        description = "Признаки ботнета семейства Mirai/Gafgyt"
        severity = 5
        mitre = "T1498 T1046"
    strings:
        $a1 = "/bin/busybox" ascii
        $a2 = "MIRAI" ascii nocase
        $a3 = "ECCHI" ascii
        $a4 = "/dev/watchdog" ascii
        $a5 = "LCOGQGPTGP" ascii
        $b1 = "HTTPFLOOD" ascii nocase
        $b2 = "UDPRAW" ascii nocase
        $b3 = "attack_" ascii
        $b4 = "scanner_" ascii
        $b5 = "killer_" ascii
    condition:
        uint32(0) == 0x464c457f and (2 of ($a*) or 2 of ($b*))
}

rule SIB_XMRig_Miner
{
    meta:
        family = "XMRig"
        description = "Криптомайнер XMRig / Monero"
        severity = 5
        mitre = "T1496"
    strings:
        $s1 = "stratum+tcp://" ascii nocase
        $s2 = "xmrig" ascii nocase
        $s3 = "--donate-level" ascii
        $s4 = "randomx" ascii nocase
        $s5 = "cryptonight" ascii nocase
        $s6 = "\"pools\"" ascii
    condition:
        2 of them
}

rule SIB_Reverse_Shell
{
    meta:
        family = "ReverseShell"
        description = "Реверс-шелл"
        severity = 4
        mitre = "T1059.004"
    strings:
        $r1 = "/dev/tcp/" ascii
        $r2 = "bash -i" ascii
        $r3 = /nc(\.traditional)?\s+(-\w+\s+)*-e\s+\/bin\/(ba)?sh/ ascii
        $r4 = "socat exec:" ascii nocase
        $r5 = "pty.spawn(" ascii
    condition:
        any of them
}

rule SIB_Persistence_Strings
{
    meta:
        description = "Строки механизмов закрепления"
        severity = 3
        mitre = "T1053.003 T1543.002 T1098.004"
    strings:
        $p1 = "/etc/cron.d/" ascii
        $p2 = "/etc/systemd/system/" ascii
        $p3 = "/etc/rc.local" ascii
        $p4 = ".ssh/authorized_keys" ascii
        $p5 = "/etc/ld.so.preload" ascii
        $p6 = "crontab -" ascii
    condition:
        2 of them
}

rule SIB_Astra_Security_Tamper
{
    meta:
        description = "Обращение к механизмам защиты Astra Linux"
        severity = 4
        mitre = "T1562.001"
    strings:
        $a1 = "astra-digsig-control" ascii
        $a2 = "astra-mic-control" ascii
        $a3 = "astra-ptrace-lock" ascii
        $a4 = "astra-modeswitch" ascii
        $a5 = "/etc/digsig/" ascii
        $a6 = "parsec" ascii fullword
        $a7 = "astra-nochmodx-lock" ascii
    condition:
        any of ($a1, $a2, $a3, $a4, $a7) or 2 of them
}

rule SIB_Log_Wiper
{
    meta:
        description = "Зачистка логов и истории"
        severity = 3
        mitre = "T1070.002 T1070.003"
    strings:
        $l1 = "history -c" ascii
        $l2 = "unset HISTFILE" ascii
        $l3 = "/var/log/wtmp" ascii
        $l4 = "/var/log/auth.log" ascii
        $l5 = "HISTFILE=/dev/null" ascii
        $l6 = "rm -rf /var/log" ascii
    condition:
        2 of them
}

rule SIB_Downloader_Script
{
    meta:
        description = "Загрузчик: скачать и выполнить"
        severity = 4
        mitre = "T1105 T1059.004"
    strings:
        $d1 = /(curl|wget)\s+[^\n|;]{4,200}\|\s*(ba)?sh/ ascii
        $d2 = /(curl|wget)\s+[^\n;]{4,200};\s*chmod\s+(\+x|7)/ ascii
        $d3 = /chmod\s+\+x\s+\/tmp\/[^\s]+\s*;\s*\/tmp\// ascii
    condition:
        any of them
}

rule SIB_Ransom_Note
{
    meta:
        family = "Ransomware"
        description = "Текст записки вымогателя"
        severity = 5
        mitre = "T1486"
    strings:
        $n1 = "your files have been encrypted" ascii nocase
        $n2 = "decrypt" ascii nocase
        $n3 = "bitcoin" ascii nocase
        $n4 = ".onion" ascii nocase
        $n5 = "ваши файлы зашифрованы" ascii nocase
    condition:
        ($n1 or $n5) or 3 of them
}
