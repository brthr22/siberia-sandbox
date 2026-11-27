"""Detonate a sample: netns + FakeNet + tcpdump + bwrap/setpriv, traced by auditd."""
from __future__ import annotations

import json
import logging
import os
import resource
import shutil
import signal
import subprocess
import sys
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..config import SETTINGS
from ..static import basic, yara_scan
from . import audit_parser
from .netns import NetNamespace
from ..compat import unlink_quiet

log = logging.getLogger("siberia.runner")

AUDIT_LOGS = (Path("/var/log/audit/audit.log"), Path("/var/log/audit/audit.log.1"))
AUDIT_TAIL_BYTES = 64 << 20
AUDIT_KEY = 'key="siberia"'
OUTPUT_CAP = 256 << 10
MAX_DROPPED = 100
MAX_DROPPED_SIZE = 20 << 20
SANDBOX_MOUNTS = {"work": "/sandbox", "tmp": "/tmp", "vartmp": "/var/tmp",
                  "shm": "/dev/shm", "home": "/home/user"}
RW_DIRS = tuple(SANDBOX_MOUNTS)
RO_SYSTEM_DIRS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc",
                  "/var/lib/dpkg", "/var/cache/fontconfig")
INTERPRETERS = {"shell": ["/bin/sh"], "python": ["/usr/bin/python3"], "perl": ["/usr/bin/perl"]}
SAFE_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


def _limits() -> None:
    mem = SETTINGS.mem_limit_mb << 20
    resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
    resource.setrlimit(resource.RLIMIT_FSIZE, (100 << 20, 100 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))
    os.nice(10)
    os.setsid()


def _prepare_dirs(task_dir: Path, sample: Path, name: str) -> Path:
    rw = task_dir / "rw"
    if rw.exists():
        shutil.rmtree(rw)
    for d in RW_DIRS:
        (rw / d).mkdir(parents=True, exist_ok=True)
        os.chown(rw / d, SETTINGS.run_uid, SETTINGS.run_gid)
        (rw / d).chmod(0o777 if d in ("tmp", "vartmp", "shm") else 0o755)
    target = rw / "work" / name
    shutil.copyfile(sample, target)
    os.chown(target, SETTINGS.run_uid, SETTINGS.run_gid)
    target.chmod(0o755)
    return rw


@lru_cache(maxsize=1)
def _caps_drop_spec() -> str:
    """Capability spec that drops everything.

    util-linux 2.33 (Astra 1.7) links an old libcap-ng that rejects "-all", so fall back to
    the explicit list setpriv knows. Fails closed: no caps list -> no detonation.
    """
    probe = subprocess.run(["setpriv", "--inh-caps=-all", "--bounding-set=-all", "true"],
                           capture_output=True, check=False, timeout=10)
    if probe.returncode == 0:
        return "-all"
    listed = subprocess.run(["setpriv", "--list-caps"], capture_output=True, text=True,
                            check=False, timeout=10).stdout.split()
    # names as printed ("chown", ... and "cap_38" for caps libcap-ng has no name for) are accepted back
    caps = [c for c in listed if c.isidentifier()]
    if not caps:
        raise RuntimeError("setpriv: cannot drop capabilities (no --list-caps output)")
    return ",".join(f"-{c}" for c in caps)


def _bwrap_cmd(rw: Path, argv: list[str]) -> list[str]:
    # Root is bwrap's own tmpfs: only system dirs are visible (read-only), so
    # /var/lib/siberia, /opt/siberia, /root and real /home never reach the sample.
    cmd = ["bwrap", "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc",
           "--unshare-uts", "--unshare-cgroup-try", "--hostname", "astra-ws"]
    for sysdir in RO_SYSTEM_DIRS:
        cmd += ["--ro-bind-try", sysdir, sysdir]
    cmd += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/run", "--dir", "/var", "--dir", "/home"]
    for sub, mount in SANDBOX_MOUNTS.items():
        cmd += ["--bind", str(rw / sub), mount]
    cmd += ["--chdir", "/sandbox",
            "--setenv", "HOME", "/home/user", "--setenv", "USER", "user",
            "--setenv", "PATH", SAFE_PATH, "--setenv", "LANG", "ru_RU.UTF-8",
            "--",
            "setpriv", f"--reuid={SETTINGS.run_uid}", f"--regid={SETTINGS.run_gid}",
            "--clear-groups", f"--inh-caps={_caps_drop_spec()}", f"--bounding-set={_caps_drop_spec()}",
            "--no-new-privs"]
    return cmd + argv


def _sample_argv(kind: str, name: str, args: list[str]) -> list[str]:
    path = f"/sandbox/{name}"
    return [*INTERPRETERS.get(kind, []), path, *args]


def _read_capped(path: Path) -> str:
    if not path.exists():
        return ""
    with path.open("rb") as fh:
        return fh.read(OUTPUT_CAP).decode("utf-8", errors="replace")


def _audit_raw(start: float, end: float) -> str:
    """Return raw audit lines for siberia-keyed events inside [start, end]."""
    lines: list[str] = []
    for log_path in reversed(AUDIT_LOGS):
        if not log_path.exists():
            continue
        with log_path.open("rb") as fh:
            size = log_path.stat().st_size
            fh.seek(max(0, size - AUDIT_TAIL_BYTES))
            lines += fh.read().decode("utf-8", errors="replace").splitlines()
    keyed = {ln.split("msg=audit(", 1)[1].split(")", 1)[0]
             for ln in lines if AUDIT_KEY in ln and "msg=audit(" in ln}
    out = []
    for ln in lines:
        if "msg=audit(" not in ln:
            continue
        stamp = ln.split("msg=audit(", 1)[1].split(")", 1)[0]
        if stamp in keyed and start - 1 <= float(stamp.split(":")[0]) <= end + 5:
            out.append(ln)
    return "\n".join(out)


def _collect_dropped(rw: Path, task_dir: Path, sample_name: str) -> list[dict[str, Any]]:
    out_dir = task_dir / "dropped"
    out_dir.mkdir(exist_ok=True)
    dropped: list[dict[str, Any]] = []
    for sub in RW_DIRS:
        for f in sorted((rw / sub).rglob("*")):
            if len(dropped) >= MAX_DROPPED:
                return dropped
            if not f.is_file() or f.is_symlink() or (sub == "work" and f.name == sample_name):
                continue
            size = f.stat().st_size
            entry: dict[str, Any] = {"path": f"{SANDBOX_MOUNTS[sub]}/{f.relative_to(rw / sub)}",
                                     "size": size}
            if size <= MAX_DROPPED_SIZE:
                sha = basic.hashes(f)["sha256"]
                shutil.copyfile(f, out_dir / sha)
                matches = yara_scan.scan(f, SETTINGS.rules_dir)["matches"]
                entry.update(sha256=sha, type=basic.file_type(f)["description"],
                             entropy=basic.entropy(f.read_bytes()),
                             yara=[m["rule"] for m in matches],
                             families=sorted({m["meta"]["family"] for m in matches if m["meta"].get("family")}))
            dropped.append(entry)
    return dropped


def _read_fakenet(path: Path) -> list[dict[str, Any]]:
    events = []
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("proto") != "fakenet":
                events.append(ev)
    return events


def _stop(proc: subprocess.Popen[bytes] | None, sig: int = signal.SIGINT) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, sig)
        proc.wait(timeout=10)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def detonate(task_id: int, sample: Path, kind: str, name: str, timeout: int,
             args: list[str] | None = None) -> dict[str, Any]:
    task_dir = SETTINGS.tasks_dir / str(task_id)
    task_dir.mkdir(parents=True, exist_ok=True)
    rw = _prepare_dirs(task_dir, sample, name)
    fakenet_log, pcap = task_dir / "fakenet.jsonl", task_dir / "dump.pcap"
    unlink_quiet(fakenet_log)
    result: dict[str, Any] = {"timeout": timeout, "command": _sample_argv(kind, name, args or [])}
    with NetNamespace(f"sib{task_id % 100000}") as ns:
        pre = ns.exec_prefix()
        # -Z root: keep file owned by root so it inherits the siberia group (setgid dir)
        tcpdump = subprocess.Popen([*pre, "tcpdump", "-Z", "root", "-i", "any", "-U", "-s", "0", "-n",
                                    "-w", str(pcap)], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        env = {**os.environ, "PYTHONPATH": str(SETTINGS.home)}
        fakenet = subprocess.Popen([*pre, sys.executable, "-m", "siberia.dynamic.fakenet",
                                    "--log", str(fakenet_log)], env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
        time.sleep(1.5)
        start = time.time()
        with (task_dir / "stdout.txt").open("wb") as out, (task_dir / "stderr.txt").open("wb") as err:
            proc = subprocess.Popen([*pre, *_bwrap_cmd(rw, result["command"])], stdout=out,
                                    stderr=err, stdin=subprocess.DEVNULL, preexec_fn=_limits)
            try:
                result["exit_code"] = proc.wait(timeout=timeout)
                result["timed_out"] = False
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                result["exit_code"], result["timed_out"] = None, True
        end = time.time()
        subprocess.run(["pkill", "-KILL", "-U", str(SETTINGS.run_uid)], check=False)
        time.sleep(1)
        _stop(fakenet, signal.SIGTERM)
        _stop(tcpdump)
    result["duration"] = round(end - start, 2)
    result["stdout"] = _read_capped(task_dir / "stdout.txt")
    result["stderr"] = _read_capped(task_dir / "stderr.txt")
    result["events"] = audit_parser.parse(_audit_raw(start, end), start, end)
    result["network"] = _read_fakenet(fakenet_log)
    result["dropped"] = _collect_dropped(rw, task_dir, name)
    result["pcap"] = pcap.exists() and pcap.stat().st_size > 24
    shutil.rmtree(rw, ignore_errors=True)
    return result
