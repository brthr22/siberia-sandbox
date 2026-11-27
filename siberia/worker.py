"""SIBERIA SANDBOX analysis worker (runs as root: netns, auditd, bwrap)."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import signal
import time
import traceback
from pathlib import Path
from typing import Any

from . import __author__, __version__, behavior, db, signatures, users
from .cape import extractors, pcap
from .config import SETTINGS
from .dynamic import runner
from .static import elf as elf_static
from .static import run_static
from .compat import unlink_quiet

log = logging.getLogger("siberia.worker")
POLL_SECONDS = 2
RUNNABLE_KINDS = {"elf", "shell", "python", "perl"}
_running = True


def safe_name(filename: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name)[:64].lstrip(".")
    return name or "sample"


def report_path(task_id: int) -> Path:
    return SETTINGS.tasks_dir / str(task_id) / "report.json"


def load_report(task_id: int) -> dict[str, Any] | None:
    path = report_path(task_id)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def collect_iocs(static: dict[str, Any], summary: dict[str, Any]) -> dict[str, list[str]]:
    iocs: dict[str, set[str]] = {k: set(v) for k, v in static.get("strings", {}).get("iocs", {}).items()}
    iocs.setdefault("ipv4", set()).update(c["ip"] for c in summary.get("connections", []) if "." in c["ip"])
    iocs.setdefault("domain", set()).update(summary.get("dns", []))
    iocs.setdefault("url", set()).update(
        f"http://{h.get('host') or h.get('dst')}{h.get('path', '')}" for h in summary.get("http", []))
    iocs.setdefault("domain", set()).update(t["sni"] for t in summary.get("tls", []) if t.get("sni"))
    return {k: sorted(v) for k, v in iocs.items() if v}


def should_detonate(task: dict[str, Any], static: dict[str, Any]) -> tuple[bool, str]:
    if task["options"].get("static_only"):
        return False, "выбран только статический анализ"
    kind = static["info"]["kind"]
    if kind not in RUNNABLE_KINDS:
        return False, f"тип «{kind}» не исполняется на Astra Linux (только статика)"
    if kind == "elf" and not elf_static.runnable_on_host(static.get("elf", {})):
        machine = static.get("elf", {}).get("header", {}).get("machine", "?")
        return False, f"архитектура {machine} не поддерживается (нет qemu-user в репозитории)"
    return True, ""


def analyze(task: dict[str, Any]) -> dict[str, Any]:
    sample = SETTINGS.samples_dir / task["sha256"]
    started = time.time()
    static = run_static(sample, SETTINGS.rules_dir)
    db.update_task(task["id"], file_type=static["info"]["type"]["description"][:200])
    run_name = safe_name(task["filename"])
    detonate, reason = should_detonate(task, static)
    dynamic: dict[str, Any] = {"skipped": reason} if not detonate else runner.detonate(
        task["id"], sample, static["info"]["kind"], run_name, task["timeout"],
        task["options"].get("args", []))
    summary = behavior.summarize(dynamic) if detonate else {}
    hits = signatures.evaluate(static, summary, {"filename": run_name})
    task_dir = SETTINGS.tasks_dir / str(task["id"])
    dropped = dynamic.get("dropped", []) or []
    configs = extractors.extract_configs(sample, task_dir, dropped, dynamic.get("network", []))
    if configs:
        hits.append({"id": "config_extracted", "title": "Извлечена конфигурация вредоноса", "severity": 4,
                     "mitre": [], "evidence": [f"{c['family']} ({c['type']})" for c in configs],
                     "source": "extractor"})
    fams = extractors.families(static, hits, dropped)
    fams += [c["family"] for c in configs if c["family"] not in fams and c["type"] != "dropper"]
    total, verdict = signatures.score(hits)
    events = dynamic.pop("events", [])
    if detonate:
        dynamic["pcap_analysis"] = pcap.analyze(task_dir / "dump.pcap")
    return {
        "engine": {"product": "SIBERIA SANDBOX", "version": __version__, "author": __author__},
        "task": {k: task[k] for k in ("id", "sha256", "filename", "timeout", "options", "tags", "owner")},
        "score": total, "verdict": verdict, "signatures": sorted(hits, key=lambda h: -h["severity"]),
        "families": fams, "configs": configs,
        "mitre": sorted({t for h in hits for t in h["mitre"]}),
        "static": static, "dynamic": dynamic, "behavior": summary,
        "iocs": collect_iocs(static, summary),
        "timeline": events[:5000], "event_total": len(events),
        "analysis_seconds": round(time.time() - started, 1),
    }


def process(task: dict[str, Any]) -> None:
    log.info("task %s: %s (%s)", task["id"], task["filename"], task["sha256"][:12])
    try:
        report = analyze(task)
        path = report_path(task["id"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, default=str), encoding="utf-8")
        _share(path.parent)
        tags = list(dict.fromkeys([*task["tags"], *report["families"]]))[:20]
        db.update_task(task["id"], status="reported", score=report["score"],
                       verdict=report["verdict"], finished_at=time.time(), tags=tags)
        log.info("task %s: %s %.1f", task["id"], report["verdict"], report["score"])
    except Exception as exc:  # noqa: BLE001 - one bad sample must not kill the worker
        log.error("task %s failed: %s\n%s", task["id"], exc, traceback.format_exc())
        db.update_task(task["id"], status="failed", error=f"{exc.__class__.__name__}: {exc}"[:1000],
                       finished_at=time.time())


def _share(task_dir: Path) -> None:
    """Let the unprivileged web service group read artifacts and delete the task."""
    gid = SETTINGS.tasks_dir.stat().st_gid  # 'siberia' group of the setgid tasks dir
    for p in [task_dir, *task_dir.rglob("*")]:
        try:
            os.chown(p, -1, gid)  # tcpdump etc. may leave files in group root
            p.chmod(0o2770 if p.is_dir() else 0o660)
        except OSError as exc:
            log.warning("chmod %s: %s", p, exc)


def _stop(*_: object) -> None:
    global _running
    _running = False


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    os.umask(0o007)  # DB/WAL and artifacts stay writable/readable for the web group
    db.init()
    SETTINGS.tasks_dir.mkdir(parents=True, exist_ok=True)
    reset = db.reset_stale_running()
    if reset:
        log.warning("re-queued %d stale running task(s)", reset)
    users.init()
    log.info("SIBERIA SANDBOX worker %s started", __version__)
    last_cleanup = 0.0
    while _running:
        if time.time() - last_cleanup > CLEANUP_INTERVAL:
            cleanup()
            last_cleanup = time.time()
        task = db.claim_next()
        if task is None:
            time.sleep(POLL_SECONDS)
            continue
        process(task)


CLEANUP_INTERVAL = 3600


def cleanup() -> None:
    """Retention: drop old analyses (artifacts + orphan samples) and old audit records."""
    removed = 0
    for task_id in db.expired_task_ids(SETTINGS.retention_days):
        task = db.get_task(task_id)
        if task is None:
            continue
        db.delete_task(task_id)
        shutil.rmtree(SETTINGS.tasks_dir / str(task_id), ignore_errors=True)
        if not db.sha256_in_use(task["sha256"]):
            unlink_quiet(SETTINGS.samples_dir / task["sha256"])
        removed += 1
    purged = users.purge_audit(SETTINGS.audit_retention_days)
    if removed or purged:
        users.audit("system", "retention", f"tasks={removed} audit={purged}")
        log.info("retention: removed %d task(s), %d audit row(s)", removed, purged)


if __name__ == "__main__":
    main()
