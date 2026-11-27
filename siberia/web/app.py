"""SIBERIA SANDBOX web UI + REST API."""
from __future__ import annotations

import shutil
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse, PlainTextResponse,
                               RedirectResponse)
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask

from .. import db, users
from ..config import SETTINGS
from ..worker import load_report
from . import admin, intel, submission
from .mitre import TACTIC_ORDER, tactic_matrix
from .render import render
from .security import (LoginRequired, SecurityMiddleware, check_csrf, client_ip, current_user,
                       require)

HERE = Path(__file__).parent
viewer, analyst = require("viewer"), require("analyst")


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    db.init()
    users.init()
    yield


app = FastAPI(title="SIBERIA SANDBOX", docs_url=None, redoc_url=None, openapi_url=None,
              lifespan=_lifespan)
app.add_middleware(SecurityMiddleware)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
app.include_router(admin.router)
app.include_router(intel.router)


@app.exception_handler(LoginRequired)
async def _to_login(request: Request, _exc: LoginRequired) -> RedirectResponse:
    # only GET pages are safe to return to; POST-only routes would answer 405 after login
    target = request.url.path if request.method == "GET" else "/"
    return RedirectResponse(f"/login?next={quote(target)}", status_code=303)


def _task_or_404(task_id: int) -> Dict[str, Any]:
    task = db.get_task(task_id)
    if task is None:
        raise HTTPException(404, "Задача не найдена")
    return task


def _audit(request: Request, user: dict[str, Any], action: str, target: str = "") -> None:
    users.audit(user["username"], action, target, client_ip(request))


# ---------------------------------------------------------------- UI pages
@app.get("/", response_class=HTMLResponse)
def index(request: Request, user: dict = Depends(viewer)) -> HTMLResponse:
    return render(request, "index.html", user, stats=db.stats(), tasks=db.list_tasks(limit=12),
                  settings=SETTINGS)


@app.get("/tasks", response_class=HTMLResponse)
def tasks_page(request: Request, q: str = "", status: str = "", page: int = Query(1, ge=1),
               user: dict = Depends(viewer)) -> HTMLResponse:
    per_page = 30
    rows = db.list_tasks(limit=per_page + 1, offset=(page - 1) * per_page, query=q.strip()[:100],
                         status=status)
    return render(request, "tasks.html", user, tasks=rows[:per_page], q=q, status=status,
                  page=page, has_next=len(rows) > per_page)


@app.get("/task/{task_id}", response_class=HTMLResponse)
def task_page(request: Request, task_id: int, user: dict = Depends(viewer)) -> HTMLResponse:
    task = _task_or_404(task_id)
    report = load_report(task_id) if task["status"] == "reported" else None
    matrix = tactic_matrix(report["mitre"]) if report else {}
    same = [t for t in db.list_tasks(limit=20, query=task["sha256"]) if t["id"] != task_id]
    similar = db.similar_tasks(task_id, report.get("families", [])) if report else []
    return render(request, "report.html", user, task=task, report=report, matrix=matrix,
                  tactic_order=TACTIC_ORDER, same_hash=same, similar=similar,
                  comments=db.list_comments(task_id))


async def _submit(request: Request, user: dict[str, Any], file: UploadFile, timeout: int, tags: str,
                  args: str, static_only: bool, unpack: bool, archive_password: str) -> list[int]:
    data = await file.read(SETTINGS.max_upload_mb * 1024 * 1024 + 1)
    options = {"static_only": static_only, "args": args.split()[:16]}
    try:
        ids = submission.submit(file.filename or "sample", data, timeout, options,
                                submission.clean_tags(tags), unpack, archive_password, user["username"])
    except submission.SubmissionError as exc:
        raise HTTPException(400, str(exc)) from exc
    _audit(request, user, "submit", f"{file.filename} -> tasks {ids}")
    return ids


@app.post("/submit")
async def submit_form(request: Request, file: UploadFile = File(...), timeout: int = Form(60),
                      tags: str = Form(""), args: str = Form(""), static_only: bool = Form(False),
                      unpack: bool = Form(False), archive_password: str = Form(""),
                      csrf: str = Form(""), user: dict = Depends(analyst)) -> RedirectResponse:
    check_csrf(request, user, csrf)
    ids = await _submit(request, user, file, timeout, tags, args, static_only, unpack, archive_password)
    return RedirectResponse(f"/task/{ids[0]}" if len(ids) == 1 else "/tasks", status_code=303)


@app.post("/task/{task_id}/rerun")
def rerun(request: Request, task_id: int, csrf: str = Form(""),
          user: dict = Depends(analyst)) -> RedirectResponse:
    check_csrf(request, user, csrf)
    task = _task_or_404(task_id)
    if task["status"] in ("pending", "running"):
        raise HTTPException(409, "Задача уже в работе")
    db.requeue(task_id)
    _audit(request, user, "rerun", f"task {task_id}")
    return RedirectResponse(f"/task/{task_id}", status_code=303)


@app.post("/task/{task_id}/delete")
def delete(request: Request, task_id: int, csrf: str = Form(""),
           user: dict = Depends(analyst)) -> RedirectResponse:
    check_csrf(request, user, csrf)
    task = _task_or_404(task_id)
    if task["owner"] != user["username"] and not users.has_role(user, "admin"):
        raise HTTPException(403, "Удалять можно только свои анализы")
    if task["status"] == "running":
        raise HTTPException(409, "Задача выполняется, удалить нельзя")
    submission.purge_task(task)
    _audit(request, user, "delete", f"task {task_id} {task['sha256']}")
    return RedirectResponse("/tasks", status_code=303)


# ---------------------------------------------------------------- downloads
def _zip_response(src: Path, arcname: str) -> FileResponse:
    if not src.is_file():
        raise HTTPException(404, "Файл не найден")
    out = submission.zip_with_password(src, arcname, SETTINGS.archive_password)
    return FileResponse(out, filename=out.name, media_type="application/zip",
                        background=BackgroundTask(shutil.rmtree, out.parent, ignore_errors=True))


@app.get("/task/{task_id}/sample")
def download_sample(request: Request, task_id: int, user: dict = Depends(analyst)) -> FileResponse:
    task = _task_or_404(task_id)
    _audit(request, user, "download_sample", f"task {task_id} {task['sha256']}")
    return _zip_response(SETTINGS.samples_dir / task["sha256"], task["sha256"])


@app.get("/task/{task_id}/dropped/{sha256}")
def download_dropped(request: Request, task_id: int, sha256: str,
                     user: dict = Depends(analyst)) -> FileResponse:
    if len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
        raise HTTPException(400, "bad sha256")
    _audit(request, user, "download_dropped", f"task {task_id} {sha256}")
    return _zip_response(SETTINGS.tasks_dir / str(task_id) / "dropped" / sha256, sha256)


@app.get("/task/{task_id}/pcap")
def download_pcap(request: Request, task_id: int, user: dict = Depends(analyst)) -> FileResponse:
    pcap = SETTINGS.tasks_dir / str(task_id) / "dump.pcap"
    if not pcap.is_file():
        raise HTTPException(404, "PCAP отсутствует")
    _audit(request, user, "download_pcap", f"task {task_id}")
    return FileResponse(pcap, filename=f"siberia-{task_id}.pcap",
                        media_type="application/vnd.tcpdump.pcap")


def _report_or_404(task_id: int) -> Dict[str, Any]:
    report = load_report(task_id)
    if report is None:
        raise HTTPException(404, "Отчёт ещё не готов")
    return report


@app.get("/task/{task_id}/report.json")
def report_json(task_id: int, user: dict = Depends(viewer)) -> JSONResponse:
    return JSONResponse(_report_or_404(task_id),
                        headers={"Content-Disposition": f'attachment; filename="siberia-{task_id}.json"'})


@app.get("/task/{task_id}/iocs.txt", response_class=PlainTextResponse)
def iocs_txt(task_id: int, user: dict = Depends(viewer)) -> PlainTextResponse:
    report = _report_or_404(task_id)
    lines = [f"# SIBERIA SANDBOX task {task_id} sha256={report['task']['sha256']}"]
    for kind, values in report.get("iocs", {}).items():
        lines += [f"{kind}\t{v}" for v in values]
    return PlainTextResponse("\n".join(lines) + "\n",
                             headers={"Content-Disposition": f'attachment; filename="siberia-{task_id}-iocs.tsv"'})


# ---------------------------------------------------------------- REST API
# Route return types use typing.Dict/List: FastAPI evaluates them at runtime (Python 3.7 on Astra 1.7).
@app.get("/api/status")
def api_status(user: dict = Depends(viewer)) -> Dict[str, Any]:
    return {"product": "SIBERIA SANDBOX", "stats": db.stats(), "user": user["username"]}


@app.get("/api/tasks")
def api_tasks(q: str = "", status: str = "", limit: int = 50, offset: int = 0,
              user: dict = Depends(viewer)) -> List[Dict[str, Any]]:
    return db.list_tasks(limit=limit, offset=offset, query=q[:100], status=status)


@app.get("/api/task/{task_id}")
def api_task(task_id: int, user: dict = Depends(viewer)) -> Dict[str, Any]:
    task = _task_or_404(task_id)
    return {"task": task, "report": load_report(task_id) if task["status"] == "reported" else None}


@app.post("/api/submit")
async def api_submit(request: Request, file: UploadFile = File(...), timeout: int = Form(60),
                     tags: str = Form(""), static_only: bool = Form(False), unpack: bool = Form(False),
                     archive_password: str = Form(""), user: dict = Depends(analyst)) -> Dict[str, Any]:
    if user["via"] != "api":
        raise HTTPException(403, "API требует Bearer-токен")
    ids = await _submit(request, user, file, timeout, tags, "", static_only, unpack, archive_password)
    return {"task_ids": ids}


@app.get("/api/hash/{value}")
def api_hash(value: str, user: dict = Depends(viewer)) -> List[Dict[str, Any]]:
    return db.list_tasks(limit=50, query=value.lower().strip()[:128])


@app.get("/api/me")
def api_me(request: Request) -> Dict[str, Any]:
    return current_user(request)


def main() -> None:
    import uvicorn
    tls: dict[str, str] = {}
    if SETTINGS.tls_cert and SETTINGS.tls_key:
        if not (Path(SETTINGS.tls_cert).is_file() and Path(SETTINGS.tls_key).is_file()):
            raise SystemExit(f"TLS files missing: {SETTINGS.tls_cert} / {SETTINGS.tls_key}")
        tls = {"ssl_certfile": SETTINGS.tls_cert, "ssl_keyfile": SETTINGS.tls_key}
    uvicorn.run(app, host=SETTINGS.bind_host, port=SETTINGS.bind_port, workers=1, proxy_headers=False,
                server_header=False, log_level="info", **tls)


if __name__ == "__main__":
    main()
