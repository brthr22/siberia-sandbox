"""Threat-intel exports (STIX 2.1 / MISP) and analyst comments."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

from .. import db, users
from ..cape import export
from ..worker import load_report
from .security import check_csrf, client_ip, require

router = APIRouter()
viewer = require("viewer")
MAX_COMMENT = 2000


def _report(task_id: int) -> dict:
    report = load_report(task_id)
    if report is None:
        raise HTTPException(404, "Отчёт ещё не готов")
    return report


@router.get("/task/{task_id}/stix.json")
def stix(task_id: int, user: dict = Depends(viewer)) -> JSONResponse:
    return JSONResponse(export.stix_bundle(_report(task_id)),
                        headers={"Content-Disposition": f'attachment; filename="siberia-{task_id}-stix.json"'})


@router.get("/task/{task_id}/misp.json")
def misp(task_id: int, user: dict = Depends(viewer)) -> JSONResponse:
    return JSONResponse(export.misp_event(_report(task_id)),
                        headers={"Content-Disposition": f'attachment; filename="siberia-{task_id}-misp.json"'})


@router.post("/task/{task_id}/comment")
def comment(request: Request, task_id: int, text: str = Form(""), csrf: str = Form(""),
            user: dict = Depends(viewer)) -> RedirectResponse:
    check_csrf(request, user, csrf)
    if db.get_task(task_id) is None:
        raise HTTPException(404, "Задача не найдена")
    body = text.strip()[:MAX_COMMENT]
    if not body:
        raise HTTPException(400, "Пустой комментарий")
    db.add_comment(task_id, user["username"], body)
    users.audit(user["username"], "comment", f"task {task_id}", client_ip(request))
    return RedirectResponse(f"/task/{task_id}#overview", status_code=303)
