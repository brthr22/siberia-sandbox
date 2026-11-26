"""Login/logout, own profile, user management and the audit log."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import users
from .render import render
from .security import (SESSION_COOKIE, THROTTLE, check_csrf, client_ip, make_session, require,
                       set_session_cookie)

router = APIRouter()
viewer, admin_only = require("viewer"), require("admin")


def _safe_next(target: str) -> str:
    return target if target.startswith("/") and not target.startswith("//") and "\\" not in target else "/"


# ------------------------------------------------------------ login / logout
@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/") -> HTMLResponse:
    return render(request, "login.html", None, next=_safe_next(next), error="")


@router.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form(""),
          next: str = Form("/")) -> Any:
    ip, name = client_ip(request), username.strip().lower()[:64]
    if THROTTLE.locked(ip, name):
        users.audit(name or "?", "login_locked", "", ip)
        return render(request, "login.html", None, status_code=429, next=_safe_next(next),
                      error="Слишком много неудачных попыток. Повторите позже.")
    user = users.authenticate(name, password[:256])
    if user is None:
        THROTTLE.fail(ip, name)
        users.audit(name or "?", "login_failed", "", ip)
        return render(request, "login.html", None, status_code=401, next=_safe_next(next),
                      error="Неверный логин или пароль")
    THROTTLE.success(name)
    users.touch_login(user["id"])
    users.audit(name, "login", "", ip)
    response = RedirectResponse(_safe_next(next), status_code=303)
    set_session_cookie(response, make_session(user))
    return response


@router.post("/logout")
def logout(request: Request, csrf: str = Form(""), user: dict = Depends(viewer)) -> RedirectResponse:
    check_csrf(request, user, csrf)
    users.audit(user["username"], "logout", "", client_ip(request))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


# ------------------------------------------------------------ own profile
@router.get("/profile", response_class=HTMLResponse)
def profile(request: Request, user: dict = Depends(viewer)) -> HTMLResponse:
    return render(request, "profile.html", user, me=users.get(user["id"]), token="", message="", error="")


@router.post("/profile/password", response_class=HTMLResponse)
def change_password(request: Request, current: str = Form(""), new: str = Form(""),
                    repeat: str = Form(""), csrf: str = Form(""), user: dict = Depends(viewer)) -> Any:
    check_csrf(request, user, csrf)
    full = users.get_with_hash(user["username"])
    error = ""
    if not full or not users.verify_password(current, full["pw_hash"]):
        error = "Текущий пароль неверен"
    elif new != repeat:
        error = "Пароли не совпадают"
    else:
        try:
            users.set_password(user["id"], new)
        except users.UserError as exc:
            error = str(exc)
    if error:
        return render(request, "profile.html", user, status_code=400, me=users.get(user["id"]),
                      token="", message="", error=error)
    users.audit(user["username"], "password_change", "", client_ip(request))
    response = RedirectResponse("/login", status_code=303)  # old sessions are now invalid
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@router.post("/profile/token", response_class=HTMLResponse)
def manage_token(request: Request, action: str = Form("issue"), csrf: str = Form(""),
                 user: dict = Depends(require("analyst"))) -> HTMLResponse:
    check_csrf(request, user, csrf)
    token, message = "", "API-токен отозван"
    if action == "issue":
        token, message = users.issue_token(user["id"]), "Новый токен создан. Он показан один раз."
    else:
        users.revoke_token(user["id"])
    users.audit(user["username"], f"token_{action}", "", client_ip(request))
    return render(request, "profile.html", user, me=users.get(user["id"]), token=token,
                  message=message, error="")


# ------------------------------------------------------------ administration
def _users_page(request: Request, user: dict[str, Any], error: str = "", message: str = "",
                status_code: int = 200) -> HTMLResponse:
    return render(request, "users.html", user, status_code=status_code, people=users.list_users(),
                  roles=users.ROLES, error=error, message=message)


@router.get("/admin/users", response_class=HTMLResponse)
def users_page(request: Request, user: dict = Depends(admin_only)) -> HTMLResponse:
    return _users_page(request, user)


@router.post("/admin/users/create", response_class=HTMLResponse)
def create_user(request: Request, username: str = Form(""), full_name: str = Form(""),
                password: str = Form(""), role: str = Form("analyst"), csrf: str = Form(""),
                user: dict = Depends(admin_only)) -> HTMLResponse:
    check_csrf(request, user, csrf)
    try:
        users.create(username, password, role, full_name)
    except users.UserError as exc:
        return _users_page(request, user, error=str(exc), status_code=400)
    users.audit(user["username"], "user_create", f"{username} role={role}", client_ip(request))
    return _users_page(request, user, message=f"Пользователь {username} создан")


@router.post("/admin/users/{user_id}/update", response_class=HTMLResponse)
def update_user(request: Request, user_id: int, action: str = Form(""), role: str = Form(""),
                password: str = Form(""), csrf: str = Form(""),
                user: dict = Depends(admin_only)) -> HTMLResponse:
    check_csrf(request, user, csrf)
    target = users.get(user_id)
    if target is None:
        raise HTTPException(404, "Пользователь не найден")
    try:
        if action == "role":
            users.set_role(user_id, role)
        elif action in ("disable", "enable"):
            if action == "disable" and user_id == user["id"]:
                raise users.UserError("нельзя отключить самого себя")
            users.set_active(user_id, action == "enable")
        elif action == "password":
            if user_id == user["id"]:
                raise users.UserError("свой пароль меняйте в Профиле (с вводом текущего пароля)")
            users.set_password(user_id, password)
        elif action == "revoke_token":
            users.revoke_token(user_id)
        else:
            raise users.UserError("неизвестное действие")
    except users.UserError as exc:
        return _users_page(request, user, error=str(exc), status_code=400)
    detail = f"{target['username']} {action}" + (f"={role}" if action == "role" else "")
    users.audit(user["username"], "user_update", detail, client_ip(request))
    return _users_page(request, user, message=f"Готово: {detail}")


@router.get("/admin/audit", response_class=HTMLResponse)
def audit_page(request: Request, q: str = "", page: int = Query(1, ge=1),
               user: dict = Depends(admin_only)) -> HTMLResponse:
    per_page = 100
    rows = users.audit_log(limit=per_page + 1, offset=(page - 1) * per_page, query=q.strip()[:100])
    return render(request, "audit.html", user, rows=rows[:per_page], q=q, page=page,
                  has_next=len(rows) > per_page)
