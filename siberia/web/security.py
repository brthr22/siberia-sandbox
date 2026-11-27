"""Sessions, roles, CSRF, brute-force lockout, subnet allowlist, security headers."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import threading
import time
from typing import Any, Callable

from fastapi import HTTPException, Request, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse, Response

from .. import users
from ..config import SETTINGS

SESSION_COOKIE = "siberia_session"


class LoginRequired(Exception):
    """Raised for browser requests without a valid session (handled -> /login)."""


def _key() -> bytes:
    if len(SETTINGS.secret_key) < 32:
        raise RuntimeError("SIBERIA_SECRET_KEY is missing or shorter than 32 chars")
    return SETTINGS.secret_key.encode()


def _sign(payload: bytes) -> str:
    return hmac.new(_key(), payload, hashlib.sha256).hexdigest()


def _fingerprint(pw_hash: str) -> str:
    return hashlib.sha256(pw_hash.encode()).hexdigest()[:16]


# ------------------------------------------------------------ sessions
def make_session(user: dict[str, Any]) -> str:
    body = json.dumps({"uid": user["id"], "exp": int(time.time() + SETTINGS.session_hours * 3600),
                       "fp": _fingerprint(user["pw_hash"])}, separators=(",", ":")).encode()
    data = base64.urlsafe_b64encode(body).decode().rstrip("=")
    return f"{data}.{_sign(data.encode())}"


def read_session(token: str) -> dict[str, Any] | None:
    try:
        data, sig = token.rsplit(".", 1)
        if not hmac.compare_digest(sig, _sign(data.encode())):
            return None
        body = json.loads(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))
    except (ValueError, json.JSONDecodeError):
        return None
    if body.get("exp", 0) < time.time():
        return None
    user = users.get_by_id_with_hash(int(body.get("uid", 0)))
    if not user or not user["active"] or body.get("fp") != _fingerprint(user["pw_hash"]):
        return None  # disabled user or password changed -> session revoked
    return user


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(SESSION_COOKIE, token, max_age=SETTINGS.session_hours * 3600, httponly=True,
                        secure=bool(SETTINGS.tls_cert), samesite="strict", path="/")


def _public(user: dict[str, Any], via: str) -> dict[str, Any]:
    return {**{k: user[k] for k in ("id", "username", "full_name", "role")}, "via": via}


def current_user(request: Request) -> dict[str, Any]:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        user = users.by_token(auth[7:].strip())
        if user is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Неверный API-токен")
        return _public(user, "api")
    user = read_session(request.cookies.get(SESSION_COOKIE, ""))
    if user is None:
        if request.url.path.startswith("/api/"):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Требуется авторизация")
        raise LoginRequired()
    return _public(user, "session")


def require(role: str) -> Callable[[Request], dict[str, Any]]:
    def dependency(request: Request) -> dict[str, Any]:
        user = current_user(request)
        if not users.has_role(user, role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Недостаточно прав")
        request.state.user = user
        return user
    return dependency


# ------------------------------------------------------------ CSRF
def csrf_token(request: Request) -> str:
    return _sign(b"csrf:" + request.cookies.get(SESSION_COOKIE, "").encode())


def check_csrf(request: Request, user: dict[str, Any], token: str | None) -> None:
    if user.get("via") == "api":
        return
    if not token or not hmac.compare_digest(token, csrf_token(request)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token mismatch")


# ------------------------------------------------------------ brute force
class LoginThrottle:
    def __init__(self) -> None:
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        window = SETTINGS.login_lock_minutes * 60
        return [t for t in self._fails.get(key, []) if now - t < window]

    def locked(self, ip: str, username: str) -> bool:
        now = time.time()
        with self._lock:
            return any(len(self._recent(k, now)) >= limit for k, limit in (
                (f"u:{username.lower()}", SETTINGS.login_max_failures),
                (f"ip:{ip}", SETTINGS.login_max_failures * 4)))

    def fail(self, ip: str, username: str) -> None:
        now = time.time()
        with self._lock:
            for key in (f"u:{username.lower()}", f"ip:{ip}"):
                self._fails[key] = [*self._recent(key, now), now]

    def success(self, username: str) -> None:
        with self._lock:
            self._fails.pop(f"u:{username.lower()}", None)


THROTTLE = LoginThrottle()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


# ------------------------------------------------------------ middleware
def _parse_nets(raw: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for part in raw.replace(";", ",").split(","):
        if part.strip():
            nets.append(ipaddress.ip_network(part.strip(), strict=False))
    return nets


CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any) -> None:
        super().__init__(app)
        self.nets = _parse_nets(SETTINGS.allowed_nets)

    async def dispatch(self, request: Request, call_next: Callable[..., Any]) -> Response:
        if self.nets:
            try:
                ip = ipaddress.ip_address(client_ip(request))
            except ValueError:
                ip = None
            if ip is None or not (ip.is_loopback or any(ip in n for n in self.nets)):
                return PlainTextResponse("Доступ с этого адреса запрещён", status_code=403)
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if SETTINGS.tls_cert:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response
