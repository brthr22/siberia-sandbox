"""User accounts, roles, API tokens and the action audit log."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Any

from . import db

ROLES = ("viewer", "analyst", "admin")          # ascending privilege
ROLE_RU = {"viewer": "Наблюдатель", "analyst": "Аналитик", "admin": "Администратор"}
PBKDF2_ITERATIONS = 600_000
MIN_PASSWORD_LEN = 10
USERNAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL UNIQUE,
    full_name   TEXT NOT NULL DEFAULT '',
    pw_hash     TEXT NOT NULL,
    role        TEXT NOT NULL DEFAULT 'analyst',
    token_hash  TEXT,
    active      INTEGER NOT NULL DEFAULT 1,
    created_at  REAL NOT NULL,
    last_login  REAL
);
CREATE INDEX IF NOT EXISTS idx_users_token ON users(token_hash);
CREATE TABLE IF NOT EXISTS audit (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    username TEXT NOT NULL,
    ip       TEXT NOT NULL DEFAULT '',
    action   TEXT NOT NULL,
    target   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
"""


class UserError(ValueError):
    pass


def init() -> None:
    with db.connect() as conn:
        conn.executescript(SCHEMA)


# ------------------------------------------------------------ passwords
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, digest_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iters))
    except ValueError:
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LEN:
        raise UserError(f"пароль короче {MIN_PASSWORD_LEN} символов")
    if len(password) > 256:
        raise UserError("пароль длиннее 256 символов")
    if password.isdigit() or password.isalpha():
        raise UserError("пароль должен содержать и буквы, и цифры/символы")


def validate_username(username: str) -> str:
    name = username.strip().lower()
    if not (2 <= len(name) <= 32) or not set(name) <= USERNAME_CHARS:
        raise UserError("логин: 2–32 символа, латиница, цифры, . _ -")
    return name


def has_role(user: dict[str, Any], required: str) -> bool:
    return ROLES.index(user["role"]) >= ROLES.index(required)


# ------------------------------------------------------------ CRUD
def _public(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item.pop("pw_hash", None)
    item["has_token"] = bool(item.pop("token_hash", None))
    return item


def get(user_id: int) -> dict[str, Any] | None:
    with db.connect() as conn:
        return _public(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())


def get_with_hash(username: str) -> dict[str, Any] | None:
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username.lower(),)).fetchone()
        return dict(row) if row else None


def get_by_id_with_hash(user_id: int) -> dict[str, Any] | None:
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None


def list_users() -> list[dict[str, Any]]:
    with db.connect() as conn:
        return [_public(r) for r in conn.execute("SELECT * FROM users ORDER BY username")]  # type: ignore[misc]


def count_admins() -> int:
    with db.connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0]


def create(username: str, password: str, role: str, full_name: str = "") -> int:
    name = validate_username(username)
    validate_password(password)
    if role not in ROLES:
        raise UserError(f"неизвестная роль {role}")
    with db.connect() as conn:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (name,)).fetchone():
            raise UserError(f"пользователь {name} уже существует")
        cur = conn.execute(
            "INSERT INTO users (username, full_name, pw_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
            (name, full_name.strip()[:100], hash_password(password), role, time.time()))
        return int(cur.lastrowid)


def _guard_last_admin(user_id: int, new_role: str | None = None, deactivate: bool = False) -> None:
    user = get(user_id)
    if user is None:
        raise UserError("пользователь не найден")
    if user["role"] == "admin" and user["active"] and (deactivate or new_role not in (None, "admin")):
        if count_admins() <= 1:
            raise UserError("нельзя лишить прав последнего администратора")


def set_role(user_id: int, role: str) -> None:
    if role not in ROLES:
        raise UserError(f"неизвестная роль {role}")
    _guard_last_admin(user_id, new_role=role)
    with db.connect() as conn:
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def set_active(user_id: int, active: bool) -> None:
    _guard_last_admin(user_id, deactivate=not active)
    with db.connect() as conn:
        if active:
            conn.execute("UPDATE users SET active = 1 WHERE id = ?", (user_id,))
        else:  # disabling also kills the API token
            conn.execute("UPDATE users SET active = 0, token_hash = NULL WHERE id = ?", (user_id,))


def set_password(user_id: int, password: str) -> None:
    validate_password(password)
    with db.connect() as conn:
        conn.execute("UPDATE users SET pw_hash = ? WHERE id = ?", (hash_password(password), user_id))


def touch_login(user_id: int) -> None:
    with db.connect() as conn:
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (time.time(), user_id))


def authenticate(username: str, password: str) -> dict[str, Any] | None:
    user = get_with_hash(username.strip())
    if not user or not user["active"]:
        hash_password(password)  # equalize timing for unknown users
        return None
    return user if verify_password(password, user["pw_hash"]) else None


# ------------------------------------------------------------ API tokens
def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_token(user_id: int) -> str:
    token = "sib_" + secrets.token_urlsafe(32)
    with db.connect() as conn:
        conn.execute("UPDATE users SET token_hash = ? WHERE id = ?", (_token_digest(token), user_id))
    return token


def revoke_token(user_id: int) -> None:
    with db.connect() as conn:
        conn.execute("UPDATE users SET token_hash = NULL WHERE id = ?", (user_id,))


def by_token(token: str) -> dict[str, Any] | None:
    if not token.startswith("sib_"):
        return None
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE token_hash = ? AND active = 1",
                           (_token_digest(token),)).fetchone()
    return dict(row) if row else None


# ------------------------------------------------------------ audit log
def audit(username: str, action: str, target: str = "", ip: str = "") -> None:
    with db.connect() as conn:
        conn.execute("INSERT INTO audit (ts, username, ip, action, target) VALUES (?, ?, ?, ?, ?)",
                     (time.time(), username[:64], ip[:64], action[:64], target[:300]))


def audit_log(limit: int = 200, offset: int = 0, query: str = "") -> list[dict[str, Any]]:
    sql, args = "SELECT * FROM audit", []
    if query:
        sql += " WHERE username LIKE ? OR action LIKE ? OR target LIKE ? OR ip LIKE ?"
        args = [f"%{query}%"] * 4
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    with db.connect() as conn:
        return [dict(r) for r in conn.execute(sql, [*args, max(1, min(limit, 1000)), max(0, offset)])]


def purge_audit(older_than_days: int) -> int:
    with db.connect() as conn:
        return conn.execute("DELETE FROM audit WHERE ts < ?",
                            (time.time() - older_than_days * 86400,)).rowcount
