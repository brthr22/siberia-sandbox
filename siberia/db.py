"""SQLite task store."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Iterator

from .config import SETTINGS

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256      TEXT NOT NULL,
    filename    TEXT NOT NULL,
    size        INTEGER NOT NULL,
    file_type   TEXT,
    status      TEXT NOT NULL DEFAULT 'pending',
    timeout     INTEGER NOT NULL,
    options     TEXT NOT NULL DEFAULT '{}',
    tags        TEXT NOT NULL DEFAULT '',
    score       REAL,
    verdict     TEXT,
    error       TEXT,
    created_at  REAL NOT NULL,
    started_at  REAL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS idx_tasks_sha256 ON tasks(sha256);
CREATE TABLE IF NOT EXISTS comments (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id  INTEGER NOT NULL,
    username TEXT NOT NULL,
    ts       REAL NOT NULL,
    text     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_comments_task ON comments(task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
"""

STATUSES = ("pending", "running", "reported", "failed")


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    SETTINGS.data.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(SETTINGS.db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()
        _share_db_files()


def _share_db_files() -> None:
    """SQLite creates files as 0644; web (siberia) and worker (root) both need write."""
    for suffix in ("", "-wal", "-shm"):
        path = SETTINGS.db_path.with_name(SETTINGS.db_path.name + suffix)
        try:
            if path.exists() and path.stat().st_uid == os.geteuid():
                path.chmod(0o660)
        except OSError:
            pass  # not ours to fix; the installer sets ownership


def init() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(tasks)")}
        if "owner" not in cols:  # migration from single-user 1.0
            conn.execute("ALTER TABLE tasks ADD COLUMN owner TEXT NOT NULL DEFAULT ''")
    _share_db_files()


def expired_task_ids(older_than_days: int) -> list[int]:
    cutoff = time.time() - older_than_days * 86400
    with connect() as conn:
        return [r[0] for r in conn.execute(
            "SELECT id FROM tasks WHERE created_at < ? AND status IN ('reported','failed')", (cutoff,))]


def queued_for(owner: str) -> int:
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM tasks WHERE owner = ? AND status IN ('pending','running')",
                            (owner,)).fetchone()[0]


def sha256_in_use(sha256: str) -> bool:
    with connect() as conn:
        return conn.execute("SELECT 1 FROM tasks WHERE sha256 = ? LIMIT 1", (sha256,)).fetchone() is not None


def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["options"] = json.loads(item.get("options") or "{}")
    item["tags"] = [t for t in (item.get("tags") or "").split(",") if t]
    return item


def create_task(sha256: str, filename: str, size: int, timeout: int,
                options: dict[str, Any], tags: list[str], owner: str = "") -> int:
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO tasks (sha256, filename, size, timeout, options, tags, created_at, owner)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (sha256, filename, size, timeout, json.dumps(options), ",".join(tags), time.time(), owner),
        )
        return int(cur.lastrowid)


def get_task(task_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        return _row(conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone())


def list_tasks(limit: int = 50, offset: int = 0, query: str = "",
               status: str = "") -> list[dict[str, Any]]:
    sql = "SELECT * FROM tasks WHERE 1=1"
    args: list[Any] = []
    if query:
        sql += " AND (sha256 LIKE ? OR filename LIKE ? OR tags LIKE ? OR verdict LIKE ? OR owner LIKE ?)"
        like = f"%{query}%"
        args += [like] * 5
    if status in STATUSES:
        sql += " AND status = ?"
        args.append(status)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    args += [max(1, min(limit, 500)), max(0, offset)]
    with connect() as conn:
        return [_row(r) for r in conn.execute(sql, args).fetchall()]  # type: ignore[misc]


def claim_next() -> dict[str, Any] | None:
    """Atomically move the oldest pending task to running."""
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM tasks WHERE status = 'pending' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            return None
        conn.execute("UPDATE tasks SET status='running', started_at=? WHERE id=?",
                     (time.time(), row["id"]))
        return _row(row)


def update_task(task_id: int, **fields: Any) -> None:
    allowed = {"status", "file_type", "score", "verdict", "error", "finished_at", "tags"}
    bad = set(fields) - allowed
    if bad:
        raise ValueError(f"cannot update fields: {sorted(bad)}")
    if "tags" in fields and isinstance(fields["tags"], list):
        fields = {**fields, "tags": ",".join(fields["tags"])}
    cols = ", ".join(f"{k} = ?" for k in fields)
    with connect() as conn:
        conn.execute(f"UPDATE tasks SET {cols} WHERE id = ?", (*fields.values(), task_id))


def requeue(task_id: int) -> None:
    with connect() as conn:
        conn.execute("UPDATE tasks SET status='pending', error=NULL, score=NULL, verdict=NULL,"
                     " started_at=NULL, finished_at=NULL WHERE id=?", (task_id,))


def delete_task(task_id: int) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        conn.execute("DELETE FROM comments WHERE task_id = ?", (task_id,))


def add_comment(task_id: int, username: str, text: str) -> None:
    with connect() as conn:
        conn.execute("INSERT INTO comments (task_id, username, ts, text) VALUES (?, ?, ?, ?)",
                     (task_id, username, time.time(), text))


def list_comments(task_id: int) -> list[dict[str, Any]]:
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM comments WHERE task_id = ? ORDER BY id", (task_id,))]


def similar_tasks(task_id: int, families: list[str], limit: int = 15) -> list[dict[str, Any]]:
    """Other analyses sharing a malware family tag (CAPE 'similar' view)."""
    out: dict[int, dict[str, Any]] = {}
    for fam in families[:5]:
        for row in list_tasks(limit=limit, query=fam):
            if row["id"] != task_id and fam in row["tags"]:
                out.setdefault(row["id"], row)
    return list(out.values())[:limit]


def reset_stale_running() -> int:
    """Tasks left 'running' after a worker crash go back to pending."""
    with connect() as conn:
        cur = conn.execute("UPDATE tasks SET status='pending', started_at=NULL WHERE status='running'")
        return cur.rowcount


def stats() -> dict[str, Any]:
    with connect() as conn:
        by_status = {r[0]: r[1] for r in conn.execute(
            "SELECT status, COUNT(*) FROM tasks GROUP BY status")}
        by_verdict = {r[0] or "—": r[1] for r in conn.execute(
            "SELECT verdict, COUNT(*) FROM tasks WHERE status='reported' GROUP BY verdict")}
        total = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        uniq = conn.execute("SELECT COUNT(DISTINCT sha256) FROM tasks").fetchone()[0]
    return {"total": total, "unique": uniq, "by_status": by_status, "by_verdict": by_verdict}
