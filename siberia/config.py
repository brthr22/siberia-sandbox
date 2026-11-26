"""SIBERIA SANDBOX configuration (env-driven, see /etc/siberia/siberia.env)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    home: Path = field(default_factory=lambda: Path(os.environ.get("SIBERIA_HOME", "/opt/siberia")))
    data: Path = field(default_factory=lambda: Path(os.environ.get("SIBERIA_DATA", "/var/lib/siberia")))
    bind_host: str = field(default_factory=lambda: os.environ.get("SIBERIA_BIND", "0.0.0.0"))
    bind_port: int = field(default_factory=lambda: _env_int("SIBERIA_PORT", 8080))
    secret_key: str = field(default_factory=lambda: os.environ.get("SIBERIA_SECRET_KEY", ""))
    allowed_nets: str = field(default_factory=lambda: os.environ.get("SIBERIA_ALLOWED_NETS", ""))
    session_hours: int = field(default_factory=lambda: _env_int("SIBERIA_SESSION_HOURS", 8))
    retention_days: int = field(default_factory=lambda: _env_int("SIBERIA_RETENTION_DAYS", 90))
    audit_retention_days: int = field(default_factory=lambda: _env_int("SIBERIA_AUDIT_RETENTION_DAYS", 365))
    login_max_failures: int = field(default_factory=lambda: _env_int("SIBERIA_LOGIN_MAX_FAILURES", 5))
    login_lock_minutes: int = field(default_factory=lambda: _env_int("SIBERIA_LOGIN_LOCK_MINUTES", 15))
    max_queue_per_user: int = field(default_factory=lambda: _env_int("SIBERIA_MAX_QUEUE_PER_USER", 50))
    max_upload_mb: int = field(default_factory=lambda: _env_int("SIBERIA_MAX_UPLOAD_MB", 64))
    default_timeout: int = field(default_factory=lambda: _env_int("SIBERIA_TIMEOUT", 60))
    max_timeout: int = field(default_factory=lambda: _env_int("SIBERIA_MAX_TIMEOUT", 300))
    mem_limit_mb: int = field(default_factory=lambda: _env_int("SIBERIA_MEM_MB", 512))
    run_uid: int = field(default_factory=lambda: _env_int("SIBERIA_RUN_UID", 65534))
    run_gid: int = field(default_factory=lambda: _env_int("SIBERIA_RUN_GID", 65534))
    archive_password: str = field(default_factory=lambda: os.environ.get("SIBERIA_ARCHIVE_PW", "infected"))
    tls_cert: str = field(default_factory=lambda: os.environ.get("SIBERIA_TLS_CERT", ""))
    tls_key: str = field(default_factory=lambda: os.environ.get("SIBERIA_TLS_KEY", ""))

    @property
    def db_path(self) -> Path:
        return self.data / "siberia.db"

    @property
    def samples_dir(self) -> Path:
        return self.data / "samples"

    @property
    def tasks_dir(self) -> Path:
        return self.data / "tasks"

    @property
    def rules_dir(self) -> Path:
        return self.home / "rules"


SETTINGS = Settings()
