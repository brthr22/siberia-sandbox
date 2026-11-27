"""Sample intake: store by sha256, optional archive unpacking via 7z."""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .. import db
from ..config import SETTINGS
from ..compat import unlink_quiet

MAX_ARCHIVE_FILES = 25
MAX_UNPACKED_TOTAL = 256 << 20
ARCHIVE_MAGIC = (b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"\x1f\x8b")
TAG_RE = re.compile(r"[^\w.-]+")


class SubmissionError(ValueError):
    pass


def clean_tags(raw: str) -> list[str]:
    tags = [TAG_RE.sub("", t.strip())[:32] for t in raw.split(",")]
    return [t for t in tags if t][:10]


def store_sample(data: bytes) -> str:
    sha = hashlib.sha256(data).hexdigest()
    SETTINGS.samples_dir.mkdir(parents=True, exist_ok=True)
    target = SETTINGS.samples_dir / sha
    if not target.exists():
        tmp = target.with_suffix(".part")
        tmp.write_bytes(data)
        tmp.chmod(0o640)
        tmp.replace(target)
    return sha


def _archive_listing_size(path: Path, password: str) -> int:
    res = subprocess.run(["7z", "l", "-slt", f"-p{password}", str(path)], capture_output=True,
                         text=True, timeout=60, check=False)
    if res.returncode != 0:
        raise SubmissionError("не удалось прочитать архив (неверный пароль или формат)")
    return sum(int(m) for m in re.findall(r"^Size = (\d+)$", res.stdout, re.M))


def unpack(data: bytes, password: str) -> list[tuple[str, bytes]]:
    with tempfile.TemporaryDirectory(prefix="siberia-unpack-") as tmp:
        archive = Path(tmp) / "archive.bin"
        archive.write_bytes(data)
        if _archive_listing_size(archive, password) > MAX_UNPACKED_TOTAL:
            raise SubmissionError("архив слишком большой после распаковки (zip-бомба?)")
        out = Path(tmp) / "out"
        res = subprocess.run(["7z", "x", "-y", f"-p{password}", f"-o{out}", str(archive)],
                             capture_output=True, text=True, timeout=120, check=False)
        if res.returncode != 0:
            raise SubmissionError("ошибка распаковки архива")
        files = [p for p in sorted(out.rglob("*")) if p.is_file() and not p.is_symlink()]
        if len(files) > MAX_ARCHIVE_FILES:
            raise SubmissionError(f"в архиве больше {MAX_ARCHIVE_FILES} файлов")
        return [(p.name, p.read_bytes()) for p in files]


def purge_task(task: dict[str, Any]) -> None:
    """Delete task row, artifacts and the sample if no other task references it."""
    db.delete_task(task["id"])
    shutil.rmtree(SETTINGS.tasks_dir / str(task["id"]), ignore_errors=True)
    if not db.sha256_in_use(task["sha256"]):
        unlink_quiet(SETTINGS.samples_dir / task["sha256"])


def submit(filename: str, data: bytes, timeout: int, options: dict[str, Any],
           tags: list[str], unpack_archive: bool, password: str, owner: str) -> list[int]:
    if not data:
        raise SubmissionError("пустой файл")
    if db.queued_for(owner) >= SETTINGS.max_queue_per_user:
        raise SubmissionError(f"в очереди уже {SETTINGS.max_queue_per_user} ваших задач, дождитесь их")
    if len(data) > SETTINGS.max_upload_mb << 20:
        raise SubmissionError(f"файл больше {SETTINGS.max_upload_mb} МБ")
    timeout = max(10, min(int(timeout), SETTINGS.max_timeout))
    items = [(filename, data)]
    if unpack_archive and data.startswith(ARCHIVE_MAGIC):
        items = unpack(data, password or SETTINGS.archive_password)
        if not items:
            raise SubmissionError("архив пуст")
    ids = []
    for name, blob in items:
        sha = store_sample(blob)
        ids.append(db.create_task(sha, Path(name).name[:200] or "sample", len(blob),
                                  timeout, options, tags, owner))
    return ids


def zip_with_password(src: Path, arcname: str, password: str) -> Path:
    """Return a temp .zip (ZipCrypto, password 'infected' by default) — caller deletes it."""
    tmpdir = Path(tempfile.mkdtemp(prefix="siberia-dl-"))
    staged = tmpdir / arcname
    shutil.copyfile(src, staged)
    out = tmpdir / f"{arcname}.zip"
    res = subprocess.run(["7z", "a", "-tzip", f"-p{password}", str(out), str(staged)],
                         capture_output=True, text=True, timeout=120, check=False)
    unlink_quiet(staged)
    if res.returncode != 0:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise RuntimeError(f"7z failed: {res.stderr.strip()[:200]}")
    return out
