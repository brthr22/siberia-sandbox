"""Jinja2 environment shared by all pages."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from .. import __author__, __version__, users
from .mitre import TECHNIQUES
from .security import csrf_token

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
env = templates.env
env.globals.update(product="SIBERIA SANDBOX", version=__version__, author=__author__, mitre=TECHNIQUES,
                   role_ru=users.ROLE_RU, has_role=users.has_role,
                   verdict_ru={"malicious": "Вредоносный", "suspicious": "Подозрительный", "clean": "Чистый"})
env.filters["ts"] = lambda v: dt.datetime.fromtimestamp(v).strftime("%d.%m.%Y %H:%M:%S") if v else "—"
env.filters["tjson"] = lambda v: json.dumps(v, ensure_ascii=False, indent=2, default=str)


def _size(n: float) -> str:
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


env.filters["size"] = _size


def render(request: Request, name: str, user: dict[str, Any] | None, status_code: int = 200,
           **ctx: Any) -> HTMLResponse:
    # rendered directly: TemplateResponse changed its signature between Starlette 0.27 (Astra 1.7) and 0.4x
    html = env.get_template(name).render(request=request, user=user, csrf=csrf_token(request), **ctx)
    return HTMLResponse(html, status_code=status_code)
