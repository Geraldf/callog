"""Web-Portal: Anrufe nach Tagen gruppiert, filterbar."""

from __future__ import annotations

import base64
import csv
import io
import secrets
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import jinja2
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .config import WebSettings
from .db import STATUSES, CallStore
from .sip import Account

HERE = Path(__file__).parent
WEEKDAYS = ["Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag", "Sonntag"]
MONTHS = ["Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August",
          "September", "Oktober", "November", "Dezember"]
PRESETS = {"heute": 0, "7": 6, "30": 29, "90": 89, "alle": None}


def _parse_date(s: str | None) -> date | None:
    try:
        return date.fromisoformat(s) if s else None
    except ValueError:
        return None


def _utc_iso(d: date, tz: ZoneInfo) -> str:
    return datetime(d.year, d.month, d.day, tzinfo=tz).astimezone(timezone.utc).isoformat(timespec="seconds")


def _fmt_duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    s = int(round(seconds))
    return f"{s} s" if s < 60 else f"{s // 60}:{s % 60:02d} min"


class Filters:
    def __init__(self, params, tz: ZoneInfo):
        today = datetime.now(tz).date()
        self.q = (params.get("q") or "").strip()
        self.status = params.get("status") or ""
        if self.status not in STATUSES and self.status != "anonymous":
            self.status = ""
        self.line = params.get("line") or ""
        self.von = _parse_date(params.get("von"))
        self.bis = _parse_date(params.get("bis"))
        self.preset = params.get("preset") or ("custom" if (self.von or self.bis) else "30")
        if self.preset in PRESETS:
            days = PRESETS[self.preset]
            self.von = None if days is None else today - timedelta(days=days)
            self.bis = None if days is None else today
        if self.von and self.bis and self.von > self.bis:
            self.von, self.bis = self.bis, self.von
        self.tz = tz

    def db_kwargs(self) -> dict:
        return dict(
            start_utc=_utc_iso(self.von, self.tz) if self.von else None,
            end_utc=_utc_iso(self.bis + timedelta(days=1), self.tz) if self.bis else None,
            q=self.q or None, status=self.status or None, line=self.line or None,
        )

    def query_string(self, **override) -> str:
        from urllib.parse import urlencode
        p = {"preset": self.preset, "q": self.q, "status": self.status, "line": self.line}
        if self.preset == "custom":
            p["von"] = self.von.isoformat() if self.von else ""
            p["bis"] = self.bis.isoformat() if self.bis else ""
        p.update(override)
        return urlencode({k: v for k, v in p.items() if v})


def _enrich(rows: list[dict], tz: ZoneInfo) -> list[dict]:
    for r in rows:
        start = datetime.fromisoformat(r["started_at"]).astimezone(tz)
        r["local"] = start
        r["time"] = start.strftime("%H:%M:%S")
        end = datetime.fromisoformat(r["ended_at"]) if r.get("ended_at") else None
        r["ring_seconds"] = (end - start).total_seconds() if end else None
        r["ring_text"] = _fmt_duration(r["ring_seconds"])
        r["status_text"] = STATUSES.get(r["status"], r["status"])
    return rows


def _group_by_day(rows: list[dict], tz: ZoneInfo) -> list[dict]:
    today = datetime.now(tz).date()
    days: list[dict] = []
    for r in rows:
        d = r["local"].date()
        if not days or days[-1]["date"] != d:
            if d == today:
                rel = "Heute"
            elif d == today - timedelta(days=1):
                rel = "Gestern"
            else:
                rel = None
            days.append({
                "date": d,
                "label": f"{WEEKDAYS[d.weekday()]}, {d.day}. {MONTHS[d.month - 1]} {d.year}",
                "relative": rel,
                "calls": [],
            })
        days[-1]["calls"].append(r)
    for day in days:
        c = day["calls"]
        day["total"] = len(c)
        day["missed"] = sum(1 for x in c if x["status"] == "missed")
    return days


def _account_status(accounts: list[Account]) -> list[dict]:
    now = time.time()
    out = []
    for a in accounts:
        out.append({
            "label": a.label,
            "user": a.user,
            "status": a.status,
            "ok": a.status == "registered" and (a.expires_at or 0) > now,
            "last_error": a.last_error,
            "public_addr": f"{a.public_addr[0]}:{a.public_addr[1]}" if a.public_addr else None,
            "expires_in": int(a.expires_at - now) if a.expires_at else None,
        })
    return out


def create_app(store: CallStore, accounts: list[Account], settings: WebSettings) -> FastAPI:
    tz = ZoneInfo(settings.timezone)
    app = FastAPI(title=settings.title, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(HERE / "templates"), autoescape=True)

    if settings.username and settings.password:
        expected = f"{settings.username}:{settings.password}".encode()

        @app.middleware("http")
        async def basic_auth(request: Request, call_next):
            if request.url.path == "/health":
                return await call_next(request)
            header = request.headers.get("authorization", "")
            if header.lower().startswith("basic "):
                try:
                    given = base64.b64decode(header[6:])
                except ValueError:
                    given = b""
                if secrets.compare_digest(given, expected):
                    return await call_next(request)
            return Response("Anmeldung erforderlich", status_code=401,
                            headers={"WWW-Authenticate": f'Basic realm="{settings.title}", charset="UTF-8"'})

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        f = Filters(request.query_params, tz)
        rows = _enrich(store.query(**f.db_kwargs()), tz)
        days = _group_by_day(rows, tz)
        counts = store.caller_counts(sorted({r["caller_number"] for r in rows if r["caller_number"]}))
        stats = {
            "total": len(rows),
            "missed": sum(1 for r in rows if r["status"] == "missed"),
            "answered": sum(1 for r in rows if r["status"] == "answered_elsewhere"),
            "anonymous": sum(1 for r in rows if not r["caller_number"]),
            "callers": len({r["caller_number"] for r in rows if r["caller_number"]}),
        }
        html = env.get_template("index.html").render(
            title=settings.title, version=__version__, f=f, days=days, stats=stats, counts=counts,
            statuses=STATUSES, lines=store.lines(), accounts=_account_status(accounts),
            ringing=any(r["status"] == "ringing" for r in rows), truncated=len(rows) >= 5000,
        )
        return HTMLResponse(html)

    @app.get("/api/calls")
    async def api_calls(request: Request):
        f = Filters(request.query_params, tz)
        rows = store.query(**f.db_kwargs())
        return JSONResponse(rows)

    @app.get("/export.csv")
    async def export_csv(request: Request):
        f = Filters(request.query_params, tz)
        rows = _enrich(store.query(**f.db_kwargs()), tz)
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow(["Datum", "Uhrzeit", "Anrufer", "Name", "Angerufen", "Status", "Klingeldauer (s)"])
        for r in rows:
            w.writerow([r["local"].strftime("%d.%m.%Y"), r["time"], r["caller_number"] or "unterdrückt",
                        r["caller_name"] or "", r["called_number"] or "", r["status_text"],
                        int(r["ring_seconds"]) if r["ring_seconds"] is not None else ""])
        data = "﻿" + buf.getvalue()  # BOM für Excel
        return StreamingResponse(iter([data]), media_type="text/csv; charset=utf-8",
                                 headers={"Content-Disposition": 'attachment; filename="anrufe.csv"'})

    @app.get("/health")
    async def health():
        acc = _account_status(accounts)
        ok = all(a["ok"] for a in acc) if acc else True
        # bewusst ohne Details (ohne Login erreichbar)
        return JSONResponse({"ok": ok, "accounts": [{"label": a["label"], "status": a["status"]} for a in acc]},
                            status_code=200 if ok else 503)

    return app
