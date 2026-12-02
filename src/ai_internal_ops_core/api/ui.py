"""Local HTML routes and redacted read models for operations control."""

import re
import sqlite3
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from urllib.parse import parse_qs
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import TypeAdapter
from starlette.concurrency import run_in_threadpool

from ..b24.client import B24Error, B24RestClient
from ..config import Settings
from ..contracts.models import EvidenceRef, Recommendation, utc_stamp
from ..db.sqlite_store import Conflict, SQLiteStore
from ..modules.h1_kedo_onboarding import Onboarding, RouteRequest, load_profiles
from ..modules.h2_task_auditor import TaskAuditor
from ..modules.h3_workload_balancer import Resolution, WorkloadBalancer
from ..reporting.excel_report import build_workbook

_ROOT = Path(__file__).parent
_TEMPLATES = Environment(
    loader=FileSystemLoader(_ROOT / "templates"), autoescape=select_autoescape()
)
_PROFILES = ("backend_developer", "sales_manager", "subcontractor")
_STATES = ("planned", "active", "review", "closed")
_CHANNELS = ("sign.b2e", "fallback_task", "smart_process")
_APPROVALS = {"pending": "PENDING_APPROVAL", "approved": "APPROVED", "rejected": "REJECTED"}
_VERDICTS = {"accept": "APPROVED", "rework": "REWORK", "review": "MANUAL_REVIEW"}
_EVIDENCE = TypeAdapter(list[EvidenceRef])


def _routes(store: SQLiteStore) -> list[dict[str, object]]:
    now = utc_stamp(datetime.now(UTC))
    with store.transaction() as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            """SELECT r.id,r.employee_id,h.department_id,r.profile_id,r.state,
            CASE r.channel WHEN 'approval_task' THEN 'fallback_task'
            WHEN 'kedo' THEN 'sign.b2e' ELSE r.channel END AS channel,
            min(CASE WHEN s.state<>'closed' THEN s.deadline END) AS deadline
            FROM kedo_routes r LEFT JOIN h1_runs h ON r.scope=h.scope AND r.id=h.route_id
            LEFT JOIN h1_steps s ON r.scope=s.scope AND r.id=s.route_id
            WHERE r.scope=? GROUP BY r.id ORDER BY r.id""",
            (store.scope,),
        ).fetchall()
    return [
        {**dict(row), "late": row["deadline"] is not None and row["deadline"] <= now}
        for row in rows
    ]


def _audits(store: SQLiteStore) -> list[dict[str, object]]:
    with store.transaction() as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            """SELECT a.task_id,a.snapshot_revision,a.decision,a.evidence_json,a.state,
            s.comments_state,coalesce(r.recorded_at,s.captured_at) AS recorded_at,r.reason
            FROM h2_audits a JOIN task_snapshots s ON a.scope=s.scope AND a.task_id=s.task_id
            AND a.snapshot_revision=s.revision
            LEFT JOIN h2_results r ON r.scope=a.scope AND a.idempotency_key=r.audit_key
            WHERE a.scope=? ORDER BY recorded_at DESC,a.idempotency_key""",
            (store.scope,),
        ).fetchall()
    return [
        {
            "task": row["task_id"],
            "revision": row["snapshot_revision"],
            "verdict": _VERDICTS.get(row["decision"], "—"),
            "state": row["state"],
            "comments": row["comments_state"],
            "date": row["recorded_at"],
            "reason": row["reason"],
            "evidence": [
                ref.model_dump() for ref in _EVIDENCE.validate_json(row["evidence_json"] or "[]")
            ],
        }
        for row in rows
    ]


def _dashboard(store: SQLiteStore) -> dict[str, object]:
    routes = _routes(store)
    active = [row for row in routes if row["state"] == "active"]
    fallback = sum(row["channel"] == "fallback_task" for row in active)
    with store.transaction() as db:
        counts = Counter(
            dict(
                db.execute(
                    """SELECT decision,count(*) FROM h2_audits
            WHERE scope=? AND state='done' GROUP BY decision""",
                    (store.scope,),
                )
            )
        )
        cycles = db.execute(
            """SELECT cycle_id,sum(cost_rub_e8),sum(cost_rub_e8 IS NULL),sum(mode='fallback')
            FROM transaction_telemetry WHERE scope=? GROUP BY cycle_id
            ORDER BY max(recorded_at) DESC,cycle_id LIMIT 10""",
            (store.scope,),
        ).fetchall()
        fallbacks = db.execute(
            "SELECT count(*) FROM transaction_telemetry WHERE scope=? AND mode='fallback'",
            (store.scope,),
        ).fetchone()[0]
    workload = WorkloadBalancer(store).latest()
    return {
        "active_count": len(active),
        "fallback": f"{fallback / len(active):.1%}" if active else "—",
        "late": sum(bool(row["late"]) for row in routes),
        "reviewed": counts.total(),
        "accepted": counts["accept"],
        "rework": counts["rework"],
        "departments": [index.model_dump() for index in workload.departments],
        "cycles": [
            {
                "id": cycle,
                "cost": format(Decimal(cost).scaleb(-8), "f") if not unknown else None,
                "fallback": count,
            }
            for cycle, cost, unknown, count in cycles
        ],
        "fallbacks": fallbacks,
    }


def _recommendation(key: str, item: Recommendation) -> dict[str, object]:
    return {
        "key": key if re.fullmatch(r"[a-f0-9]{64}", key) else None,
        "task": item.task_id,
        "source": item.source_department_id,
        "target": item.proposed_department_id,
        "reasons": item.reason_codes,
        "state": _APPROVALS[item.approval_state],
    }


def _clean(store: SQLiteStore, value: object) -> object:
    if isinstance(value, str):
        return store.guard.redact(value)
    if isinstance(value, dict):
        return {key: _clean(store, item) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(store, item) for item in value]
    return value


def register_ui(
    app: FastAPI, cfg: Settings, authorize: Callable[[Request, Settings], None]
) -> None:
    """Attach the panel to the existing application and its active runtime."""
    app.mount("/ui/static", StaticFiles(directory=_ROOT / "static"), name="ui-static")
    authority = f"127.0.0.1:{cfg.app_port}"
    origin = f"http://{authority}"

    def loopback(request: Request) -> None:
        if request.headers.get("host") != authority:
            raise HTTPException(403, "Доступ только по локальному адресу панели.")

    def context(request: Request, *, write: bool = False) -> SQLiteStore:
        loopback(request)
        active: SQLiteStore = request.app.state.store
        mode = request.query_params.get("mode", cfg.ops_mode)
        if mode not in ("emulator", "cloud"):
            raise HTTPException(400, "Неизвестный контур.")
        if write:
            authorize(request, cfg)
            if request.headers.get("origin", origin) != origin or request.headers.get(
                "sec-fetch-site"
            ) not in (None, "same-origin"):
                raise HTTPException(403, "Источник запроса не разрешён.")
            if request.query_params.getlist("mode") != [active.mode]:
                raise HTTPException(409, "Операция доступна в активном контуре.")
        if mode == active.mode:
            return active
        if mode == "cloud":
            try:
                cloud = Settings(**{**cfg.model_dump(), "ops_mode": "cloud"})
            except ValueError:
                raise HTTPException(404, "Облачный контур не настроен.") from None
            store = SQLiteStore(cloud.database, "cloud", cloud.ops_scope, read_only=True)
        else:
            store = SQLiteStore(cfg.emulator_db, "emulator", cfg.emulator_scope(), read_only=True)
        try:
            with store.transaction() as db:
                if db.execute("PRAGMA user_version").fetchone()[0] not in (3, 4):
                    raise Conflict("unsupported read-only schema")
        except (sqlite3.Error, Conflict, RuntimeError):
            raise HTTPException(404, "Снимок контура недоступен.") from None
        return store

    def render(template: str, store: SQLiteStore, **data: object) -> HTMLResponse:
        return HTMLResponse(
            _TEMPLATES.get_template(template).render(
                **{key: _clean(store, value) for key, value in data.items()},
                mode=store.mode,
                active=cfg.ops_mode,
                actions=not store.read_only
                and bool(cfg.approval_token and cfg.approval_token.get_secret_value()),
                profiles=_PROFILES,
                states=_STATES,
                channels=_CHANNELS,
            ),
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; style-src 'self'; "
                    "connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
                    "frame-ancestors 'none'; form-action 'self'"
                ),
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            },
        )

    def h1_view(request: Request, store: SQLiteStore) -> HTMLResponse:
        state = request.query_params.get("state", "")
        channel = request.query_params.get("channel", "")
        if state not in ("", *_STATES) or channel not in ("", *_CHANNELS):
            raise HTTPException(400, "Неизвестный фильтр маршрутов.")
        return render(
            "h1.html",
            store,
            state=state,
            channel=channel,
            route_key=uuid4().hex,
            routes=[
                row
                for row in _routes(store)
                if (not state or row["state"] == state)
                and (not channel or row["channel"] == channel)
            ],
        )

    @app.get("/", include_in_schema=False)
    def home(request: Request) -> RedirectResponse:
        loopback(request)
        return RedirectResponse("/ui", status_code=303)

    @app.get("/ui", response_class=HTMLResponse, include_in_schema=False)
    def ui(request: Request) -> HTMLResponse:
        store = context(request)
        return render("index.html", store, **_dashboard(store))

    @app.get("/ui/dashboard", response_class=HTMLResponse, include_in_schema=False)
    def dashboard(request: Request) -> HTMLResponse:
        store = context(request)
        return render("dashboard.html", store, **_dashboard(store))

    @app.get("/ui/h1", response_class=HTMLResponse, include_in_schema=False)
    def h1(request: Request) -> HTMLResponse:
        return h1_view(request, context(request))

    @app.post("/ui/h1/start", response_class=HTMLResponse, include_in_schema=False)
    async def start(request: Request) -> HTMLResponse:
        store = context(request, write=True)
        if store.mode != "emulator":
            raise HTTPException(403, "Тестовый маршрут доступен в эмуляторе.")
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            raise HTTPException(415, "Требуется форма запуска маршрута.")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 1024:
                raise HTTPException(413, "Слишком большой запрос.")
        try:
            form = parse_qs(body.decode(), max_num_fields=4)
        except ValueError:
            raise HTTPException(400, "Некорректный профиль.") from None
        selected = form.get("profile", [""])
        keys = form.get("route_key", [""])
        if len(selected) != 1 or selected[0] not in _PROFILES:
            raise HTTPException(400, "Неизвестный профиль.")
        if len(keys) != 1 or not re.fullmatch(r"[a-f0-9]{32}", keys[0]):
            raise HTTPException(400, "Некорректный ключ запуска.")
        return await run_in_threadpool(start_route, request, store, selected[0], keys[0])

    def start_route(
        request: Request, store: SQLiteStore, profile_id: str, route_key: str
    ) -> HTMLResponse:
        client: B24RestClient = request.app.state.b24
        try:
            profiles = load_profiles(cfg.hr_profiles_dir, store.guard)
            (profile,) = [item for item in profiles if item.profile_id == profile_id]
            route = Onboarding(store, client, profiles).start(
                RouteRequest(
                    route_id="UI_" + route_key,
                    subject_id="USER_1",
                    department_id=profile.departments[0],
                    role_code=profile.role_codes[0],
                ),
                {step.role_code: 1 for step in profile.steps},
                emulator_fallback=True,
            )
        except (B24Error, OSError, ValueError):
            raise HTTPException(409, "Не удалось запустить тестовый маршрут.") from None
        return render(
            "h1.html",
            store,
            routes=_routes(store),
            state="",
            channel="",
            route_key=uuid4().hex,
            message=f"Тестовый маршрут {route.route_id} · {route.state}",
        )

    @app.get("/ui/h2", response_class=HTMLResponse, include_in_schema=False)
    def h2(request: Request) -> HTMLResponse:
        store = context(request)
        return render("h2.html", store, audits=_audits(store))

    @app.post("/ui/h2/scan", response_class=HTMLResponse, include_in_schema=False)
    def scan(request: Request) -> HTMLResponse:
        store = context(request, write=True)
        auditor: TaskAuditor = request.app.state.auditor
        try:
            results = auditor.scan()
        except (B24Error, ValueError):
            raise HTTPException(502, "Пакетный скан не завершён.") from None
        return render("h2.html", store, audits=_audits(store), scanned=len(results))

    @app.get("/ui/h3", response_class=HTMLResponse, include_in_schema=False)
    def h3(request: Request) -> HTMLResponse:
        store = context(request)
        balancer = WorkloadBalancer(store)
        return render(
            "h3.html",
            store,
            departments=[index.model_dump() for index in balancer.latest().departments],
            recommendations=[
                _recommendation(key, item)
                for key, item in balancer.recommendations().items()
                if item.approval_state == "pending"
            ],
        )

    @app.post("/ui/h3/{key}/{decision}", response_class=HTMLResponse, include_in_schema=False)
    def decide(request: Request, key: str, decision: str) -> HTMLResponse:
        store = context(request, write=True)
        if not re.fullmatch(r"[a-f0-9]{64}", key) or decision not in ("approved", "rejected"):
            raise HTTPException(404, "Неизвестная рекомендация или решение.")
        resolution: Resolution = "approved" if decision == "approved" else "rejected"
        balancer: WorkloadBalancer = request.app.state.balancer
        try:
            item = balancer.resolve(key, resolution)
        except KeyError:
            raise HTTPException(404, "Рекомендация не найдена.") from None
        except Conflict:
            raise HTTPException(409, "Решение уже принято.") from None
        return render("recommendation.html", store, item=_recommendation(key, item))

    @app.get("/ui/internal_ops_report.xlsx", include_in_schema=False)
    def report(request: Request) -> Response:
        store = context(request)
        workbook = build_workbook(store, WorkloadBalancer(store).latest())
        with BytesIO() as output:
            try:
                workbook.save(output)
                data = output.getvalue()
            finally:
                workbook.close()
        return Response(
            data,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={
                "Content-Disposition": 'attachment; filename="internal_ops_report.xlsx"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
