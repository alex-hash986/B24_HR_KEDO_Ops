"""Loopback FastAPI entry point and authenticated event admission."""

import argparse
import hmac
import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from ..b24.client import B24Error, B24RestClient, as_object, positive_id
from ..b24.emulator import B24Emulator
from ..config import Settings
from ..contracts.models import DTO, Code, Digest, Recommendation, Status, TaskSnapshot, digest
from ..db.sqlite_store import Conflict, SQLiteStore
from ..llm.gateway import LLMGateway, Provider, Tariff
from ..modules.h2_task_auditor import TaskAuditor
from ..modules.h3_workload_balancer import Resolution, WorkloadBalancer
from ..security.pii_guard import PiiRedactionGuard
from .ui import register_ui


class TaskUpdate(DTO):
    """Normalized event data, with unknown native fields left absent."""

    event_id: Code | None = None
    task_id: Code
    status_before: Status | None = None
    status_after: Status | None = None
    context_sha256: Digest | None = None
    operation_key: Code | None = None


EventResolver = Callable[[TaskUpdate, B24RestClient], TaskUpdate]


class Approval(DTO):
    """A human decision on a proposed workload move."""

    decision: Resolution


def _approval_auth(request: Request, settings: Settings) -> None:
    token = settings.approval_token
    received = request.headers.get("Authorization", "")
    if token is None or not token.get_secret_value() or not hmac.compare_digest(
        received.encode(), ("Bearer " + token.get_secret_value()).encode()
    ):
        raise HTTPException(401, "approval authentication failed")


def normalize_event(body: dict[str, object]) -> TaskUpdate:
    """Project a native webhook or the emulator envelope into a task update."""
    if body.get("event") != "ONTASKUPDATE":
        raise ValueError("unsupported event")
    if "task_id" in body:
        return TaskUpdate.model_validate(
            {key: body[key] for key in TaskUpdate.model_fields if key in body}
        )
    data = as_object(body.get("data", {}))
    before = as_object(data.get("FIELDS_BEFORE", {}))
    after = as_object(data.get("FIELDS_AFTER", {}))
    task_id = positive_id(after.get("ID", before.get("ID")))
    before_status = before.get("STATUS")
    after_status = after.get("STATUS")
    return TaskUpdate(
        task_id=str(task_id),
        status_before=positive_id(before_status) if before_status is not None else None,
        status_after=positive_id(after_status) if after_status is not None else None,
    )


def _authenticated(body: dict[str, object], settings: Settings) -> bool:
    if settings.ops_mode == "emulator":
        return True
    token = settings.b24_event_token
    webhook = settings.b24_webhook_url
    assert token is not None and webhook is not None
    if isinstance(body.get("auth"), dict):
        auth = as_object(body["auth"])
        received = auth.get("application_token")
        return (
            isinstance(received, str)
            and hmac.compare_digest(received.encode(), token.get_secret_value().encode())
            and auth.get("domain") == urlsplit(webhook.get_secret_value()).hostname
        )
    return False


def _recommendation_response(item: Recommendation) -> dict[str, object]:
    data: dict[str, object] = item.model_dump(mode="json")
    data["approval_state"] = {
        "pending": "PENDING_APPROVAL",
        "approved": "APPROVED",
        "rejected": "REJECTED",
    }[item.approval_state]
    return data


def create_app(
    settings: Settings | None = None,
    *,
    guard: PiiRedactionGuard | None = None,
    resolve_event: EventResolver | None = None,
    provider: Provider | None = None,
    tariffs: dict[str, Tariff] | None = None,
) -> FastAPI:
    """Build a runtime in one configured contour with an optional context resolver."""
    cfg = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store = SQLiteStore(cfg.database, cfg.ops_mode, cfg.ops_scope, guard)
        if cfg.ops_mode == "emulator":
            emulator = B24Emulator(store, cfg.emulator_access)
            client = B24RestClient(
                "https://emulator.invalid/", transport=emulator.transport(), guard=store.guard
            )
            app.state.emulator = emulator
        else:
            assert cfg.b24_webhook_url is not None
            client = B24RestClient(
                cfg.b24_webhook_url.get_secret_value(), dns_ip=cfg.b24_dns_ip, guard=store.guard
            )
        app.state.store = store
        app.state.b24 = client
        app.state.auditor = TaskAuditor(
            store, client, LLMGateway(cfg, store, provider, tariffs or {})
        )
        app.state.balancer = WorkloadBalancer(store)
        try:
            yield
        finally:
            client.close()

    app = FastAPI(lifespan=lifespan)
    register_ui(app, cfg, _approval_auth)

    @app.get("/healthz")
    def health(request: Request) -> dict[str, str]:
        store: SQLiteStore = request.app.state.store
        with store.transaction() as db:
            db.execute("SELECT 1")
        return {"status": "ok", "mode": cfg.ops_mode}

    @app.get("/recommendations")
    def recommendations(request: Request) -> dict[str, object]:
        _approval_auth(request, cfg)
        balancer: WorkloadBalancer = request.app.state.balancer
        return {
            key: _recommendation_response(item) for key, item in balancer.recommendations().items()
        }

    @app.post("/recommendations/{key}/decision")
    def approve(request: Request, key: str, body: Approval) -> dict[str, object]:
        _approval_auth(request, cfg)
        balancer: WorkloadBalancer = request.app.state.balancer
        try:
            return _recommendation_response(balancer.resolve(key, body.decision))
        except KeyError:
            raise HTTPException(404, "unknown recommendation") from None
        except Conflict:
            raise HTTPException(409, "recommendation already resolved") from None

    @app.post("/webhooks/b24")
    async def webhook(request: Request) -> dict[str, str]:
        store: SQLiteStore = request.app.state.store
        client: B24RestClient = request.app.state.b24
        try:
            content = bytearray()
            async for part in request.stream():
                content.extend(part)
                if len(content) > 65536:
                    raise HTTPException(413, "event too large")
            if request.headers.get("content-type", "").split(";")[0].strip().lower() == (
                "application/x-www-form-urlencoded"
            ):
                body: dict[str, object] = {
                    "auth": {},
                    "data": {
                        "FIELDS_BEFORE": {},
                        "FIELDS_AFTER": {},
                    },
                }
                for name, value in parse_qsl(content.decode(), max_num_fields=512):
                    if name in ("event", "ts"):
                        body[name] = value
                    for field in ("application_token", "domain"):
                        if name == f"auth[{field}]":
                            as_object(body["auth"])[field] = value
                    for side in ("FIELDS_BEFORE", "FIELDS_AFTER"):
                        for field in ("ID", "STATUS"):
                            if name == f"data[{side}][{field}]":
                                as_object(as_object(body["data"])[side])[field] = value
            else:
                body = as_object(json.loads(content))
            if not _authenticated(body, cfg):
                raise HTTPException(401, "event authentication failed")
            if cfg.ops_mode == "cloud" and "task_id" in body:
                raise ValueError("native event required")
            event = normalize_event(body)
            delivery = digest([event.model_dump(), body.get("ts")])
            transition = f"{event.status_before or '?'}>{event.status_after or '?'}"
            key = request.headers.get("Idempotency-Key") or event.event_id
            if key is None:
                key = delivery if body.get("ts") is not None else uuid4().hex
            if await run_in_threadpool(store.seen_delivery, key, delivery):
                return {"disposition": "duplicate"}
            if resolve_event is not None and event.context_sha256 is None:
                try:
                    resolved = await run_in_threadpool(resolve_event, event, client)
                except B24Error:
                    resolved = event
                if resolved.task_id != event.task_id:
                    raise ValueError("resolver task mismatch")
                event = resolved
                transition = f"{event.status_before or '?'}>{event.status_after or '?'}"
            auditor: TaskAuditor = request.app.state.auditor
            snapshot: TaskSnapshot | None = None
            needs_audit = (
                event.status_after == 5
                and event.status_before is not None
                and event.status_before != 5
            )
            preparation_failed = False
            if needs_audit:
                try:
                    snapshot = await run_in_threadpool(auditor.prepare, positive_id(event.task_id))
                except (B24Error, KeyError, ValueError):
                    preparation_failed = True
                if snapshot and event.context_sha256 is None:
                    event = event.model_copy(update={"context_sha256": snapshot.context_sha256})
            result = await run_in_threadpool(
                store.admit_event,
                key,
                event.task_id,
                event.context_sha256,
                transition,
                event.operation_key,
                datetime.now(UTC),
                delivery,
            )
        except Conflict:
            raise HTTPException(409, "idempotency conflict") from None
        except (ValueError, ValidationError):
            raise HTTPException(422, "invalid task update") from None
        response: dict[str, str] = {"disposition": result}
        if result in ("accepted", "reconcile"):
            if preparation_failed or (
                snapshot
                and snapshot.context_sha256 != event.context_sha256
                and resolve_event is None
            ):
                response["audit"] = "reconcile"
            elif snapshot:
                try:
                    response["audit"] = await run_in_threadpool(auditor.audit_snapshot, snapshot)
                except (B24Error, KeyError, ValueError):
                    response["audit"] = "reconcile"
        return response

    return app


def main() -> None:
    """Run the configured loopback server."""
    parser = argparse.ArgumentParser(description="Run the loopback operations core.")
    parser.add_argument("--mode", choices=("emulator", "cloud"), help="Override OPS_MODE")
    mode = parser.parse_args().mode
    settings = Settings(ops_mode=mode) if mode else Settings()
    uvicorn.run(
        create_app(settings), host=settings.app_host, port=settings.app_port, access_log=False
    )


if __name__ == "__main__":
    main()
