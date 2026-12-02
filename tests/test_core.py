"""Offline contract, safety, persistence and REST integration tests."""

import logging
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from threading import Event

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from ai_internal_ops_core.api.app import TaskUpdate, create_app
from ai_internal_ops_core.b24.client import B24Error, B24RestClient, as_object
from ai_internal_ops_core.b24.emulator import B24Emulator
from ai_internal_ops_core.config import Settings
from ai_internal_ops_core.contracts.guards import DeliverableEvidenceGuard
from ai_internal_ops_core.contracts.models import (
    DTO,
    ArtifactSnapshot,
    AuditDecision,
    ChecklistItemSnapshot,
    EvidenceRef,
    TaskSnapshot,
    ratio,
    utc_stamp,
)
from ai_internal_ops_core.db.sqlite_store import Conflict, SQLiteStore
from ai_internal_ops_core.llm.gateway import (
    InferenceRequest,
    LLMGateway,
    ProviderReply,
    ProviderUnavailable,
    Tariff,
    Usage,
)
from ai_internal_ops_core.security.pii_guard import PiiRedactionGuard

NOW = datetime(2026, 12, 2, tzinfo=UTC)
CONTEXT = "a" * 64


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        emulator_db=tmp_path / "emulator.sqlite3",
        cloud_db=tmp_path / "cloud.sqlite3",
        ab_secret=SecretStr("fixture-only"),
    )


@pytest.fixture
def store(settings: Settings) -> SQLiteStore:
    return SQLiteStore(settings.database, settings.ops_mode, settings.ops_scope)


def snapshot() -> TaskSnapshot:
    """Build a revision with one open item and one missing registered artifact."""
    return TaskSnapshot(
        scope="local",
        task_id="1",
        revision=0,
        captured_at=utc_stamp(NOW),
        context_sha256=CONTEXT,
        status=5,
        comments_state="complete",
        comments=["Написать a@example.test"],
        sanitized_text="Сдать отчёт USER_1",
        checklist=[ChecklistItemSnapshot(item_id="7", completed=False, sort_index=1)],
        artifacts=[ArtifactSnapshot(artifact_id="report", criterion_id="attach", present=False)],
    )


def decision(*evidence: EvidenceRef) -> AuditDecision:
    """Create a decision for the fixture revision."""
    return AuditDecision(
        scope="local",
        task_id="1",
        snapshot_revision=0,
        context_sha256=CONTEXT,
        decision="rework",
        evidence=list(evidence),
        policy_version="v1",
        idempotency_key="renew-1",
    )


def checklist_evidence() -> EvidenceRef:
    """Return the open checklist item reference."""
    return EvidenceRef(
        kind="checklist_item", ref_id="7", criterion_id="7", violation_code="not_done"
    )


def test_pii_redaction_and_log_filter() -> None:
    guard = PiiRedactionGuard({"Ёлкин Иван Иванович": "USER_1"})
    text = (
        "Ёлкин И.И., елкин Иван Иванович, DEPT_2. ТЗ: отчёт "
        "a@example.test +7 (999) 123-45-67 паспорт 45 12 123456 "
        "123-456-789 00 123456789012 https://portal.invalid/rest/1/opaque/"
    )
    redacted = guard.redact(text)
    assert redacted.count("USER_1") == 2
    assert "DEPT_2. ТЗ: отчёт" in redacted
    for marker in ("EMAIL", "PHONE", "PASSPORT", "SNILS", "ID", "URL"):
        assert f"[{marker}]" in redacted
    assert guard.redact(redacted) == redacted
    record = logging.LogRecord("test", logging.INFO, "", 0, "%s", (text,), None)
    assert guard.log_filter().filter(record)
    assert record.getMessage() == redacted


def test_evidence_rejects_stale_completed_and_ambiguous() -> None:
    guard = DeliverableEvidenceGuard()
    evidence = checklist_evidence()
    task = snapshot()
    guard.validate(decision(evidence), task)
    artifact = EvidenceRef(
        kind="specification_artifact",
        ref_id="report",
        criterion_id="attach",
        violation_code="not_attached",
    )
    guard.validate(decision(artifact), task)
    for invalid in (
        decision(),
        decision(evidence, evidence),
        decision(artifact.model_copy(update={"ref_id": "unknown"})),
    ):
        with pytest.raises(ValueError):
            guard.validate(invalid, task)
    for invalid_task in (
        task.model_copy(update={"revision": 1}),
        task.model_copy(
            update={"checklist": [task.checklist[0].model_copy(update={"completed": True})]}
        ),
        task.model_copy(
            update={"artifacts": [task.artifacts[0].model_copy(update={"present": None})]}
        ),
    ):
        with pytest.raises(ValueError):
            guard.validate(decision(evidence, artifact), invalid_task)
    assert ratio(1, 32) == Decimal("0.0313")
    assert ratio(1, 0) is None
    with pytest.raises(ValidationError):
        ChecklistItemSnapshot.model_validate({"item_id": "7", "completed": 1, "sort_index": 0})


def test_cas_idempotency_and_suppression(store: SQLiteStore) -> None:
    clean = store.save_snapshot(snapshot())
    assert clean.comments == ["Написать [EMAIL]"]
    assert store.load_snapshot("1", 0) == clean
    assert store.reserve_audit("renew-1", "1", 0, CONTEXT)
    assert not store.reserve_audit("renew-1", "1", 0, CONTEXT)
    with pytest.raises(Conflict):
        store.reserve_audit("renew-1", "1", 0, "b" * 64)
    expiry = NOW + timedelta(seconds=60)
    assert (
        store.cas_audit(
            "renew-1",
            0,
            "pending_write",
            decision=decision(checklist_evidence()),
            suppress_until=expiry,
            now=NOW,
        )
        == 1
    )
    with pytest.raises(Conflict):
        store.cas_audit("renew-1", 0, "done")
    assert store.admit_event("a", "1", CONTEXT, "5>2", "renew-1", NOW) == "suppressed"
    assert store.admit_event("a", "1", CONTEXT, "5>2", "renew-1", NOW) == "duplicate"
    assert store.admit_event("b", "1", CONTEXT, "5>2", None, NOW) == "reconcile"
    assert store.admit_event("c", "1", CONTEXT, "5>2", "renew-1", expiry) == "accepted"
    assert store.admit_event("d", "1", "b" * 64, "5>2", "renew-1", NOW) == "accepted"
    assert store.admit_event("e", "1", CONTEXT, "2>5", "renew-1", NOW) == "accepted"
    with pytest.raises(Conflict):
        store.admit_event("a", "1", CONTEXT, "2>5", "renew-1", NOW)


def test_legacy_schema_migration_and_isolation(settings: Settings) -> None:
    schema = Path("docs/schema.sql").read_bytes()
    assert Path("src/ai_internal_ops_core/db/schema.sql").read_bytes() == schema
    with sqlite3.connect(settings.cloud_db) as connection:
        connection.executescript(schema.decode())
    cloud = SQLiteStore(settings.cloud_db, "cloud", settings.ops_scope)
    with cloud.transaction() as db:
        assert db.execute("PRAGMA foreign_keys").fetchone() == (1,)
        assert db.execute("PRAGMA busy_timeout").fetchone() == (5000,)
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert db.execute("PRAGMA user_version").fetchone() == (4,)
    with pytest.raises(Conflict):
        SQLiteStore(settings.cloud_db, "emulator", settings.ops_scope)
    with pytest.raises(ValueError):
        B24Emulator(cloud)


class Answer(DTO):
    accepted: bool


class StubProvider:
    def __init__(self) -> None:
        self.calls = 0
        self.fail = False
        self.invalid = False

    def generate(
        self,
        model: str,
        prompt: str,
        text: str,
        max_input: int,
        max_output: int,
    ) -> ProviderReply:
        self.calls += 1
        assert model == "smart"
        assert "@" not in text
        assert max_input == 2 and max_output == 3
        if self.fail:
            raise ProviderUnavailable()
        return ProviderReply(
            output_json='{"accepted":1}' if self.invalid else '{"accepted":true}',
            usage=Usage(tokens_in=1, tokens_out=1),
        )


def test_gateway_budget_manifest_and_unknown_attempt(
    settings: Settings,
    store: SQLiteStore,
) -> None:
    provider = StubProvider()
    request = InferenceRequest(
        cycle_id="cycle",
        stage="review",
        routing_key="task-1",
        smart_percent=100,
        prompt_version="v1",
        prompt="Check requirements",
        approved_text="a@example.test",
        max_input=2,
        max_output=3,
    )

    def fallback(text: str) -> Answer:
        assert text == "[EMAIL]"
        return Answer(accepted=False)

    rates = {"smart": Tariff(input_rub=Decimal("1"), output_rub=Decimal("1"))}
    gateway = LLMGateway(settings, store, provider, rates)
    assert not gateway.run(request, Answer, fallback).accepted
    assert provider.calls == 0

    funded = settings.model_copy(update={"max_cycle_cost_rub": Decimal("7")})
    gateway = LLMGateway(funded, store, provider, rates)
    assert gateway.route("task-1", 100) == "smart"
    assert gateway.route("task-1", 0) == "fast"
    assert gateway.run(request, Answer, fallback).accepted
    provider.fail = True
    assert not gateway.run(request, Answer, fallback).accepted
    assert not gateway.run(request, Answer, fallback).accepted
    assert provider.calls == 2
    with store.transaction() as db:
        rows = db.execute(
            "SELECT mode,cost_rub_e8,reserved_rub_e8 FROM transaction_telemetry ORDER BY attempt"
        ).fetchall()
        assert rows == [
            ("fallback", 0, 0),
            ("llm", 200000000, 0),
            ("llm", None, 500000000),
            ("fallback", 0, 0),
            ("fallback", 0, 0),
        ]
        assert db.execute("SELECT count(*) FROM prompt_manifests").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM llm_attempt_manifests").fetchone() == (2,)
    gateway.reconcile_usage("cycle", "review", 2, Usage(tokens_in=0, tokens_out=0))
    provider.fail = False
    provider.invalid = True
    assert not gateway.run(request, Answer, fallback).accepted
    with store.transaction() as db:
        assert db.execute(
            "SELECT mode,reason_code,cost_rub_e8 FROM transaction_telemetry WHERE attempt>=5 "
            "ORDER BY attempt"
        ).fetchall() == [
            ("llm", "invalid_response", 200000000),
            ("fallback", "invalid_response", 0),
        ]


def test_concurrent_gateway_reservations(settings: Settings, store: SQLiteStore) -> None:
    started = Event()
    release = Event()

    class BlockingProvider(StubProvider):
        def generate(
            self,
            model: str,
            prompt: str,
            text: str,
            max_input: int,
            max_output: int,
        ) -> ProviderReply:
            started.set()
            assert release.wait(5)
            return super().generate(model, prompt, text, max_input, max_output)

    provider = BlockingProvider()
    funded = settings.model_copy(update={"max_cycle_cost_rub": Decimal("5")})
    gateway = LLMGateway(
        funded,
        store,
        provider,
        {
            "smart": Tariff(input_rub=Decimal("1"), output_rub=Decimal("1")),
        },
    )
    request = InferenceRequest(
        cycle_id="cycle",
        stage="review",
        routing_key="task-1",
        smart_percent=100,
        prompt_version="v1",
        prompt="Review",
        approved_text="report",
        max_input=2,
        max_output=3,
    )

    def fallback(_: str) -> Answer:
        return Answer(accepted=False)

    with ThreadPoolExecutor(max_workers=1) as executor:
        running = executor.submit(gateway.run, request, Answer, fallback)
        try:
            assert started.wait(5)
            other_stage = request.model_copy(update={"stage": "other"})
            assert not gateway.run(other_stage, Answer, fallback).accepted
        finally:
            release.set()
        assert running.result(timeout=5).accepted
    assert provider.calls == 1


def test_emulator_and_webhook(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ai_internal_ops_core.b24.client.sleep", lambda _: None)
    app = create_app(settings)
    with TestClient(app) as api:
        assert api.get("/healthz").json() == {"status": "ok", "mode": "emulator"}
        emulator: B24Emulator = app.state.emulator
        client: B24RestClient = app.state.b24
        added = client.call("tasks.task.add", {"fields": {"TITLE": "Отчёт", "RESPONSIBLE_ID": 1}})
        assert as_object(as_object(added.result)["task"])["status"] == "2"
        assert (
            client.call(
                "task.checklistitem.add",
                {
                    "TASKID": 1,
                    "FIELDS": {"TITLE": "Приложить файл"},
                },
            ).result
            == 1
        )
        assert (
            client.call(
                "task.commentitem.add",
                {
                    "TASKID": 1,
                    "FIELDS": {"POST_MESSAGE": "user@example.test"},
                },
            ).result
            == 1
        )
        assert client.call("task.commentitem.getlist", {"TASKID": 1}).result == []
        assert client.organization("local").memberships[0].employee_id == "USER_1"
        completed = client.call("tasks.task.complete", {"taskId": 1})
        assert as_object(as_object(completed.result)["task"])["status"] == "5"
        task = client.task_snapshot("local", 1, 0, "v1")
        assert task.comments == ["[EMAIL]"]
        assert task.status == 5 and not task.checklist[0].completed
        emulator.store.save_snapshot(task)
        emulator.store.reserve_audit("renew-1", "1", 0, task.context_sha256)
        resolution = decision(
            checklist_evidence().model_copy(
                update={
                    "ref_id": "1",
                    "criterion_id": "1",
                }
            )
        ).model_copy(update={"context_sha256": task.context_sha256})
        emulator.store.cas_audit(
            "renew-1",
            0,
            "pending_write",
            decision=resolution,
            suppress_until=datetime.now(UTC) + timedelta(minutes=1),
        )
        renewed = client.call(
            "tasks.task.renew",
            {"taskId": 1, "operation_key": "renew-1", "context_sha256": task.context_sha256},
        )
        assert as_object(as_object(renewed.result)["task"])["status"] == "2"
        after = client.task_snapshot("local", 1, 1, "v1")
        assert after.status == 2 and after.context_sha256 == task.context_sha256
        event = emulator.outgoing_events(after=1)[0]
        assert api.post("/webhooks/b24", json=event).json() == {"disposition": "suppressed"}
        assert api.post("/webhooks/b24", json=event).json() == {"disposition": "duplicate"}
        event["context_sha256"] = "b" * 64
        assert api.post("/webhooks/b24", json=event).status_code == 409
        emulator.access = "restricted_webhook_401"
        for method, signal in (
            ("department.get", "manual_org"),
            ("user.get", "manual_org"),
            ("sign.b2e.document.get", "alternate_kedo_channel"),
            ("im.dialog.messages.get", "comments_unavailable"),
        ):
            with pytest.raises(B24Error) as error:
                client.call(method)
            assert (error.value.status, error.value.code, error.value.fallback) == (
                401,
                "insufficient_scope",
                signal,
            )
        assert client.task_snapshot("local", 1, 1, "v1").comments_state == "unavailable"
        assert client.call("tasks.task.delete", {"taskId": 1}).result is True


def test_cloud_form_auth_and_unresolved_event(settings: Settings) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        emulator_db=settings.emulator_db,
        cloud_db=settings.cloud_db,
        ops_mode="cloud",
        b24_webhook_url=SecretStr("https://portal.invalid/"),
        b24_event_token=SecretStr("fixture-token"),
    )
    with TestClient(create_app(cfg)) as client:
        form = {
            "event": "ONTASKUPDATE",
            "ts": "123",
            "data[FIELDS_AFTER][ID]": "7",
            "auth[domain]": "portal.invalid",
            "auth[application_token]": "bad",
        }
        assert client.post("/webhooks/b24", data=form).status_code == 401
        form["auth[application_token]"] = "fixture-token"
        assert client.post("/webhooks/b24", data=form).json() == {"disposition": "reconcile"}
        assert client.post("/webhooks/b24", data=form).json() == {"disposition": "duplicate"}
    assert not settings.emulator_db.exists()


def test_dns_override_preserves_host_and_sni() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "127.0.0.2"
        assert request.headers["Host"] == "portal.invalid"
        assert request.extensions["sni_hostname"] == "portal.invalid"
        return httpx.Response(200, json={"result": []})

    client = B24RestClient(
        "https://portal.invalid/", dns_ip="127.0.0.2", transport=httpx.MockTransport(handler)
    )
    try:
        assert client.call("scope").result == []
    finally:
        client.close()


def test_native_duplicate_skips_context_resolution(settings: Settings) -> None:
    calls = 0

    def resolve(event: TaskUpdate, _: B24RestClient) -> TaskUpdate:
        nonlocal calls
        calls += 1
        assert event.task_id == "42"
        return event.model_copy(update={"context_sha256": CONTEXT})

    with TestClient(create_app(settings, resolve_event=resolve)) as client:
        payload = {
            "event": "ONTASKUPDATE",
            "ts": "123",
            "data": {
                "FIELDS_BEFORE": {"ID": "42", "STATUS": "2"},
                "FIELDS_AFTER": {"ID": "42", "STATUS": "5"},
            },
        }
        assert client.post("/webhooks/b24", json=payload).json() == {"disposition": "accepted"}
        assert client.post("/webhooks/b24", json=payload).json() == {"disposition": "duplicate"}
    assert calls == 1


def test_rest_spacing_and_webhook_url_redaction(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    clock = 10.0
    starts = []

    def advance(delay: float) -> None:
        nonlocal clock
        clock += delay

    def respond(_: httpx.Request) -> httpx.Response:
        starts.append(clock)
        return httpx.Response(200, json={"result": []})

    monkeypatch.setattr("ai_internal_ops_core.b24.client.monotonic", lambda: clock)
    monkeypatch.setattr("ai_internal_ops_core.b24.client.sleep", advance)
    caplog.set_level(logging.INFO, logger="httpx")
    endpoint = "/".join(("https://portal.invalid", "rest", "1", "opaque-fixture-path"))
    client = B24RestClient(endpoint, transport=httpx.MockTransport(respond))
    try:
        for _ in range(3):
            client.call("scope")
    finally:
        client.close()
    assert starts == [10, 10.5, 11]
    assert "opaque-fixture-path" not in caplog.text
