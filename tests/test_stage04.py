"""End-to-end checks for the stage 04 modules and spreadsheet."""

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from pydantic import SecretStr

from ai_internal_ops_core.api.app import create_app
from ai_internal_ops_core.b24.client import B24RestClient
from ai_internal_ops_core.b24.emulator import B24Emulator
from ai_internal_ops_core.config import Settings
from ai_internal_ops_core.contracts.models import Window, utc_stamp
from ai_internal_ops_core.db.sqlite_store import SQLiteStore
from ai_internal_ops_core.llm.gateway import ProviderReply, Tariff, Usage
from ai_internal_ops_core.modules.h1_kedo_onboarding import Onboarding, RouteRequest, load_profiles
from ai_internal_ops_core.modules.h2_task_auditor import TAG, TaskAuditor
from ai_internal_ops_core.modules.h3_workload_balancer import (
    Capacity,
    TaskAllocation,
    WorkloadBalancer,
)
from ai_internal_ops_core.reporting.excel_report import SHEETS, write_excel_report


@pytest.fixture(autouse=True)
def no_rest_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ai_internal_ops_core.b24.client.sleep", lambda _: None)


def runtime(tmp_path: Path, *, restricted: bool = True, paid: bool = False) -> Settings:
    """Build isolated settings without loading a workstation .env."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        emulator_db=tmp_path / "stage04.sqlite3",
        cloud_db=tmp_path / "cloud.sqlite3",
        emulator_access="restricted_webhook_401" if restricted else "full_access",
        approval_token=SecretStr("local-fixture"),
        max_cycle_cost_rub=Decimal("1") if paid else Decimal("0"),
        ab_secret=SecretStr("test-routing") if paid else None,
    )


def add_task(client: B24RestClient, description: str = "", *, tagged: bool = True) -> None:
    """Create the first emulator task and mark it complete."""
    client.call(
        "tasks.task.add",
        {
            "fields": {
                "TITLE": "Контроль качества",
                "DESCRIPTION": description,
                "RESPONSIBLE_ID": 1,
                "TAGS": [TAG] if tagged else [],
            }
        },
    )
    client.call("tasks.task.complete", {"taskId": 1})


def launch_onboarding(store: SQLiteStore, client: B24RestClient, start: datetime) -> Onboarding:
    """Start and replay a route on the restricted webhook."""
    profiles = load_profiles(Path("profiles/hr_routes"), store.guard)
    assert len(profiles) == 3
    h1 = Onboarding(store, client, profiles)
    req = RouteRequest(
        route_id="ROUTE_1",
        subject_id="USER_1",
        department_id="DEPT_1",
        role_code="backend_developer",
    )
    first = h1.start(req, {"hr_approver": 1}, now=start)
    assert first.state == "active" and first.channel == "approval_task"
    assert h1.start(req, {"hr_approver": 1}, now=start + timedelta(hours=1)) == first
    assert client.tagged_tasks(TAG) == [1, 2]
    return h1


def test_h1_fallback_and_sla(tmp_path: Path) -> None:
    start = datetime.now(UTC)
    with TestClient(create_app(runtime(tmp_path))) as api:
        store: SQLiteStore = cast(FastAPI, api.app).state.store
        client: B24RestClient = cast(FastAPI, api.app).state.b24
        h1 = launch_onboarding(store, client, start)
        auditor: TaskAuditor = cast(FastAPI, api.app).state.auditor
        for task_id in (1, 2):
            snap = client.task_snapshot(store.scope, task_id, 0, "v1")
            assert len(snap.checklist) == 2
            for item in snap.checklist:
                client.call(
                    "task.checklistitem.complete",
                    {
                        "TASKID": task_id,
                        "ITEMID": int(item.item_id),
                    },
                )
        client.call("tasks.task.complete", {"taskId": 1})
        assert auditor.scan() == {1: "accept", 2: "ineligible"}
        assert h1.check_sla(start + timedelta(hours=25)) == []
        escalations = h1.check_sla(start + timedelta(hours=73))
        assert [(e["event"], e["step_id"]) for e in escalations] == [
            ("ONBOARDING_SLA_OVERDUE", "onboarding")
        ]
        assert h1.check_sla(start + timedelta(hours=74)) == []
        client.call("tasks.task.complete", {"taskId": 2})
        assert auditor.audit(2) == "accept"
        assert h1.check_sla(start + timedelta(hours=75)) == []
        assert h1.state("ROUTE_1").state == "closed"


def test_h2_event_renew_suppression_and_batch(tmp_path: Path) -> None:
    with TestClient(create_app(runtime(tmp_path))) as api:
        client: B24RestClient = cast(FastAPI, api.app).state.b24
        emulator: B24Emulator = cast(FastAPI, api.app).state.emulator
        auditor: TaskAuditor = cast(FastAPI, api.app).state.auditor
        add_task(client, "ARTIFACT acceptance_report deliverable missing\ncontact@example.test")
        client.call("task.checklistitem.add", {"TASKID": 1, "FIELDS": {"TITLE": "Проверить ТЗ"}})
        trigger = emulator.outgoing_events()[0]
        assert api.post("/webhooks/b24", json=trigger).json()["audit"] == "rework"
        own_event = emulator.outgoing_events()[-1]
        assert own_event["status_after"] == 2
        assert api.post("/webhooks/b24", json=own_event).json() == {"disposition": "suppressed"}
        for event in (trigger, own_event):
            assert api.post("/webhooks/b24", json=event).json() == {"disposition": "duplicate"}
        assert auditor.scan() == {1: "ineligible"}
        with emulator.store.transaction() as db:
            assert db.execute("SELECT decision,state FROM h2_audits").fetchall() == [
                ("rework", "done"),
            ]
            assert db.execute("SELECT comments_state FROM h2_results").fetchone() == (
                "unavailable",
            )
            assert db.execute("SELECT mode,cost_rub_e8 FROM transaction_telemetry").fetchone() == (
                "fallback",
                0,
            )
        assert client.comments(1, 1) == ("unavailable", [])
        emulator.access = "full_access"
        state, comments = client.comments(1, 1)
        assert state == "complete"
        assert len(comments) == 1 and "acceptance_report" in comments[0]
        assert "Комментарии недоступны" in comments[0]


def test_h2_discards_own_comment_from_repeated_context(tmp_path: Path) -> None:
    with TestClient(create_app(runtime(tmp_path, restricted=False))) as api:
        app = cast(FastAPI, api.app)
        client: B24RestClient = app.state.b24
        emulator: B24Emulator = app.state.emulator
        auditor: TaskAuditor = app.state.auditor
        add_task(client, "ARTIFACT acceptance_report deliverable missing")
        assert auditor.audit(1) == "rework"
        assert len(emulator.outgoing_events()) == 2
        client.call("tasks.task.complete", {"taskId": 1})
        assert auditor.audit(1) == "rework"
        assert len(emulator.outgoing_events()) == 3
        assert len(client.comments(1, 1)[1]) == 1


class UnsupportedEvidence:
    """Respond with a missing reference unrelated to the snapshot."""

    def generate(
        self,
        model: str,
        prompt: str,
        text: str,
        max_input: int,
        max_output: int,
    ) -> ProviderReply:
        """Return a structurally valid but unsupported rework verdict."""
        assert "contact@example.test" not in text
        return ProviderReply(
            output_json=(
                '{"decision":"rework","evidence":[{"kind":"checklist_item",'
                '"ref_id":"999","criterion_id":"999","violation_code":"open"}]}'
            ),
            usage=Usage(tokens_in=1, tokens_out=1),
        )


def test_h2_evidence_guard_preserves_portal_status(tmp_path: Path) -> None:
    cfg = runtime(tmp_path, restricted=False, paid=True)
    tariff = Tariff(input_rub=Decimal("0.00001"), output_rub=Decimal("0.00001"))
    with TestClient(
        create_app(cfg, provider=UnsupportedEvidence(), tariffs={"fast": tariff})
    ) as api:
        client: B24RestClient = cast(FastAPI, api.app).state.b24
        auditor: TaskAuditor = cast(FastAPI, api.app).state.auditor
        add_task(client, "contact@example.test")
        assert auditor.scan() == {1: "review"}
        assert client.task_snapshot("local", 1, 0, "v1").status == 5
        with auditor.store.transaction() as db:
            assert db.execute("SELECT reason FROM h2_results").fetchone() == (
                "unsupported_evidence",
            )
            assert db.execute("SELECT count(*) FROM suppressed_task_updates").fetchone() == (0,)
        assert client.comments(1, 1) == ("complete", [])


def test_h3_human_decision_and_excel(tmp_path: Path) -> None:
    start = datetime.now(UTC) - timedelta(days=5)
    with TestClient(create_app(runtime(tmp_path))) as api:
        store: SQLiteStore = cast(FastAPI, api.app).state.store
        client: B24RestClient = cast(FastAPI, api.app).state.b24
        auditor: TaskAuditor = cast(FastAPI, api.app).state.auditor
        h1 = launch_onboarding(store, client, start)
        client.call("tasks.task.complete", {"taskId": 1})
        assert auditor.audit(1) == "rework"
        assert len(h1.check_sla()) == 2
        window = Window(window_start=utc_stamp(start), window_end=utc_stamp(datetime.now(UTC)))
        task = TaskAllocation(
            task_id="1",
            user_id="USER_1",
            departments={"DEPT_1": 201},
            active=True,
            deadline=utc_stamp(start + timedelta(hours=24)),
            transferable=True,
        )
        balancer: WorkloadBalancer = cast(FastAPI, api.app).state.balancer
        workload = balancer.calculate(
            window,
            [task],
            [
                Capacity(user_id="USER_1", department_id="DEPT_1", minutes=64),
                Capacity(user_id="USER_2", department_id="DEPT_2", minutes=250),
                Capacity(user_id="USER_3", department_id="DEPT_3", minutes=None),
            ],
        )
        assert workload.departments[0].department_load_index == Decimal("3.1406")
        assert workload.departments[0].rework_rate == Decimal("1.0000")
        assert workload.departments[2].department_load_index is None
        assert workload.bottlenecks == ["USER_1"]
        assert workload.overdue == {"DEPT_1": 1}
        assert workload.onboarding_overdue == {"DEPT_1": 1}
        headers = {"Authorization": "Bearer local-fixture"}
        assert api.get("/recommendations").status_code == 401
        key, recommendation = next(
            iter(api.get("/recommendations", headers=headers).json().items())
        )
        assert recommendation["approval_state"] == "PENDING_APPROVAL"
        assert recommendation["proposed_department_id"] == "DEPT_2"
        # Historical or externally ingested text must still pass the export guard.
        with store.transaction(write=True) as db:
            db.execute("UPDATE h2_results SET reason=?", ("=contact@example.test",))
        path = write_excel_report(store, workload, tmp_path / "internal_ops_report.xlsx")
        workbook = load_workbook(path)
        try:
            assert tuple(workbook.sheetnames) == SHEETS
            assert workbook[SHEETS[0]]["H2"].value == 3.1406
            assert workbook[SHEETS[0]]["H2"].number_format == "0.0000"
            assert workbook[SHEETS[1]]["F2"].value == "fallback_task"
            audit = workbook[SHEETS[2]]
            assert audit["H2"].value == 0 and audit["I2"].value is True
            assert audit["J2"].value == "=[EMAIL]" and audit["J2"].data_type == "s"
            assert workbook[SHEETS[3]]["F2"].value == "PENDING_APPROVAL"
            for sheet in workbook:
                for row in sheet.values:
                    assert "contact@example.test" not in str(row)
        finally:
            workbook.close()
        url = f"/recommendations/{key}/decision"
        assert (
            api.post(url, json={"decision": "approved"}, headers=headers).json()["approval_state"]
            == "APPROVED"
        )
        assert api.post(url, json={"decision": "approved"}, headers=headers).status_code == 200
        assert api.post(url, json={"decision": "rejected"}, headers=headers).status_code == 409
        assert client.task_snapshot(store.scope, 1, 0, "v1").status == 2
