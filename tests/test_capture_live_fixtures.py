"""Regression tests for the persistence and cleanup boundaries of live capture."""

import json
import sqlite3
from pathlib import Path

import httpx

from ops.capture_live_fixtures import Portal, capture_org, probe, smoke

BASE = "https://portal.example.test/"


def test_pagination_retains_relationships_without_identity_fields() -> None:
    """Read two pages and preserve only per-run aliases."""

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("department.get.json"):
            return httpx.Response(200, json={"result": [{"ID": "42", "NAME": "Private"}]})
        if json.loads(request.content)["start"] == 0:
            return httpx.Response(
                200,
                json={
                    "result": [{"ID": "123", "NAME": "Private", "UF_DEPARTMENT": [42]}],
                    "next": 50,
                },
            )
        return httpx.Response(
            200,
            json={
                "result": [{"ID": 124, "EMAIL": "pii@example.invalid"}],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        assert capture_org(Portal(client, BASE)) == {
            "departments": [{"id": "DEPT_1", "parent": None}],
            "users": [
                {"id": "USER_1", "departments": ["DEPT_1"]},
                {"id": "USER_2", "departments": []},
            ],
        }


def test_probe_discards_sensitive_payloads() -> None:
    """Keep known error codes without dumping API descriptions or data."""

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("template.list.json"):
            return httpx.Response(
                403,
                json={
                    "error": "insufficient_scope",
                    "error_description": "Private tariff text",
                },
            )
        return httpx.Response(200, json={"result": [{"document": "Private"}]})

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        portal = Portal(client, BASE)
        probe(portal)
        saved = json.dumps(portal.observations)
        assert "Private" not in saved
        assert "insufficient_scope" in saved
        assert "possible_plan_restriction" in saved


def test_smoke_deletes_task_after_legacy_read_failure() -> None:
    """Continue the independent status checks and verify wrapped deletion success."""
    called: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        method = request.url.path.removeprefix("/").removesuffix(".json")
        called.append(method)
        responses: dict[str, object] = {
            "user.current": {"ID": "123"},
            "tasks.task.add": {"task": {"id": "456"}},
            "tasks.task.get": {"task": {"title": "B24 HR KEDO fixture smoke marker"}},
            "task.checklistitem.getlist": [{"TITLE": "Verify synthetic deliverable"}],
            "tasks.task.delete": {"task": True},
        }
        if method == "task.commentitem.getlist":
            return httpx.Response(403, json={"error": "ACCESS_DENIED"})
        return httpx.Response(200, json={"result": responses.get(method, True)})

    outcome: dict[str, object] = {}
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        smoke(Portal(client, BASE), outcome, "marker")

    assert outcome["cleanup"] == "confirmed"
    assert outcome["smoke_failures"] == [
        "task.commentitem.getlist: task.commentitem.getlist: api_error"
    ]
    assert called[-3:] == ["tasks.task.complete", "tasks.task.renew", "tasks.task.delete"]


def test_schema_initializes_with_wal_and_foreign_keys(tmp_path: Path) -> None:
    """Execute the DDL against a real file and check the connection settings."""
    sql = Path(__file__).resolve().parents[1] / "docs" / "schema.sql"
    connection = sqlite3.connect(tmp_path / "emulator.sqlite3")
    try:
        connection.executescript(sql.read_text(encoding="utf-8"))
        assert connection.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert connection.execute("PRAGMA foreign_keys").fetchone() == (1,)
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        connection.close()


def test_smoke_checks_task_chat_when_legacy_list_is_empty() -> None:
    """Match the live empty legacy response and keep only safe chat diagnostics."""
    def respond(request: httpx.Request) -> httpx.Response:
        method = request.url.path.removeprefix("/").removesuffix(".json")
        if method in {"user.current", "im.dialog.messages.get"}:
            if method == "im.dialog.messages.get":
                assert json.loads(request.content) == {"DIALOG_ID": "chat789"}
            return httpx.Response(401, json={"error": "insufficient_scope"})
        responses: dict[str, object] = {
            "profile": {"ID": "123", "EMAIL": "pii@example.invalid"},
            "tasks.task.add": {"task": {"id": "456"}},
            "tasks.task.get": {
                "task": {"title": "B24 HR KEDO fixture smoke marker", "chatId": 789, "status": "2"}
            },
            "task.checklistitem.getlist": [{"TITLE": "Verify synthetic deliverable"}],
            "task.commentitem.getlist": [],
            "tasks.task.complete": {"task": {"status": "5"}},
            "tasks.task.renew": {"task": {"status": "2"}},
        }
        return httpx.Response(200, json={"result": responses.get(method, True)})

    report: dict[str, object] = {}
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        portal = Portal(client, BASE)
        smoke(portal, report, "marker")
        saved = json.dumps(portal.observations)

    assert report["cleanup"] == "confirmed"
    assert portal.observations["tasks.task.renew"][0]["status"] == "2"
    assert portal.observations["im.dialog.messages.get"][0]["error"] == "insufficient_scope"
    assert "task.commentitem.getlist: synthetic_record_missing" in json.dumps(report)
    assert all(value not in saved for value in ("pii@example.invalid", "123", "456", "789"))
