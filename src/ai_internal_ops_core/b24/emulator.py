"""Stateful offline Bitrix24 REST emulator backed by the emulator contour."""

import json
import sqlite3
from dataclasses import dataclass

import httpx
from pydantic import TypeAdapter

from ..config import Access
from ..contracts.models import Code, Digest, canonical_json
from ..db.sqlite_store import SQLiteStore
from .client import as_object, as_text, positive_id

SIGN_READ = {
    "sign.b2e.company.provider.list",
    "sign.b2e.document.get",
    "sign.b2e.mysafe.tail",
    "sign.b2e.personal.tail",
}
RESTRICTED = SIGN_READ | {"department.get", "user.get", "user.current", "im.dialog.messages.get"}


@dataclass(frozen=True)
class EmulatedReply:
    """HTTP status and JSON body returned by the emulator."""

    status: int
    body: dict[str, object]


class B24Emulator:
    """Emulate tasks, checklists, new-card comments and outgoing events."""

    def __init__(self, store: SQLiteStore, access: Access = "full_access") -> None:
        if store.mode != "emulator":
            raise ValueError("emulator requires emulator store")
        self.store = store
        self.access = access

    def outgoing_events(self, after: int = 0) -> list[dict[str, object]]:
        """Read the durable outbox in cursor order for offline event delivery."""
        with self.store.transaction() as db:
            rows = db.execute(
                "SELECT payload FROM emulator_events WHERE scope=? AND id>? ORDER BY id",
                (self.store.scope, after),
            ).fetchall()
        return [as_object(json.loads(row[0])) for row in rows]

    def transport(self) -> httpx.MockTransport:
        """Expose a local HTTPX transport without opening a network connection."""

        def handle(request: httpx.Request) -> httpx.Response:
            method = request.url.path.rsplit("/", 1)[-1].removesuffix(".json")
            try:
                reply = self.call(method, as_object(json.loads(request.content)))
            except (KeyError, ValueError):
                return httpx.Response(400, json={"error": "INVALID_ARGUMENT"})
            return httpx.Response(reply.status, json=reply.body)

        return httpx.MockTransport(handle)

    def call(self, method: str, params: dict[str, object]) -> EmulatedReply:
        """Return a fixture-compatible REST envelope and commit writes atomically."""
        if self.access == "restricted_webhook_401" and method in RESTRICTED:
            return EmulatedReply(401, {"error": "insufficient_scope"})
        static: dict[str, object] = {
            "department.get": [{"ID": "1", "PARENT": None}],
            "user.get": [{"ID": "1", "UF_DEPARTMENT": [1]}],
            "user.current": {"ID": "1"},
            "profile": {"ID": "1"},
            "crm.type.list": {"types": []},
            "scope": ["crm", "task"]
            if self.access == "restricted_webhook_401"
            else (["crm", "task", "department", "user", "im", "sign.b2e"]),
        }
        if method in static or method in SIGN_READ:
            return EmulatedReply(200, {"result": static.get(method, [])})
        supported = {
            "tasks.task.add",
            "tasks.task.get",
            "tasks.task.list",
            "tasks.task.complete",
            "tasks.task.renew",
            "tasks.task.delete",
            "tasks.task.update",
            "task.checklistitem.add",
            "task.checklistitem.getlist",
            "task.checklistitem.complete",
            "task.checklistitem.renew",
            "task.commentitem.add",
            "task.commentitem.getlist",
            "im.dialog.messages.get",
        }
        if method not in supported:
            return EmulatedReply(404, {"error": "ERROR_METHOD_NOT_FOUND"})
        read_only = method in {
            "tasks.task.list",
            "tasks.task.get",
            "task.checklistitem.getlist",
            "task.commentitem.getlist",
            "im.dialog.messages.get",
        }
        with self.store.transaction(write=not read_only) as db:
            result = self._dispatch(db, method, params)
            if result is None:
                return EmulatedReply(404, {"error": "TASK_NOT_FOUND"})
            return EmulatedReply(200, {"result": result})

    def _task(self, db: sqlite3.Connection, task_id: int) -> dict[str, object] | None:
        row = db.execute(
            "SELECT title,description,responsible_id,status FROM emulator_tasks "
            "WHERE scope=? AND id=?",
            (self.store.scope, task_id),
        ).fetchone()
        if row is None:
            return None
        tags = db.execute(
            "SELECT tag FROM emulator_task_tags WHERE scope=? AND task_id=? ORDER BY tag",
            (self.store.scope, task_id),
        )
        return {
            "tags": [tag for (tag,) in tags],
            "id": str(task_id),
            "chatId": task_id,
            "title": row[0],
            "description": row[1],
            "responsibleId": str(row[2]),
            "status": row[3],
        }

    def _dispatch(
        self,
        db: sqlite3.Connection,
        method: str,
        params: dict[str, object],
    ) -> object:
        redact = self.store.guard.redact
        if method == "tasks.task.list":
            filters = as_object(params.get("filter", {}))
            rows = db.execute(
                """SELECT t.id FROM emulator_tasks t JOIN emulator_task_tags g
                ON g.scope=t.scope AND g.task_id=t.id WHERE t.scope=? AND g.tag=?
                AND (? IS NULL OR t.id=?) ORDER BY t.id""",
                (self.store.scope, as_text(filters["TAG"]), filters.get("ID"), filters.get("ID")),
            )
            return {"tasks": [self._task(db, task_id) for (task_id,) in rows]}
        if method == "tasks.task.add":
            fields = as_object(params["fields"])
            cursor = db.execute(
                """INSERT INTO emulator_tasks(scope,title,description,responsible_id,status)
                VALUES (?,?,?,?,'2')""",
                (
                    self.store.scope,
                    redact(as_text(fields["TITLE"])),
                    redact(as_text(fields.get("DESCRIPTION", ""))),
                    positive_id(fields["RESPONSIBLE_ID"]),
                ),
            )
            task_id = positive_id(cursor.lastrowid)
            tags = fields.get("TAGS", [])
            if not isinstance(tags, list):
                raise ValueError("invalid tags")
            db.executemany(
                "INSERT INTO emulator_task_tags VALUES (?,?,?)",
                [(self.store.scope, task_id, redact(as_text(tag))) for tag in tags],
            )
            return {"task": self._task(db, task_id)}
        task_id = positive_id(
            as_text(params["DIALOG_ID"]).removeprefix("chat")
            if method == "im.dialog.messages.get"
            else params.get("taskId", params.get("TASKID"))
        )
        task = self._task(db, task_id)
        if task is None:
            return None
        if method == "tasks.task.get":
            return {"task": task}
        if method == "tasks.task.delete":
            db.execute(
                "DELETE FROM emulator_tasks WHERE scope=? AND id=?", (self.store.scope, task_id)
            )
            return True
        if method in {"tasks.task.complete", "tasks.task.renew", "tasks.task.update"}:
            before = as_text(task["status"])
            after = {"tasks.task.complete": "5", "tasks.task.renew": "2"}.get(method, before)
            fields = as_object(params.get("fields", {}))
            db.execute(
                "UPDATE emulator_tasks SET status=?,title=?,description=? WHERE scope=? AND id=?",
                (
                    after,
                    redact(as_text(fields.get("TITLE", task["title"]))),
                    redact(as_text(fields.get("DESCRIPTION", task["description"]))),
                    self.store.scope,
                    task_id,
                ),
            )
            if before != after or method == "tasks.task.update":
                self._event(db, params, task_id, before, after)
            return {"task": self._task(db, task_id)}
        if method == "task.checklistitem.add":
            fields = as_object(params["FIELDS"])
            index = db.execute(
                "SELECT coalesce(max(sort_index),-1)+1 FROM emulator_items WHERE task_id=?",
                (task_id,),
            ).fetchone()[0]
            return db.execute(
                "INSERT INTO emulator_items(task_id,title,sort_index) VALUES (?,?,?)",
                (task_id, redact(as_text(fields["TITLE"])), index),
            ).lastrowid
        if method == "task.checklistitem.getlist":
            rows = db.execute(
                "SELECT id,title,completed,sort_index FROM emulator_items WHERE task_id=? "
                "ORDER BY sort_index,id",
                (task_id,),
            )
            return [
                {
                    "ID": str(i),
                    "TITLE": title,
                    "IS_COMPLETE": "Y" if done else "N",
                    "SORT_INDEX": str(index),
                }
                for i, title, done, index in rows
            ]
        if method in {"task.checklistitem.complete", "task.checklistitem.renew"}:
            result = db.execute(
                "UPDATE emulator_items SET completed=? WHERE task_id=? AND id=?",
                (int(method.endswith(".complete")), task_id, positive_id(params["ITEMID"])),
            )
            return True if result.rowcount else None
        if method == "task.commentitem.add":
            fields = as_object(params["FIELDS"])
            return db.execute(
                "INSERT INTO emulator_comments(task_id,message) VALUES (?,?)",
                (task_id, redact(as_text(fields["POST_MESSAGE"]))),
            ).lastrowid
        if method == "task.commentitem.getlist":
            return []
        rows = db.execute(
            "SELECT id,message FROM emulator_comments WHERE task_id=? ORDER BY id",
            (task_id,),
        )
        return {"messages": [{"id": i, "text": text} for i, text in rows], "hasMore": False}

    def _event(
        self,
        db: sqlite3.Connection,
        params: dict[str, object],
        task_id: int,
        before: str,
        after: str,
    ) -> None:
        cursor = db.execute(
            "INSERT INTO emulator_events(scope,payload) VALUES (?,'{}')", (self.store.scope,)
        )
        event_id = positive_id(cursor.lastrowid)
        context = params.get("context_sha256")
        operation = params.get("operation_key")
        payload = {
            "event": "ONTASKUPDATE",
            "event_id": f"EMULATOR_{event_id}",
            "task_id": str(task_id),
            "status_before": int(before),
            "status_after": int(after),
            "context_sha256": TypeAdapter(Digest).validate_python(context, strict=True)
            if context is not None
            else None,
            "operation_key": TypeAdapter(Code).validate_python(operation, strict=True)
            if operation is not None
            else None,
        }
        db.execute(
            "UPDATE emulator_events SET payload=? WHERE scope=? AND id=?",
            (canonical_json(payload), self.store.scope, event_id),
        )
