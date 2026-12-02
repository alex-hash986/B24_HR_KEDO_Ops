"""Collect allowlisted Bitrix24 observations and optionally exercise a synthetic task."""

import argparse
import json
import logging
import re
import sys
import time
from pathlib import Path
from uuid import uuid4

import httpx
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
PROBES = (
    "scope",
    "sign.b2e.mysafe.get",
    "sign.b2e.template.list",
    "sign.b2e.document.list",
    "sign.b2e.document.get",
    "sign.b2e.mysafe.tail",
    "sign.b2e.personal.tail",
    "sign.b2e.company.provider.list",
    "crm.type.list",
)
SMOKE_TITLE = "B24 HR KEDO fixture smoke"
ITEM_TITLE = "Verify synthetic deliverable"
COMMENT = "Synthetic acceptance evidence"
SAFE_ERRORS = frozenset(
    {
        "insufficient_scope",
        "ACCESS_DENIED",
        "access_denied",
        "ERROR_METHOD_NOT_FOUND",
        "METHOD_NOT_FOUND",
        "ERROR_CORE",
        "QUERY_LIMIT_EXCEEDED",
        "OVERLOAD_LIMIT",
        "INVALID_CREDENTIALS",
        "NO_AUTH_FOUND",
        "ERROR_REST_LIMIT",
        "NOT_AVAILABLE",
    }
)
SAFE_SCOPES = frozenset(
    {
        "sign",
        "sign.b2e",
        "task",
        "tasks",
        "department",
        "user",
        "user_brief",
        "user_basic",
        "im",
        "crm",
    }
)
TASK_FIELDS = ("id", "title", "status", "responsibleId", "chatId", "description")
CHECKLIST_FIELDS = ("ID", "TITLE", "IS_COMPLETE", "SORT_INDEX")
COMMENT_FIELDS = ("ID", "POST_MESSAGE", "AUTHOR_ID", "POST_DATE")


class CaptureError(Exception):
    """Carry only a predefined, printable failure reason."""


def object_fields(value: object) -> dict[str, object]:
    """Require a JSON object at the requested boundary."""
    if not isinstance(value, dict):
        raise CaptureError("unexpected_object")
    return {str(key): item for key, item in value.items()}


def identifier(value: object) -> int:
    """Accept positive numeric identifiers from either API encoding."""
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,18}", value):
        value = int(value)
    if type(value) is not int or value <= 0:
        raise CaptureError("unexpected_id")
    return value


def rows(value: object) -> list[dict[str, object]]:
    """Require a list of JSON objects."""
    if not isinstance(value, list):
        raise CaptureError("unexpected_list")
    return [object_fields(item) for item in value]


def field_types(record: dict[str, object], fields: tuple[str, ...]) -> dict[str, str]:
    """Describe selected fields without saving their values."""
    return {field: type(record[field]).__name__ for field in fields if field in record}


def task_status(task: dict[str, object]) -> str | None:
    """Keep only documented task status codes."""
    value = task.get("status")
    if type(value) in (str, int) and str(value) in {"1", "2", "3", "4", "5", "6", "7"}:
        return str(value)
    return None


class Portal:
    """Enforce one request stream and preserve only structured diagnostics."""

    def __init__(self, client: httpx.Client, base: str) -> None:
        self.client = client
        self.base = base
        self.next_request = 0.0
        self.observations: dict[str, list[dict[str, object]]] = {}

    def call(self, method: str, args: dict[str, object] | None = None) -> dict[str, object]:
        """Send a request once and classify its outcome without retaining free text."""
        observation: dict[str, object] = {}
        self.observations.setdefault(method, []).append(observation)
        time.sleep(max(0.0, self.next_request - time.monotonic()))
        self.next_request = time.monotonic() + 0.5
        try:
            response = self.client.post(f"{self.base}{method}.json", json=args or {})
            observation["http_status"] = response.status_code
            payload = object_fields(response.json())
        except (httpx.HTTPError, ValueError, CaptureError):
            observation["outcome"] = "unreadable_response"
            raise CaptureError(f"{method}: unreadable_response") from None

        if "error" in payload or not response.is_success or "result" not in payload:
            code = payload.get("error")
            observation["error"] = code if isinstance(code, str) and code in SAFE_ERRORS else None
            description = payload.get("error_description")
            if isinstance(description, str) and re.search(
                r"tariff|pricing plan|subscription|тариф", description, re.IGNORECASE
            ):
                observation["hint"] = "possible_plan_restriction"
            observation["outcome"] = "api_error"
            raise CaptureError(f"{method}: api_error")

        observation["outcome"] = "ok"
        return payload

    def pages(self, method: str) -> list[dict[str, object]]:
        """Read all pages, rejecting repeated cursors and excessive traversal."""
        result: list[dict[str, object]] = []
        cursor = 0
        seen = {cursor}
        for _ in range(1000):
            payload = self.call(method, {"start": cursor})
            result.extend(rows(payload["result"]))
            if "next" not in payload:
                return result
            cursor = identifier(payload["next"])
            if cursor in seen:
                raise CaptureError(f"{method}: repeated_cursor")
            seen.add(cursor)
        raise CaptureError(f"{method}: page_limit")


def probe(portal: Portal) -> None:
    """Record KEDO capability with a closed projection of API responses."""
    for method in PROBES:
        try:
            result = portal.call(method)["result"]
        except CaptureError:
            continue
        safe: object
        if method == "scope" and isinstance(result, list):
            safe = sorted(
                {item for item in result if isinstance(item, str) and item in SAFE_SCOPES}
            )
        else:
            shape: dict[str, object] = {"type": type(result).__name__}
            if isinstance(result, list):
                shape["count"] = len(result)
            safe = shape
        portal.observations[method][-1]["result"] = safe


def capture_org(portal: Portal) -> dict[str, object]:
    """Build per-run aliases and emit only organizational relationships."""
    organization_rows: dict[str, list[dict[str, object]]] = {}
    errors: list[str] = []
    for method in ("department.get", "user.get"):
        try:
            organization_rows[method] = portal.pages(method)
        except CaptureError as exc:
            errors.append(str(exc))
    if errors:
        raise CaptureError(", ".join(errors))
    departments = organization_rows["department.get"]
    users = organization_rows["user.get"]
    dept_ids = sorted({identifier(row.get("ID")) for row in departments})
    user_ids = sorted({identifier(row.get("ID")) for row in users})
    dept_alias = {key: f"DEPT_{index}" for index, key in enumerate(dept_ids, 1)}
    user_alias = {key: f"USER_{index}" for index, key in enumerate(user_ids, 1)}
    return {
        "departments": [
            {
                "id": dept_alias[identifier(row.get("ID"))],
                "parent": dept_alias.get(int(str(row["PARENT"])))
                if str(row.get("PARENT", "")).isascii() and str(row.get("PARENT", "")).isdigit()
                else None,
            }
            for row in sorted(departments, key=lambda item: identifier(item.get("ID")))
        ],
        "users": [
            {
                "id": user_alias[identifier(row.get("ID"))],
                "departments": sorted(
                    {dept_alias[key] for key in department_membership(row) if key in dept_alias}
                ),
            }
            for row in sorted(users, key=lambda item: identifier(item.get("ID")))
        ],
    }


def department_membership(row: dict[str, object]) -> list[int]:
    """Extract the visible department references for a user."""
    values = row.get("UF_DEPARTMENT", [])
    if values is None:
        return []
    if not isinstance(values, list):
        raise CaptureError("unexpected_departments")
    return [identifier(value) for value in values if value not in (0, "0")]


def smoke(portal: Portal, report: dict[str, object], marker: str) -> None:
    """Exercise one isolated task and always attempt deletion after obtaining its ID."""
    try:
        actor = object_fields(portal.call("user.current")["result"])
    except CaptureError:
        if portal.observations["user.current"][-1].get("error") != "insufficient_scope":
            raise
        actor = object_fields(portal.call("profile")["result"])
    actor_id = identifier(actor.get("ID"))
    task_id: int | None = None
    chat_id: int | None = None
    failures: list[str] = []
    report["smoke_failures"] = failures
    report["cleanup"] = "creation_unconfirmed"
    title = f"{SMOKE_TITLE} {marker}"
    try:
        created = object_fields(
            portal.call(
                "tasks.task.add",
                {
                    "fields": {
                        "TITLE": title,
                        "DESCRIPTION": "Synthetic acceptance criteria.",
                        "RESPONSIBLE_ID": actor_id,
                        "TASK_CONTROL": "N",
                    }
                },
            )["result"]
        )
        task_id = identifier(object_fields(created.get("task")).get("id"))
        report["cleanup"] = "pending"
        steps: list[tuple[str, dict[str, object]]] = [
            ("task.checklistitem.add", {"TASKID": task_id, "FIELDS": {"TITLE": ITEM_TITLE}}),
            ("tasks.task.get", {"taskId": task_id}),
            ("task.checklistitem.getlist", {"TASKID": task_id}),
            ("task.commentitem.add", {"TASKID": task_id, "FIELDS": {"POST_MESSAGE": COMMENT}}),
            ("task.commentitem.getlist", {"TASKID": task_id}),
            ("tasks.task.complete", {"taskId": task_id}),
            ("tasks.task.renew", {"taskId": task_id}),
        ]
        for method, args in steps:
            try:
                result = portal.call(method, args)["result"]
                observation = portal.observations[method][-1]
                observation["result_type"] = type(result).__name__
                if result is False or result is None:
                    raise CaptureError("negative_result")
                if method in {"task.checklistitem.getlist", "task.commentitem.getlist"}:
                    field = "TITLE" if method.startswith("task.checklistitem") else "POST_MESSAGE"
                    expected = ITEM_TITLE if field == "TITLE" else COMMENT
                    listing = rows(result)
                    matches = sum(item.get(field) == expected for item in listing)
                    selected_fields = CHECKLIST_FIELDS if field == "TITLE" else COMMENT_FIELDS
                    observation["result"] = {
                        "count": len(listing),
                        "synthetic_matches": matches,
                        "field_types": [
                            field_types(item, selected_fields)
                            for item in listing
                            if item.get(field) == expected
                        ],
                    }
                    if not matches and method == "task.commentitem.getlist" and chat_id:
                        try:
                            chat = object_fields(
                                portal.call(
                                    "im.dialog.messages.get", {"DIALOG_ID": f"chat{chat_id}"}
                                )["result"]
                            )
                            messages = rows(chat.get("messages"))
                            chat_matches = sum(item.get("text") == COMMENT for item in messages)
                            portal.observations["im.dialog.messages.get"][-1]["result"] = {
                                "count": len(messages),
                                "synthetic_matches": chat_matches,
                            }
                        except CaptureError as exc:
                            failures.append(f"im.dialog.messages.get: {exc}")
                    if not matches:
                        raise CaptureError("synthetic_record_missing")
                if method == "tasks.task.get":
                    task = object_fields(object_fields(result).get("task"))
                    if task.get("title") != title:
                        raise CaptureError("unexpected_task_title")
                    if type(task.get("chatId")) is int and task["chatId"]:
                        chat_id = identifier(task["chatId"])
                    observation["result"] = {
                        "id": "TASK_1",
                        "title": SMOKE_TITLE,
                        "field_types": field_types(task, TASK_FIELDS),
                        "status": task_status(task),
                    }
                if method in {"tasks.task.complete", "tasks.task.renew"} and isinstance(
                    result, dict
                ):
                    transition = object_fields(result).get("task")
                    if isinstance(transition, dict):
                        observation["status"] = task_status(object_fields(transition))
            except CaptureError as exc:
                failures.append(f"{method}: {exc}")
    finally:
        if task_id is not None:
            try:
                deleted = portal.call("tasks.task.delete", {"taskId": task_id})["result"]
                if deleted is not True and object_fields(deleted).get("task") is not True:
                    raise CaptureError("delete_unconfirmed")
                report["cleanup"] = "confirmed"
            except CaptureError:
                report["cleanup"] = "unconfirmed"
                failures.append("tasks.task.delete: cleanup_unconfirmed")


def main() -> int:
    """Run the requested capture and atomically publish its sanitized report."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--read-only", action="store_true")
    mode.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    try:
        config = dotenv_values(ROOT / ".env", encoding="utf-8-sig", interpolate=False)
        portal_host = config.get("B24_CAPTURE_PORTAL") or ""
        if re.fullmatch(r"[a-z0-9-]+\.bitrix24\.ru", portal_host) is None:
            raise CaptureError("set_B24_CAPTURE_PORTAL_to_expected_host")
        match = re.fullmatch(
            rf"https://{re.escape(portal_host)}/rest/[1-9][0-9]*/[A-Za-z0-9_-]+/?",
            config.get("B24_WEBHOOK_URL") or "",
        )
        if match is None:
            raise CaptureError("set_B24_WEBHOOK_URL_for_expected_portal")
        output = ROOT / "fixtures" / "live_snapshots"
        marker = uuid4().hex
        report: dict[str, object] = {"schema_version": 1, "run": marker}
        lock = ROOT / "var" / "capture.lock"
        lock.parent.mkdir(exist_ok=True)
        with lock.open("x", encoding="utf-8"):
            pass
        try:
            with httpx.Client(timeout=20.0, trust_env=False, follow_redirects=False) as client:
                portal = Portal(client, match[0].rstrip("/") + "/")
                report["methods"] = portal.observations
                probe(portal)
                try:
                    report["organization"] = capture_org(portal)
                except CaptureError as exc:
                    report["organization_error"] = str(exc)
                if args.smoke:
                    print(f"Smoke marker: {marker}", flush=True)
                    try:
                        smoke(portal, report, marker)
                    except CaptureError as exc:
                        report["smoke_error"] = str(exc)
            path = output / f"{marker}.json"
            temporary = path.with_suffix(".tmp")
            temporary.write_text(
                json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            temporary.replace(path)
            print(path)
            failed = (
                "organization_error" in report
                or "smoke_error" in report
                or bool(report.get("smoke_failures"))
            )
            return int(failed)
        finally:
            lock.unlink()
    except CaptureError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, UnicodeError):
        print("Local I/O failed or another capture holds var/capture.lock.", file=sys.stderr)
    except KeyboardInterrupt:
        print("Capture interrupted. Check the smoke marker on the test portal.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
