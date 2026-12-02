"""Bitrix24 REST transport and normalized task and organization projections."""

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address
from threading import Lock
from time import monotonic, sleep
from typing import Literal, cast

import httpx

from ..contracts.models import (
    ArtifactSnapshot,
    ChecklistItemSnapshot,
    Department,
    Employee,
    Membership,
    OrgSnapshot,
    TaskSnapshot,
    digest,
    utc_stamp,
)
from ..security.pii_guard import PiiRedactionGuard

# HTTPX's request summary includes the full webhook URL. Remove it at the source.
logging.getLogger("httpx").addFilter(PiiRedactionGuard().log_filter())

Fallback = Literal["manual_org", "alternate_kedo_channel", "comments_unavailable"]


class B24Error(RuntimeError):
    """Safe REST failure metadata without URL, request body or response text."""

    def __init__(self, method: str, status: int | None, code: str) -> None:
        super().__init__(f"{method}: {code}")
        self.status = status
        self.code = code
        self.fallback: Fallback | None = None
        if code in {"insufficient_scope", "ERROR_METHOD_NOT_FOUND"}:
            if method.startswith("sign.b2e."):
                self.fallback = "alternate_kedo_channel"
            elif method in {"user.get", "department.get"}:
                self.fallback = "manual_org"
            elif method in {"task.commentitem.getlist", "im.dialog.messages.get"}:
                self.fallback = "comments_unavailable"


@dataclass(frozen=True)
class RestReply:
    """An in-memory transport response."""

    result: object
    next: int | None


def positive_id(value: object) -> int:
    """Normalize a positive Bitrix24 identifier."""
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,19}", value):
        value = int(value)
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError("invalid Bitrix24 ID")
    return value


def as_object(value: object) -> dict[str, object]:
    """Require an object at the transport projection boundary."""
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise ValueError("expected REST object")
    return cast(dict[str, object], value)


def as_rows(value: object) -> list[dict[str, object]]:
    """Require an array of REST objects."""
    if not isinstance(value, list):
        raise ValueError("expected REST array")
    return [as_object(item) for item in value]


def as_text(value: object) -> str:
    """Require text before sending it through redaction."""
    if not isinstance(value, str):
        raise ValueError("expected REST text")
    return value


class B24RestClient:
    """Perform serialized calls spaced by at least half a second."""

    def __init__(
        self,
        webhook_url: str,
        *,
        dns_ip: str | None = None,
        transport: httpx.BaseTransport | None = None,
        guard: PiiRedactionGuard | None = None,
    ) -> None:
        self._base = httpx.URL(webhook_url.rstrip("/") + "/")
        if (
            self._base.scheme != "https"
            or not self._base.host
            or self._base.userinfo
            or self._base.query
            or self._base.fragment
        ):
            raise ValueError("invalid webhook endpoint")
        self._dns_ip = str(ip_address(dns_ip)) if dns_ip else None
        self._client = httpx.Client(transport=transport, trust_env=False, timeout=10)
        self._lock = Lock()
        self._next_request = 0.0
        self.guard = guard or PiiRedactionGuard()

    def close(self) -> None:
        """Release the HTTP connection pool."""
        self._client.close()

    def call(self, method: str, params: Mapping[str, object] | None = None) -> RestReply:
        """Send one REST call with safe handling of known capability errors."""
        if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.]+", method) or ".." in method:
            raise ValueError("invalid REST method")
        url = self._base.copy_with(path=f"{self._base.path}{method}.json")
        headers = {}
        extensions = {}
        if self._dns_ip:
            headers["Host"] = url.netloc.decode()
            extensions["sni_hostname"] = url.host
            url = url.copy_with(host=self._dns_ip)
        try:
            with self._lock:
                sleep(max(0.0, self._next_request - monotonic()))
                self._next_request = monotonic() + 0.5
                response = self._client.post(
                    url, json=dict(params or {}), headers=headers, extensions=extensions
                )
        except httpx.HTTPError:
            raise B24Error(method, None, "transport_error") from None
        try:
            body = as_object(response.json())
        except ValueError:
            raise B24Error(method, response.status_code, "invalid_response") from None
        error = body.get("error")
        if error is not None or not response.is_success:
            code = (
                error
                if error in ("insufficient_scope", "ERROR_METHOD_NOT_FOUND")
                else ("rest_error")
            )
            raise B24Error(method, response.status_code, str(code))
        if "result" not in body:
            raise B24Error(method, response.status_code, "invalid_response")
        return RestReply(body["result"], positive_id(body["next"]) if "next" in body else None)

    def _pages(self, method: str) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        visited = {0}
        start = 0
        while True:
            page = self.call(method, {"start": start})
            rows.extend(as_rows(page.result))
            if page.next is None:
                return rows
            if page.next in visited:
                raise B24Error(method, None, "pagination_cycle")
            visited.add(page.next)
            start = page.next

    def organization(self, scope: str) -> OrgSnapshot:
        """Project paginated organization data into scoped aliases in memory."""
        departments = {positive_id(row["ID"]): row for row in self._pages("department.get")}
        employees = {positive_id(row["ID"]): row for row in self._pages("user.get")}
        dep_alias = {key: f"DEPT_{i}" for i, key in enumerate(sorted(departments), 1)}
        user_alias = {key: f"USER_{i}" for i, key in enumerate(sorted(employees), 1)}
        dep_rows = []
        members = []
        for key, alias in dep_alias.items():
            parent = departments[key].get("PARENT")
            parent_id = (
                dep_alias.get(positive_id(parent)) if parent not in (None, "", "0", 0) else (None)
            )
            dep_rows.append(Department(id=alias, parent_id=parent_id))
        for key, alias in user_alias.items():
            refs = employees[key].get("UF_DEPARTMENT", [])
            if not isinstance(refs, list):
                raise ValueError("invalid department membership")
            for dep in sorted({positive_id(ref) for ref in refs if ref not in (0, "0")}):
                if dep in dep_alias:
                    members.append(Membership(employee_id=alias, department_id=dep_alias[dep]))
        return OrgSnapshot(
            scope=scope,
            captured_at=utc_stamp(datetime.now(UTC)),
            departments=dep_rows,
            employees=[Employee(id=alias) for alias in user_alias.values()],
            memberships=members,
        )

    def comments(
        self, task_id: int, chat_id: int | None
    ) -> tuple[Literal["complete", "unavailable"], list[str]]:
        """Read the new-card chat when the legacy list is empty or inaccessible."""
        try:
            legacy = self.call("task.commentitem.getlist", {"TASKID": task_id})
            if legacy.result and legacy.next is None:
                rows = as_rows(legacy.result)
                return "complete", [self.guard.redact(as_text(row["POST_MESSAGE"])) for row in rows]
        except B24Error as exc:
            if exc.fallback != "comments_unavailable":
                raise
        except (KeyError, ValueError):
            pass
        if chat_id is not None:
            try:
                reply = self.call("im.dialog.messages.get", {"DIALOG_ID": f"chat{chat_id}"})
                chat = as_object(reply.result)
                if reply.next is None and chat.get("hasMore") is False:
                    return "complete", [
                        self.guard.redact(as_text(row["text"])) for row in as_rows(chat["messages"])
                    ]
            except B24Error as exc:
                if exc.fallback != "comments_unavailable":
                    raise
            except (KeyError, ValueError):
                pass
        return "unavailable", []

    def tagged_tasks(self, tag: str, *, task_id: int | None = None) -> list[int]:
        """Return unique task IDs from the Bitrix24 exact tag filter."""
        filters: dict[str, object] = {"TAG": tag}
        if task_id is not None:
            filters["ID"] = positive_id(task_id)
        return sorted({positive_id(row["id"]) for row in self.list_tasks(filters)})

    def list_tasks(self, filters: Mapping[str, object]) -> list[dict[str, object]]:
        """Read a complete filtered task list or reject inconsistent pagination."""
        start = 0
        rows: list[dict[str, object]] = []
        while True:
            reply = self.call(
                "tasks.task.list", {"filter": dict(filters), "select": ["ID"], "start": start}
            )
            rows.extend(as_rows(as_object(reply.result)["tasks"]))
            if reply.next is None:
                return rows
            if reply.next <= start:
                raise ValueError("non-advancing task pagination")
            start = reply.next

    def task_snapshot(
        self,
        scope: str,
        task_id: int,
        revision: int,
        policy_version: str,
        *,
        own_comments: frozenset[str] = frozenset(),
    ) -> TaskSnapshot:
        """Read and hash the sanitized task, checklist and comment context."""
        envelope = self.call("tasks.task.get", {"taskId": positive_id(task_id)})
        task = as_object(as_object(envelope.result)["task"])
        if positive_id(task["id"]) != task_id:
            raise ValueError("task ID mismatch")
        checklist = []
        reply = self.call("task.checklistitem.getlist", {"TASKID": task_id})
        if reply.next is not None:
            raise ValueError("incomplete checklist")
        for row in as_rows(reply.result):
            if row["IS_COMPLETE"] not in ("Y", "N"):
                raise ValueError("unknown checklist state")
            sort_index = row.get("SORT_INDEX")
            if isinstance(sort_index, str) and re.fullmatch(r"[0-9]{1,19}", sort_index):
                sort_index = int(sort_index)
            checklist.append(
                ChecklistItemSnapshot.model_validate(
                    {
                        "item_id": str(positive_id(row["ID"])),
                        "completed": row["IS_COMPLETE"] == "Y",
                        "sort_index": sort_index,
                        "title": self.guard.redact(as_text(row["TITLE"])),
                    }
                )
            )
        checklist.sort(
            key=lambda item: (item.sort_index is None, item.sort_index or 0, item.item_id)
        )
        state, comments = self.comments(
            task_id,
            positive_id(task["chatId"]) if task.get("chatId") else None,
        )
        comments = [comment for comment in comments if comment not in own_comments]
        description = self.guard.redact(as_text(task["description"]))
        text = self.guard.redact(as_text(task["title"])) + "\n" + description
        # Explicit, line-oriented specification declarations avoid inferring
        # artifact presence from URLs, comments or provider claims.
        artifacts = [
            ArtifactSnapshot(artifact_id=ref, criterion_id=criterion, present=state == "present")
            for ref, criterion, state in re.findall(
                r"^ARTIFACT ([A-Za-z0-9_.-]{1,64}) ([A-Za-z0-9_.-]{1,64}) (present|missing)$",
                description,
                re.MULTILINE,
            )
        ]
        context = digest(
            {
                "schema_version": 1,
                "policy_version": policy_version,
                "text": text,
                "checklist": [item.model_dump() for item in checklist],
                "artifacts": [item.model_dump() for item in artifacts],
                "comments_state": state,
                "comments": comments,
            }
        )
        status = task.get("status")
        return TaskSnapshot(
            scope=scope,
            task_id=str(task_id),
            revision=revision,
            context_sha256=context,
            captured_at=utc_stamp(datetime.now(UTC)),
            status=int(status)
            if isinstance(status, (str, int)) and str(status) in "1234567" and len(str(status)) == 1
            else None,
            comments_state=state,
            comments=comments,
            checklist=checklist,
            artifacts=artifacts,
            sanitized_text=text,
        )
