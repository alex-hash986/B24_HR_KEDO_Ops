"""Versioned onboarding profiles, step orchestration and SLA escalation."""

import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml
from pydantic import Field, model_validator

from ...b24.client import B24Error, B24RestClient, as_object, as_rows, positive_id
from ...contracts.models import (
    DTO,
    Channel,
    Code,
    RouteProfile,
    RouteState,
    digest,
    utc_stamp,
)
from ...db.sqlite_store import Conflict, SQLiteStore
from ...security.pii_guard import PiiRedactionGuard
from ..h2_task_auditor import TAG


class HRProfile(RouteProfile):
    """Department selectors and deadlines for the standard route contract."""

    departments: list[Code] = Field(min_length=1)
    sla_hours: dict[Code, int]

    @model_validator(mode="after")
    def check_steps(self) -> "HRProfile":
        """Require exactly one positive deadline for each unique step."""
        steps = [step.step_id for step in self.steps]
        if set(steps) != self.sla_hours.keys() or len(set(steps)) != len(steps):
            raise ValueError("SLA must cover all unique steps")
        if any(not 1 <= hours <= 8760 for hours in self.sla_hours.values()):
            raise ValueError("invalid SLA hours")
        if any(len(set(step.criterion_ids)) != len(step.criterion_ids) for step in self.steps):
            raise ValueError("duplicate step criterion")
        if any(re.fullmatch(r"DEPT_[1-9][0-9]*", code) is None for code in self.departments):
            raise ValueError("department aliases required")
        return self


def load_profiles(directory: Path, guard: PiiRedactionGuard) -> list[HRProfile]:
    """Validate local YAML files before using them as portal metadata."""
    profiles = []
    for path in sorted(directory.glob("*.yaml")):
        raw = path.read_text(encoding="utf-8")
        if guard.redact(raw) != raw:
            raise ValueError("route profile contains sensitive text")
        profiles.append(HRProfile.model_validate(yaml.safe_load(raw)))
    if not profiles:
        raise ValueError("no route profiles")
    return profiles


class RouteRequest(DTO):
    """Approved local role binding and stable identity for a single route."""

    route_id: Code
    subject_id: Code
    department_id: Code
    role_code: Code

    @model_validator(mode="after")
    def check_aliases(self) -> "RouteRequest":
        """Require pseudonyms in the scoped local role binding."""
        if not re.fullmatch(r"USER_[1-9][0-9]*", self.subject_id):
            raise ValueError("employee alias required")
        if not re.fullmatch(r"DEPT_[1-9][0-9]*", self.department_id):
            raise ValueError("department alias required")
        return self


# Deployment-specific, verified sign adapter. It must use a stable route ID for
# remote idempotency and return a status reader keyed by that same route ID.
SignStart = Callable[[B24RestClient, RouteRequest, HRProfile], None]
SignComplete = Callable[[B24RestClient, str, str], bool]


class Onboarding:
    """Choose a route and maintain one approval operation per step."""

    def __init__(
        self,
        store: SQLiteStore,
        client: B24RestClient,
        profiles: list[HRProfile],
        *,
        sign_start: SignStart | None = None,
        sign_complete: SignComplete | None = None,
    ) -> None:
        self.store = store
        self.client = client
        self.profiles = [HRProfile.model_validate(profile.model_dump()) for profile in profiles]
        if any(
            store.guard.redact(code) != code
            for profile in self.profiles
            for code in (
                profile.profile_id,
                *(step.step_id for step in profile.steps),
                *(criterion for step in profile.steps for criterion in step.criterion_ids),
            )
        ):
            raise ValueError("route profile contains sensitive identifiers")
        self.sign_start = sign_start
        self.sign_complete = sign_complete

    def state(self, route_id: str) -> RouteState:
        """Read the current scoped route projection."""
        with self.store.transaction() as db:
            row = db.execute(
                "SELECT employee_id,profile_id,profile_version,state,channel,revision "
                "FROM kedo_routes WHERE scope=? AND id=?",
                (self.store.scope, route_id),
            ).fetchone()
        if row is None:
            raise ValueError("unknown route")
        return RouteState(
            scope=self.store.scope,
            route_id=route_id,
            subject_id=row[0],
            profile_id=row[1],
            profile_version=row[2],
            state=row[3],
            channel=row[4],
            revision=row[5],
        )

    def start(
        self,
        request: RouteRequest,
        approvers: dict[str, int],
        *,
        now: datetime | None = None,
        emulator_fallback: bool = False,
    ) -> RouteState:
        """Start a locally mapped route and reconcile existing approval tasks on replay."""
        if emulator_fallback and self.store.mode != "emulator":
            raise ValueError("synthetic fallback requires the emulator")
        request = RouteRequest.model_validate(request.model_dump())
        profiles = [
            profile
            for profile in self.profiles
            if request.department_id in profile.departments
            and request.role_code in profile.role_codes
        ]
        profile = profiles[0] if len(profiles) == 1 else None
        approved_ids = (
            {
                step.role_code: positive_id(approvers[step.role_code])
                for step in profile.steps
                if step.role_code in approvers
            }
            if profile
            else {}
        )
        if self.store.guard.redact(request.route_id) != request.route_id:
            raise ValueError("sensitive route identifier")
        stamp = now or datetime.now(UTC)
        key = (self.store.scope, request.route_id)
        fingerprint = digest(
            [
                request.model_dump(),
                profile.model_dump() if profile else None,
                approved_ids,
                *(["emulator_fallback"] if emulator_fallback else []),
            ]
        )
        with self.store.transaction(write=True) as db:
            run = db.execute(
                "SELECT request_hash FROM h1_runs WHERE scope=? AND route_id=?",
                key,
            ).fetchone()
            if run and run != (fingerprint,):
                raise Conflict("route ID already binds a different request")
            if not run:
                db.execute(
                    "INSERT OR IGNORE INTO employees VALUES (?,?)",
                    (self.store.scope, request.subject_id),
                )
                db.execute(
                    "INSERT INTO kedo_routes VALUES (?,?,?,?,?,NULL,?,0)",
                    (
                        *key,
                        request.subject_id,
                        profile.profile_id if profile else "unresolved",
                        profile.version if profile else 1,
                        "planned" if profile else "review",
                    ),
                )
                db.execute(
                    "INSERT INTO h1_runs VALUES (?,?,?,?)",
                    (*key, request.department_id, fingerprint),
                )
                if profile:
                    db.executemany(
                        "INSERT INTO h1_steps VALUES (?,?,?,?,NULL,'planned',NULL)",
                        [
                            (
                                *key,
                                step.step_id,
                                utc_stamp(stamp + timedelta(hours=profile.sla_hours[step.step_id])),
                            )
                            for step in profile.steps
                        ],
                    )
        route = self.state(request.route_id)
        if profile is None or route.state in ("closed", "review"):
            return route
        if route.channel is None:
            channel: Channel | None = None
            fallback: Channel | None = (
                "approval_task"
                if "approval_task" in profile.ordered_fallbacks
                and all(step.role_code in approved_ids for step in profile.steps)
                else None
            )
            if emulator_fallback:
                channel = fallback
            else:
                try:
                    self.client.call("sign.b2e.company.provider.list")
                    if self.sign_start is not None and self.sign_complete is not None:
                        channel = "kedo"
                except B24Error as exc:
                    if exc.fallback != "alternate_kedo_channel":
                        raise
                    channel = fallback
            with self.store.transaction(write=True) as db:
                claimed = db.execute(
                    "UPDATE kedo_routes SET channel=?,state=?,revision=revision+1 "
                    "WHERE scope=? AND id=? AND channel IS NULL AND state='planned'",
                    (channel, "planned" if channel else "review", *key),
                ).rowcount
            if channel == "kedo" and claimed:
                assert self.sign_start is not None
                try:
                    self.sign_start(self.client, request, profile)
                except B24Error as exc:
                    # A definitive scope denial is safe to switch. Unknown outcomes
                    # leave the KEDO claim in place for reconciliation.
                    if exc.fallback != "alternate_kedo_channel":
                        raise
                    channel = fallback
                    with self.store.transaction(write=True) as db:
                        db.execute(
                            "UPDATE kedo_routes SET channel=?,state=?,revision=revision+1 "
                            "WHERE scope=? AND id=?",
                            (channel, "planned" if channel else "review", *key),
                        )
                else:
                    with self.store.transaction(write=True) as db:
                        db.execute(
                            "UPDATE h1_steps SET state='active' WHERE scope=? AND route_id=?",
                            key,
                        )
                        db.execute(
                            "UPDATE kedo_routes SET state='active',revision=revision+1 "
                            "WHERE scope=? AND id=?",
                            key,
                        )
        if self.state(request.route_id).channel == "approval_task":
            for step in profile.steps:
                if not self._approval(
                    key,
                    step.step_id,
                    step.criterion_ids,
                    approved_ids[step.role_code],
                ):
                    return self.state(request.route_id)
            with self.store.transaction(write=True) as db:
                db.execute(
                    "UPDATE kedo_routes SET state='active',revision=revision+1 "
                    "WHERE scope=? AND id=? AND state='planned'",
                    key,
                )
        return self.state(request.route_id)

    def _approval(
        self,
        key: tuple[str, str],
        step: str,
        criteria: list[str],
        approver: int,
    ) -> bool:
        with self.store.transaction(write=True) as db:
            row = db.execute(
                "SELECT deadline,task_id,state FROM h1_steps "
                "WHERE scope=? AND route_id=? AND step_id=?",
                (*key, step),
            ).fetchone()
            assert row is not None
            deadline, task_id, state = row
            if state in ("active", "closed"):
                return True
            if state == "planned":
                db.execute(
                    "UPDATE h1_steps SET state='writing' "
                    "WHERE scope=? AND route_id=? AND step_id=?",
                    (*key, step),
                )
        tag = "h1-" + digest([*key, step])[:24]
        if state == "writing":
            found = self.client.tagged_tasks(tag)
            if len(found) != 1:
                return False
            with self.store.transaction() as db:
                known = db.execute(
                    "SELECT task_id,state FROM h1_steps WHERE scope=? AND route_id=? AND step_id=?",
                    (*key, step),
                ).fetchone()
            # Only read during recovery. The original writer may still be adding
            # items, and a partial checklist must not be duplicated.
            assert known is not None
            if known[1] in ("active", "closed"):
                return True
            task_id = found[0]
            rows = as_rows(
                self.client.call(
                    "task.checklistitem.getlist",
                    {"TASKID": task_id},
                ).result
            )
            if sorted(str(item["TITLE"]) for item in rows) != sorted(criteria):
                return False
        else:
            response = self.client.call(
                "tasks.task.add",
                {
                    "fields": {
                        "TITLE": f"Согласование КЭДО {step}",
                        "DESCRIPTION": f"Маршрут {tag}",
                        "RESPONSIBLE_ID": approver,
                        "DEADLINE": deadline,
                        "TAGS": [TAG, tag],
                    }
                },
            )
            task_id = positive_id(as_object(as_object(response.result)["task"])["id"])
            for criterion in criteria:
                self.client.call(
                    "task.checklistitem.add",
                    {
                        "TASKID": task_id,
                        "FIELDS": {"TITLE": self.store.guard.redact(criterion)},
                    },
                )
        with self.store.transaction(write=True) as db:
            db.execute(
                "UPDATE h1_steps SET task_id=?,state='active' "
                "WHERE scope=? AND route_id=? AND step_id=? AND state='writing'",
                (str(task_id), *key, step),
            )
        return True

    def check_sla(self, now: datetime | None = None) -> list[dict[str, str]]:
        """Refresh approval status and register one escalation per overdue step."""
        stamp = utc_stamp(now or datetime.now(UTC))
        with self.store.transaction() as db:
            rows = db.execute(
                """SELECT s.route_id,s.step_id,s.task_id,r.channel FROM h1_steps s
                JOIN kedo_routes r ON r.scope=s.scope AND r.id=s.route_id
                WHERE s.scope=? AND s.state='active' ORDER BY s.route_id,s.step_id""",
                (self.store.scope,),
            ).fetchall()
        for route_id, step_id, task_id, channel in rows:
            if channel == "kedo":
                closed = self.sign_complete is not None and self.sign_complete(
                    self.client,
                    route_id,
                    step_id,
                )
            else:
                result = self.client.call("tasks.task.get", {"taskId": positive_id(task_id)})
                closed = str(as_object(as_object(result.result)["task"])["status"]) == "5"
                if closed:
                    with self.store.transaction() as db:
                        audit = db.execute(
                            """SELECT a.decision,a.state FROM h2_audits a
                            JOIN task_snapshots s USING(scope,task_id)
                            WHERE a.scope=? AND a.task_id=? AND s.revision=a.snapshot_revision
                            ORDER BY a.snapshot_revision DESC LIMIT 1""",
                            (self.store.scope, task_id),
                        ).fetchone()
                    closed = audit == ("accept", "done")
            if closed:
                with self.store.transaction(write=True) as db:
                    db.execute(
                        "UPDATE h1_steps SET state='closed' "
                        "WHERE scope=? AND route_id=? AND step_id=?",
                        (self.store.scope, route_id, step_id),
                    )
        with self.store.transaction(write=True) as db:
            db.execute(
                """UPDATE kedo_routes AS r SET state='closed', revision=revision+1
                WHERE scope=? AND state='active' AND NOT EXISTS (
                    SELECT 1 FROM h1_steps s WHERE s.scope=r.scope
                    AND s.route_id=r.id AND s.state<>'closed')""",
                (self.store.scope,),
            )
            escalations = db.execute(
                """UPDATE h1_steps SET escalated_at=? WHERE scope=? AND state<>'closed'
                AND deadline<=? AND escalated_at IS NULL RETURNING route_id,step_id,deadline""",
                (stamp, self.store.scope, stamp),
            ).fetchall()
        return [
            {
                "event": "ONBOARDING_SLA_OVERDUE",
                "route_id": route,
                "step_id": step,
                "deadline": deadline,
            }
            for route, step, deadline in sorted(escalations)
        ]
