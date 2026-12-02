"""Scoped workload aggregation and human approval of proposed moves."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import Field

from ...contracts.models import (
    DTO,
    LoadIndex,
    Recommendation,
    Revision,
    Stamp,
    TaskSnapshot,
    Window,
    canonical_json,
    digest,
    ratio,
)
from ...db.sqlite_store import Conflict, SQLiteStore

Department = Annotated[str, Field(pattern=r"^DEPT_[1-9][0-9]*$")]
Employee = Annotated[str, Field(pattern=r"^USER_[1-9][0-9]*$")]
TaskId = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")]
Resolution = Literal["approved", "rejected"]


class TaskAllocation(DTO):
    """A unique task with approved allocation of remaining minutes across departments."""

    task_id: TaskId
    user_id: Employee
    departments: dict[Department, Revision | None] = Field(min_length=1)
    active: bool
    deadline: Stamp | None = None
    transferable: bool = False

    @classmethod
    def from_snapshot(
        cls,
        snapshot: TaskSnapshot,
        *,
        user_id: str,
        departments: dict[str, int | None],
        deadline: str | None = None,
        transferable: bool = False,
    ) -> "TaskAllocation":
        """Join a normalized task snapshot to approved planning inputs."""
        if snapshot.status is None:
            raise ValueError("unknown task status in planning input")
        return cls(
            task_id=snapshot.task_id,
            user_id=user_id,
            departments=departments,
            active=snapshot.status in (1, 2, 3, 4, 6),
            deadline=deadline,
            transferable=transferable,
        )


class Capacity(DTO):
    """Approved available minutes assigned to one employee and department."""

    user_id: Employee
    department_id: Department
    minutes: Revision | None


class WorkloadInput(DTO):
    """Portable, pseudonymized input for a workload calculation."""

    window: Window
    tasks: list[TaskAllocation]
    capacities: list[Capacity]


@dataclass(frozen=True)
class Workload:
    """Metrics and missing-data counts for an approved planning window."""

    departments: list[LoadIndex]
    overdue: dict[str, int]
    onboarding_overdue: dict[str, int]
    incomplete: dict[str, int]
    workers: dict[str, Decimal | None]
    bottlenecks: list[str]
    details_default: int | None = 0


class WorkloadBalancer:
    """Aggregate approved workload inputs with H1 and H2 observations in SQLite."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def calculate(
        self,
        window: Window,
        tasks: list[TaskAllocation],
        capacities: list[Capacity],
    ) -> Workload:
        """Persist department metrics and enqueue advisory moves for an explicit window."""
        window = Window.model_validate(window.model_dump())
        tasks = [TaskAllocation.model_validate(task.model_dump()) for task in tasks]
        capacities = [Capacity.model_validate(item.model_dump()) for item in capacities]
        source = {task.task_id: task for task in tasks}
        if len(source) != len(tasks):
            raise ValueError("duplicate task allocation")
        if len({(c.user_id, c.department_id) for c in capacities}) != len(capacities):
            raise ValueError("duplicate employee capacity")
        demand: Counter[str] = Counter()
        capacity: Counter[str] = Counter()
        user_demand: Counter[str] = Counter()
        user_capacity: Counter[str] = Counter()
        incomplete: Counter[str] = Counter()
        overdue: Counter[str] = Counter()
        missing_users = set()
        capacity_keys = {(item.user_id, item.department_id) for item in capacities}
        workers = {item.user_id for item in capacities}
        departments = {item.department_id for item in capacities}
        for item in capacities:
            if item.minutes is None:
                incomplete[item.department_id] += 1
                missing_users.add(item.user_id)
            else:
                capacity[item.department_id] += item.minutes
                user_capacity[item.user_id] += item.minutes
        for task in tasks:
            departments.update(task.departments)
            if not task.active:
                continue
            workers.add(task.user_id)
            for department, minutes in task.departments.items():
                if minutes is None or (task.user_id, department) not in capacity_keys:
                    incomplete[department] += 1
                    missing_users.add(task.user_id)
                if minutes is not None:
                    demand[department] += minutes
                    user_demand[task.user_id] += minutes
                if task.deadline is not None and task.deadline < window.window_end:
                    overdue[department] += 1
        reviewed: dict[str, set[str]] = defaultdict(set)
        reworked: dict[str, set[str]] = defaultdict(set)
        with self.store.transaction(write=True) as db:
            observations = db.execute(
                """SELECT task_id,decision FROM h2_audits a JOIN h2_results r
                ON a.scope=r.scope AND a.idempotency_key=r.audit_key
                WHERE a.scope=? AND a.state='done' AND r.recorded_at>=? AND r.recorded_at<?""",
                (self.store.scope, window.window_start, window.window_end),
            )
            for task_id, verdict in observations:
                if task_id not in source:
                    continue
                for department in source[task_id].departments:
                    reviewed[department].add(task_id)
                    if verdict == "rework":
                        reworked[department].add(task_id)
            route_overdue = dict(
                db.execute(
                    """SELECT r.department_id,count(DISTINCT r.route_id) FROM h1_runs r
                JOIN h1_steps s USING(scope,route_id)
                WHERE r.scope=? AND s.state<>'closed' AND s.deadline<?
                GROUP BY r.department_id""",
                    (self.store.scope, window.window_end),
                )
            )
            departments.update(route_overdue)
            metrics = [
                LoadIndex(
                    scope=self.store.scope,
                    department_id=dept,
                    methodology_version=1,
                    **window.model_dump(),
                    demand_minutes=demand[dept],
                    capacity_minutes=capacity[dept],
                    reviewed_count=len(reviewed[dept]),
                    reworked_count=len(reworked[dept]),
                    department_load_index=(
                        None if incomplete[dept] else ratio(demand[dept], capacity[dept])
                    ),
                    rework_rate=ratio(len(reworked[dept]), len(reviewed[dept])),
                )
                for dept in sorted(departments)
            ]
            for index in metrics:
                db.execute(
                    "INSERT OR IGNORE INTO departments(scope,id) VALUES (?,?)",
                    (self.store.scope, index.department_id),
                )
                db.execute(
                    """INSERT INTO h3_load_indices VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(scope,department_id,window_start,window_end,methodology_version)
                    DO UPDATE SET demand_minutes=excluded.demand_minutes,
                        capacity_minutes=excluded.capacity_minutes,
                        reviewed_count=excluded.reviewed_count,
                        reworked_count=excluded.reworked_count,
                        department_load_index=excluded.department_load_index,
                        rework_rate=excluded.rework_rate""",
                    (
                        self.store.scope,
                        index.department_id,
                        window.window_start,
                        window.window_end,
                        index.methodology_version,
                        index.demand_minutes,
                        index.capacity_minutes,
                        index.reviewed_count,
                        index.reworked_count,
                        str(index.department_load_index)
                        if index.department_load_index is not None
                        else None,
                        str(index.rework_rate) if index.rework_rate is not None else None,
                    ),
                )
                db.execute(
                    """INSERT INTO h3_load_details VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT DO UPDATE SET overdue=excluded.overdue,
                    onboarding_overdue=excluded.onboarding_overdue,
                    incomplete=excluded.incomplete""",
                    (
                        self.store.scope,
                        index.department_id,
                        window.window_start,
                        window.window_end,
                        index.methodology_version,
                        overdue[index.department_id],
                        route_overdue.get(index.department_id, 0),
                        incomplete[index.department_id],
                    ),
                )
            loads = {
                user: None
                if user in missing_users
                else ratio(user_demand[user], user_capacity[user])
                for user in sorted(workers)
            }
            bottlenecks = [
                user
                for user in sorted(workers)
                if user not in missing_users and user_demand[user] > user_capacity[user]
            ]
            slack = {
                dept: capacity[dept] - demand[dept] for dept in departments if not incomplete[dept]
            }
            candidates = [
                (task, next(iter(task.departments.items())))
                for task in sorted(tasks, key=lambda item: (item.deadline or "~", item.task_id))
                if task.active and task.transferable and len(task.departments) == 1
            ]
            existing = {}
            for key, payload in db.execute(
                "SELECT id,payload FROM h3_recommendations WHERE scope=?", (self.store.scope,)
            ):
                recommendation = Recommendation.model_validate_json(payload)
                if recommendation.window == window:
                    existing[key] = recommendation
            for task, (origin, minutes) in candidates:
                key = digest([window.model_dump(), task.task_id, origin])
                prior = existing.get(key)
                if prior and prior.approval_state != "rejected" and minutes and origin in slack:
                    target = prior.proposed_department_id
                    if target in slack:
                        slack[origin] += minutes
                        slack[target] -= minutes
            for task, (origin, minutes) in candidates:
                key = digest([window.model_dump(), task.task_id, origin])
                if key in existing or not minutes or origin not in slack:
                    continue
                if slack[origin] >= 0 and task.user_id not in bottlenecks:
                    continue
                destinations = sorted(
                    (dept for dept in slack if dept != origin and slack[dept] >= minutes),
                    key=lambda dept: (-slack[dept], dept),
                )
                if not destinations:
                    continue
                target = destinations[0]
                recommendation = Recommendation(
                    scope=self.store.scope,
                    window=window,
                    task_id=task.task_id,
                    source_department_id=origin,
                    proposed_department_id=target,
                    reason_codes=[
                        "department_overload" if slack[origin] < 0 else "worker_overload"
                    ],
                    approval_state="pending",
                )
                db.execute(
                    "INSERT INTO h3_recommendations VALUES (?,?,?)",
                    (
                        self.store.scope,
                        key,
                        canonical_json(recommendation.model_dump(mode="json")),
                    ),
                )
                slack[origin] += minutes
                slack[target] -= minutes
        return Workload(metrics, dict(overdue), route_overdue, dict(incomplete), loads, bottlenecks)

    def latest(self) -> Workload:
        """Read the latest stored planning window without recalculating it."""
        with self.store.transaction() as db:
            has_details = db.execute("PRAGMA user_version").fetchone()[0] >= 4
            source = (
                """SELECT i.*,d.overdue,d.onboarding_overdue,d.incomplete
                FROM h3_load_indices i LEFT JOIN h3_load_details d
                USING(scope,department_id,window_start,window_end,methodology_version)"""
                if has_details
                else "SELECT i.*,NULL,NULL,NULL FROM h3_load_indices i"
            )
            rows = db.execute(
                source
                + """
                WHERE i.scope=? AND (i.window_start,i.window_end,i.methodology_version) = (
                    SELECT window_start,window_end,methodology_version FROM h3_load_indices
                    WHERE scope=i.scope
                    ORDER BY window_end DESC,window_start DESC,methodology_version DESC LIMIT 1
                ) ORDER BY i.department_id""",
                (self.store.scope,),
            ).fetchall()
        metrics = [
            LoadIndex(
                scope=row[0],
                department_id=row[1],
                window_start=row[2],
                window_end=row[3],
                methodology_version=row[4],
                demand_minutes=row[5],
                capacity_minutes=row[6],
                reviewed_count=row[7],
                reworked_count=row[8],
                department_load_index=Decimal(row[9]) if row[9] is not None else None,
                rework_rate=Decimal(row[10]) if row[10] is not None else None,
            )
            for row in rows
        ]
        overdue, onboarding_overdue, incomplete = [
            {row[1]: row[col] for row in rows if row[col] is not None} for col in (11, 12, 13)
        ]
        return Workload(metrics, overdue, onboarding_overdue, incomplete, {}, [], None)

    def recommendations(self) -> dict[str, Recommendation]:
        """Read all recommendations and their scoped decision identifiers."""
        with self.store.transaction() as db:
            rows = db.execute(
                "SELECT id,payload FROM h3_recommendations WHERE scope=? ORDER BY id",
                (self.store.scope,),
            ).fetchall()
        return {key: Recommendation.model_validate_json(payload) for key, payload in rows}

    def resolve(self, key: str, decision: Resolution) -> Recommendation:
        """Record an idempotent terminal decision without changing portal assignments."""
        if decision not in ("approved", "rejected"):
            raise ValueError("unknown approval decision")
        with self.store.transaction(write=True) as db:
            row = db.execute(
                "SELECT payload FROM h3_recommendations WHERE scope=? AND id=?",
                (self.store.scope, key),
            ).fetchone()
            if row is None:
                raise KeyError("unknown recommendation")
            item = Recommendation.model_validate_json(row[0])
            if item.approval_state == decision:
                return item
            if item.approval_state != "pending":
                raise Conflict("recommendation already resolved")
            item = item.model_copy(update={"approval_state": decision})
            db.execute(
                "UPDATE h3_recommendations SET payload=? WHERE scope=? AND id=?",
                (
                    canonical_json(item.model_dump(mode="json")),
                    self.store.scope,
                    key,
                ),
            )
        return item
