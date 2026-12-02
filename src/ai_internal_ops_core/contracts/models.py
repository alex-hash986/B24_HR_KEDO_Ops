"""Strict wire and domain contracts for the operations core."""

import hashlib
import json
import re
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    ValidationInfo,
    model_validator,
)

Code = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Revision = Annotated[int, Field(ge=0, lt=2**63)]
Version = Annotated[int, Field(gt=0, lt=2**63)]
Money = Annotated[Decimal, Field(ge=0, allow_inf_nan=False)]
Status = Annotated[int, Field(ge=1, le=7)]


def decimal_string(value: object, info: ValidationInfo) -> object:
    """Decode only finite base-ten strings at the wire boundary."""
    if (
        info.mode == "json"
        and isinstance(value, str)
        and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value)
    ):
        return Decimal(value)
    return value if isinstance(value, Decimal) else None


Metric = Annotated[
    Money,
    BeforeValidator(decimal_string),
    PlainSerializer(lambda value: format(value, "f"), return_type=str, when_used="json"),
]


def utc_stamp(value: datetime) -> str:
    """Format an aware instant for SQLite ordering."""
    if value.utcoffset() is None:
        raise ValueError("timezone required")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def validate_stamp(value: str) -> str:
    """Require a canonical UTC timestamp."""
    if utc_stamp(datetime.fromisoformat(value)) != value:
        raise ValueError("canonical UTC timestamp required")
    return value


Stamp = Annotated[
    str, BeforeValidator(lambda value: validate_stamp(value) if isinstance(value, str) else value)
]


def canonical_json(value: object) -> str:
    """Encode deterministic JSON."""
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def digest(value: object) -> str:
    """Hash the canonical JSON representation."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


class DTO(BaseModel):
    """Base for strict domain data."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class Department(DTO):
    id: Annotated[str, Field(pattern=r"^DEPT_[1-9][0-9]*$")]
    parent_id: Annotated[str, Field(pattern=r"^DEPT_[1-9][0-9]*$")] | None = None


class Employee(DTO):
    id: Annotated[str, Field(pattern=r"^USER_[1-9][0-9]*$")]


class Membership(DTO):
    employee_id: Annotated[str, Field(pattern=r"^USER_[1-9][0-9]*$")]
    department_id: Annotated[str, Field(pattern=r"^DEPT_[1-9][0-9]*$")]


class OrgSnapshot(DTO):
    scope: Code
    captured_at: Stamp
    departments: list[Department]
    employees: list[Employee]
    memberships: list[Membership]


Channel = Literal["kedo", "smart_process", "approval_task"]


class RouteStep(DTO):
    step_id: Code
    role_code: Code
    criterion_ids: list[Code] = Field(min_length=1)


class RouteProfile(DTO):
    profile_id: Code
    version: Version
    steps: list[RouteStep] = Field(min_length=1)
    role_codes: list[Code] = Field(min_length=1)
    ordered_fallbacks: list[Channel]


class RouteState(DTO):
    scope: Code
    route_id: Code
    subject_id: Code
    profile_id: Code
    profile_version: Version
    state: Literal["planned", "active", "review", "closed"]
    channel: Channel | None
    revision: Revision


class ChecklistItemSnapshot(DTO):
    item_id: Code
    completed: bool
    sort_index: Revision | None
    title: str = ""
    criterion_id: Code | None = None


class ArtifactSnapshot(DTO):
    artifact_id: Code
    criterion_id: Code
    present: bool | None


class TaskSnapshot(DTO):
    scope: Code
    task_id: Code
    revision: Revision
    captured_at: Stamp
    context_sha256: Digest
    status: Status | None
    comments_state: Literal["unknown", "complete", "unavailable"]
    comments: list[str]
    checklist: list[ChecklistItemSnapshot]
    artifacts: list[ArtifactSnapshot]
    sanitized_text: str

    @model_validator(mode="after")
    def check_comments(self) -> Self:
        """Use comments only from a complete source."""
        if self.comments_state != "complete" and self.comments:
            raise ValueError("incomplete comment source")
        return self


class EvidenceRef(DTO):
    kind: Literal["checklist_item", "specification_artifact"]
    ref_id: Code
    criterion_id: Code
    violation_code: Code


class AuditDecision(DTO):
    scope: Code
    task_id: Code
    snapshot_revision: Revision
    context_sha256: Digest
    decision: Literal["accept", "rework", "review"]
    evidence: list[EvidenceRef]
    policy_version: Code
    idempotency_key: Code


def ratio(numerator: int, denominator: int) -> Decimal | None:
    """Calculate a four-place ratio for a nonzero denominator."""
    if denominator == 0:
        return None
    return (Decimal(numerator) / Decimal(denominator)).quantize(
        Decimal("0.0001"), rounding=ROUND_HALF_UP
    )


class Window(DTO):
    window_start: Stamp
    window_end: Stamp

    @model_validator(mode="after")
    def check_window(self) -> Self:
        """Require a nonempty half-open window."""
        if self.window_end <= self.window_start:
            raise ValueError("invalid window")
        return self


class LoadIndex(Window):
    scope: Code
    department_id: Code
    methodology_version: Version
    demand_minutes: Revision
    capacity_minutes: Revision
    reviewed_count: Revision
    reworked_count: Revision
    department_load_index: Metric | None
    rework_rate: Metric | None

    @model_validator(mode="after")
    def check_ratios(self) -> Self:
        """Check supplied ratios against their integer inputs."""
        if self.reworked_count > self.reviewed_count:
            raise ValueError("rework exceeds reviews")
        for actual, expected in (
            (self.department_load_index, ratio(self.demand_minutes, self.capacity_minutes)),
            (self.rework_rate, ratio(self.reworked_count, self.reviewed_count)),
        ):
            if actual is not None and actual != expected:
                raise ValueError("inconsistent ratio")
        return self


class Recommendation(DTO):
    scope: Code
    window: Window
    task_id: Code
    source_department_id: Code
    proposed_department_id: Code
    reason_codes: list[Code] = Field(min_length=1)
    approval_state: Literal["pending", "approved", "rejected"]


class TransactionTelemetry(DTO):
    scope: Code
    cycle_id: Code
    stage: Code
    attempt: Revision
    recorded_at: Stamp
    duration_ms: Revision
    mode: Literal["llm", "deterministic", "fallback"]
    reason_code: Code | None
    tokens_in: Revision | None
    tokens_out: Revision | None
    cost_rub_e8: Revision | None

    @model_validator(mode="after")
    def check_local_cost(self) -> Self:
        """Require known zero usage for local work."""
        if self.mode != "llm" and (self.tokens_in, self.tokens_out, self.cost_rub_e8) != (0, 0, 0):
            raise ValueError("local work must have zero usage")
        return self
