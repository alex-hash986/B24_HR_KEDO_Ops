"""Scoped SQLite operations and atomic reservations."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Literal

from pydantic import TypeAdapter

from ..config import Mode
from ..contracts.guards import DeliverableEvidenceGuard
from ..contracts.models import (
    AuditDecision,
    Code,
    Digest,
    OrgSnapshot,
    TaskSnapshot,
    TransactionTelemetry,
    canonical_json,
    utc_stamp,
)
from ..security.pii_guard import PiiRedactionGuard

Admission = Literal["accepted", "duplicate", "suppressed", "reconcile"]


class Conflict(ValueError):
    """An operation reused a key or revision with incompatible state."""


class SQLiteStore:
    """Own one database, one contour, and one trusted scope."""

    def __init__(
        self,
        path: Path,
        mode: Mode,
        scope: str,
        guard: PiiRedactionGuard | None = None,
        *,
        read_only: bool = False,
    ) -> None:
        self.path = path.resolve()
        self.mode = mode
        self.scope = TypeAdapter(Code).validate_python(scope, strict=True)
        self.guard = guard or PiiRedactionGuard()
        self.read_only = read_only
        if not read_only:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._migrate()

    def _migrate(self) -> None:
        if sqlite3.sqlite_version_info < (3, 37):
            raise RuntimeError("SQLite 3.37+ required")
        with closing(sqlite3.connect(self.path, timeout=5, isolation_level=None)) as db:
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("WAL required")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 4:
                raise RuntimeError("unsupported schema version")
            if version < 1:
                existing = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='task_snapshots' AND type='table'"
                ).fetchone()
                if not existing:
                    ddl = files(__package__).joinpath("schema.sql").read_text(encoding="utf-8")
                    for sql in ddl.split(";"):
                        if sql.strip() and "PRAGMA" not in sql:
                            db.execute(sql)
                db.execute("PRAGMA user_version=1")
            if version < 2:
                ddl = files(__package__).joinpath("migration_002.sql").read_text(encoding="utf-8")
                for sql in ddl.split(";"):
                    if sql.strip():
                        db.execute(sql)
                db.execute("INSERT INTO core_environment VALUES (1, ?)", (self.mode,))
                db.execute("PRAGMA user_version=2")
            if version < 3:
                ddl = files(__package__).joinpath("migration_003.sql").read_text(encoding="utf-8")
                for sql in ddl.split(";"):
                    if sql.strip():
                        db.execute(sql)
                db.execute("PRAGMA user_version=3")
            if version < 4:
                ddl = files(__package__).joinpath("migration_004.sql").read_text(encoding="utf-8")
                db.execute(ddl)
                db.execute("PRAGMA user_version=4")
            if db.execute("SELECT mode FROM core_environment WHERE id=1").fetchone() != (
                self.mode,
            ):
                raise Conflict("database belongs to another contour")
            db.commit()

    @contextmanager
    def transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        """Open a bounded transaction with connection-local safety settings."""
        if write and self.read_only:
            raise Conflict("read-only contour")
        uri = self.path.as_uri() + ("?mode=ro" if self.read_only else "?mode=rw")
        with closing(sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=5000")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
                raise RuntimeError("WAL required")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            with db:
                if db.execute("SELECT mode FROM core_environment WHERE id=1").fetchone() != (
                    self.mode,
                ):
                    raise Conflict("database belongs to another contour")
                yield db

    def _scope(self, scope: str) -> None:
        if scope != self.scope:
            raise Conflict("scope mismatch")

    def save_org(self, snapshot: OrgSnapshot) -> None:
        """Publish pseudonyms and replace current membership in one transaction."""
        self._scope(snapshot.scope)
        with self.transaction(write=True) as db:
            db.executemany(
                "INSERT OR IGNORE INTO departments(scope,id) VALUES (?,?)",
                [(self.scope, item.id) for item in snapshot.departments],
            )
            db.executemany(
                "UPDATE departments SET parent_id=? WHERE scope=? AND id=?",
                [(item.parent_id, self.scope, item.id) for item in snapshot.departments],
            )
            db.executemany(
                "INSERT OR IGNORE INTO employees VALUES (?,?)",
                [(self.scope, item.id) for item in snapshot.employees],
            )
            db.execute("DELETE FROM department_memberships WHERE scope=?", (self.scope,))
            db.executemany(
                "INSERT INTO department_memberships VALUES (?,?,?)",
                [(self.scope, m.employee_id, m.department_id) for m in snapshot.memberships],
            )

    def save_snapshot(
        self,
        snapshot: TaskSnapshot,
        *,
        append: bool = False,
    ) -> TaskSnapshot:
        """Persist a redacted snapshot, optionally allocating or reusing its revision."""
        self._scope(snapshot.scope)
        data = snapshot.model_dump()
        data["sanitized_text"] = self.guard.redact(snapshot.sanitized_text)
        data["comments"] = [self.guard.redact(item) for item in snapshot.comments]
        for item in data["checklist"]:
            item["title"] = self.guard.redact(item["title"])
        clean = TaskSnapshot.model_validate(data)
        with self.transaction(write=True) as db:
            if append:
                latest = db.execute(
                    "SELECT revision,context_sha256,task_status,snapshot_json FROM task_snapshots "
                    "WHERE scope=? AND task_id=? ORDER BY revision DESC LIMIT 1",
                    (self.scope, clean.task_id),
                ).fetchone()
                if latest and latest[1:3] == (clean.context_sha256, clean.status):
                    return TaskSnapshot.model_validate_json(latest[3])
                clean = clean.model_copy(update={"revision": latest[0] + 1 if latest else 0})
            serialized = canonical_json(clean.model_dump(mode="json"))
            row = db.execute(
                "SELECT snapshot_json FROM task_snapshots "
                "WHERE scope=? AND task_id=? AND revision=?",
                (self.scope, clean.task_id, clean.revision),
            ).fetchone()
            if row is not None:
                if row != (serialized,):
                    raise Conflict("snapshot revision already exists")
                return clean
            db.execute(
                """INSERT INTO task_snapshots
                (scope,task_id,revision,captured_at,context_sha256,task_status,
                comments_state,snapshot_json) VALUES (?,?,?,?,?,?,?,?)""",
                (
                    self.scope,
                    clean.task_id,
                    clean.revision,
                    clean.captured_at,
                    clean.context_sha256,
                    clean.status,
                    clean.comments_state,
                    serialized,
                ),
            )
            db.executemany(
                "INSERT INTO checklist_snapshots VALUES (?,?,?,?,?,?)",
                [
                    (
                        self.scope,
                        clean.task_id,
                        clean.revision,
                        i.item_id,
                        int(i.completed),
                        i.sort_index,
                    )
                    for i in clean.checklist
                ],
            )
        return clean

    def load_snapshot(self, task_id: str, revision: int) -> TaskSnapshot | None:
        """Read and validate an immutable revision."""
        with self.transaction() as db:
            row = db.execute(
                "SELECT snapshot_json FROM task_snapshots "
                "WHERE scope=? AND task_id=? AND revision=?",
                (self.scope, task_id, revision),
            ).fetchone()
        return TaskSnapshot.model_validate_json(row[0]) if row else None

    def reserve_audit(self, key: str, task_id: str, revision: int, context: str) -> bool:
        """Register an audit before any external work and reject conflicting reuse."""
        TypeAdapter(Code).validate_python(key, strict=True)
        TypeAdapter(Digest).validate_python(context, strict=True)
        with self.transaction(write=True) as db:
            row = db.execute(
                """SELECT task_id, snapshot_revision, context_sha256 FROM h2_audits
                WHERE scope=? AND idempotency_key=?""",
                (self.scope, key),
            ).fetchone()
            if row is not None:
                if row[0] != task_id or row[2] != context:
                    raise Conflict("audit key conflict")
                return False
            snapshot = db.execute(
                """SELECT context_sha256 FROM task_snapshots
                WHERE scope=? AND task_id=? AND revision=?""",
                (self.scope, task_id, revision),
            ).fetchone()
            if snapshot != (context,):
                raise Conflict("snapshot context mismatch")
            db.execute(
                """INSERT INTO h2_audits
                (scope,idempotency_key,task_id,snapshot_revision,context_sha256,state,revision)
                VALUES (?,?,?,?,?,'reserved',0)""",
                (self.scope, key, task_id, revision, context),
            )
            return True

    def cas_audit(
        self,
        key: str,
        revision: int,
        state: Literal["pending_write", "reconcile", "done"],
        *,
        decision: AuditDecision | None = None,
        suppress_until: datetime | None = None,
        now: datetime | None = None,
        verified_no_effect: bool = False,
    ) -> int:
        """Update audit state and reserve a 5→2 suppression before calling REST."""
        with self.transaction(write=True) as db:
            row = db.execute(
                """SELECT a.task_id,a.snapshot_revision,a.context_sha256,s.snapshot_json,
                          a.decision,a.state
                FROM h2_audits a JOIN task_snapshots s ON
                (a.scope,a.task_id,a.snapshot_revision)=(s.scope,s.task_id,s.revision)
                WHERE a.scope=? AND a.idempotency_key=? AND a.revision=?""",
                (self.scope, key, revision),
            ).fetchone()
            if row is None:
                raise Conflict("stale audit revision")
            snapshot = TaskSnapshot.model_validate_json(row[3])
            prior = row[5]
            if prior == "done" or (state == "reconcile" and prior != "pending_write"):
                raise Conflict("invalid audit state transition")
            if decision is not None:
                if decision.idempotency_key != key:
                    raise Conflict("decision key mismatch")
                DeliverableEvidenceGuard().validate(decision, snapshot)
            if state == "pending_write":
                if prior != "reserved" and not (prior == "reconcile" and verified_no_effect):
                    raise Conflict("external effect must be reconciled before retry")
                if snapshot.status != 5:
                    raise Conflict("renew requires a completed task")
                latest = db.execute(
                    "SELECT max(revision) FROM task_snapshots WHERE scope=? AND task_id=?",
                    (self.scope, row[0]),
                ).fetchone()[0]
                if latest != row[1] or (decision.decision if decision else row[4]) != "rework":
                    raise Conflict("current rework decision required")
                if suppress_until is None:
                    raise ValueError("suppression expiry required")
            if suppress_until is not None:
                expiry = utc_stamp(suppress_until)
                if state != "pending_write" or expiry <= utc_stamp(now or datetime.now(UTC)):
                    raise ValueError("invalid suppression expiry")
                db.execute(
                    """INSERT INTO suppressed_task_updates VALUES (?,?,?,?,'5>2',?)
                    ON CONFLICT(scope,idempotency_key) DO UPDATE
                    SET expires_at=excluded.expires_at""",
                    (self.scope, key, row[0], row[2], expiry),
                )
            db.execute(
                """UPDATE h2_audits SET state=?,revision=revision+1,
                decision=coalesce(?,decision),evidence_json=coalesce(?,evidence_json)
                WHERE scope=? AND idempotency_key=? AND revision=?""",
                (
                    state,
                    decision.decision if decision else None,
                    canonical_json([r.model_dump() for r in decision.evidence])
                    if decision
                    else None,
                    self.scope,
                    key,
                    revision,
                ),
            )
        return revision + 1

    def seen_delivery(self, key: str, delivery: str) -> bool:
        """Check the transport fingerprint before resolving mutable portal state."""
        TypeAdapter(Code).validate_python(key, strict=True)
        with self.transaction() as db:
            row = db.execute(
                "SELECT delivery_sha256 FROM webhook_events WHERE scope=? AND event_key=?",
                (self.scope, key),
            ).fetchone()
        if row is not None and row != (delivery,):
            raise Conflict("event key conflict")
        return row is not None

    def admit_event(
        self,
        key: str,
        task_id: str,
        context: str | None,
        transition: str,
        operation_key: str | None,
        now: datetime,
        delivery: str | None = None,
    ) -> Admission:
        """Register a normalized event and suppress only confirmed self-updates."""
        TypeAdapter(Code).validate_python(key, strict=True)
        TypeAdapter(Code).validate_python(task_id, strict=True)
        if context is not None:
            TypeAdapter(Digest).validate_python(context, strict=True)
        if delivery is not None:
            TypeAdapter(Digest).validate_python(delivery, strict=True)
        with self.transaction(write=True) as db:
            row = db.execute(
                """SELECT task_id,context_sha256,transition,delivery_sha256 FROM webhook_events
                WHERE scope=? AND event_key=?""",
                (self.scope, key),
            ).fetchone()
            if row is not None:
                if delivery is not None and row[3] == delivery:
                    return "duplicate"
                if row != (task_id, context, transition, delivery):
                    raise Conflict("event key conflict")
                return "duplicate"
            matches = db.execute(
                """SELECT idempotency_key FROM suppressed_task_updates WHERE
                scope=? AND task_id=? AND context_sha256=? AND expected_transition=?
                AND expires_at>?""",
                (self.scope, task_id, context, transition, utc_stamp(now)),
            ).fetchall()
            result: Admission = "accepted"
            if (operation_key,) in matches:
                result = "suppressed"
            elif matches or context is None or "?" in transition:
                result = "reconcile"
            db.execute(
                "INSERT INTO webhook_events VALUES (?,?,?,?,?,?,?,?)",
                (self.scope, key, task_id, context, transition, result, utc_stamp(now), delivery),
            )
            return result

    def add_telemetry(self, item: TransactionTelemetry, reservation: int = 0) -> None:
        """Record one stage with optional outstanding cost reservation."""
        self._scope(item.scope)
        with self.transaction(write=True) as db:
            self.insert_telemetry(db, item, reservation)

    def insert_telemetry(
        self, db: sqlite3.Connection, item: TransactionTelemetry, reservation: int = 0
    ) -> None:
        """Record telemetry inside an existing budget transaction."""
        self._scope(item.scope)
        db.execute(
            "INSERT INTO transaction_telemetry VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (*item.model_dump().values(), reservation),
        )
