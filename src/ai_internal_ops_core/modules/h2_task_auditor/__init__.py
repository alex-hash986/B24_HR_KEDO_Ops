"""Shared event and batch entry point for task quality audits."""

from datetime import UTC, datetime, timedelta
from typing import Literal

from ...b24.client import B24Error, B24RestClient, as_object, positive_id
from ...contracts.guards import DeliverableEvidenceGuard
from ...contracts.models import (
    DTO,
    AuditDecision,
    EvidenceRef,
    TaskSnapshot,
    canonical_json,
    digest,
    utc_stamp,
)
from ...db.sqlite_store import Conflict, SQLiteStore
from ...llm.gateway import InferenceRequest, LLMGateway

TAG = "[ai-audit]"
POLICY = "h2.v1"


class Verdict(DTO):
    """Provider response bound to the trusted snapshot by the auditor."""

    decision: Literal["accept", "rework", "review"]
    evidence: list[EvidenceRef]


class TaskAuditor:
    """Read eligible tasks, verify evidence and reserve any external write."""

    def __init__(self, store: SQLiteStore, client: B24RestClient, gateway: LLMGateway) -> None:
        self.store = store
        self.client = client
        self.gateway = gateway

    def scan(self) -> dict[int, str]:
        """Audit all tasks returned by the paginated tag filter."""
        results = {}
        for task_id in self.client.tagged_tasks(TAG):
            try:
                results[task_id] = self.audit(task_id)
            except (B24Error, KeyError, ValueError):
                results[task_id] = "reconcile"
        return results

    def _snapshot(self, task_id: int) -> TaskSnapshot:
        with self.store.transaction() as db:
            comments = frozenset(
                comment
                for (comment,) in db.execute(
                    """SELECT r.own_comment FROM h2_results r JOIN h2_audits a
                    ON r.scope=a.scope AND r.audit_key=a.idempotency_key
                    WHERE a.scope=? AND a.task_id=? AND r.own_comment IS NOT NULL""",
                    (self.store.scope, str(task_id)),
                )
            )
        return self.client.task_snapshot(
            self.store.scope,
            task_id,
            0,
            POLICY,
            own_comments=comments,
        )

    def prepare(self, task_id: int) -> TaskSnapshot | None:
        """Read verified current context for a tagged task in status 5."""
        if task_id not in self.client.tagged_tasks(TAG, task_id=task_id):
            return None
        snapshot = self._snapshot(task_id)
        return snapshot if snapshot.status == 5 else None

    def audit(self, task_id: int) -> str:
        """Run the same guarded audit for batch and explicit task IDs."""
        snapshot = self.prepare(task_id)
        return self.audit_snapshot(snapshot) if snapshot else "ineligible"

    def audit_snapshot(self, snapshot: TaskSnapshot) -> str:
        """Audit a prepared REST snapshot tied to this runtime's scope."""
        task_id = positive_id(snapshot.task_id)
        if snapshot.scope != self.store.scope or snapshot.status != 5:
            raise ValueError("invalid audit snapshot")
        key = digest([snapshot.task_id, "audit", snapshot.context_sha256, POLICY])
        with self.store.transaction() as db:
            previous = db.execute(
                "SELECT decision,state FROM h2_audits WHERE scope=? AND idempotency_key=?",
                (self.store.scope, key),
            ).fetchone()
        if previous:
            return str(previous[0] if previous[1] == "done" else previous[1])
        snapshot = self.store.save_snapshot(snapshot, append=True)
        revision = snapshot.revision
        if not self.store.reserve_audit(key, snapshot.task_id, revision, snapshot.context_sha256):
            return "duplicate"

        def fallback(_: str) -> Verdict:
            refs = [
                EvidenceRef(
                    kind="checklist_item",
                    ref_id=item.item_id,
                    criterion_id=item.criterion_id or item.item_id,
                    violation_code="open_item",
                )
                for item in snapshot.checklist
                if not item.completed
            ] + [
                EvidenceRef(
                    kind="specification_artifact",
                    ref_id=item.artifact_id,
                    criterion_id=item.criterion_id,
                    violation_code="missing_artifact",
                )
                for item in snapshot.artifacts
                if item.present is False
            ]
            return Verdict(decision="rework" if refs else "accept", evidence=refs)

        verdict = self.gateway.run(
            InferenceRequest(
                cycle_id=key,
                stage="h2.audit",
                routing_key=snapshot.task_id,
                smart_percent=0,
                prompt_version=POLICY,
                max_input=8192,
                max_output=1024,
                prompt=(
                    "Audit the supplied task data. Return JSON with decision "
                    "(accept, review, rework) and evidence array. Rework requires an "
                    "open checklist item or missing registered specification artifact. "
                    "Use kind, ref_id, criterion_id and violation_code for each reference."
                ),
                approved_text=canonical_json(snapshot.model_dump(mode="json")),
            ),
            Verdict,
            fallback,
        )
        decision = AuditDecision(
            scope=snapshot.scope,
            task_id=snapshot.task_id,
            snapshot_revision=revision,
            context_sha256=snapshot.context_sha256,
            decision=verdict.decision,
            evidence=verdict.evidence,
            policy_version=POLICY,
            idempotency_key=key,
        )
        reason = None
        try:
            DeliverableEvidenceGuard().validate(decision, snapshot)
        except ValueError:
            reason = "unsupported_evidence"
        if reason is None and decision.decision == "rework":
            try:
                fresh = self.prepare(task_id)
                if fresh is None or fresh.context_sha256 != snapshot.context_sha256:
                    reason = "stale_snapshot"
            except (B24Error, KeyError, ValueError):
                reason = "freshness_unconfirmed"
        if snapshot.comments_state == "unavailable" and (
            "COMMENTS_REQUIRED" in snapshot.sanitized_text
            or (not snapshot.checklist and not snapshot.artifacts)
        ):
            reason = reason or "comments_required"
        if reason:
            decision = decision.model_copy(update={"decision": "review", "evidence": []})
        else:
            # Persist evidence codes produced by the policy, never arbitrary provider text.
            refs = (
                [
                    ref.model_copy(
                        update={
                            "violation_code": (
                                "open_item" if ref.kind == "checklist_item" else "missing_artifact"
                            ),
                        }
                    )
                    for ref in decision.evidence
                ]
                if decision.decision == "rework"
                else []
            )
            decision = decision.model_copy(update={"evidence": refs})
        now = datetime.now(UTC)
        with self.store.transaction(write=True) as db:
            db.execute(
                "INSERT INTO h2_results VALUES (?,?,?,?,?,NULL)",
                (self.store.scope, key, utc_stamp(now), snapshot.comments_state, reason),
            )
        if decision.decision != "rework":
            self.store.cas_audit(key, 0, "done", decision=decision)
            return decision.decision
        try:
            write_revision = self.store.cas_audit(
                key,
                0,
                "pending_write",
                decision=decision,
                suppress_until=now + timedelta(minutes=5),
                now=now,
            )
        except Conflict:
            review = decision.model_copy(update={"decision": "review", "evidence": []})
            self.store.cas_audit(key, 0, "done", decision=review)
            self._reason(key, "stale_snapshot")
            return "review"
        message = [f"AI-аудит: требуется доработка. Операция {key}."]
        if snapshot.comments_state == "unavailable":
            message.append("Комментарии недоступны. Проверены чек-лист и артефакты ТЗ.")
        labels = {"checklist_item": "Открытый пункт", "specification_artifact": "Нет артефакта"}
        message.extend(f"- {labels[ref.kind]} {ref.ref_id}" for ref in decision.evidence)
        comment = self.store.guard.redact("\n".join(message))
        with self.store.transaction(write=True) as db:
            db.execute(
                "UPDATE h2_results SET own_comment=?,reason='comment_pending' "
                "WHERE scope=? AND audit_key=?",
                (comment, self.store.scope, key),
            )
        params: dict[str, object] = {"taskId": task_id}
        if self.store.mode == "emulator":
            params.update(context_sha256=snapshot.context_sha256, operation_key=key)
        try:
            renewed = self.client.call("tasks.task.renew", params)
            updated = as_object(as_object(renewed.result)["task"])
            if positive_id(updated["id"]) != task_id or str(updated["status"]) != "2":
                raise ValueError("unexpected renew result")
        except (B24Error, KeyError, ValueError):
            self.store.cas_audit(key, write_revision, "reconcile")
            self._reason(key, "renew_unconfirmed")
            return "reconcile"
        self.store.cas_audit(key, write_revision, "done")
        try:
            self.client.call(
                "task.commentitem.add",
                {
                    "TASKID": task_id,
                    "FIELDS": {"POST_MESSAGE": comment},
                },
            )
        except B24Error:
            self._reason(key, "comment_unconfirmed")
        else:
            self._reason(key, None)
        return "rework"

    def _reason(self, key: str, reason: str | None) -> None:
        with self.store.transaction(write=True) as db:
            db.execute(
                "UPDATE h2_results SET reason=? WHERE scope=? AND audit_key=?",
                (reason, self.store.scope, key),
            )
