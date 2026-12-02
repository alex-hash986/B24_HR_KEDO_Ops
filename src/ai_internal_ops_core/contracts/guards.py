"""Evidence checks shared by audit producers and consumers."""

from .models import AuditDecision, TaskSnapshot


class DeliverableEvidenceGuard:
    """Require unambiguous evidence from the exact audited revision."""

    def validate(self, decision: AuditDecision, snapshot: TaskSnapshot) -> None:
        """Raise ValueError for stale decisions or unsupported rework."""
        if (
            decision.scope,
            decision.task_id,
            decision.snapshot_revision,
            decision.context_sha256,
        ) != (snapshot.scope, snapshot.task_id, snapshot.revision, snapshot.context_sha256):
            raise ValueError("decision does not match snapshot")
        if decision.decision != "rework":
            return
        refs = {(ref.kind, ref.ref_id) for ref in decision.evidence}
        if not refs or len(refs) != len(decision.evidence):
            raise ValueError("rework requires unique evidence")
        for ref in decision.evidence:
            if ref.kind == "checklist_item":
                items = [item for item in snapshot.checklist if item.item_id == ref.ref_id]
                supported = (
                    len(items) == 1
                    and not items[0].completed
                    and (items[0].criterion_id or items[0].item_id) == ref.criterion_id
                )
            else:
                artifacts = [item for item in snapshot.artifacts if item.artifact_id == ref.ref_id]
                supported = (
                    len(artifacts) == 1
                    and artifacts[0].present is False
                    and (artifacts[0].criterion_id == ref.criterion_id)
                )
            if not supported:
                raise ValueError("rework evidence is missing or ambiguous")
