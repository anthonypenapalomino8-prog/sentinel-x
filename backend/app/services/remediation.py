"""Remediation lifecycle with an explicit state machine. Every change is recorded in FindingEvent + audit log."""
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Finding, FindingEvent, Membership, utcnow
from ..security import role_allows

STATUSES = ("open", "acknowledged", "in_progress", "remediated", "accepted_risk", "false_positive", "reopened")
TRANSITIONS: dict[str, set[str]] = {
    "open": {"acknowledged", "in_progress", "remediated", "accepted_risk", "false_positive"},
    "reopened": {"acknowledged", "in_progress", "remediated", "accepted_risk", "false_positive"},
    "acknowledged": {"in_progress", "remediated", "accepted_risk", "false_positive"},
    "in_progress": {"remediated", "accepted_risk", "false_positive", "acknowledged"},
    "remediated": {"reopened"},
    "accepted_risk": {"reopened"},
    "false_positive": {"reopened"},
}
# Decisions that suppress a finding from the queue need a justification and admin approval.
JUSTIFIED = {"accepted_risk", "false_positive"}


class RemediationError(ValueError):
    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


def change_status(db: Session, finding: Finding, new_status: str, user_id: int, role: str, comment: str | None) -> Finding:
    if new_status not in STATUSES:
        raise RemediationError(f"Unknown status '{new_status}'")
    if new_status not in TRANSITIONS.get(finding.status, set()):
        raise RemediationError(f"Transition {finding.status} -> {new_status} is not allowed")
    if new_status in JUSTIFIED:
        if not comment or len(comment.strip()) < 10:
            raise RemediationError("A justification of at least 10 characters is required for this decision")
        if not role_allows(role, "admin"):
            raise RemediationError("Accepting risk or marking a false positive requires admin approval", 403)
    old = finding.status
    finding.status = new_status
    if new_status in ("reopened", "open"):
        finding.verified_at = None
    db.add(FindingEvent(organization_id=finding.organization_id, finding_id=finding.id, user_id=user_id,
                        kind="status_change", from_status=old, to_status=new_status, comment=comment))
    db.commit()
    return finding


def assign(db: Session, finding: Finding, user_id: int, assignee_id: int | None, due_date: datetime | None) -> Finding:
    if assignee_id is not None:
        member = db.scalar(select(Membership).where(Membership.user_id == assignee_id,
                                                    Membership.organization_id == finding.organization_id))
        if not member:
            raise RemediationError("Assignee is not a member of this organization")
    finding.assignee_id, finding.due_date = assignee_id, due_date
    db.add(FindingEvent(organization_id=finding.organization_id, finding_id=finding.id, user_id=user_id, kind="assignment",
                        comment=f"assignee={assignee_id} due={due_date.date().isoformat() if due_date else None}"))
    db.commit()
    return finding


def add_comment(db: Session, finding: Finding, user_id: int, text: str) -> FindingEvent:
    ev = FindingEvent(organization_id=finding.organization_id, finding_id=finding.id, user_id=user_id, kind="comment", comment=text)
    db.add(ev)
    db.commit()
    return ev


def is_overdue(finding: Finding) -> bool:
    if not finding.due_date or finding.status in ("remediated", "accepted_risk", "false_positive"):
        return False
    due = finding.due_date if finding.due_date.tzinfo else finding.due_date.replace(tzinfo=utcnow().tzinfo)
    return due < utcnow()
