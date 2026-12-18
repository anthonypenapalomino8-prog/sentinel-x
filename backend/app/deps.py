from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db
from .models import AuditEvent, Membership, User
from .security import decode_token, role_allows

bearer = HTTPBearer(auto_error=False)


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)) -> User:
    decoded = decode_token(creds.credentials) if creds else None
    user = db.get(User, decoded[0]) if decoded else None
    if not user or user.token_version != decoded[1]:  # revoked by password change / logout-all
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing credentials")
    return user


@dataclass
class OrgContext:
    user: User
    org_id: int
    role: str
    db: Session


def org_access(minimum: str):
    """Resolves {org_id} from the path and enforces membership + role. Non-members get 404 (no org enumeration)."""
    def dep(org_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)) -> OrgContext:
        m = db.scalar(select(Membership).where(Membership.user_id == user.id, Membership.organization_id == org_id))
        if not m:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found")
        if not role_allows(m.role, minimum):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires role '{minimum}' or higher")
        return OrgContext(user, org_id, m.role, db)
    return dep


def audit(db: Session, org_id: int | None, user_id: int | None, action: str, target: str | None = None, **detail) -> None:
    db.add(AuditEvent(organization_id=org_id, user_id=user_id, action=action, target=target, detail=detail))
    db.commit()
