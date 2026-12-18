from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import audit, current_user
from ..models import Membership, Organization, User
from ..schemas import LoginIn, RegisterIn, TokenOut
from ..security import create_token, hash_password, verify_password
from ..services.ratelimit import login_limiter

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", status_code=201)
def register(body: RegisterIn, db: Session = Depends(get_db)):
    if db.scalar(select(User).where(User.email == body.email)):
        raise HTTPException(409, "Email already registered")
    try:
        user = User(email=body.email, password_hash=hash_password(body.password))
        org = Organization(name=body.organization)
        db.add_all([user, org])
        db.flush()
        db.add(Membership(user_id=user.id, organization_id=org.id, role="admin"))
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Organization name already in use")
    audit(db, org.id, user.id, "auth.register", body.email)
    return {"user_id": user.id, "organization_id": org.id}


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    key = f"{request.client.host if request.client else 'x'}:{body.email.lower()}"
    if not login_limiter.allow(key):
        raise HTTPException(429, "Too many login attempts")
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    if not user or not verify_password(body.password, user.password_hash):
        audit(db, None, user.id if user else None, "auth.login_failed", body.email[:255])
        raise HTTPException(401, "Invalid credentials")
    audit(db, None, user.id, "auth.login")
    return TokenOut(access_token=create_token(user.id))


@router.get("/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.execute(select(Membership.organization_id, Membership.role, Organization.name)
                      .join(Organization, Organization.id == Membership.organization_id).where(Membership.user_id == user.id)).all()
    return {"id": user.id, "email": user.email, "organizations": [{"id": i, "name": n, "role": r} for i, r, n in rows]}
