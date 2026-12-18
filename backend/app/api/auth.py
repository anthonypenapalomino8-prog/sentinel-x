from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import audit, current_user
from ..models import Membership, Organization, User
from ..schemas import ChangePasswordIn, LoginIn, RegisterIn, TokenOut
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
    return TokenOut(access_token=create_token(user.id, user.token_version))


@router.get("/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.execute(select(Membership.organization_id, Membership.role, Organization.name)
                      .join(Organization, Organization.id == Membership.organization_id).where(Membership.user_id == user.id)).all()
    return {"id": user.id, "email": user.email, "organizations": [{"id": i, "name": n, "role": r} for i, r, n in rows]}


@router.post("/change-password", response_model=TokenOut)
def change_password(body: ChangePasswordIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Changes the password and revokes every previously issued token (including other devices). Returns a fresh token."""
    if not verify_password(body.current_password, user.password_hash):
        audit(db, None, user.id, "auth.password_change_failed")
        raise HTTPException(401, "Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    db.commit()
    audit(db, None, user.id, "auth.password_changed")
    return TokenOut(access_token=create_token(user.id, user.token_version))


@router.post("/logout-all", status_code=204)
def logout_all(user: User = Depends(current_user), db: Session = Depends(get_db)):
    user.token_version += 1
    db.commit()
    audit(db, None, user.id, "auth.logout_all")
