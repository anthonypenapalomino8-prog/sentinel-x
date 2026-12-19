from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import audit, current_user
from ..models import Membership, Organization, User
from ..schemas import ChangePasswordIn, LoginIn, MfaCodeIn, MfaDisableIn, RegisterIn, TokenOut
from ..security import DUMMY_HASH, create_token, hash_password, verify_password
from ..services import mfa as mfa_svc
from ..services.ratelimit import account_limiter, login_limiter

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
    email = body.email.strip().lower()
    if not login_limiter.allow(key) or not account_limiter.allow(f"acct:{email}"):
        raise HTTPException(429, "Too many login attempts")
    user = db.scalar(select(User).where(User.email == email))
    if not user:
        verify_password(body.password, DUMMY_HASH)  # same cost as a real check: response time must not reveal whether the account exists
    if not user or not verify_password(body.password, user.password_hash):
        audit(db, None, user.id if user else None, "auth.login_failed", body.email[:255])
        raise HTTPException(401, "Invalid credentials")
    if user.mfa_enabled:
        if not body.otp:
            raise HTTPException(401, "mfa_required")
        if not mfa_svc.check_login_code(user, body.otp):
            db.rollback()
            audit(db, None, user.id, "auth.mfa_failed")
            raise HTTPException(401, "Invalid or already used verification code")
        db.commit()
    audit(db, None, user.id, "auth.login")
    return TokenOut(access_token=create_token(user.id, user.token_version))


@router.get("/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.execute(select(Membership.organization_id, Membership.role, Organization.name)
                      .join(Organization, Organization.id == Membership.organization_id).where(Membership.user_id == user.id)).all()
    return {"id": user.id, "email": user.email, "mfa_enabled": user.mfa_enabled, "organizations": [{"id": i, "name": n, "role": r} for i, r, n in rows]}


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


@router.post("/mfa/setup")
def mfa_setup(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Starts enrolment: returns a fresh secret and otpauth URI. MFA stays off until a valid code is confirmed."""
    if user.mfa_enabled:
        raise HTTPException(409, "MFA is already enabled; disable it first to re-enrol")
    secret = mfa_svc.new_secret()
    user.mfa_secret_enc = mfa_svc.encrypt(secret)
    db.commit()
    return {"secret": secret, "otpauth_uri": mfa_svc.provisioning_uri(secret, user.email)}


@router.post("/mfa/enable")
def mfa_enable(body: MfaCodeIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    secret = mfa_svc.decrypt(user.mfa_secret_enc) if user.mfa_secret_enc else None
    if user.mfa_enabled or not secret:
        raise HTTPException(409, "Start enrolment first")
    step = mfa_svc.matching_step(secret, body.code)
    if step is None:
        raise HTTPException(422, "Invalid verification code")
    codes = mfa_svc.new_recovery_codes()
    user.mfa_enabled, user.mfa_last_step = True, step
    user.mfa_recovery_hashes = [mfa_svc.hash_recovery(c) for c in codes]
    db.commit()
    audit(db, None, user.id, "auth.mfa_enabled")
    return {"enabled": True, "recovery_codes": codes, "note": "Store these codes safely. They are shown only once and each works one time."}


@router.post("/mfa/disable")
def mfa_disable(body: MfaDisableIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not user.mfa_enabled:
        raise HTTPException(409, "MFA is not enabled")
    if not verify_password(body.password, user.password_hash) or not mfa_svc.check_login_code(user, body.code):
        db.rollback()
        audit(db, None, user.id, "auth.mfa_disable_failed")
        raise HTTPException(401, "Password or verification code is incorrect")
    user.mfa_enabled, user.mfa_secret_enc, user.mfa_recovery_hashes, user.mfa_last_step = False, None, [], 0
    user.token_version += 1
    db.commit()
    audit(db, None, user.id, "auth.mfa_disabled")
    return {"enabled": False}
