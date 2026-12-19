"""TOTP (RFC 6238) second factor. Secrets are encrypted at rest; each code can be used once; recovery codes are hashed and single-use."""
import base64
import hashlib
import hmac
import secrets
import time

import pyotp
from cryptography.fernet import Fernet, InvalidToken

from ..config import settings
from ..models import User

STEP = 30
ISSUER = "SENTINEL X"


def _fernet() -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"sentinelx-mfa:" + settings.jwt_secret.encode()).digest()))


def new_secret() -> str:
    return pyotp.random_base32()


def encrypt(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def decrypt(token: str) -> str | None:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:  # e.g. the JWT secret was rotated
        return None


def provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)


def matching_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Returns the time step a valid code belongs to (tolerating one step of clock drift) or None."""
    t = pyotp.TOTP(secret, interval=STEP)
    now = time.time() if now is None else now
    code = code.strip().replace(" ", "")
    for offset in (-1, 0, 1):
        at = now + offset * STEP
        if hmac.compare_digest(t.at(at), code):
            return int(at // STEP)
    return None


def hash_recovery(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


def new_recovery_codes(n: int = 8) -> list[str]:
    return [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(n)]


def check_login_code(user: User, code: str) -> bool:
    """Validates a TOTP code (once only) or consumes a recovery code. Mutates the user; the caller commits."""
    secret = decrypt(user.mfa_secret_enc) if user.mfa_secret_enc else None
    if secret:
        step = matching_step(secret, code)
        if step is not None and step > user.mfa_last_step:
            user.mfa_last_step = step
            return True
    h = hash_recovery(code)
    if h in (user.mfa_recovery_hashes or []):
        user.mfa_recovery_hashes = [x for x in user.mfa_recovery_hashes if x != h]
        return True
    return False
