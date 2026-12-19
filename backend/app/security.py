import base64
import hashlib
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from .config import settings

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def _prehash(password: str) -> bytes:
    """bcrypt silently ignores everything after 72 bytes, so two long passwords sharing a prefix would be interchangeable.
    SHA-256 + base64 (44 bytes, no NUL) removes the limit while keeping bcrypt's work factor."""
    return base64.b64encode(hashlib.sha256(password.encode()).digest())


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(_prehash(password), hashed.encode())
    except ValueError:
        return False


# A real bcrypt hash of a random value, used to spend the same time when the account does not exist (no timing-based user enumeration).
DUMMY_HASH = bcrypt.hashpw(b"sentinelx-dummy", bcrypt.gensalt()).decode()


def create_token(user_id: int, token_version: int = 0) -> str:
    exp = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_minutes)
    return jwt.encode({"sub": str(user_id), "exp": exp, "tv": token_version}, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_token(token: str) -> tuple[int, int] | None:
    """Returns (user_id, token_version) or None for any invalid/expired token."""
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm], options={"require": ["exp", "sub"]})
        return int(payload["sub"]), int(payload.get("tv", 0))
    except (jwt.PyJWTError, KeyError, ValueError):
        return None


INSECURE_SECRETS = ("CHANGE-ME", "test-secret", "secret", "changeme")


def validate_settings() -> list[str]:
    """Raises in production when the JWT secret is weak or the default; returns warnings otherwise."""
    weak = len(settings.jwt_secret) < 32 or any(settings.jwt_secret.lower().startswith(p.lower()) for p in INSECURE_SECRETS)
    if weak and settings.environment == "production":
        raise RuntimeError("Refusing to start: SENTINEL_JWT_SECRET is missing, short or a placeholder. Set 32+ random bytes.")
    return ["JWT secret is weak or a placeholder (acceptable only in development)"] if weak else []


def role_allows(role: str, minimum: str) -> bool:
    return ROLE_RANK.get(role, 0) >= ROLE_RANK[minimum]
