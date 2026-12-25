"""Password hashing (Argon2id), JWT creation/verification, and token revocation."""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.config import get_settings

_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
)

# In-memory revocation list for logged-out token JTIs.
# Documented limitation: replace with Redis or a DB table for multi-worker deployments.
_revoked_jtis: Dict[str, float] = {}
_revocation_lock = threading.Lock()


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2 hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def create_access_token(user_id: int, username: str) -> tuple[str, int]:
    """Create a signed JWT access token. Returns (token, expires_in_seconds)."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=settings.jwt_expire_minutes)
    exp = now + expires_delta
    payload: Dict[str, Any] = {
        "sub": str(user_id),
        "username": username,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, int(expires_delta.total_seconds())


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Decode and validate a JWT access token; returns None if invalid or revoked."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "jti"]},
        )
    except jwt.PyJWTError:
        return None

    jti = payload.get("jti")
    if jti and is_token_revoked(str(jti)):
        return None
    return payload


def revoke_token(payload: Dict[str, Any]) -> None:
    """Add a token's JTI to the revocation registry until its expiry."""
    jti = payload.get("jti")
    exp = float(payload.get("exp", 0))
    if not jti:
        return
    now_ts = datetime.now(timezone.utc).timestamp()
    with _revocation_lock:
        # Opportunistically prune expired entries
        expired = [k for k, v in _revoked_jtis.items() if v < now_ts]
        for key in expired:
            del _revoked_jtis[key]
        _revoked_jtis[str(jti)] = exp


def is_token_revoked(jti: str) -> bool:
    """Check whether a token JTI has been revoked via logout."""
    with _revocation_lock:
        return jti in _revoked_jtis
