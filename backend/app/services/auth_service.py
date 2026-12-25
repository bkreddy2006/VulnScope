"""Authentication service handling registration, login, and preferences."""

from __future__ import annotations

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.models.user import User
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserResponse
from app.utils.security import create_access_token, hash_password, verify_password


class AuthError(Exception):
    """Domain error raised for authentication or registration failures."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def register_user(db: Session, payload: RegisterRequest) -> TokenResponse:
    """Register a new user account with Argon2id password hashing."""
    normalized_username = payload.username.strip()
    normalized_email = payload.email.strip().lower()

    existing = (
        db.query(User)
        .filter(
            or_(
                func.lower(User.username) == normalized_username.lower(),
                func.lower(User.email) == normalized_email,
            )
        )
        .first()
    )
    if existing:
        if existing.username.lower() == normalized_username.lower():
            raise AuthError("Username is already registered.", status_code=409)
        raise AuthError("Email address is already registered.", status_code=409)

    user = User(
        username=normalized_username,
        email=normalized_email,
        password_hash=hash_password(payload.password),
        default_scan_mode="public",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token, expires_in = create_access_token(user.id, user.username)
    return TokenResponse(
        access_token=token,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


def authenticate_user(db: Session, payload: LoginRequest) -> TokenResponse:
    """Authenticate an existing user by username or email."""
    identifier = payload.username_or_email.strip().lower()
    user = (
        db.query(User)
        .filter(
            or_(
                func.lower(User.username) == identifier,
                func.lower(User.email) == identifier,
            )
        )
        .first()
    )
    # Generic error message avoids username/email enumeration.
    if not user or not verify_password(payload.password, user.password_hash):
        raise AuthError("Invalid username/email or password.", status_code=401)

    token, expires_in = create_access_token(user.id, user.username)
    return TokenResponse(
        access_token=token,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )
