"""Pydantic schemas for authentication and user profile."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.utils.validators import safe_username


class RegisterRequest(BaseModel):
    """User registration request payload."""

    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        value = value.strip()
        if not safe_username(value):
            raise ValueError(
                "Username must be 3-50 characters and contain only letters, digits, '.', '_', or '-'."
            )
        return value


class LoginRequest(BaseModel):
    """User login payload (accepts username or email)."""

    username_or_email: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class UserResponse(BaseModel):
    """Public user representation (never includes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    default_scan_mode: str
    created_at: datetime


class UpdatePreferencesRequest(BaseModel):
    """Update user scan default preferences."""

    default_scan_mode: Literal["public", "local_lab"]


class TokenResponse(BaseModel):
    """JWT login/registration response."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse
