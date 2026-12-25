"""Shared pytest fixtures for VulnScope backend tests."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Configure isolated temporary SQLite database and reports dir BEFORE importing app modules.
_TMP_DIR = tempfile.TemporaryDirectory(prefix="vulnscope_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_TMP_DIR.name) / 'test.db'}"
os.environ["REPORTS_DIR"] = str(Path(_TMP_DIR.name) / "reports")
os.environ["JWT_SECRET_KEY"] = "test-only-ephemeral-secret-key-do-not-use-in-prod-1234567890"
os.environ["LOCAL_LAB_MODE_ENABLED"] = "true"
os.environ["LOCAL_LAB_ALLOWED_HOSTS"] = "localhost,127.0.0.1,juice-shop"
os.environ["SCAN_REQUEST_INTERVAL_SECONDS"] = "0.0"

from app.config import get_settings  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402

get_settings.cache_clear()


@pytest.fixture(autouse=True)
def reset_database():
    """Reset all SQLite tables between tests for full isolation."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture()
def db_session():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


def register_and_login(client: TestClient, username: str, email: str, password: str = "StrongPass!123"):
    """Helper returning (token, headers, user_dict) for an authenticated user."""
    resp = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    token = data["access_token"]
    return token, {"Authorization": f"Bearer {token}"}, data["user"]
