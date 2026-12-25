"""Tests for authentication, Argon2 password hashing, JWT, and logout revocation."""

from __future__ import annotations

from app.utils.security import hash_password, verify_password


def test_argon2_password_hashing():
    pw = "My$ecurePassw0rd!"
    hashed = hash_password(pw)
    assert hashed != pw
    assert hashed.startswith("$argon2id$")
    assert verify_password(pw, hashed) is True
    assert verify_password("WrongPassword", hashed) is False


def test_register_login_me_and_logout(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "alice_sec",
            "email": "alice@example.com",
            "password": "StrongPassword!123",
        },
    )
    assert reg.status_code == 201
    data = reg.json()
    assert "access_token" in data
    assert "password_hash" not in data["user"]
    assert "password" not in data["user"]

    token = data["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Duplicate username rejected
    dup = client.post(
        "/api/auth/register",
        json={
            "username": "alice_sec",
            "email": "alice2@example.com",
            "password": "StrongPassword!123",
        },
    )
    assert dup.status_code == 409

    # Login by email works
    login_email = client.post(
        "/api/auth/login",
        json={"username_or_email": "alice@example.com", "password": "StrongPassword!123"},
    )
    assert login_email.status_code == 200

    # Login with wrong password fails
    bad = client.post(
        "/api/auth/login",
        json={"username_or_email": "alice_sec", "password": "WrongPassword!"},
    )
    assert bad.status_code == 401

    # /me works with valid token
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "alice_sec"

    # Logout revokes token
    lo = client.post("/api/auth/logout", headers=headers)
    assert lo.status_code == 200
    me_after = client.get("/api/auth/me", headers=headers)
    assert me_after.status_code == 401


def test_protected_endpoints_require_auth(client):
    for path in ("/api/auth/me", "/api/scans", "/api/findings", "/api/dashboard/stats"):
        res = client.get(path)
        assert res.status_code == 401
