"""End-to-end API integration tests for scans, isolation, cancellation, dashboard stats, and PDF reports."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from app.database import SessionLocal
from app.models.scan import Scan
from app.scanner.engine import ScanEngine
from app.scanner.scope import ScopeValidator
from app.services.report_service import generate_scan_pdf_report
from app.services.scan_service import run_scan_job
from app.tests.conftest import register_and_login


def _mock_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "OPTIONS":
            return httpx.Response(200, headers={"Allow": "GET, HEAD, OPTIONS"})
        if request.method == "TRACE":
            return httpx.Response(405)
        if request.url.path == "/robots.txt":
            return httpx.Response(200, headers={"Content-Type": "text/plain"}, text="User-agent: *\nDisallow: /admin\n")
        if request.url.path in ("/.git/HEAD", "/.env", "/server-status", "/.well-known/security.txt"):
            return httpx.Response(404)
        return httpx.Response(
            200,
            headers={
                "Content-Type": "text/html",
                "Server": "nginx/1.24.0",
                "Set-Cookie": "session_id=topsecretvalue123; Path=/",
                "Access-Control-Allow-Origin": request.headers.get("Origin", "*"),
                "Access-Control-Allow-Credentials": "true",
            },
            text="<html><body><h1>Test Lab Target</h1></body></html>",
        )

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_full_scan_lifecycle_persistence_and_pdf(client):
    _tok, headers, _user = register_and_login(client, "alice", "alice@example.com")

    # Authorization gate enforced
    unauth = client.post(
        "/api/scans",
        json={"target_url": "http://localhost:3000", "scan_mode": "local_lab", "authorization_confirmed": False},
        headers=headers,
    )
    assert unauth.status_code == 400

    # SSRF private IP blocked in public mode
    ssrf = client.post(
        "/api/scans",
        json={"target_url": "http://169.254.169.254/latest/meta-data/", "scan_mode": "public", "authorization_confirmed": True},
        headers=headers,
    )
    assert ssrf.status_code == 400

    # Create valid local lab scan without letting background task hit real network
    with patch("app.api.scans.run_scan_job", lambda *_args, **_kwargs: None):
        create_res = client.post(
            "/api/scans",
            json={
                "target_url": "http://localhost:3000",
                "scan_mode": "local_lab",
                "authorization_confirmed": True,
                "enabled_modules": ["http_headers", "tls", "cookies", "cors", "http_methods", "exposure"],
            },
            headers=headers,
        )
    assert create_res.status_code == 202, create_res.text
    scan_id = create_res.json()["id"]

    # Duplicate active scan rejected with 409
    with patch("app.api.scans.run_scan_job", lambda *_args, **_kwargs: None):
        dup_res = client.post(
            "/api/scans",
            json={
                "target_url": "http://localhost:3000",
                "scan_mode": "local_lab",
                "authorization_confirmed": True,
            },
            headers=headers,
        )
    assert dup_res.status_code == 409

    # Run the scan engine with mocked HTTP transport
    validator = ScopeValidator(resolver=lambda host, port: ["127.0.0.1"])
    mock_engine = ScanEngine(scope_validator=validator, transport=_mock_transport())
    await run_scan_job(scan_id, engine=mock_engine, session_factory=SessionLocal)

    # Verify completed scan and real DB findings
    scan_detail = client.get(f"/api/scans/{scan_id}", headers=headers)
    assert scan_detail.status_code == 200
    body = scan_detail.json()
    assert body["status"] == "completed"
    assert body["progress"] == 100
    assert body["total_findings"] >= 5

    findings_res = client.get(f"/api/scans/{scan_id}/findings", headers=headers)
    assert findings_res.status_code == 200
    items = findings_res.json()["items"]
    assert len(items) == body["total_findings"]
    # Confirm cookie secret never leaked
    for item in items:
        assert "topsecretvalue123" not in item["evidence"]

    # Dashboard stats reflect real DB records
    stats = client.get("/api/dashboard/stats", headers=headers)
    assert stats.status_code == 200
    assert stats.json()["total_scans"] == 1
    assert stats.json()["total_findings"] == body["total_findings"]
    assert stats.json()["high_findings"] >= 1  # CORS reflection with credentials

    # PDF generation returns valid PDF binary
    pdf_res = client.get(f"/api/reports/{scan_id}/pdf", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF-")

    # User isolation: Bob cannot read Alice's scan, findings, or PDF report
    _bob_tok, bob_headers, _bob = register_and_login(client, "bob", "bob@example.com")
    assert client.get(f"/api/scans/{scan_id}", headers=bob_headers).status_code == 404
    assert client.get(f"/api/scans/{scan_id}/findings", headers=bob_headers).status_code == 404
    assert client.get(f"/api/reports/{scan_id}/pdf", headers=bob_headers).status_code == 404


def test_cancel_queued_scan(client):
    _tok, headers, _user = register_and_login(client, "carol", "carol@example.com")
    with patch("app.api.scans.run_scan_job", lambda *_args, **_kwargs: None):
        res = client.post(
            "/api/scans",
            json={
                "target_url": "http://localhost:3000",
                "scan_mode": "local_lab",
                "authorization_confirmed": True,
            },
            headers=headers,
        )
    assert res.status_code == 202
    scan_id = res.json()["id"]

    cancel = client.post(f"/api/scans/{scan_id}/cancel", headers=headers)
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"
