"""Dedicated integration test targeting a locally running OWASP Juice Shop instance.

Run explicitly when Juice Shop is running locally:
    JUICE_SHOP_URL=http://127.0.0.1:3000 LOCAL_LAB_MODE_ENABLED=true pytest app/tests/test_juice_shop_integration.py
"""

from __future__ import annotations

import os

import pytest

from app.config import Settings
from app.scanner.engine import ScanEngine


JUICE_SHOP_URL = os.environ.get("JUICE_SHOP_URL")


@pytest.mark.skipif(
    not JUICE_SHOP_URL,
    reason="Set JUICE_SHOP_URL (e.g., http://127.0.0.1:3000) to run OWASP Juice Shop lab integration test.",
)
@pytest.mark.asyncio
async def test_juice_shop_local_lab_assessment():
    settings = Settings(
        local_lab_mode_enabled=True,
        local_lab_allowed_hosts="localhost,127.0.0.1,juice-shop",
        scan_request_interval_seconds=0.1,
    )
    engine = ScanEngine(settings=settings)
    status, mod_statuses, findings, err = await engine.execute_scan(
        target_url=JUICE_SHOP_URL,
        scan_mode="local_lab",
        enabled_modules=["http_headers", "tls", "cookies", "cors", "http_methods", "exposure"],
    )
    assert err is None
    assert status == "completed"
    assert len(findings) >= 1
    assert mod_statuses["http_headers"]["status"] == "completed"
