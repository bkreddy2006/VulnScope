"""Tests for target scope validation, SSRF protection, DNS rebinding, and redirect validation."""

from __future__ import annotations

import httpx
import pytest

from app.config import Settings
from app.scanner.scope import SafeHTTPClient, ScopeValidationError, ScopeValidator


def _make_settings(**overrides) -> Settings:
    defaults = {
        "local_lab_mode_enabled": False,
        "local_lab_allowed_hosts": "localhost,127.0.0.1,juice-shop",
        "scan_request_interval_seconds": 0.0,
        "scan_max_redirects": 3,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_valid_public_url():
    validator = ScopeValidator(
        settings=_make_settings(),
        resolver=lambda host, port: ["93.184.216.34"],
    )
    target = validator.validate_target("https://example.com", scan_mode="public")
    assert target.normalized_url == "https://example.com/"
    assert target.resolved_ips == ("93.184.216.34",)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pass@example.com/",
        "http://",
        "https://example.com/\r\ninjected",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/",
    ],
)
def test_invalid_and_dangerous_urls_rejected(bad_url):
    validator = ScopeValidator(
        settings=_make_settings(local_lab_mode_enabled=True),
        resolver=lambda host, port: ["93.184.216.34"],
    )
    with pytest.raises(ScopeValidationError):
        validator.validate_target(bad_url, scan_mode="public")
    with pytest.raises(ScopeValidationError):
        validator.validate_target(bad_url, scan_mode="local_lab")


def test_ipv4_mapped_loopback_blocked_unless_allowlisted():
    validator_pub = ScopeValidator(
        settings=_make_settings(local_lab_mode_enabled=True, local_lab_allowed_hosts="juice-shop"),
        resolver=lambda host, port: ["::ffff:127.0.0.1"],
    )
    with pytest.raises(ScopeValidationError):
        validator_pub.validate_target("http://[::ffff:127.0.0.1]/", scan_mode="public")
    with pytest.raises(ScopeValidationError):
        validator_pub.validate_target("http://[::ffff:127.0.0.1]/", scan_mode="local_lab")


@pytest.mark.parametrize("private_ip", ["127.0.0.1", "10.0.0.5", "172.16.0.10", "192.168.1.5", "::1"])
def test_private_ips_blocked_in_public_mode(private_ip):
    validator = ScopeValidator(
        settings=_make_settings(local_lab_mode_enabled=True),
        resolver=lambda host, port: [private_ip],
    )
    with pytest.raises(ScopeValidationError):
        validator.validate_target("http://internal.example.test", scan_mode="public")


def test_local_lab_mode_requires_explicit_opt_in_and_allowlist():
    disabled_validator = ScopeValidator(
        settings=_make_settings(local_lab_mode_enabled=False),
        resolver=lambda host, port: ["127.0.0.1"],
    )
    with pytest.raises(ScopeValidationError, match="disabled"):
        disabled_validator.validate_target("http://localhost:3000", scan_mode="local_lab")

    enabled_validator = ScopeValidator(
        settings=_make_settings(local_lab_mode_enabled=True, local_lab_allowed_hosts="localhost,127.0.0.1"),
        resolver=lambda host, port: ["127.0.0.1"],
    )
    ok = enabled_validator.validate_target("http://localhost:3000", scan_mode="local_lab")
    assert ok.normalized_url == "http://localhost:3000/"

    # Arbitrary non-allowlisted private IP MUST still be blocked even in lab mode!
    arbitrary_priv = ScopeValidator(
        settings=_make_settings(local_lab_mode_enabled=True, local_lab_allowed_hosts="localhost,127.0.0.1"),
        resolver=lambda host, port: ["10.99.99.99"],
    )
    with pytest.raises(ScopeValidationError, match="not in LOCAL_LAB_ALLOWED_HOSTS"):
        arbitrary_priv.validate_target("http://10.99.99.99:8080", scan_mode="local_lab")


def test_dns_rebinding_detected_on_redirect():
    calls = {"n": 0}

    def flipping_resolver(host, port):
        calls["n"] += 1
        return ["93.184.216.34"] if calls["n"] == 1 else ["1.1.1.1"]

    validator = ScopeValidator(settings=_make_settings(), resolver=flipping_resolver)
    initial = validator.validate_target("https://rebind.example", scan_mode="public")
    with pytest.raises(ScopeValidationError, match="rebinding"):
        validator.assert_same_host_or_allowed_redirect(initial, "https://rebind.example/next")


@pytest.mark.asyncio
async def test_redirect_to_metadata_endpoint_blocked():
    validator = ScopeValidator(
        settings=_make_settings(),
        resolver=lambda host, port: ["93.184.216.34"],
    )
    initial = validator.validate_target("https://example.com/", scan_mode="public")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    client = SafeHTTPClient(
        scope_validator=validator,
        initial_target=initial,
        settings=_make_settings(),
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(ScopeValidationError):
        await client.request("GET", initial.normalized_url)
