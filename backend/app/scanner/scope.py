"""Target scope validation, SSRF protection, DNS checks, and safe HTTP client.

Security guarantees:
- Only HTTP and HTTPS URLs accepted.
- Rejects malformed URLs, control characters, and embedded credentials.
- Resolves and validates destination IPs against deny/allow rules.
- Blocks cloud metadata endpoints in ALL scan modes.
- Blocks loopback, private, link-local, multicast, and reserved IPs by default.
- Local lab mode requires explicit backend opt-in AND host/CIDR allowlist match.
- Validates every redirect target and caps redirect depth.
- Enforces connection/read timeouts, max response size, and request pacing.
- Re-checks DNS resolution to reduce DNS rebinding exposure and checks peer IP.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from app.config import Settings, get_settings
from app.utils.logger import get_logger

logger = get_logger("scope")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Cloud instance metadata hostnames blocked unconditionally in all modes.
_BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
}

# Cloud metadata IP addresses/networks blocked unconditionally in all modes.
_BLOCKED_METADATA_NETWORKS = [
    ipaddress.ip_network("169.254.169.254/32"),  # AWS/GCP/Azure IMDS
    ipaddress.ip_network("169.254.170.2/32"),    # AWS ECS task metadata
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud metadata
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IPv6 IMDS
    ipaddress.ip_network("fe80::a9fe:a9fe/128"),
]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class ScopeValidationError(ValueError):
    """Raised when a target URL or redirect violates scope or SSRF policy."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Represents a URL that passed all scope and DNS validation checks."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: Tuple[str, ...]
    scan_mode: str


def _parse_ip(raw_ip: str) -> Optional[IPAddress]:
    """Parse an IPv4/IPv6 string (stripping IPv6 zone ids if present)."""
    cleaned = raw_ip.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) so they cannot
    # bypass IPv4 blocklists.
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_metadata_ip(addr: IPAddress) -> bool:
    for net in _BLOCKED_METADATA_NETWORKS:
        if addr.version == net.version and addr in net:
            return True
    return False


def _is_restricted_public_ip(addr: IPAddress) -> bool:
    """Return True if the IP must be blocked in public authorized mode."""
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or _is_metadata_ip(addr)
    )


def _host_matches_lab_allowlist(hostname: str, resolved_ips: List[IPAddress], allowlist: List[str]) -> bool:
    """Verify whether hostname or ALL resolved IPs match the explicit lab allowlist."""
    host_l = hostname.lower().rstrip(".")
    allowed_entries = [entry.lower().rstrip(".") for entry in allowlist if entry.strip()]
    if not allowed_entries:
        return False

    # Direct hostname match (e.g., "localhost", "juice-shop", "host.docker.internal")
    if host_l in allowed_entries:
        return True

    # Otherwise every resolved IP must match an allowlisted IP or CIDR entry.
    allowed_ips: List[IPAddress] = []
    allowed_nets = []
    for entry in allowed_entries:
        parsed_ip = _parse_ip(entry)
        if parsed_ip is not None:
            allowed_ips.append(parsed_ip)
            continue
        try:
            allowed_nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue

    if not resolved_ips:
        return False

    for ip in resolved_ips:
        matched = ip in allowed_ips or any(
            ip.version == net.version and ip in net for net in allowed_nets
        )
        if not matched:
            return False
    return True


def normalize_url_syntax(raw_url: str) -> Tuple[str, str, str, int]:
    """Validate URL syntax and return (normalized_url, scheme, hostname, port)."""
    if not raw_url or not isinstance(raw_url, str):
        raise ScopeValidationError("Target URL is required.")

    candidate = raw_url.strip()
    if _CONTROL_CHAR_RE.search(candidate) or " " in candidate or "\t" in candidate:
        raise ScopeValidationError("Target URL contains invalid whitespace or control characters.")

    parsed = urlsplit(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ScopeValidationError("Unsupported protocol. Only http:// and https:// URLs are allowed.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ScopeValidationError("URLs containing embedded credentials are not allowed.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ScopeValidationError("Target URL must include a valid hostname or IP address.")

    if len(hostname) > 253:
        raise ScopeValidationError("Hostname exceeds maximum allowed length.")

    if hostname in _BLOCKED_METADATA_HOSTS:
        raise ScopeValidationError("Cloud metadata endpoints are strictly forbidden.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeValidationError("Invalid port number in target URL.") from exc

    if port is None:
        port = 443 if scheme == "https" else 80
    elif not (1 <= port <= 65535):
        raise ScopeValidationError("Port number must be between 1 and 65535.")

    # Format netloc cleanly (bracket IPv6 literals, omit default ports).
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    netloc = display_host if port == default_port else f"{display_host}:{port}"

    path = parsed.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parsed.query, ""))
    return normalized, scheme, hostname, port


def default_dns_resolver(hostname: str, port: int) -> List[str]:
    """Resolve hostname to unique IP strings via the system resolver."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeValidationError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            ip_str = sockaddr[0].split("%", 1)[0]
            if ip_str not in ips:
                ips.append(ip_str)
    if not ips:
        raise ScopeValidationError(f"Hostname '{hostname}' did not resolve to any IP address.")
    return ips


class ScopeValidator:
    """Validates targets and redirects according to Public or Local Lab policy."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        resolver: Optional[Callable[[str, int], List[str]]] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.resolver = resolver or default_dns_resolver

    def validate_target(self, raw_url: str, scan_mode: str = "public") -> ValidatedTarget:
        """Validate URL syntax, scan mode policy, and resolved destination IPs."""
        if scan_mode not in ("public", "local_lab"):
            raise ScopeValidationError(f"Invalid scan mode: '{scan_mode}'.")

        normalized_url, scheme, hostname, port = normalize_url_syntax(raw_url)

        if scan_mode == "local_lab" and not self.settings.local_lab_mode_enabled:
            raise ScopeValidationError(
                "Local Lab Mode is disabled on this server. "
                "Set LOCAL_LAB_MODE_ENABLED=true and configure LOCAL_LAB_ALLOWED_HOSTS."
            )

        literal_ip = _parse_ip(hostname)
        if literal_ip is not None:
            resolved_strs = [str(literal_ip)]
        else:
            resolved_strs = self.resolver(hostname, port)

        parsed_ips: List[IPAddress] = []
        for ip_str in resolved_strs:
            parsed = _parse_ip(ip_str)
            if parsed is None:
                raise ScopeValidationError(f"Invalid resolved IP address: '{ip_str}'.")
            if _is_metadata_ip(parsed):
                raise ScopeValidationError("Target resolves to a forbidden cloud metadata IP address.")
            if parsed.is_unspecified or parsed.is_multicast:
                raise ScopeValidationError(f"Target resolves to a forbidden IP address ({parsed}).")
            parsed_ips.append(parsed)

        if scan_mode == "public":
            for ip in parsed_ips:
                if _is_restricted_public_ip(ip):
                    raise ScopeValidationError(
                        f"Target resolves to a private, loopback, or restricted IP ({ip}), "
                        "which is blocked in Public Authorized mode."
                    )
        else:
            # Even in local_lab mode, only explicitly allowlisted hosts/IPs/CIDRs pass.
            if not _host_matches_lab_allowlist(
                hostname, parsed_ips, self.settings.lab_allowed_hosts_list
            ):
                raise ScopeValidationError(
                    f"Target '{hostname}' ({', '.join(str(i) for i in parsed_ips)}) is not "
                    "in LOCAL_LAB_ALLOWED_HOSTS."
                )

        return ValidatedTarget(
            original_url=raw_url,
            normalized_url=normalized_url,
            scheme=scheme,
            hostname=hostname,
            port=port,
            resolved_ips=tuple(str(ip) for ip in parsed_ips),
            scan_mode=scan_mode,
        )

    def assert_same_host_or_allowed_redirect(
        self,
        original: ValidatedTarget,
        redirect_url: str,
    ) -> ValidatedTarget:
        """Validate a redirect destination against scope rules and host policy."""
        target = self.validate_target(redirect_url, scan_mode=original.scan_mode)
        # Disallow redirects to unexpected metadata/private ranges automatically via
        # validate_target; also check DNS stability if hostname is unchanged.
        if target.hostname == original.hostname:
            new_ips = set(target.resolved_ips)
            orig_ips = set(original.resolved_ips)
            if not new_ips.intersection(orig_ips):
                raise ScopeValidationError(
                    "DNS resolution changed during scan (possible DNS rebinding detected)."
                )
        return target


@dataclass
class SafeHTTPResponse:
    """Bounded, scope-validated HTTP response."""

    url: str
    status_code: int
    headers: List[Tuple[str, str]]
    body: str
    body_bytes_len: int
    truncated: bool
    redirect_chain: List[str]

    def get_header(self, name: str) -> Optional[str]:
        target = name.lower()
        for k, v in self.headers:
            if k.lower() == target:
                return v
        return None

    def get_headers(self, name: str) -> List[str]:
        target = name.lower()
        return [v for k, v in self.headers if k.lower() == target]


class SafeHTTPClient:
    """HTTP client enforcing SSRF validation, redirects, size limits, and rate pacing."""

    def __init__(
        self,
        scope_validator: ScopeValidator,
        initial_target: ValidatedTarget,
        settings: Optional[Settings] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.scope_validator = scope_validator
        self.initial_target = initial_target
        self.settings = settings or get_settings()
        self._transport = transport
        self._last_request_time: float = 0.0
        self._rate_lock = asyncio.Lock()
        self._requests_made: int = 0

    @property
    def requests_made(self) -> int:
        return self._requests_made

    async def _pace_request(self) -> None:
        interval = self.settings.scan_request_interval_seconds
        if interval <= 0:
            return
        async with self._rate_lock:
            now = time.monotonic()
            wait = interval - (now - self._last_request_time)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request_time = time.monotonic()

    def _build_timeout(self) -> httpx.Timeout:
        return httpx.Timeout(
            connect=self.settings.scan_connect_timeout_seconds,
            read=self.settings.scan_read_timeout_seconds,
            write=self.settings.scan_connect_timeout_seconds,
            pool=self.settings.scan_connect_timeout_seconds,
        )

    def _verify_dns_rebinding(self, current_target: ValidatedTarget) -> None:
        """Re-resolve immediately before sending when using real network transport."""
        if self._transport is not None:
            return
        revalidated = self.scope_validator.validate_target(
            current_target.normalized_url, scan_mode=current_target.scan_mode
        )
        if not set(revalidated.resolved_ips).intersection(set(current_target.resolved_ips)):
            raise ScopeValidationError(
                f"DNS resolution for '{current_target.hostname}' changed mid-scan "
                "(blocked as potential DNS rebinding)."
            )

    def _verify_peer_ip(self, response: httpx.Response, expected_target: ValidatedTarget) -> None:
        """Verify actual connected socket peer IP matches scope rules."""
        if self._transport is not None:
            return
        stream = response.extensions.get("network_stream")
        if stream is None:
            return
        try:
            extra = stream.get_extra_info("server_addr")
            if not extra or not isinstance(extra[0], str):
                return
            peer_ip = _parse_ip(extra[0])
            if peer_ip is None:
                return
            if _is_metadata_ip(peer_ip):
                raise ScopeValidationError("Connected peer IP is a forbidden cloud metadata address.")
            if expected_target.scan_mode == "public" and _is_restricted_public_ip(peer_ip):
                raise ScopeValidationError(
                    f"Connected peer IP ({peer_ip}) violates Public Authorized scope policy."
                )
            if str(peer_ip) not in expected_target.resolved_ips:
                raise ScopeValidationError(
                    f"Connected peer IP ({peer_ip}) did not match validated DNS resolution."
                )
        except ScopeValidationError:
            raise
        except Exception:
            # Do not crash on mock/unusual transport stream wrappers
            return

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        follow_redirects: bool = True,
        read_body: bool = True,
        max_bytes: Optional[int] = None,
        same_origin_only: bool = False,
    ) -> SafeHTTPResponse:
        """Perform a scope-validated, size-bounded, rate-paced HTTP request."""
        current_url = url
        redirect_chain: List[str] = []
        req_headers = {"User-Agent": self.settings.scan_user_agent}
        if headers:
            req_headers.update(headers)

        byte_limit = max_bytes if max_bytes is not None else self.settings.scan_max_response_bytes

        async with httpx.AsyncClient(
            timeout=self._build_timeout(),
            follow_redirects=False,
            verify=True,
            transport=self._transport,
        ) as client:
            for hop in range(self.settings.scan_max_redirects + 1):
                validated = self.scope_validator.validate_target(
                    current_url, scan_mode=self.initial_target.scan_mode
                )
                if same_origin_only and validated.hostname != self.initial_target.hostname:
                    raise ScopeValidationError(
                        f"Cross-origin request to '{validated.hostname}' blocked by same-origin scan policy."
                    )
                self._verify_dns_rebinding(validated)
                await self._pace_request()
                self._requests_made += 1

                async with client.stream(
                    method.upper(),
                    validated.normalized_url,
                    headers=req_headers,
                ) as resp:
                    self._verify_peer_ip(resp, validated)

                    if (
                        follow_redirects
                        and resp.status_code in (301, 302, 303, 307, 308)
                        and "location" in resp.headers
                    ):
                        if hop >= self.settings.scan_max_redirects:
                            raise ScopeValidationError("Exceeded maximum redirect limit.")
                        raw_location = resp.headers["location"]
                        next_url = urljoin(validated.normalized_url, raw_location)
                        # Validate redirect immediately before following
                        next_target = self.scope_validator.assert_same_host_or_allowed_redirect(
                            validated, next_url
                        )
                        redirect_chain.append(validated.normalized_url)
                        current_url = next_target.normalized_url
                        continue

                    raw_chunks: List[bytes] = []
                    total_bytes = 0
                    truncated = False
                    if read_body and method.upper() != "HEAD":
                        async for chunk in resp.aiter_bytes():
                            remaining = byte_limit - total_bytes
                            if remaining <= 0:
                                truncated = True
                                break
                            if len(chunk) > remaining:
                                raw_chunks.append(chunk[:remaining])
                                total_bytes += remaining
                                truncated = True
                                break
                            raw_chunks.append(chunk)
                            total_bytes += len(chunk)

                    raw_bytes = b"".join(raw_chunks)
                    encoding = resp.encoding or "utf-8"
                    try:
                        body_text = raw_bytes.decode(encoding, errors="replace")
                    except LookupError:
                        body_text = raw_bytes.decode("utf-8", errors="replace")

                    return SafeHTTPResponse(
                        url=validated.normalized_url,
                        status_code=resp.status_code,
                        headers=[(k.decode("latin-1"), v.decode("latin-1")) for k, v in resp.headers.raw],
                        body=body_text,
                        body_bytes_len=total_bytes,
                        truncated=truncated,
                        redirect_chain=redirect_chain,
                    )

        raise ScopeValidationError("Exceeded maximum redirect limit.")
