"""Input sanitization and evidence redaction helpers."""

from __future__ import annotations

import re

# Patterns that should never be stored verbatim in findings or reports.
_SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._\-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*:\s*basic\s+)[A-Za-z0-9+/=]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*:\s*[^=;\r\n]+=)[^;\r\n]*"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|token|secret|password|passwd|pwd)\s*[=:]\s*)['\"]?[A-Za-z0-9._\-+/=]{6,}['\"]?"), r"\1[REDACTED]"),
]


def sanitize_evidence(text: str, max_length: int = 1200) -> str:
    """Redact potential credentials, cookies, and tokens from stored evidence."""
    if not text:
        return ""
    sanitized = str(text)
    for pattern, replacement in _SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    sanitized = sanitized.replace("\x00", "")
    if len(sanitized) > max_length:
        sanitized = sanitized[: max_length - 15] + " ...[truncated]"
    return sanitized


def safe_username(value: str) -> bool:
    """Allow alphanumeric usernames with underscore, hyphen, or dot."""
    return bool(re.fullmatch(r"[A-Za-z0-9_.\-]{3,50}", value or ""))
