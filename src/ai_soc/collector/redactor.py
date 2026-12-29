"""Secret and PII redaction applied before storage or vector indexing."""

from __future__ import annotations

import re
from typing import Any

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED_TOKEN]"),
    (
        re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?[^\s,'\"]+"),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
]

_SENSITIVE_KEYS = frozenset(
    {"password", "passwd", "secret", "api_key", "apikey", "access_token", "token", "private_key"}
)


def redact_text(value: str) -> str:
    """Replace recognized secret patterns in free-form strings."""
    cleaned = value
    for pattern, replacement in _PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def redact_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive keys and secret patterns in dictionaries."""
    out: dict[str, Any] = {}
    for key, val in data.items():
        if key.lower() in _SENSITIVE_KEYS:
            out[key] = "[REDACTED]"
        elif isinstance(val, str):
            out[key] = redact_text(val)
        elif isinstance(val, dict):
            out[key] = redact_mapping(val)
        elif isinstance(val, list):
            out[key] = [
                redact_text(item)
                if isinstance(item, str)
                else (redact_mapping(item) if isinstance(item, dict) else item)
                for item in val
            ]
        else:
            out[key] = val
    return out
