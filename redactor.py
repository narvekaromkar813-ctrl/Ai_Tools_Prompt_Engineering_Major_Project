"""Secret and confidential information redactor.

Scans incident reports (before sending to any AI API) and AI-generated outputs
so passwords, API keys, tokens, connection strings, and sensitive PII are masked.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Pattern, Tuple


@dataclass
class RedactionResult:
    """Holds the sanitized text and metadata about what types of secrets were masked."""

    redacted_text: str
    secrets_detected: bool
    redaction_count: int
    findings: List[str] = field(default_factory=list)


# Ordered list of (label, compiled regex, replacement string or callable)
_FULL_REPLACE_PATTERNS: List[Tuple[str, Pattern[str], str]] = [
    (
        "Private Key Block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "Google / Gemini API Key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "OpenAI / Stripe API Key",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "GitHub Token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        "AWS Access Key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "Slack Token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        "JWT Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "Bearer Token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{12,}"),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        "SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "Payment Card Number",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "[REDACTED_CARD]",
    ),
]

# Patterns that preserve the key/prefix and mask only the secret value
_KEY_VALUE_PATTERNS: List[Tuple[str, Pattern[str], str]] = [
    (
        "Database Connection Credentials",
        re.compile(r"((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://)([^:\s/@]+:[^@\s]+)(@)", re.IGNORECASE),
        r"\1[REDACTED_CREDENTIALS]\3",
    ),
    (
        "Password / Passcode",
        re.compile(
            r"(?i)\b(password|passwd|pwd|passcode|db_pass|admin_pass)\b(\s*[:=]\s*)(['\"]?)(?!\[REDACTED_)([^\s,;'\"]{3,})\3"
        ),
        r"\1\2[REDACTED_PASSWORD]",
    ),
    (
        "API Key / Secret / Token Field",
        re.compile(
            r"(?i)\b(api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|aws_secret_access_key|private[_-]?key|session[_-]?id|secret)\b(\s*[:=]\s*)(['\"]?)(?!\[REDACTED_)([^\s,;'\"]{4,})\3"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
    (
        "Authorization / Cookie Header",
        re.compile(r"(?i)\b(authorization|x-api-key|cookie|set-cookie)\b(\s*:\s*)([^\r\n]+)"),
        r"\1\2[REDACTED_HEADER_VALUE]",
    ),
]


def _looks_like_card_number(match_text: str) -> bool:
    """Avoid false positives on timestamps or plain IDs by checking digit count (13-19)."""
    digits_only = re.sub(r"\D", "", match_text)
    return 13 <= len(digits_only) <= 19


def redact_text(text: str) -> RedactionResult:
    """Mask secrets, credentials, and confidential PII from raw text."""
    if not text:
        return RedactionResult(redacted_text="", secrets_detected=False, redaction_count=0, findings=[])

    sanitized = text
    total_count = 0
    found_labels: List[str] = []

    # 1. Database URLs and specific standalone secret formats first
    db_label, db_pattern, db_replacement = _KEY_VALUE_PATTERNS[0]
    sanitized, db_count = db_pattern.subn(db_replacement, sanitized)
    if db_count > 0:
        total_count += db_count
        if db_label not in found_labels:
            found_labels.append(db_label)

    for label, pattern, replacement in _FULL_REPLACE_PATTERNS:
        if label == "Payment Card Number":
            matches = [m for m in pattern.finditer(sanitized) if _looks_like_card_number(m.group(0))]
            if matches:
                card_count = 0

                def _replace_card(match: re.Match) -> str:
                    nonlocal card_count
                    raw = match.group(0)
                    digits = re.sub(r"\D", "", raw)
                    if len(digits) == 16 or (("-" in raw or " " in raw) and 13 <= len(digits) <= 19):
                        card_count += 1
                        return replacement
                    return raw

                sanitized = pattern.sub(_replace_card, sanitized)
                if card_count > 0:
                    total_count += card_count
                    if label not in found_labels:
                        found_labels.append(label)
            continue

        sanitized, count = pattern.subn(replacement, sanitized)
        if count > 0:
            total_count += count
            if label not in found_labels:
                found_labels.append(label)

    # 2. Remaining key-value patterns (passwords, generic secrets, auth headers)
    for label, pattern, replacement in _KEY_VALUE_PATTERNS[1:]:
        sanitized, count = pattern.subn(replacement, sanitized)
        if count > 0:
            total_count += count
            if label not in found_labels:
                found_labels.append(label)

    return RedactionResult(
        redacted_text=sanitized,
        secrets_detected=total_count > 0,
        redaction_count=total_count,
        findings=found_labels,
    )


def redact_structure(value: Any) -> Any:
    """Recursively sanitize strings inside dicts or lists (defense-in-depth for AI outputs)."""
    if isinstance(value, str):
        return redact_text(value).redacted_text
    if isinstance(value, list):
        return [redact_structure(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_structure(val) for key, val in value.items()}
    return value
