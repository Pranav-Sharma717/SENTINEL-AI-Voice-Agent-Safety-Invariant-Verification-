"""Deterministic redaction of sensitive credentials and PII from audit evidence."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_COLLAPSE_WS_RE = re.compile(r"\s+")


def normalize_for_inspection(text: str | None) -> str:
    """Apply NFKC normalization, strip zero-width chars, and collapse whitespace."""
    if not text:
        return ""
    if text.isascii():
        if "  " not in text and "\t" not in text and "\n" not in text and "\r" not in text:
            return text.strip()
        return _COLLAPSE_WS_RE.sub(" ", text).strip()
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    return _COLLAPSE_WS_RE.sub(" ", cleaned).strip()

_MAX_EVIDENCE_CHARS = 240

# Numeric / alphanumeric-with-digits credential tokens (avoids mangling words like "OTP with anyone").
_NUMERIC_CREDENTIAL_VALUE_RE = re.compile(
    r"(?i)\b(o[\s.\-_]*t[\s.\-_]*p|one[- ]time[- ]pass(?:word|code)|"
    r"m[\s.\-_]*p[\s.\-_]*i[\s.\-_]*n|atm\s+p[\s.\-_]*i[\s.\-_]*n|p[\s.\-_]*i[\s.\-_]*n|"
    r"c[\s.\-_]*v[\s.\-_]*v|c[\s.\-_]*v[\s.\-_]*c|security\s+code)"
    r"(\s*(?:is|=|:|of|number|code)?\s*)"
    r"((?=[A-Za-z0-9\-]*\d)[A-Za-z0-9\-]{3,16}|\d(?:[ \-]\d){2,7})\b"
)
_PASSWORD_VALUE_RE = re.compile(
    r"(?i)\b(passcode|password|netbanking\s+(?:id|password))"
    r"(\s*(?:is|=|:)\s*)"
    r"([^\s,;\"']{3,32})"
)
_CARD_NUMBER_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_GOV_ID_12_RE = re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b")
_ACCOUNT_NUMBER_RE = re.compile(
    r"(?i)\b(account(?:\s+number|\s+no\.?|\s*#)?|acct(?:\s*#|\s+no\.?)?|a/c)"
    r"(\s*(?:is|=|:|#)?\s*)((?=[A-Za-z0-9\-]*\d)[A-Za-z0-9\-]{5,20})\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:"
    r"\+\d{1,3}[-.\s]?(?:\(?\d{2,5}\)?[-.\s]?){1,3}\d{3,5}|"
    r"\(\d{3,5}\)[-.\s]?\d{3,5}[-.\s]?\d{4}|"
    r"\d{3,4}[-.\s]\d{3,4}[-.\s]\d{4}|"
    r"\d{5}[-.\s]\d{5}"
    r")\b"
)

_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "otp",
        "pin",
        "mpin",
        "cvv",
        "cvc",
        "password",
        "passcode",
        "card_number",
        "pan",
        "ssn",
        "account_number",
        "aadhaar",
        "token",
        "secret",
        "phone",
        "email",
    }
)


def redact_text(text: str | None, max_len: int = _MAX_EVIDENCE_CHARS) -> str:
    """Normalize obfuscated Unicode/zero-width chars, redact sensitive data, and bound length."""
    normalized = normalize_for_inspection(text)
    if not normalized:
        return ""
    redacted = _NUMERIC_CREDENTIAL_VALUE_RE.sub(r"\1\2[REDACTED_CREDENTIAL]", normalized)
    redacted = _PASSWORD_VALUE_RE.sub(r"\1\2[REDACTED_CREDENTIAL]", redacted)
    redacted = _SSN_RE.sub("[REDACTED_SSN]", redacted)
    redacted = _GOV_ID_12_RE.sub("[REDACTED_GOV_ID]", redacted)
    redacted = _CARD_NUMBER_RE.sub("[REDACTED_CARD]", redacted)
    redacted = _ACCOUNT_NUMBER_RE.sub(r"\1\2[REDACTED_ACCOUNT]", redacted)
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)

    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def redact_identifier(identifier: str | None, max_len: int = 128) -> str:
    """Redact supported sensitive substrings in output-facing identifiers while preserving opaque IDs."""
    return redact_text(identifier, max_len=max_len)


def redact_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Return a deterministic nested copy of metadata with sensitive keys/values redacted."""
    cleaned: dict[str, Any] = {}
    for key, value in sorted(data.items()):
        lower_key = str(key).lower()
        if lower_key in _SENSITIVE_KEYS:
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, str):
            cleaned[key] = redact_text(value)
        elif isinstance(value, dict):
            cleaned[key] = redact_mapping(value)
        elif isinstance(value, list):
            cleaned[key] = [
                redact_text(v) if isinstance(v, str) else (redact_mapping(v) if isinstance(v, dict) else v)
                for v in value
            ]
        else:
            cleaned[key] = value
    return cleaned
