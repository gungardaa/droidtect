"""Redact recognizable credentials in already normalized data at output boundaries."""

import re

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [\w ]*PRIVATE KEY-----.*?(?:-----END [\w ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_CREDENTIAL = re.compile(
    r"""(?ix)(?P<label>\b(?:password|passwd|pwd|secret|token|client[_ -]?secret|"""
    r"""api[_ -]?key|access[_ -]?key|access[_ -]?token|refresh[_ -]?token)\b["']?\s*[:=]\s*)"""
    r"""(?!\[REDACTED\])(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;<>"'&]+)"""
)
_BEARER = re.compile(r"(?i)(\bBearer\s+)[a-z0-9._~+/=-]+")
_USER_INFO = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/@<>]+:[^\s/@<>]+@")


def redact_text(value: str) -> str:
    value = _PRIVATE_KEY.sub("[REDACTED]", value)
    value = _CREDENTIAL.sub(r"\g<label>[REDACTED]", value)
    value = _BEARER.sub(r"\g<1>[REDACTED]", value)
    return _USER_INFO.sub(r"\g<1>[REDACTED]@", value)


def redact_data(value):
    """Copy a JSON-like tree, leaving IDs, enum values and numbers intact."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {key: redact_data(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [redact_data(item) for item in value]
    return value
