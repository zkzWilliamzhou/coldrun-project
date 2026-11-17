"""Redaction. Secret values never reach the ledger, reports or terminal.

The detector is a heuristic and the docs say so. What matters here is that a
value which *looks* like a credential is replaced before any serialization.
"""

from __future__ import annotations

import re
from typing import Any

from .util import sanitize_display

REDACTED = "<redacted>"

_SECRET_KEY = (
    r"authorization|proxy-authorization|x-api-key|api[_-]?key|apikey|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|"
    r"client[_-]?secret|secret|password|passwd|pwd|private[_-]?key|"
    r"session[_-]?token|bearer|credential|credentials|session[_-]?id"
)

_ASSIGNMENT = re.compile(
    r"(?i)\b(" + _SECRET_KEY + r")\b(\s*[:=]\s*)([\"']?)([^\s\"',;:&]+)([\"']?)"
)
_URL_QUERY = re.compile(r"(?i)([?&](?:token|key|secret|sig|signature|password|auth|access_token)=)([^&#\s]+)")
_URL_USERINFO = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s:]+):([^/@\s]+)@")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")
_TOKENS = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AIza[0-9A-Za-z_-]{20,})\b"
)
_PEM = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


def redact_text(text: str) -> str:
    if not text:
        return text
    out = _PEM.sub("[PRIVATE KEY " + REDACTED + "]", text)
    out = _JWT.sub(REDACTED, out)
    out = _BEARER.sub("Bearer " + REDACTED, out)
    out = _ASSIGNMENT.sub(lambda m: m.group(1) + m.group(2) + REDACTED, out)
    out = _URL_QUERY.sub(lambda m: m.group(1) + REDACTED, out)
    out = _URL_USERINFO.sub(lambda m: m.group(1) + REDACTED + ":" + REDACTED + "@", out)
    out = _TOKENS.sub(REDACTED, out)
    return sanitize_display(out)


def redact_url(url: str) -> str:
    """Keep scheme/host/port only. Paths and queries can carry tenant data."""
    try:
        from urllib.parse import urlsplit

        parts = urlsplit(url if "://" in url else "http://" + url)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme or 'http'}://{host}{port}/"
    except ValueError:
        return REDACTED


def redact_value(value: Any, depth: int = 0) -> Any:
    """Recursively redact strings inside an event before it is serialized."""
    if depth > 12:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {str(k)[:128]: redact_value(v, depth + 1) for k, v in list(value.items())[:512]}
    if isinstance(value, (list, tuple)):
        return [redact_value(v, depth + 1) for v in list(value)[:512]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value)[:1024])


def contains_secret_marker(text: str) -> bool:
    return REDACTED in text or "[PRIVATE KEY " in text
