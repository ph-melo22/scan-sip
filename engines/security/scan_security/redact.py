"""Best-effort redaction of secret-looking values in evidence strings."""

import re

MAX_EVIDENCE_CHARS = 200

_ASSIGNMENT = re.compile(
    r"""(?ix)
    (\b[\w.-]*(?:secret|token|passw(?:or)?d|passwd|api[_-]?key|apikey|private[_-]?key|
        auth(?:orization)?|credential)[\w.-]*\s*[:=]\s*)
    (["']?)([^\s"',;]+)\2
    """
)
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_KNOWN_PREFIX = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b"
    r"|\bsk-[A-Za-z0-9_-]{16,}\b"
)
_LONG_TOKEN = re.compile(r"\b[A-Za-z0-9+/_-]{32,}={0,2}")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def redact(text: str, limit: int = MAX_EVIDENCE_CHARS) -> str:
    """Mask secret-like values and bound the length. Never returns more than ``limit`` chars."""
    if not text:
        return ""
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    s = first.strip()
    s = _PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", s)
    s = _BEARER.sub(lambda m: f"{m.group(1)} [REDACTED]", s)  # before assignments: "Auth: Bearer x"
    s = _ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]{m.group(2)}", s)
    s = _KNOWN_PREFIX.sub("[REDACTED]", s)
    s = _LONG_TOKEN.sub("[REDACTED]", s)
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s
