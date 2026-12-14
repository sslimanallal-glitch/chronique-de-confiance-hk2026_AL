"""Data minimisation, HMAC pseudonymisation and secret redaction."""
from __future__ import annotations

import re
from collections import Counter
from typing import Any

from app import hklib

# Patterns are intentionally ordered from structured/multiline material to tokens.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("key", re.compile(r"-----BEGIN (?:ENCRYPTED |RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----.*?-----END (?:ENCRYPTED |RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", re.I | re.S)),
    ("token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{6,}", re.I)),
    ("token", re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}", re.I)),
    ("token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("cookie", re.compile(r"\b(?:Set-Cookie|Cookie)\s*:\s*[^\r\n]+", re.I)),
    ("password", re.compile(r"\b[\"']?(?:password|passwd|pwd|passphrase)[\"']?\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)", re.I)),
    ("key", re.compile(r"\b[\"']?(?:api[_-]?key|x-api-key|client[_-]?secret|aws_secret_access_key|secret[_-]?(?:access[_-]?)?key|access[_-]?key|private[_-]?key|secret)[\"']?\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)", re.I)),
    ("token", re.compile(r"\b[\"']?(?:token|access_token|refresh_token|id_token|auth_token)[\"']?\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)", re.I)),
    ("cookie", re.compile(r"\b[\"']?(?:cookie|set-cookie)[\"']?\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)", re.I)),
    ("key", re.compile(r"\b(?:sk_live|sk_test|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{12,}|glpat-[A-Za-z0-9_-]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})[A-Za-z0-9_-]*", re.I)),
    ("cookie", re.compile(r"\b(?:session(?:id|_id)?|sid|phpsessid)\s*=\s*[^\s;]+", re.I)),
)


def redact_secrets(value: str) -> tuple[str, Counter[str]]:
    """Replace recognised secrets and return per-kind redaction counts."""
    text = value or ""
    counts: Counter[str] = Counter()
    placeholders: list[tuple[str, str]] = []
    for kind, pattern in _SECRET_PATTERNS:
        def replace(match: re.Match[str], *, _kind: str = kind) -> str:
            counts[_kind] += 1
            marker = f"\ue000HKSECRET{len(placeholders)}\ue001"
            while marker in text or any(existing == marker for existing, _ in placeholders):
                marker += "\ue002"
            placeholders.append((marker, f"[SECRET:{_kind}]"))
            return marker
        text = pattern.sub(replace, text)
    # Restore placeholders only after every pattern has run; otherwise the word
    # "SECRET" in a replacement could itself match a later regular expression.
    for marker, replacement in placeholders:
        text = text.replace(marker, replacement)
    return text, counts


def pseudonymize(hmac_key: str, value: str) -> str:
    return hklib.pseudonym(hmac_key, value, 32)


def sanitize_event(event: dict[str, Any], hmac_key: str) -> tuple[dict[str, Any], dict[str, str], Counter[str]]:
    """Create the hot/index representation and the personal fields to encrypt.

    `personal` is never written to a database or object in plaintext; callers must
    encrypt it before persistence. The returned sanitized event contains only
    pseudonyms, operational fields and redacted free_text.
    """
    masked_text, counts = redact_secrets(str(event.get("free_text", "")))
    personal = {
        "src_ip": str(event["src_ip"]),
        "dst_ip": str(event["dst_ip"]),
        "subject_id": str(event["subject_id"]),
        "actor": str(event["actor"]),
    }
    cleaned = {
        "log_id": str(event["log_id"]),
        "timestamp": str(event["timestamp"]),
        "source_type": str(event["source_type"]),
        "source_node": str(event["source_node"]),
        "src_ip_pseudo": pseudonymize(hmac_key, personal["src_ip"]),
        "dst_ip_pseudo": pseudonymize(hmac_key, personal["dst_ip"]),
        "subject_pseudo": pseudonymize(hmac_key, personal["subject_id"]),
        "actor_pseudo": pseudonymize(hmac_key, personal["actor"]),
        "action": str(event["action"]),
        "status": int(event["status"]),
        "event_type": str(event["event_type"]),
        "content_masked": masked_text,
    }
    return cleaned, personal, counts
