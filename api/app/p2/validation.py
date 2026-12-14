"""Strict validation for the official HK 2026 batch and event contracts."""
from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any

_BATCH_FIELDS = {"batch_id", "created_at", "source_module", "public_key", "payload_hash", "signature",
                 "pow_challenge", "pow_nonce", "pow_difficulty", "logs"}
_EVENT_FIELDS = {"log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip", "subject_id",
                 "actor", "action", "status", "free_text", "event_type"}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")


class StructureError(ValueError):
    pass


def _uuid(value: Any, field: str) -> None:
    if not isinstance(value, str):
        raise StructureError(f"{field} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
        if str(parsed) != value.lower():
            raise ValueError("UUID must use the canonical hyphenated representation")
    except (ValueError, AttributeError) as exc:
        raise StructureError(f"{field} must be a canonical UUID string") from exc


def _date(value: Any, field: str) -> None:
    if not isinstance(value, str) or not _RFC3339.fullmatch(value):
        raise StructureError(f"{field} must be RFC 3339 date-time")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise StructureError(f"{field} must be date-time") from exc
    if parsed.tzinfo is None:
        raise StructureError(f"{field} must include timezone")


def validate_batch(batch: Any) -> dict[str, Any]:
    if not isinstance(batch, dict) or set(batch) != _BATCH_FIELDS:
        raise StructureError("batch must contain exactly the official fields")
    _uuid(batch["batch_id"], "batch_id")
    _date(batch["created_at"], "created_at")
    if not isinstance(batch["source_module"], str) or not (1 <= len(batch["source_module"]) <= 64):
        raise StructureError("invalid source_module")
    for name in ("public_key", "signature"):
        val = batch[name]
        if not isinstance(val, str) or not _B64.fullmatch(val):
            raise StructureError(f"invalid {name}")
    if not (80 <= len(batch["public_key"]) <= 1024):
        raise StructureError("invalid public_key length")
    if not (80 <= len(batch["signature"]) <= 256):
        raise StructureError("invalid signature length")
    if not isinstance(batch["payload_hash"], str) or not _HEX64.fullmatch(batch["payload_hash"]):
        raise StructureError("invalid payload_hash")
    if not isinstance(batch["pow_challenge"], str) or not (8 <= len(batch["pow_challenge"]) <= 128):
        raise StructureError("invalid pow_challenge")
    if isinstance(batch["pow_nonce"], bool) or not isinstance(batch["pow_nonce"], int) or batch["pow_nonce"] < 0:
        raise StructureError("invalid pow_nonce")
    if (isinstance(batch["pow_difficulty"], bool)
            or not isinstance(batch["pow_difficulty"], int)
            or batch["pow_difficulty"] not in (6, 8)):
        raise StructureError("invalid pow_difficulty")
    logs = batch["logs"]
    if not isinstance(logs, list) or not (1 <= len(logs) <= 500):
        raise StructureError("logs must contain between 1 and 500 events")
    for idx, event in enumerate(logs):
        if not isinstance(event, dict) or set(event) != _EVENT_FIELDS:
            raise StructureError(f"invalid event structure at index {idx}")
        _uuid(event["log_id"], f"logs[{idx}].log_id")
        _date(event["timestamp"], f"logs[{idx}].timestamp")
        for field, min_len, max_len in (("source_node", 1, 64), ("src_ip", 2, 45), ("dst_ip", 2, 45),
                                        ("subject_id", 1, 128), ("actor", 1, 128), ("action", 1, 512)):
            value = event[field]
            if not isinstance(value, str) or not min_len <= len(value) <= max_len:
                raise StructureError(f"invalid logs[{idx}].{field}")
        if event["source_type"] not in ("http", "ssh", "db"):
            raise StructureError(f"invalid logs[{idx}].source_type")
        if event["event_type"] not in ("normal", "ddos", "brute_force", "sqli", "secret_leak"):
            raise StructureError(f"invalid logs[{idx}].event_type")
        if isinstance(event["status"], bool) or not isinstance(event["status"], int) or not 0 <= event["status"] <= 599:
            raise StructureError(f"invalid logs[{idx}].status")
        if not isinstance(event["free_text"], str) or len(event["free_text"]) > 4096:
            raise StructureError(f"invalid logs[{idx}].free_text")
    return batch
