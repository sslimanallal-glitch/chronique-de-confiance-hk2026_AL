"""Canonical archive and manifest serialization."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from app import hklib


def build_archive(*, batch: dict[str, Any], sanitized_events: list[dict[str, Any]],
                  encrypted_personal: list[dict[str, str]], leaf_hashes: list[str],
                  merkle_root: str, accepted_pow_difficulty: int | None = None
                  ) -> tuple[str, bytes, bytes, dict[str, Any]]:
    """Return object key, immutable archive bytes, manifest bytes and manifest data.

    The original event body is not persisted. Original secret-bearing free_text is
    redacted before serialization; personal identifiers are only present in the
    encrypted_personal records.
    """
    batch_id = str(batch["batch_id"])
    object_key = f"batches/{batch_id}.json"
    archive_document = {
        "format": "hk2026-archive-v1",
        "batch": {
            "batch_id": batch_id,
            "created_at": str(batch["created_at"]),
            "source_module": str(batch["source_module"]),
            "payload_hash": str(batch["payload_hash"]),
            "pow_nonce": int(batch["pow_nonce"]),
            "pow_difficulty": int(accepted_pow_difficulty if accepted_pow_difficulty is not None
                                  else batch["pow_difficulty"]),
            "event_count": len(sanitized_events),
            "merkle_root": merkle_root,
        },
        "events": sanitized_events,
        "personal_encrypted": encrypted_personal,
    }
    archive_bytes = hklib.canonical_json(archive_document)
    archive_hash = hashlib.sha256(archive_bytes).hexdigest()
    manifest = {
        "format": "hk2026-manifest-v1",
        "batch_id": batch_id,
        "object_key": object_key,
        "archive_sha256": archive_hash,
        "payload_hash": str(batch["payload_hash"]),
        "merkle_root": merkle_root,
        "leaf_hashes": leaf_hashes,
        "event_count": len(sanitized_events),
        "created_at": str(batch["created_at"]),
        "source_module": str(batch["source_module"]),
        "accepted_pow_difficulty": int(accepted_pow_difficulty if accepted_pow_difficulty is not None
                                       else batch["pow_difficulty"]),
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    manifest_bytes = hklib.canonical_json(manifest)
    return object_key, archive_bytes, manifest_bytes, manifest


def parse_json_object(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("archive root must be an object")
    return value
