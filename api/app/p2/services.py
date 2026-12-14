"""Transactional accepted-batch persistence and archive construction."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from typing import Any

from psycopg.types.json import Jsonb

from app import hklib
from app.p2.archive import build_archive
from app.p2.crypto import encrypt_personal, get_or_create_subject_keys
from app.p2.privacy import sanitize_event

CUSTODY_LOCK_ID = 2026121501


def _parse_dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


async def persist_accepted_batch(app: Any, batch: dict[str, Any], required_pow_difficulty: int) -> dict[str, Any]:
    """Persist hot rows, custody and the encrypted archive outbox atomically.

    P1 must call this only after all seven official validation steps, including
    the replay check. The function repeats the replay check transactionally.
    """
    settings = app.state.settings
    sanitized_events: list[dict[str, Any]] = []
    encrypted_personal: list[dict[str, str]] = []
    db_rows: list[tuple[Any, ...]] = []
    redaction_counts: dict[str, int] = {k: 0 for k in ("token", "password", "cookie", "key")}
    leaves = hklib.merkle_leaves(batch["logs"])
    leaf_hashes = [leaf.hex() for leaf in leaves]
    merkle_root = hklib.merkle_root(leaves)
    # PostgreSQL UUID values are normalized to lowercase canonical text. Use the
    # same representation for object keys, AAD, archive headers and custody hashes.
    batch_id = str(uuid.UUID(batch["batch_id"]))

    # Pure data minimisation happens before taking the global custody lock to
    # reduce lock hold time under concurrent ingestion.
    prepared: list[tuple[dict[str, Any], dict[str, str]]] = []
    for original in batch["logs"]:
        clean, personal, redactions = sanitize_event(original, settings.hmac_key)
        clean["log_id"] = str(uuid.UUID(original["log_id"]))
        for kind, count in redactions.items():
            redaction_counts[kind] += count
        prepared.append((clean, personal))

    async with app.state.db.connection(timeout=10) as conn:
        async with conn.transaction():
            # Serialise the custody head and the batch replay check in the same transaction.
            await conn.execute("SELECT pg_advisory_xact_lock(%s)", (CUSTODY_LOCK_ID,))
            cur = await conn.execute("SELECT 1 FROM custody WHERE batch_id = %s", (batch_id,))
            if await cur.fetchone():
                raise AlreadyAccepted(batch_id)

            subject_keys = await get_or_create_subject_keys(
                conn, settings.master_key, [clean["subject_pseudo"] for clean, _ in prepared]
            )
            for index, (clean, personal) in enumerate(prepared):
                subject_key = subject_keys[clean["subject_pseudo"]]
                encrypted = encrypt_personal(subject_key.dek, batch_id=batch_id,
                                               log_id=clean["log_id"], key_ref=subject_key.key_ref,
                                               personal=personal)
                encrypted_personal.append({"log_id": clean["log_id"],
                                            "subject_pseudo": clean["subject_pseudo"], **encrypted})
                clean["leaf_index"] = index
                clean["leaf_hash"] = leaf_hashes[index]
                sanitized_events.append(clean)
                db_rows.append((clean["log_id"], batch_id, _parse_dt(clean["timestamp"]),
                                clean["source_type"], clean["source_node"], clean["src_ip_pseudo"],
                                clean["dst_ip_pseudo"], clean["subject_pseudo"], clean["actor_pseudo"],
                                clean["action"], clean["status"], clean["event_type"],
                                clean["content_masked"], index, leaf_hashes[index]))

            canonical_batch = {**batch, "batch_id": batch_id}
            object_key, archive_bytes, manifest_bytes, manifest = build_archive(
                batch=canonical_batch, sanitized_events=sanitized_events,
                encrypted_personal=encrypted_personal, leaf_hashes=leaf_hashes,
                merkle_root=merkle_root,
                accepted_pow_difficulty=required_pow_difficulty,
            )
            archive_sha = hashlib.sha256(archive_bytes).hexdigest()
            manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

            cur = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
            head = await cur.fetchone()
            previous_hash = head[0] if head else hklib.GENESIS_HASH
            current_hash = hklib.custody_hash(
                previous_hash=previous_hash,
                batch_id=batch_id,
                payload_hash=batch["payload_hash"],
                merkle_root=merkle_root,
                created_at=batch["created_at"],
                source_module=batch["source_module"],
                pow_nonce=batch["pow_nonce"],
                pow_difficulty=required_pow_difficulty,
            )
            await conn.execute(
                "INSERT INTO custody(batch_id,source_module,key_fingerprint,created_at,event_count,payload_hash,"
                "merkle_root,previous_hash,current_hash,signature_valid,pow_nonce,pow_difficulty,storage,integrity_status) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,TRUE,%s,%s,%s,'pending')",
                (batch_id, batch["source_module"], hklib.key_fingerprint(batch["public_key"]),
                 batch["created_at"], len(batch["logs"]), batch["payload_hash"], merkle_root,
                 previous_hash, current_hash, batch["pow_nonce"], required_pow_difficulty,
                 Jsonb({})),
            )
            async with conn.cursor() as cur:
                await cur.executemany(
                    "INSERT INTO events(log_id,batch_id,event_ts,source_type,source_node,src_ip_pseudo,dst_ip_pseudo,"
                    "subject_pseudo,actor_pseudo,action,status,event_type,content_masked,leaf_index,leaf_hash) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", db_rows,
                )
            async with conn.cursor() as cur:
                await cur.executemany(
                    "INSERT INTO archive_event_index(batch_id,log_id,event_ts,leaf_index,leaf_hash,subject_pseudo,"
                    "src_ip_pseudo,dst_ip_pseudo,actor_pseudo,action,status,event_type,content_masked) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    [(batch_id, row[0], row[2], row[13], row[14], row[7], row[5], row[6], row[8], row[9], row[10], row[11], row[12])
                     for row in db_rows],
                )
            await conn.execute(
                "INSERT INTO archive_outbox(batch_id,object_key,archive_bytes,manifest_bytes,archive_sha256,manifest_sha256) "
                "VALUES (%s,%s,%s,%s,%s,%s)",
                (batch_id, object_key, archive_bytes, manifest_bytes, archive_sha, manifest_sha),
            )

    return {"batch_id": batch_id, "event_count": len(batch["logs"]),
            "merkle_root": merkle_root, "custody_hash": current_hash,
            "archive_sha256": archive_sha, "redactions": redaction_counts}


class AlreadyAccepted(Exception):
    """Raised when another concurrent request already accepted the batch ID."""
