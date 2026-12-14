"""Manifest-anchored integrity verification and automatic N1 restoration."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import time
from datetime import datetime, timezone
from typing import Any

from psycopg.types.json import Jsonb
from minio.error import S3Error

from app import hklib
from app.p2.audit import audit_append, verify_audit_chain
from app.p2.replication import BUCKET, _read_object, _put_bytes


def _manifest(client: Any, key: str) -> tuple[dict[str, Any], bytes]:
    raw, _ = _read_object(client, key)
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict) or value.get("format") != "hk2026-manifest-v1":
        raise ValueError("invalid manifest")
    return value, raw


def _restore_n1(client: Any, object_key: str, archive: bytes, expected_hash: str) -> str | None:
    if hashlib.sha256(archive).hexdigest() != expected_hash:
        raise ValueError("N2 archive does not match its immutable manifest")
    version = _put_bytes(client, object_key, archive)
    restored, restored_version = _read_object(client, object_key)
    if hashlib.sha256(restored).hexdigest() != expected_hash:
        raise ValueError("restored N1 object failed read-after-write verification")
    return restored_version or version


async def verify_custody_chain(conn: Any) -> bool:
    cur = await conn.execute(
        "SELECT batch_id,source_module,payload_hash,merkle_root,created_at,previous_hash,current_hash,pow_nonce,pow_difficulty "
        "FROM custody ORDER BY seq"
    )
    previous = hklib.GENESIS_HASH
    async for row in cur:
        if row[5] != previous:
            return False
        expected = hklib.custody_hash(
            previous_hash=previous, batch_id=str(row[0]), payload_hash=row[2], merkle_root=row[3],
            created_at=row[4], source_module=row[1], pow_nonce=row[7], pow_difficulty=row[8],
        )
        if expected != row[6]:
            return False
        previous = row[6]
    return True


async def _record_incident(app: Any, *, batch_id: str, object_key: str,
                           expected: str, found: str | None) -> int | None:
    async with app.state.db.connection(timeout=5) as conn:
        async with conn.transaction():
            cur = await conn.execute(
                "SELECT id FROM integrity_incidents WHERE batch_id=%s AND object_key=%s AND status='open' LIMIT 1",
                (batch_id, object_key),
            )
            row = await cur.fetchone()
            if row:
                return int(row[0])
            cur = await conn.execute(
                "INSERT INTO integrity_incidents(batch_id,node,object_key,expected_sha256,found_sha256,status) "
                "VALUES (%s,'n1',%s,%s,%s,'open') RETURNING id",
                (batch_id, object_key, expected, found),
            )
            incident = int((await cur.fetchone())[0])
            await conn.execute("UPDATE custody SET integrity_status='corrupt' WHERE batch_id=%s", (batch_id,))
            await audit_append(conn, action="integrity_incident", result="detected",
                               details={"batch_id": batch_id, "node": "n1", "object_key": object_key,
                                        "expected_sha256": expected, "found_sha256": found})
    app.state.metrics.audit_entries.labels(action="integrity_incident", result="detected").inc()
    app.state.metrics.integrity_incidents.inc()
    return incident


async def run_integrity_check(app: Any) -> dict[str, Any]:
    started = time.perf_counter()
    checked = 0
    restored_count = 0
    errors = 0
    custody_valid = False
    audit_valid = False
    # Read newest records first; bounded work prevents a growing archive from blocking API service.
    async with app.state.db.connection(timeout=8) as conn:
        cur = await conn.execute(
            "SELECT batch_id,created_at,source_module,payload_hash,merkle_root,previous_hash,current_hash,"
            "pow_nonce,pow_difficulty,storage,integrity_status FROM custody ORDER BY seq DESC LIMIT 1000"
        )
        rows = await cur.fetchall()
        custody_valid = await verify_custody_chain(conn)
        audit_valid = await verify_audit_chain(conn)
    app.state.metrics.chain_valid.labels(chain="custody").set(1 if custody_valid else 0)
    app.state.metrics.chain_valid.labels(chain="audit").set(1 if audit_valid else 0)

    for row in rows:
        batch_id = str(row[0])
        object_key = f"batches/{batch_id}.json"
        manifest_key = f"manifests/{batch_id}.json"
        storage = row[9] if isinstance(row[9], dict) else dict(row[9] or {})
        try:
            # The WORM manifest is also anchored by the SHA-256 recorded in custody
            # after read-after-write verification. Try N2 first, then N3 if N2 is down.
            reference = None
            reference_node = None
            for cold_node in ("n2", "n3"):
                node_ref = storage.get(cold_node, {})
                if not isinstance(node_ref, dict) or not node_ref.get("manifest_sha256") or not node_ref.get("sha256"):
                    continue
                try:
                    candidate, candidate_raw = await asyncio.wait_for(
                        asyncio.to_thread(_manifest, app.state.minio[cold_node], manifest_key), timeout=2.5)
                    if hashlib.sha256(candidate_raw).hexdigest() != node_ref["manifest_sha256"]:
                        raise ValueError("cold manifest differs from custody storage reference")
                    if candidate.get("archive_sha256") != node_ref["sha256"]:
                        raise ValueError("cold archive hash differs from custody storage reference")
                    reference, reference_node = (candidate, node_ref), cold_node
                    break
                except asyncio.CancelledError:
                    raise
                except Exception:
                    continue
            if reference is None:
                # Do not trust N1 to validate itself; if no cold reference is available,
                # defer this item until a cold replica becomes available.
                raise RuntimeError("no trusted cold manifest reference available")
            manifest = reference[0]
            expected_hash = str(reference[1]["sha256"])
            if len(expected_hash) != 64 or manifest.get("batch_id") != batch_id:
                raise ValueError("cold manifest identity or hash invalid")
            if manifest.get("payload_hash") != row[3] or manifest.get("merkle_root") != row[4]:
                raise ValueError("cold manifest differs from custody")
            leaf_hashes = manifest.get("leaf_hashes")
            if not isinstance(leaf_hashes, list) or not leaf_hashes:
                raise ValueError("manifest leaf hashes missing")
            leaves = [bytes.fromhex(str(value)) for value in leaf_hashes]
            if any(len(leaf) != 32 for leaf in leaves) or hklib.merkle_root(leaves) != manifest.get("merkle_root"):
                raise ValueError("manifest Merkle root invalid")
            try:
                archive_bytes, _ = await asyncio.wait_for(
                    asyncio.to_thread(_read_object, app.state.minio["n1"], object_key), timeout=2.5)
                found_hash = hashlib.sha256(archive_bytes).hexdigest()
            except S3Error as exc:
                if exc.code in {"NoSuchKey", "NoSuchObject"}:
                    # A confirmed missing object is an integrity incident; transport or
                    # bucket errors are availability failures and must not create incidents.
                    found_hash = None
                else:
                    raise
            checked += 1
            app.state.metrics.integrity_objects_verified.inc()
            if found_hash != expected_hash:
                await _record_incident(app, batch_id=batch_id, object_key=object_key,
                                       expected=expected_hash, found=found_hash)
                cold_archive, _ = await asyncio.wait_for(
                    asyncio.to_thread(_read_object, app.state.minio[reference_node], object_key), timeout=2.5)
                version = await asyncio.wait_for(
                    asyncio.to_thread(_restore_n1, app.state.minio["n1"], object_key,
                                      cold_archive, expected_hash), timeout=3.0)
                now = datetime.now(timezone.utc)
                async with app.state.db.connection(timeout=5) as conn:
                    async with conn.transaction():
                        cur = await conn.execute(
                            "SELECT storage FROM custody WHERE batch_id=%s FOR UPDATE", (batch_id,))
                        current = await cur.fetchone()
                        latest_storage = current[0] if current and isinstance(current[0], dict) else dict(current[0] or {}) if current else {}
                        latest_storage["n1"] = {"key": object_key, "version_id": version, "sha256": expected_hash,
                                         "manifest_key": manifest_key, "synced_at": now.isoformat().replace("+00:00", "Z")}
                        await conn.execute("UPDATE custody SET storage=%s,integrity_status='restored',last_verified_at=%s WHERE batch_id=%s",
                                           (Jsonb(latest_storage), now, batch_id))
                        await conn.execute(
                            "UPDATE integrity_incidents SET status='restored',resolved_at=now() WHERE batch_id=%s AND object_key=%s AND status='open'",
                            (batch_id, object_key),
                        )
                        await audit_append(conn, action="restore", result="success",
                                           details={"batch_id": batch_id, "source": reference_node, "target": "n1",
                                                    "object_key": object_key, "sha256": expected_hash})
                app.state.metrics.audit_entries.labels(action="restore", result="success").inc()
                app.state.metrics.restorations.labels(source=reference_node, target="n1").inc()
                restored_count += 1
            else:
                async with app.state.db.connection(timeout=2) as conn:
                    await conn.execute(
                        "UPDATE custody SET integrity_status=CASE WHEN integrity_status='restored' THEN 'restored' ELSE 'valid' END,last_verified_at=now() WHERE batch_id=%s",
                        (batch_id,),
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - degraded dependencies are retried on next interval
            errors += 1
            # When N2 is down, defer verification; never trust N1 as its own reference.
            if type(exc).__name__ in {"TimeoutError", "MaxRetryError", "NewConnectionError"}:
                continue

    app.state.metrics.integrity_last_verification.set(time.time())
    app.state.metrics.integrity_verification_seconds.observe(time.perf_counter() - started)
    return {"checked": checked, "restored": restored_count, "errors": errors,
            "custody_chain_valid": custody_valid, "audit_chain_valid": audit_valid,
            "duration_seconds": round(time.perf_counter() - started, 4)}


async def integrity_worker(app: Any) -> None:
    interval = max(1, min(int(app.state.settings.integrity_interval_s), 10))
    while True:
        try:
            await run_integrity_check(app)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(interval)
