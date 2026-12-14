"""Durable outbox replication to N1/N2/N3 MinIO nodes."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import time
from datetime import datetime, timezone
from typing import Any

from minio.error import S3Error
from psycopg.types.json import Jsonb

BUCKET = "logs"
NODES = ("n1", "n2", "n3")


def _read_object(client: Any, key: str) -> tuple[bytes, str | None]:
    obj = client.get_object(BUCKET, key)
    try:
        data = obj.read()
        version_id = getattr(obj, "version_id", None)
        return data, version_id
    finally:
        obj.close()
        obj.release_conn()


def _missing_object(exc: Exception) -> bool:
    return isinstance(exc, S3Error) and exc.code in {
        "NoSuchKey", "NoSuchObject", "NoSuchVersion"
    }


def _put_bytes(client: Any, key: str, data: bytes) -> str | None:
    result = client.put_object(BUCKET, key, io.BytesIO(data), length=len(data),
                               content_type="application/json")
    return getattr(result, "version_id", None)


def _ensure_object(client: Any, key: str, data: bytes, expected_hash: str, *, allow_new_version: bool) -> str | None:
    try:
        existing, version = _read_object(client, key)
        if hashlib.sha256(existing).hexdigest() == expected_hash:
            return version
        if not allow_new_version:
            raise RuntimeError("immutable object differs from expected bytes")
    except Exception as exc:
        if not _missing_object(exc):
            # A missing bucket is an availability failure, not a request to create one.
            if isinstance(exc, S3Error) and exc.code in {"NoSuchKey", "NoSuchObject", "NoSuchVersion"}:
                pass
            else:
                raise
    version = _put_bytes(client, key, data)
    # Read-after-write verification: never mark a replica complete on HTTP success alone.
    written, verified_version = _read_object(client, key)
    if hashlib.sha256(written).hexdigest() != expected_hash:
        raise RuntimeError("read-after-write hash mismatch")
    return verified_version or version


def replicate_one(client: Any, *, object_key: str, archive: bytes, archive_sha: str,
                  manifest_key: str, manifest: bytes, manifest_sha: str, node: str) -> dict[str, Any]:
    object_version = _ensure_object(client, object_key, archive, archive_sha, allow_new_version=(node == "n1"))
    manifest_version = _ensure_object(client, manifest_key, manifest, manifest_sha, allow_new_version=(node == "n1"))
    return {"key": object_key, "version_id": object_version, "sha256": archive_sha,
            "manifest_key": manifest_key, "manifest_version_id": manifest_version,
            "manifest_sha256": manifest_sha,
            "synced_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}


async def claim_outbox(app: Any) -> dict[str, Any] | None:
    async with app.state.db.connection(timeout=3) as conn:
        async with conn.transaction():
            cur = await conn.execute(
                "SELECT id,batch_id,object_key,archive_bytes,manifest_bytes,archive_sha256,manifest_sha256,node_status,attempts "
                "FROM archive_outbox WHERE (status='pending' AND next_attempt_at <= now()) "
                "OR (status='processing' AND locked_at < now() - interval '30 seconds') "
                "ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED"
            )
            row = await cur.fetchone()
            if not row:
                return None
            await conn.execute(
                "UPDATE archive_outbox SET status='processing',locked_at=now(),attempts=attempts+1,updated_at=now() WHERE id=%s",
                (row[0],),
            )
            return {"id": row[0], "batch_id": str(row[1]), "object_key": row[2],
                    "archive": bytes(row[3]) if row[3] is not None else b"",
                    "manifest": bytes(row[4]) if row[4] is not None else b"",
                    "archive_sha": row[5], "manifest_sha": row[6],
                    "node_status": row[7] if isinstance(row[7], dict) else dict(row[7] or {}),
                    "attempts": int(row[8]) + 1}


async def _process_item(app: Any, item: dict[str, Any]) -> None:
    status = dict(item["node_status"])
    results: dict[str, dict[str, Any]] = {}
    archive = item["archive"]
    manifest = item["manifest"]
    manifest_key = f"manifests/{item['batch_id']}.json"
    if not archive or not manifest:
        # A completed row should never be claimed; treat empty payload as an explicit error.
        for node in NODES:
            if status.get(node) != "ok":
                status[node] = "failed"
        async with app.state.db.connection(timeout=3) as conn:
            await conn.execute(
                "UPDATE archive_outbox SET status='pending',node_status=%s,last_error='outbox payload missing',locked_at=NULL,next_attempt_at=now()+interval '5 seconds',updated_at=now() WHERE id=%s",
                (Jsonb(status), item["id"]),
            )
        return

    for node in NODES:
        if status.get(node) == "ok":
            continue
        try:
            started = time.perf_counter()
            result = await asyncio.wait_for(asyncio.to_thread(
                replicate_one, app.state.minio[node], object_key=item["object_key"], archive=archive,
                archive_sha=item["archive_sha"], manifest_key=manifest_key, manifest=manifest,
                manifest_sha=item["manifest_sha"], node=node), timeout=4.0)
            status[node] = "ok"
            results[node] = result
            app.state.metrics.replication_writes.labels(node=node, result="ok").inc()
            app.state.metrics.replication_lag.labels(node=node).set(max(0.0, time.perf_counter() - started))
        except Exception as exc:  # noqa: BLE001 - keep error details out of logs/DB
            status[node] = "failed"
            app.state.metrics.replication_writes.labels(node=node, result="failed").inc()
            app.state.metrics.storage_healthy.labels(node=node).set(0)
            results[node] = {"error": type(exc).__name__}

    completed = all(status.get(node) == "ok" for node in NODES)
    delay = min(5, max(1, 0.5 * (2 ** min(item["attempts"], 4))))
    async with app.state.db.connection(timeout=5) as conn:
        async with conn.transaction():
            cur = await conn.execute("SELECT storage FROM custody WHERE batch_id=%s FOR UPDATE", (item["batch_id"],))
            row = await cur.fetchone()
            storage = row[0] if row and isinstance(row[0], dict) else dict(row[0] or {}) if row else {}
            for node, value in results.items():
                if "error" not in value:
                    storage[node] = value
            await conn.execute("UPDATE custody SET storage=%s WHERE batch_id=%s", (Jsonb(storage), item["batch_id"]))
            await conn.execute(
                "UPDATE archive_outbox SET node_status=%s,status=%s,last_error=%s,locked_at=NULL,"
                "next_attempt_at=now()+(%s * interval '1 second'),updated_at=now() WHERE id=%s",
                (Jsonb(status), "completed" if completed else "pending",
                 None if completed else "one or more replicas unavailable", 0 if completed else delay, item["id"]),
            )
            if completed:
                # Once all durable copies and manifests are verified, the outbox payload is no longer needed.
                await conn.execute("UPDATE archive_outbox SET archive_bytes=''::bytea,manifest_bytes=''::bytea WHERE id=%s", (item["id"],))


async def refresh_replication_metrics(app: Any) -> None:
    try:
        async with app.state.db.connection(timeout=2) as conn:
            for node in NODES:
                cur = await conn.execute(
                    "SELECT count(*), COALESCE(extract(epoch FROM (now()-min(created_at))),0) "
                    "FROM archive_outbox WHERE status <> 'completed' AND COALESCE(node_status->>%s,'pending') <> 'ok'",
                    (node,),
                )
                count, lag = await cur.fetchone()
                app.state.metrics.replication_pending.labels(node=node).set(count)
                app.state.metrics.replication_lag.labels(node=node).set(float(lag or 0))
    except Exception:  # noqa: BLE001
        return


async def replication_worker(app: Any) -> None:
    last_metrics_refresh = 0.0
    while True:
        try:
            # Avoid eight idle database polls: claim one row first, then fan out only
            # when work exists. SKIP LOCKED keeps parallel claims disjoint.
            first = await claim_outbox(app)
            items = [first] if first else []
            if first:
                items.extend(item for item in await asyncio.gather(
                    *(claim_outbox(app) for _ in range(7))) if item)
                await asyncio.gather(*(_process_item(app, item) for item in items), return_exceptions=True)
                await asyncio.sleep(0.01)
            else:
                await asyncio.sleep(0.1)
            if time.monotonic() - last_metrics_refresh >= 1.0:
                await refresh_replication_metrics(app)
                last_metrics_refresh = time.monotonic()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - worker must survive transient DB/MinIO outages
            await asyncio.sleep(0.1)
