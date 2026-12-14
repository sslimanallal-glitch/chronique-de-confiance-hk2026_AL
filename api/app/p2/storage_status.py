"""Real-time MinIO status response matching storage-status.schema.json."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from minio.commonconfig import COMPLIANCE
from minio.objectlockconfig import DAYS

from app.p2.replication import BUCKET, NODES


def _node_snapshot(client: Any, node: str, retention_days: int) -> dict[str, Any]:
    if not client.bucket_exists(BUCKET):
        return {"healthy": False, "object_count": 0, "version_count": 0, "size_bytes": 0,
                "object_lock_mode": "COMPLIANCE" if node in ("n2", "n3") else None}
    objects = list(client.list_objects(BUCKET, recursive=True, include_version=True))
    names = {obj.object_name for obj in objects}
    result: dict[str, Any] = {"healthy": True, "object_count": len(names),
                              "version_count": len(objects), "size_bytes": sum(int(obj.size or 0) for obj in objects),
                              "object_lock_mode": None}
    if node == "n1":
        result["healthy"] = getattr(client.get_bucket_versioning(BUCKET), "status", None) == "Enabled"
    else:
        config = client.get_object_lock_config(BUCKET)
        result["object_lock_mode"] = config.mode if config.mode == COMPLIANCE else None
        duration = getattr(config, "duration", None)
        result["healthy"] = bool(config.mode == COMPLIANCE and duration is not None
                                  and duration[1] == DAYS and int(duration[0]) >= retention_days)
    return result


async def get_storage_status(app: Any) -> dict[str, Any]:
    async def check(node: str) -> dict[str, Any]:
        try:
            values = await asyncio.wait_for(asyncio.to_thread(
                _node_snapshot, app.state.minio[node], node, app.state.settings.worm_retention_days), timeout=3.0)
        except Exception:  # noqa: BLE001
            values = {"healthy": False, "object_count": 0, "version_count": 0, "size_bytes": 0,
                      "object_lock_mode": None}
        lag = 0.0
        try:
            async with app.state.db.connection(timeout=1) as conn:
                cur = await conn.execute(
                    "SELECT COALESCE(extract(epoch FROM now()-min(created_at)),0) FROM archive_outbox "
                    "WHERE status <> 'completed' AND COALESCE(node_status->>%s,'pending') <> 'ok'", (node,))
                lag = float((await cur.fetchone())[0] or 0)
        except Exception:
            lag = 0.0
        values["replication_lag_seconds"] = max(0.0, lag)
        try:
            async with app.state.db.connection(timeout=1) as conn:
                cur = await conn.execute(
                    "SELECT max((storage->%s->>'synced_at')::timestamptz) FROM custody WHERE storage ? %s",
                    (node, node))
                last = (await cur.fetchone())[0]
            values["last_sync_at"] = last.isoformat().replace("+00:00", "Z") if last else None
        except Exception:
            values["last_sync_at"] = None
        app.state.metrics.storage_healthy.labels(node=node).set(1 if values["healthy"] else 0)
        app.state.metrics.replication_lag.labels(node=node).set(values["replication_lag_seconds"])
        return values
    nodes = await asyncio.gather(*(check(node) for node in NODES))
    return {"timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "nodes": dict(zip(NODES, nodes))}
