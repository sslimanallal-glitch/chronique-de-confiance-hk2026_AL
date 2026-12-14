"""HK 2026 — Chronique de confiance. Full API P1 + P2 implementation."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import time
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg_pool import AsyncConnectionPool
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from app import hklib
from app.p2.archive import parse_json_object
from app.p2.audit import audit_append, verify_audit_chain
from app.p2.crypto import CryptoError, decrypt_personal, get_active_subject_key
from app.p2.integrity import integrity_worker, run_integrity_check, verify_custody_chain
from app.p2.privacy import pseudonymize
from app.p2.replication import BUCKET, NODES, _read_object, replication_worker
from app.p2.services import AlreadyAccepted, persist_accepted_batch
from app.p2.storage_status import get_storage_status
from app.p2.validation import StructureError, validate_batch

MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: make_conninfo(
        host="hot",
        dbname=os.environ.get("HK_DB_NAME", "hk2026"),
        user=os.environ.get("HK_DB_USER", "hk2026"),
        password=os.environ.get("HK_DB_PASSWORD", ""),
    ))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))

    def validate(self) -> None:
        required = {
            "HK_GENERATOR_PUBLIC_KEY_B64": self.generator_public_key_b64,
            "HK_GENERATOR_KEY_FINGERPRINT": self.generator_key_fingerprint,
            "HK_JURY_TOKEN": self.jury_token,
            "HK_APPROVAL_A": self.approval_a,
            "HK_APPROVAL_B": self.approval_b,
            "HK_HMAC_KEY": self.hmac_key,
            "HK_MASTER_KEY": self.master_key,
            "HK_DB_PASSWORD": os.environ.get("HK_DB_PASSWORD", ""),
            "HK_GRAFANA_ADMIN_PASSWORD": os.environ.get("HK_GRAFANA_ADMIN_PASSWORD", ""),
            "HK_MINIO_ROOT_USER": self.minio_user,
            "HK_MINIO_ROOT_PASSWORD": self.minio_password,
        }
        invalid = [name for name, value in required.items()
                   if not value or value.strip().lower().startswith("change-me")]
        if invalid:
            raise RuntimeError("missing or insecure HK configuration: " + ", ".join(invalid))
        if len(self.hmac_key.encode("utf-8")) < 16 or len(self.master_key.encode("utf-8")) < 16:
            raise RuntimeError("HK_HMAC_KEY and HK_MASTER_KEY must each contain at least 16 UTF-8 bytes")
        if any(len(value.encode("utf-8")) < 16 for value in
               (self.jury_token, self.approval_a, self.approval_b,
                os.environ.get("HK_DB_PASSWORD", ""), os.environ.get("HK_GRAFANA_ADMIN_PASSWORD", ""),
                self.minio_password)):
            raise RuntimeError("jury token, approvals and service passwords must each contain at least 16 UTF-8 bytes")
        if len({self.jury_token, self.approval_a, self.approval_b}) != 3 or self.approval_a == self.approval_b:
            raise RuntimeError("HK_JURY_TOKEN, HK_APPROVAL_A and HK_APPROVAL_B must be distinct")
        if len(self.generator_key_fingerprint) != 64 or any(c not in "0123456789abcdef" for c in self.generator_key_fingerprint):
            raise RuntimeError("HK_GENERATOR_KEY_FINGERPRINT must be 64 lowercase hexadecimal characters")
        try:
            hklib.load_public_key(self.generator_public_key_b64)
            actual_fingerprint = hklib.key_fingerprint(self.generator_public_key_b64)
        except Exception as exc:
            raise RuntimeError("HK_GENERATOR_PUBLIC_KEY_B64 is not a valid DER public key in Base64") from exc
        if not hmac.compare_digest(actual_fingerprint, self.generator_key_fingerprint):
            raise RuntimeError("HK_GENERATOR_PUBLIC_KEY_B64 does not match HK_GENERATOR_KEY_FINGERPRINT")
        if self.worm_retention_days < 365:
            raise RuntimeError("HK_WORM_RETENTION_DAYS must be at least 365")
        if not 1 <= self.integrity_interval_s <= 10:
            raise RuntimeError("HK_INTEGRITY_INTERVAL_SECONDS must be between 1 and 10")


class metrics:  # noqa: N801
    logs_received = Counter("hk_logs_received_total", "Événements reçus avant contrôles")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et persistés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram("hk_ingestion_seconds", "Réception -> écriture durable Hot",
                                   buckets=(.005, .01, .02, .03, .05, .075, .1, .15, .25, .5, 1, 2.5))
    pow_validations = Counter("hk_pow_validations_total", "Contrôles PoW", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW côté serveur")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "Disponibilité du stockage", ["node"])
    integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Dernière vérification Unix")
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram("hk_http_request_duration_seconds", "Durée HTTP", ["route"],
                              buckets=(.005, .01, .025, .05, .1, .25, .5, 1, 2, 5))
    build_info = Gauge("hk_build_info", "Identité du rendu", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons custody")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets actifs ou effacés", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents ouverts")
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements dans la fenêtre glissante 1s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets vérifiés")
    integrity_verification_seconds = Histogram("hk_integrity_verification_duration_seconds", "Durée du vérificateur",
                                               buckets=(.05, .1, .25, .5, 1, 2, 5, 10))
    chain_valid = Gauge("hk_chain_valid", "Intégrité de chaîne", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Entrées d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Refus forensiques", ["reason"])


def init_metrics() -> None:
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
    for result in ("valid", "invalid"):
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.storage_healthy.labels(node=node).set(0)
        metrics.replication_lag.labels(node=node).set(0)
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for action in ("forensic_search", "forensic_decrypt", "forensic_denied", "export", "erase",
                   "integrity_incident", "restore"):
        for result in ("allowed", "denied", "success", "failed", "detected"):
            metrics.audit_entries.labels(action=action, result=result)
    for chain in ("custody", "audit"):
        metrics.chain_valid.labels(chain=chain).set(0)
    metrics.pow_difficulty.set(6)
    metrics.pow_window_events.set(0)
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "2026-al")).set(1)


async def check_hot(app: FastAPI) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=.8) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        def probe() -> bool:
            client = app.state.minio[node]
            if not client.bucket_exists(BUCKET):
                return False
            if node == "n1":
                return getattr(client.get_bucket_versioning(BUCKET), "status", None) == "Enabled"
            from minio.commonconfig import COMPLIANCE as LOCK_COMPLIANCE
            from minio.objectlockconfig import DAYS
            config = client.get_object_lock_config(BUCKET)
            duration = getattr(config, "duration", None)
            return (config.mode == LOCK_COMPLIANCE and duration is not None
                    and duration[1] == DAYS and int(duration[0]) >= app.state.settings.worm_retention_days)
        ok = await asyncio.wait_for(asyncio.to_thread(probe), timeout=.8)
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": "healthy" if ok else "unhealthy",
                "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    "(SELECT count(*) FROM subject_keys WHERE wrapped_key IS NOT NULL AND destroyed_at IS NULL),"
                    "(SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    "(SELECT count(*) FROM integrity_incidents WHERE status='open')")
                chain_len, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(chain_len)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    settings.validate()
    app.state.settings = settings
    app.state.metrics = metrics
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=15, open=False)
    await app.state.db.open(wait=False)
    app.state.minio = {node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user,
                                   secret_key=settings.minio_password, secure=False) for node in NODES}
    app.state.pow_window = deque()
    app.state.pow_window_lock = asyncio.Lock()
    init_metrics()
    tasks = [asyncio.create_task(storage_watch(app)), asyncio.create_task(db_watch(app)),
             asyncio.create_task(replication_worker(app)), asyncio.create_task(integrity_worker(app))]
    yield
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    checks = await asyncio.gather(check_hot(request.app),
                                  *(check_minio(request.app, node) for node in NODES))
    hot, *nodes = checks
    deps = {"hot": hot, **dict(zip(NODES, nodes))}
    if hot["status"] != "healthy":
        status, code = "unhealthy", 503
    elif all(x["status"] == "healthy" for x in deps.values()):
        status, code = "healthy", 200
    else:
        status, code = "degraded", 200
    return JSONResponse({"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                         "dependencies": deps}, status_code=code)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


async def record_rejection(request: Request, batch: Any, cause: str, code: int) -> JSONResponse:
    source_value = batch.get("source_module") if isinstance(batch, dict) else None
    source = source_value if isinstance(source_value, str) and 1 <= len(source_value) <= 64 else "unknown"
    ip = request.client.host if request.client else "unknown"
    sender = hklib.pseudonym(request.app.state.settings.hmac_key, f"{source}|{ip}", 16)
    batch_id = batch.get("batch_id") if isinstance(batch, dict) else None
    if not isinstance(batch_id, str):
        batch_id = None
    else:
        try:
            import uuid
            if str(uuid.UUID(batch_id)) != batch_id.lower():
                raise ValueError("non-canonical UUID")
        except ValueError:
            batch_id = None
    async with request.app.state.db.connection(timeout=3) as conn:
        await conn.execute("INSERT INTO rejections(batch_id,sender_pseudo,cause,http_code) VALUES (%s,%s,%s,%s)",
                           (batch_id, sender, cause, code))
    metrics.rejections.labels(cause=cause).inc()
    metrics.batches.labels(result="rejected").inc()
    return JSONResponse({"detail": f"batch rejected: {cause}", "cause": cause}, status_code=code)


async def required_pow_difficulty(app: FastAPI, event_count: int) -> int:
    now = time.monotonic()
    async with app.state.pow_window_lock:
        window = app.state.pow_window
        while window and now - window[0][0] > 1.0:
            window.popleft()
        window.append((now, event_count))
        total = sum(count for _, count in window)
    metrics.pow_window_events.set(total)
    difficulty = 6 if total <= 20000 else 8
    metrics.pow_difficulty.set(difficulty)
    return difficulty


MAX_BATCH_BODY_BYTES = 16 * 1024 * 1024


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


async def _read_batch_json(request: Request) -> Any:
    """Read a bounded JSON body so malformed oversized requests cannot exhaust memory."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_BATCH_BODY_BYTES:
                raise ValueError("batch body is too large")
        except ValueError as exc:
            raise ValueError("invalid or oversized content length") from exc
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BATCH_BODY_BYTES:
            raise ValueError("batch body is too large")
    return json.loads(bytes(body), object_pairs_hook=_reject_duplicate_json_keys)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    started = time.perf_counter()
    try:
        batch = await _read_batch_json(request)
    except Exception:
        return await record_rejection(request, {}, "structure", 422)
    if isinstance(batch, dict) and isinstance(batch.get("logs"), list):
        metrics.logs_received.inc(len(batch["logs"]))

    # 1. Official envelope and event schema.
    try:
        validate_batch(batch)
    except StructureError:
        return await record_rejection(request, batch, "structure", 422)

    # 2. Low-cost PoW against the ANNOUNCED payload hash; server picks 6 or 8 bits.
    required_bits = await required_pow_difficulty(request.app, len(batch["logs"]))
    if not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], required_bits):
        metrics.pow_validations.labels(result="invalid").inc()
        return await record_rejection(request, batch, "pow", 429)
    metrics.pow_validations.labels(result="valid").inc()

    # 3. Recalculate the canonical payload hash.
    if hklib.payload_hash(batch["logs"]) != batch["payload_hash"]:
        return await record_rejection(request, batch, "hash", 422)

    # 4. Only the organizer-provided generator fingerprint is trusted.
    try:
        fingerprint = hklib.key_fingerprint(batch["public_key"])
    except Exception:
        fingerprint = ""
    if not hmac.compare_digest(fingerprint.lower(), request.app.state.settings.generator_key_fingerprint):
        return await record_rejection(request, batch, "key", 403)

    # 5. ECDSA P-256/SHA-256 over the canonical logs array.
    try:
        public_key = hklib.load_public_key(batch["public_key"])
        signature_valid = hklib.verify_signature(public_key, batch["logs"], batch["signature"])
    except Exception:
        signature_valid = False
    if not signature_valid:
        return await record_rejection(request, batch, "signature", 403)

    # 6. Freshness window, inclusive at 120 seconds.
    created = datetime.fromisoformat(batch["created_at"].replace("Z", "+00:00"))
    if abs((datetime.now(timezone.utc) - created.astimezone(timezone.utc)).total_seconds()) > 120:
        return await record_rejection(request, batch, "clock", 422)

    # 7. Replay check. The persistence transaction repeats this under an advisory lock.
    async with request.app.state.db.connection(timeout=3) as conn:
        cur = await conn.execute("SELECT 1 FROM custody WHERE batch_id=%s", (batch["batch_id"],))
        if await cur.fetchone():
            return await record_rejection(request, batch, "replay", 409)

    try:
        result = await persist_accepted_batch(request.app, batch, required_bits)
    except AlreadyAccepted:
        return await record_rejection(request, batch, "replay", 409)
    except Exception as exc:  # noqa: BLE001 - no batch body or personal data in errors
        return JSONResponse({"detail": "temporary persistence failure", "error": type(exc).__name__}, status_code=503)

    for kind, count in result["redactions"].items():
        if count:
            metrics.secret_redactions.labels(kind=kind).inc(count)
    metrics.logs_accepted.inc(len(batch["logs"]))
    metrics.batches.labels(result="accepted").inc()
    metrics.ingestion_seconds.observe(time.perf_counter() - started)
    return JSONResponse({"status": "accepted", "batch_id": result["batch_id"],
                         "event_count": result["event_count"], "merkle_root": result["merkle_root"],
                         "custody_hash": result["custody_hash"], "archive_sha256": result["archive_sha256"],
                         "replication": "queued"}, status_code=202)


@app.get("/storage/status")
async def storage_status(request: Request):
    return await get_storage_status(request.app)


async def _require_jury(request: Request, authorization: str | None) -> bool:
    expected = f"Bearer {request.app.state.settings.jury_token}"
    return bool(request.app.state.settings.jury_token) and bool(authorization) and hmac.compare_digest(authorization, expected)


@app.get("/integrity/status")
async def integrity_status(request: Request):
    async with request.app.state.db.connection(timeout=3) as conn:
        cur = await conn.execute(
            "SELECT status,count(*) FROM integrity_incidents GROUP BY status ORDER BY status")
        states = {row[0]: row[1] async for row in cur}
        cur = await conn.execute("SELECT max(last_verified_at) FROM custody")
        last = (await cur.fetchone())[0]
        custody_ok = await verify_custody_chain(conn)
        audit_ok = await verify_audit_chain(conn)
    return {"last_verification": last.isoformat().replace("+00:00", "Z") if last else None,
            "incidents": states, "custody_chain_valid": custody_ok, "audit_chain_valid": audit_ok,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}


@app.post("/integrity/verify")
async def integrity_verify(request: Request, authorization: str | None = Header(default=None)):
    if not await _require_jury(request, authorization):
        return JSONResponse({"detail": "jury authorization required"}, status_code=403)
    result = await run_integrity_check(request.app)
    return {"status": "completed", **result}


async def _audit_denial(app: FastAPI, reason: str, *, action: str = "forensic_denied",
                        case_id: str | None = None, role: str | None = None) -> None:
    async with app.state.db.connection(timeout=3) as conn:
        async with conn.transaction():
            await audit_append(conn, action=action, result="denied", role=role, case_id=case_id,
                               details={"denial_reason": reason})
    metrics.audit_entries.labels(action=action, result="denied").inc()
    metrics.forensic_denials.labels(reason=reason).inc()
    metrics.forensic_access.labels(result="denied").inc()


async def _fetch_verified_archive_bundle(
    app: FastAPI, batch_id: str, expected_payload_hash: str, expected_merkle_root: str,
    storage_refs: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read archive + manifest from one replica and verify them before forensics use.

    N1 is never treated as its own integrity reference: the archive bytes must match
    the separately stored manifest hash, and the manifest must match custody.
    """
    object_key = f"batches/{batch_id}.json"
    manifest_key = f"manifests/{batch_id}.json"
    last_error: Exception | None = None
    for node in ("n2", "n3", "n1"):
        try:
            archive_raw, _ = await asyncio.wait_for(
                asyncio.to_thread(_read_object, app.state.minio[node], object_key), timeout=2)
            manifest_raw, _ = await asyncio.wait_for(
                asyncio.to_thread(_read_object, app.state.minio[node], manifest_key), timeout=2)
            manifest = json.loads(manifest_raw.decode("utf-8"))
            node_ref = (storage_refs or {}).get(node, {})
            if not isinstance(node_ref, dict):
                node_ref = {}
            expected_manifest_sha = node_ref.get("manifest_sha256")
            expected_archive_sha = node_ref.get("sha256")
            if expected_manifest_sha and hashlib.sha256(manifest_raw).hexdigest() != expected_manifest_sha:
                raise ValueError("manifest bytes differ from custody storage reference")
            if expected_archive_sha and hashlib.sha256(archive_raw).hexdigest() != expected_archive_sha:
                raise ValueError("archive bytes differ from custody storage reference")
            if not isinstance(manifest, dict) or manifest.get("format") != "hk2026-manifest-v1":
                raise ValueError("invalid archive manifest")
            if manifest.get("batch_id") != batch_id or manifest.get("object_key") != object_key:
                raise ValueError("archive manifest identity mismatch")
            if manifest.get("payload_hash") != expected_payload_hash:
                raise ValueError("archive payload hash differs from custody")
            if manifest.get("merkle_root") != expected_merkle_root:
                raise ValueError("archive Merkle root differs from custody")
            if hashlib.sha256(archive_raw).hexdigest() != manifest.get("archive_sha256"):
                raise ValueError("archive bytes differ from manifest hash")
            archive = parse_json_object(archive_raw)
            archive_batch = archive.get("batch")
            if not isinstance(archive_batch, dict) or archive_batch.get("batch_id") != batch_id:
                raise ValueError("archive batch identity mismatch")
            if archive_batch.get("payload_hash") != expected_payload_hash or archive_batch.get("merkle_root") != expected_merkle_root:
                raise ValueError("archive header differs from custody")
            leaves_raw = manifest.get("leaf_hashes")
            if not isinstance(leaves_raw, list) or not leaves_raw:
                raise ValueError("manifest leaf list is missing")
            leaves = [bytes.fromhex(str(value)) for value in leaves_raw]
            if any(len(value) != 32 for value in leaves) or hklib.merkle_root(leaves) != expected_merkle_root:
                raise ValueError("manifest Merkle leaves are invalid")
            if (len(archive.get("events", [])) != len(leaves)
                    or int(manifest.get("event_count", -1)) != len(leaves)
                    or int(archive_batch.get("event_count", -1)) != len(leaves)):
                raise ValueError("archive event count differs from manifest")
            return archive, manifest
        except Exception as exc:  # noqa: BLE001 - try another replica, retain only the error type
            last_error = exc
    raise RuntimeError("no archive replica passed integrity verification") from last_error


@app.get("/forensics/search")
async def forensics_search(
    request: Request,
    q: str,
    offset: int = Query(default=0),
    role: str | None = Header(default=None, alias="X-HK-Role"),
    case_id: str | None = Header(default=None, alias="X-HK-Case-ID"),
    reason: str | None = Header(default=None, alias="X-HK-Reason"),
    approval_a: str | None = Header(default=None, alias="X-HK-Approval-A"),
    approval_b: str | None = Header(default=None, alias="X-HK-Approval-B"),
):
    if role != "investigator":
        await _audit_denial(request.app, "role", case_id=case_id, role=role)
        return JSONResponse({"detail": "investigator role required"}, status_code=403)
    if not case_id or not case_id.strip():
        await _audit_denial(request.app, "case", case_id=case_id, role=role)
        return JSONResponse({"detail": "case ID required"}, status_code=403)
    if not reason or not (20 <= len(reason.strip()) <= 300):
        await _audit_denial(request.app, "reason", case_id=case_id, role=role)
        return JSONResponse({"detail": "reason must contain 20 to 300 characters"}, status_code=403)
    if not q or len(q) > 256:
        async with request.app.state.db.connection(timeout=3) as conn:
            async with conn.transaction():
                await audit_append(conn, action="forensic_search", result="failed", role=role,
                                   case_id=case_id, reason=reason,
                                   details={"failure": "invalid_query"})
        metrics.audit_entries.labels(action="forensic_search", result="failed").inc()
        return JSONResponse({"detail": "invalid query"}, status_code=422)
    if offset < 0 or offset >= 100:
        await _audit_denial(request.app, "export", case_id=case_id, role=role)
        return JSONResponse({"detail": "forensic page limit exceeded"}, status_code=403)

    async with request.app.state.db.connection(timeout=3) as conn:
        cur = await conn.execute(
            "SELECT i.log_id::text,i.batch_id::text,i.leaf_index,i.leaf_hash,i.subject_pseudo,"
            "i.src_ip_pseudo,i.dst_ip_pseudo,i.actor_pseudo,i.action,i.status,i.event_type,i.content_masked,"
            "c.source_module,c.received_at,c.signature_valid,c.integrity_status,c.storage,c.current_hash,c.payload_hash,c.merkle_root "
            "FROM archive_event_index i JOIN custody c ON c.batch_id=i.batch_id "
            "WHERE i.log_id::text=%s OR i.batch_id::text=%s OR i.src_ip_pseudo=%s OR i.dst_ip_pseudo=%s "
            "OR i.leaf_hash=%s OR c.current_hash=%s OR c.payload_hash=%s OR c.merkle_root=%s "
            "OR EXISTS (SELECT 1 FROM archive_outbox o WHERE o.batch_id=i.batch_id AND o.archive_sha256=%s) "
            "ORDER BY c.received_at DESC,i.leaf_index LIMIT 1 OFFSET %s",
            (q, q, q, q, q, q, q, q, q, offset),
        )
        row = await cur.fetchone()
        if not row:
            async with conn.transaction():
                await audit_append(conn, action="forensic_search", result="allowed", role=role,
                                   case_id=case_id, reason=reason,
                                   details={"query_fingerprint": hashlib.sha256(q.encode()).hexdigest(), "found": False})
            metrics.audit_entries.labels(action="forensic_search", result="allowed").inc()
            metrics.forensic_access.labels(result="allowed").inc()
            return JSONResponse({"detail": "no matching event"}, status_code=404)
        chain_valid = await verify_custody_chain(conn)

    log_id, batch_id = row[0], row[1]
    try:
        archive, manifest = await _fetch_verified_archive_bundle(
            request.app, batch_id, expected_payload_hash=row[18], expected_merkle_root=row[19],
            storage_refs=(row[16] if isinstance(row[16], dict) else dict(row[16] or {})))
    except Exception:
        async with request.app.state.db.connection(timeout=3) as conn:
            async with conn.transaction():
                await audit_append(conn, action="forensic_search", result="failed", role=role,
                                   case_id=case_id, reason=reason,
                                   details={"query_fingerprint": hashlib.sha256(q.encode()).hexdigest(),
                                            "failure": "archive_integrity_or_availability"})
        metrics.audit_entries.labels(action="forensic_search", result="failed").inc()
        return JSONResponse({"detail": "no archive replica passed integrity verification"}, status_code=503)

    archived_events = archive.get("events", [])
    event_index = int(row[2])
    archived_event = archived_events[event_index] if isinstance(archived_events, list) and 0 <= event_index < len(archived_events) else {}
    if not isinstance(archived_event, dict) or archived_event.get("log_id") != log_id:
        async with request.app.state.db.connection(timeout=3) as conn:
            async with conn.transaction():
                await audit_append(conn, action="forensic_search", result="failed", role=role,
                                   case_id=case_id, reason=reason,
                                   details={"query_fingerprint": hashlib.sha256(q.encode()).hexdigest(),
                                            "failure": "archive_event_index_mismatch"})
        metrics.audit_entries.labels(action="forensic_search", result="failed").inc()
        return JSONResponse({"detail": "archive event index does not match the forensic record"}, status_code=503)
    event_content: dict[str, Any] = {
        "log_id": log_id, "timestamp": str(archived_event.get("timestamp", "")),
        "source_type": archived_event.get("source_type"),
        "source_node": archived_event.get("source_node"),
        "src_ip_pseudo": row[5], "dst_ip_pseudo": row[6], "subject_pseudo": row[4],
        "actor_pseudo": row[7], "action": row[8], "status": row[9], "event_type": row[10],
        "content_masked": row[11],
    }
    have_a = bool(approval_a) and bool(request.app.state.settings.approval_a) and hmac.compare_digest(approval_a, request.app.state.settings.approval_a)
    have_b = bool(approval_b) and bool(request.app.state.settings.approval_b) and hmac.compare_digest(approval_b, request.app.state.settings.approval_b)
    if (approval_a or approval_b) and not (have_a and have_b):
        await _audit_denial(request.app, "approval", case_id=case_id, role=role, action="forensic_decrypt")
    elif have_a and have_b:
        encrypted = next((item for item in archive.get("personal_encrypted", []) if item.get("log_id") == log_id), None)
        decrypt_result = "failed"
        decrypt_details: dict[str, Any] = {"log_id": log_id, "subject_pseudo": row[4]}
        if encrypted:
            async with request.app.state.db.connection(timeout=3) as conn:
                async with conn.transaction():
                    # Keep the key row locked until decryption completes so a concurrent
                    # crypto-erasure cannot race with an in-flight key read.
                    try:
                        dek = await get_active_subject_key(conn, request.app.state.settings.master_key,
                                                           row[4], encrypted["key_ref"])
                        if dek:
                            personal = decrypt_personal(dek, batch_id=batch_id, log_id=log_id,
                                                        key_ref=encrypted["key_ref"], encrypted=encrypted)
                            event_content["personal_fields"] = personal
                            decrypt_result = "allowed"
                        else:
                            decrypt_details["failure"] = "key_unavailable_or_erased"
                    except CryptoError:
                        decrypt_details["failure"] = "cryptographic_verification_failed"
                    await audit_append(conn, action="forensic_decrypt", result=decrypt_result, role=role,
                                       case_id=case_id, reason=reason, details=decrypt_details)
        else:
            async with request.app.state.db.connection(timeout=3) as conn:
                async with conn.transaction():
                    decrypt_details["failure"] = "encrypted_personal_record_missing"
                    await audit_append(conn, action="forensic_decrypt", result="failed", role=role,
                                       case_id=case_id, reason=reason, details=decrypt_details)
        metrics.audit_entries.labels(action="forensic_decrypt", result=decrypt_result).inc()

    leaves_raw = manifest.get("leaf_hashes", [])
    try:
        leaves = [bytes.fromhex(value) for value in leaves_raw]
        leaf_hash = row[3]
        siblings = hklib.merkle_proof(leaves, int(row[2]))
        proof_valid = hklib.verify_merkle_proof(leaf_hash, siblings, manifest["merkle_root"])
    except Exception:
        leaf_hash, siblings, proof_valid = row[3], [], False
    storage = row[16] if isinstance(row[16], dict) else dict(row[16] or {})
    nodes = [node for node in NODES if isinstance(storage.get(node), dict) and storage[node].get("sha256")]
    proof = {
        "query": q,
        "log": {"log_id": log_id, "content": json.dumps(event_content, ensure_ascii=False, separators=(",", ":"))},
        "merkle_proof": {"leaf_hash": leaf_hash, "siblings": siblings,
                         "root": manifest.get("merkle_root", row[19]), "valid": bool(proof_valid)},
        "custody": {"batch_id": batch_id, "source_module": row[12],
                    "received_at": row[13].isoformat().replace("+00:00", "Z"),
                    "storage_nodes": nodes, "chain_valid": bool(chain_valid),
                    "signature_valid": bool(row[14]),
                    "integrity_status": row[15] if row[15] in ("pending", "valid", "corrupt", "restored", "failed", "erased") else "pending"},
    }
    async with request.app.state.db.connection(timeout=3) as conn:
        async with conn.transaction():
            await audit_append(conn, action="forensic_search", result="allowed", role=role,
                               case_id=case_id, reason=reason,
                               details={"query_fingerprint": hashlib.sha256(q.encode()).hexdigest(),
                                        "log_id": log_id, "decrypted": bool(have_a and have_b and "personal_fields" in event_content)})
    metrics.audit_entries.labels(action="forensic_search", result="allowed").inc()
    metrics.forensic_access.labels(result="allowed").inc()
    return proof


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(
    subject_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
    approval_a: str | None = Header(default=None, alias="X-HK-Approval-A"),
    approval_b: str | None = Header(default=None, alias="X-HK-Approval-B"),
):
    settings = request.app.state.settings
    if not await _require_jury(request, authorization) or not approval_a or not approval_b \
            or not hmac.compare_digest(approval_a, settings.approval_a) \
            or not hmac.compare_digest(approval_b, settings.approval_b):
        metrics.privacy_erasure.labels(result="failed").inc()
        async with request.app.state.db.connection(timeout=3) as conn:
            async with conn.transaction():
                await audit_append(conn, action="erase", result="failed",
                                   details={"denial_reason": "approval"})
        metrics.audit_entries.labels(action="erase", result="failed").inc()
        return JSONResponse({"detail": "jury token and both approvals required"}, status_code=403)
    subject_pseudo = pseudonymize(settings.hmac_key, subject_id)
    async with request.app.state.db.connection(timeout=5) as conn:
        async with conn.transaction():
            cur = await conn.execute(
                "SELECT key_ref,wrapped_key,destroyed_at FROM subject_keys WHERE subject_pseudo=%s FOR UPDATE",
                (subject_pseudo,),
            )
            row = await cur.fetchone()
            if not row or row[1] is None or row[2] is not None:
                await audit_append(conn, action="erase", result="failed",
                                   details={"subject_pseudo": subject_pseudo, "denial_reason": "no_active_key"})
                metrics.audit_entries.labels(action="erase", result="failed").inc()
                metrics.privacy_erasure.labels(result="failed").inc()
                return JSONResponse({"detail": "active subject key not found"}, status_code=404)
            key_ref = str(row[0])
            await conn.execute("UPDATE subject_keys SET wrapped_key=NULL,destroyed_at=now() WHERE subject_pseudo=%s",
                               (subject_pseudo,))
            erased_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            proof_body = hklib.canonical_json({"subject_pseudo": subject_pseudo, "key_ref": key_ref, "erased_at": erased_at})
            proof_hash = hashlib.sha256(proof_body).hexdigest()
            await conn.execute(
                "INSERT INTO erasure_proofs(subject_pseudo,key_ref,erased_at,proof_hash,details) VALUES (%s,%s,%s,%s,%s)",
                (subject_pseudo, key_ref, erased_at, proof_hash, Jsonb({"algorithm": "AES-GCM-DEK-destruction"})),
            )
            await audit_append(conn, action="erase", result="success",
                               details={"subject_pseudo": subject_pseudo, "key_ref": key_ref, "proof_hash": proof_hash})
    metrics.privacy_erasure.labels(result="success").inc()
    metrics.audit_entries.labels(action="erase", result="success").inc()
    return {"status": "erased", "subject_pseudo": subject_pseudo, "key_ref": key_ref,
            "erased_at": erased_at, "proof_hash": proof_hash}


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    subject_pseudo = pseudonymize(request.app.state.settings.hmac_key, subject_id)
    async with request.app.state.db.connection(timeout=3) as conn:
        cur = await conn.execute("SELECT key_ref,wrapped_key,destroyed_at FROM subject_keys WHERE subject_pseudo=%s", (subject_pseudo,))
        row = await cur.fetchone()
    if not row:
        state = "unknown"
    elif row[1] is None and row[2] is not None:
        state = "erased"
    else:
        state = "active"
    # The contract requires a status only: do not disclose pseudonyms, key refs or dates.
    return {"state": state}


@app.get("/audit/access")
async def audit_access(
    request: Request,
    role: str | None = Header(default=None, alias="X-HK-Role"),
    case_id: str | None = Header(default=None, alias="X-HK-Case-ID"),
    reason: str | None = Header(default=None, alias="X-HK-Reason"),
    action: str | None = None,
    result: str | None = None,
    limit: int = 50,
    offset: int = 0,
):
    if role != "investigator":
        await _audit_denial(request.app, "role", role=role)
        return JSONResponse({"detail": "investigator role required"}, status_code=403)
    if limit < 1 or limit > 100 or offset < 0 or offset > 10000:
        await _audit_denial(request.app, "export", role=role)
        return JSONResponse({"detail": "audit export limit exceeded"}, status_code=403)
    conditions: list[str] = []
    args: list[Any] = []
    if action:
        conditions.append("action=%s")
        args.append(action)
    if result:
        conditions.append("result=%s")
        args.append(result)
    where = (" WHERE " + " AND ".join(conditions)) if conditions else ""
    async with request.app.state.db.connection(timeout=3) as conn:
        cur = await conn.execute(
            "SELECT seq,at,action,role,case_id,reason,result,details,previous_hash,current_hash FROM audit_log" +
            where + " ORDER BY seq DESC LIMIT %s OFFSET %s", (*args, limit, offset))
        rows = await cur.fetchall()
        async with conn.transaction():
            await audit_append(conn, action="export", result="allowed", role=role,
                               case_id=case_id, reason=reason,
                               details={"resource": "audit_log", "filter_action": action,
                                        "filter_result": result, "limit": limit,
                                        "offset": offset, "returned": len(rows)})
        metrics.audit_entries.labels(action="export", result="allowed").inc()
        chain_ok = await verify_audit_chain(conn)
    metrics.chain_valid.labels(chain="audit").set(1 if chain_ok else 0)
    return {"items": [{"seq": r[0], "at": r[1].isoformat().replace("+00:00", "Z"), "action": r[2],
                       "role": r[3], "case_id": r[4], "reason": r[5], "result": r[6],
                       "details": r[7], "previous_hash": r[8], "current_hash": r[9]} for r in rows],
            "limit": limit, "offset": offset, "chain_valid": chain_ok}
