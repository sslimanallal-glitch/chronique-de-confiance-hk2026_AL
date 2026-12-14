"""Append-only, hash-chained access audit helpers."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from psycopg.types.json import Jsonb

from app import hklib

GENESIS = hklib.GENESIS_HASH
AUDIT_LOCK_ID = 2026121502


def _audit_content(*, at: str, action: str, role: str | None, case_id: str | None,
                   reason: str | None, result: str, details: dict[str, Any]) -> bytes:
    return hklib.canonical_json({"at": at, "action": action, "role": role,
                                 "case_id": case_id, "reason": reason,
                                 "result": result, "details": details})


async def audit_append(conn: Any, *, action: str, result: str, role: str | None = None,
                       case_id: str | None = None, reason: str | None = None,
                       details: dict[str, Any] | None = None) -> str:
    """Append an audit row in the caller's transaction and return its hash."""
    details = details or {}
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_ID,))
    cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    row = await cur.fetchone()
    previous = row[0] if row else GENESIS
    at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    content = _audit_content(at=at, action=action, role=role, case_id=case_id,
                             reason=reason, result=result, details=details)
    current = hashlib.sha256(previous.encode("ascii") + content).hexdigest()
    await conn.execute(
        "INSERT INTO audit_log(at,action,role,case_id,reason,result,details,previous_hash,current_hash) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (at, action, role, case_id, reason, result, Jsonb(details), previous, current),
    )
    return current


async def verify_audit_chain(conn: Any) -> bool:
    cur = await conn.execute(
        "SELECT at,action,role,case_id,reason,result,details,previous_hash,current_hash "
        "FROM audit_log ORDER BY seq"
    )
    previous = GENESIS
    async for row in cur:
        at_value = row[0]
        at_text = (at_value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
                   if hasattr(at_value, "astimezone") else str(at_value))
        details = row[6] if isinstance(row[6], dict) else dict(row[6] or {})
        content = _audit_content(at=at_text, action=row[1], role=row[2], case_id=row[3],
                                 reason=row[4], result=row[5], details=details)
        if row[7] != previous:
            return False
        expected = hashlib.sha256(previous.encode("ascii") + content).hexdigest()
        if expected != row[8]:
            return False
        previous = row[8]
    return True
