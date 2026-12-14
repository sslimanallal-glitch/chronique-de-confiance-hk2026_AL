"""Per-subject AES-GCM encryption and crypto-erasure key lifecycle."""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import hklib


class CryptoError(Exception):
    """Raised for key wrapping, unwrapping or authenticated decryption failures."""


@dataclass(frozen=True)
class SubjectKey:
    subject_pseudo: str
    key_ref: str
    dek: bytes


def _master_key(master_secret: str) -> bytes:
    if not master_secret or len(master_secret.encode("utf-8")) < 16:
        raise CryptoError("HK_MASTER_KEY must contain at least 16 UTF-8 bytes")
    return hashlib.sha256(b"HK2026-KEK-v1\0" + master_secret.encode("utf-8")).digest()


def wrap_dek(master_secret: str, subject_pseudo: str, key_ref: str, dek: bytes) -> bytes:
    nonce = __import__("os").urandom(12)
    aad = f"hk2026:dek:{subject_pseudo}:{key_ref}".encode("utf-8")
    ciphertext = AESGCM(_master_key(master_secret)).encrypt(nonce, dek, aad)
    return nonce + ciphertext


def unwrap_dek(master_secret: str, subject_pseudo: str, key_ref: str, wrapped: bytes) -> bytes:
    if len(wrapped) < 12 + 16:
        raise CryptoError("wrapped DEK is truncated")
    aad = f"hk2026:dek:{subject_pseudo}:{key_ref}".encode("utf-8")
    try:
        return AESGCM(_master_key(master_secret)).decrypt(wrapped[:12], wrapped[12:], aad)
    except Exception as exc:  # cryptography raises InvalidTag; do not leak details
        raise CryptoError("unable to unwrap subject key") from exc


def encrypt_personal(dek: bytes, *, batch_id: str, log_id: str, key_ref: str,
                     personal: dict[str, str]) -> dict[str, str]:
    nonce = __import__("os").urandom(12)
    aad = f"hk2026:event:{batch_id}:{log_id}:{key_ref}".encode("utf-8")
    plaintext = hklib.canonical_json(personal)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return {"key_ref": key_ref, "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii")}


def decrypt_personal(dek: bytes, *, batch_id: str, log_id: str, key_ref: str,
                     encrypted: dict[str, str]) -> dict[str, str]:
    aad = f"hk2026:event:{batch_id}:{log_id}:{key_ref}".encode("utf-8")
    try:
        raw = AESGCM(dek).decrypt(base64.b64decode(encrypted["nonce"], validate=True),
                                  base64.b64decode(encrypted["ciphertext"], validate=True), aad)
        value: Any = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict) or any(not isinstance(v, str) for v in value.values()):
            raise CryptoError("decrypted personal data has an invalid shape")
        return value
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("unable to decrypt event personal data") from exc


async def get_or_create_subject_key(conn: Any, master_secret: str, subject_pseudo: str) -> SubjectKey:
    """Get the active DEK, or create a new generation after crypto-erasure."""
    cur = await conn.execute(
        "SELECT key_ref, wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
        (subject_pseudo,),
    )
    row = await cur.fetchone()
    if row and row[1] is not None and row[2] is None:
        key_ref = str(row[0])
        return SubjectKey(subject_pseudo, key_ref, unwrap_dek(master_secret, subject_pseudo, key_ref, bytes(row[1])))

    key_ref = str(uuid.uuid4())
    dek = AESGCM.generate_key(bit_length=256)
    wrapped = wrap_dek(master_secret, subject_pseudo, key_ref, dek)
    if row:
        await conn.execute(
            "UPDATE subject_keys SET key_ref = %s, wrapped_key = %s, created_at = now(), destroyed_at = NULL WHERE subject_pseudo = %s",
            (key_ref, wrapped, subject_pseudo),
        )
    else:
        await conn.execute(
            "INSERT INTO subject_keys(subject_pseudo, key_ref, wrapped_key) VALUES (%s, %s, %s)",
            (subject_pseudo, key_ref, wrapped),
        )
    return SubjectKey(subject_pseudo, key_ref, dek)


async def get_active_subject_key(conn: Any, master_secret: str, subject_pseudo: str, key_ref: str) -> bytes | None:
    cur = await conn.execute(
        "SELECT key_ref, wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
        (subject_pseudo,),
    )
    row = await cur.fetchone()
    if not row or row[1] is None or row[2] is not None or str(row[0]) != key_ref:
        return None
    return unwrap_dek(master_secret, subject_pseudo, key_ref, bytes(row[1]))


async def get_or_create_subject_keys(conn: Any, master_secret: str, subject_pseudos: list[str]) -> dict[str, SubjectKey]:
    """Bulk key lookup/creation to avoid per-event database round trips."""
    unique = sorted(set(subject_pseudos))
    if not unique:
        return {}
    cur = await conn.execute(
        "SELECT subject_pseudo,key_ref,wrapped_key,destroyed_at FROM subject_keys "
        "WHERE subject_pseudo = ANY(%s) FOR UPDATE",
        (unique,),
    )
    rows = await cur.fetchall()
    current = {str(row[0]): row for row in rows}
    result: dict[str, SubjectKey] = {}
    replacements: list[tuple[str, str, bytes]] = []
    for subject_pseudo in unique:
        row = current.get(subject_pseudo)
        if row and row[2] is not None and row[3] is None:
            key_ref = str(row[1])
            dek = unwrap_dek(master_secret, subject_pseudo, key_ref, bytes(row[2]))
            result[subject_pseudo] = SubjectKey(subject_pseudo, key_ref, dek)
            continue
        key_ref = str(uuid.uuid4())
        dek = AESGCM.generate_key(bit_length=256)
        wrapped = wrap_dek(master_secret, subject_pseudo, key_ref, dek)
        replacements.append((subject_pseudo, key_ref, wrapped))
        result[subject_pseudo] = SubjectKey(subject_pseudo, key_ref, dek)
    if replacements:
        async with conn.cursor() as cur:
            await cur.executemany(
                "INSERT INTO subject_keys(subject_pseudo,key_ref,wrapped_key,created_at,destroyed_at) "
                "VALUES (%s,%s,%s,now(),NULL) ON CONFLICT(subject_pseudo) DO UPDATE SET "
                "key_ref=EXCLUDED.key_ref,wrapped_key=EXCLUDED.wrapped_key,created_at=now(),destroyed_at=NULL",
                replacements,
            )
    return result
