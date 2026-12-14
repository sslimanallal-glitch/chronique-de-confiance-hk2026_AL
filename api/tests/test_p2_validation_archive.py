import hashlib
import json
from pathlib import Path

import pytest

from app.p2.archive import build_archive
from app.p2.validation import StructureError, validate_batch
from app.main import _reject_duplicate_json_keys

FIXTURES = Path(__file__).parent / "fixtures"


def _batch():
    return json.loads((FIXTURES / "normal-batch.json").read_text(encoding="utf-8"))


def test_official_batch_structure_fixture():
    batch = _batch()
    assert validate_batch(batch) is batch


def test_extra_batch_field_is_rejected():
    batch = _batch()
    batch["unexpected"] = True
    with pytest.raises(StructureError):
        validate_batch(batch)


def test_bool_is_not_accepted_as_pow_nonce():
    batch = _batch()
    batch["pow_nonce"] = True
    with pytest.raises(StructureError):
        validate_batch(batch)


def test_archive_contains_only_pseudonyms_and_encrypted_personal_data():
    batch = _batch()
    sanitized = [{"log_id": batch["logs"][0]["log_id"], "subject_pseudo": "pseudo-1",
                  "src_ip_pseudo": "pseudo-ip", "content_masked": "[SECRET:token]", "leaf_index": 0}]
    personal = [{"log_id": batch["logs"][0]["log_id"], "subject_pseudo": "pseudo-1",
                 "key_ref": "key-1", "nonce": "YWFhYWFhYWFhYWFh", "ciphertext": "ZW5jcnlwdGVk"}]
    key, archive, manifest_bytes, manifest = build_archive(
        batch=batch, sanitized_events=sanitized, encrypted_personal=personal,
        leaf_hashes=["a" * 64], merkle_root="b" * 64, accepted_pow_difficulty=8,
    )
    assert key == f"batches/{batch['batch_id']}.json"
    assert hashlib.sha256(archive).hexdigest() == manifest["archive_sha256"]
    assert batch["logs"][0]["src_ip"].encode() not in archive
    assert batch["logs"][0]["subject_id"].encode() not in archive
    assert json.loads(manifest_bytes)["merkle_root"] == "b" * 64
    assert json.loads(archive)["batch"]["pow_difficulty"] == 8
    assert json.loads(manifest_bytes)["accepted_pow_difficulty"] == 8


def test_float_pow_difficulty_is_rejected_like_json_schema_integer():
    batch = _batch()
    batch["pow_difficulty"] = 6.0
    with pytest.raises(StructureError):
        validate_batch(batch)


def test_timezone_naive_batch_datetime_is_rejected():
    batch = _batch()
    batch["created_at"] = "2026-12-14T12:00:00"
    with pytest.raises(StructureError):
        validate_batch(batch)


def test_non_rfc3339_datetime_with_space_separator_is_rejected():
    batch = _batch()
    batch["created_at"] = "2026-12-14 12:00:00+00:00"
    with pytest.raises(StructureError):
        validate_batch(batch)


def test_duplicate_json_keys_are_rejected_at_parse_boundary():
    with pytest.raises(ValueError, match="duplicate JSON"):
        json.loads('{"batch_id":"first","batch_id":"second"}',
                   object_pairs_hook=_reject_duplicate_json_keys)


def test_non_canonical_uuid_is_rejected():
    batch = _batch()
    batch["batch_id"] = batch["batch_id"].replace("-", "")
    with pytest.raises(StructureError, match="canonical UUID"):
        validate_batch(batch)
