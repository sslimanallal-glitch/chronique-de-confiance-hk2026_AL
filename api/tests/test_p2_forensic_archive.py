import asyncio
import hashlib
import json
from types import SimpleNamespace

import pytest

from app import hklib
import app.main as main
from app.p2.archive import build_archive


def _bundle():
    batch = {
        "batch_id": "5cb9d699-30b3-4bca-8a4e-9d1491112f15",
        "created_at": "2026-12-14T12:00:00Z",
        "source_module": "generator-dev",
        "payload_hash": "a" * 64,
        "pow_nonce": 1,
        "pow_difficulty": 6,
        "logs": [{"log_id": "b1a7c20f-3d0d-4521-9ea8-bf1835a15c0f"}],
    }
    leaves = hklib.merkle_leaves(batch["logs"])
    leaf_hashes = [leaf.hex() for leaf in leaves]
    root = hklib.merkle_root(leaves)
    event = {"log_id": batch["logs"][0]["log_id"], "timestamp": batch["created_at"], "subject_pseudo": "p"}
    key, archive_bytes, manifest_bytes, manifest = build_archive(
        batch=batch, sanitized_events=[event], encrypted_personal=[],
        leaf_hashes=leaf_hashes, merkle_root=root,
    )
    archive = json.loads(archive_bytes)
    return batch, key, archive_bytes, manifest_bytes, archive, manifest


class FakeClient:
    def __init__(self, name):
        self.name = name


def test_forensics_archive_bundle_checks_hash_and_falls_back_to_next_replica(monkeypatch):
    batch, object_key, archive_raw, manifest_raw, archive, manifest = _bundle()
    corrupted = archive_raw + b" "
    objects = {
        ("n2", object_key): corrupted,
        ("n2", f"manifests/{batch['batch_id']}.json"): manifest_raw,
        ("n3", object_key): archive_raw,
        ("n3", f"manifests/{batch['batch_id']}.json"): manifest_raw,
    }

    def fake_read_object(client, key):
        return objects[(client.name, key)], None

    monkeypatch.setattr(main, "_read_object", fake_read_object)
    app = SimpleNamespace(state=SimpleNamespace(minio={
        "n2": FakeClient("n2"), "n3": FakeClient("n3"), "n1": FakeClient("n1")
    }))
    trusted_refs = {
        node: {"sha256": hashlib.sha256(archive_raw).hexdigest(),
               "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest()}
        for node in ("n2", "n3")
    }
    result_archive, result_manifest = asyncio.run(main._fetch_verified_archive_bundle(
        app, batch["batch_id"], batch["payload_hash"], manifest["merkle_root"], trusted_refs))
    assert result_archive["batch"]["batch_id"] == batch["batch_id"]
    assert result_manifest["archive_sha256"] == hashlib.sha256(archive_raw).hexdigest()


def test_forensics_archive_bundle_rejects_all_corrupt_replicas(monkeypatch):
    batch, object_key, archive_raw, manifest_raw, archive, manifest = _bundle()
    objects = {}
    for node in ("n2", "n3", "n1"):
        objects[(node, object_key)] = archive_raw + b"tampered"
        objects[(node, f"manifests/{batch['batch_id']}.json")] = manifest_raw

    def fake_read_object(client, key):
        return objects[(client.name, key)], None

    monkeypatch.setattr(main, "_read_object", fake_read_object)
    app = SimpleNamespace(state=SimpleNamespace(minio={
        node: FakeClient(node) for node in ("n1", "n2", "n3")
    }))
    with pytest.raises(RuntimeError, match="no archive replica"):
        asyncio.run(main._fetch_verified_archive_bundle(
            app, batch["batch_id"], batch["payload_hash"], manifest["merkle_root"]))


def test_forensics_archive_rejects_manifest_not_anchored_in_custody(monkeypatch):
    batch, object_key, archive_raw, manifest_raw, archive, manifest = _bundle()
    tampered_manifest = dict(manifest)
    tampered_manifest["source_module"] = "tampered"
    bad_manifest_raw = json.dumps(tampered_manifest, separators=(",", ":")).encode()
    objects = {}
    for node in ("n1", "n2", "n3"):
        objects[(node, object_key)] = archive_raw
        objects[(node, f"manifests/{batch['batch_id']}.json")] = bad_manifest_raw

    def fake_read_object(client, key):
        return objects[(client.name, key)], None

    monkeypatch.setattr(main, "_read_object", fake_read_object)
    app = SimpleNamespace(state=SimpleNamespace(minio={
        node: FakeClient(node) for node in ("n1", "n2", "n3")
    }))
    trusted_refs = {
        node: {"sha256": hashlib.sha256(archive_raw).hexdigest(),
               "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest()}
        for node in ("n1", "n2", "n3")
    }
    with pytest.raises(RuntimeError, match="no archive replica"):
        asyncio.run(main._fetch_verified_archive_bundle(
            app, batch["batch_id"], batch["payload_hash"], manifest["merkle_root"], trusted_refs))
