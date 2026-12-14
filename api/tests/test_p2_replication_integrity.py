import hashlib
from types import SimpleNamespace

import pytest

from app.p2 import integrity, replication, storage_status


class MemoryNode:
    def __init__(self, objects=None):
        self.objects = dict(objects or {})
        self.versions = 0
        self.put_calls = 0

    def get_object(self, bucket, key):
        if key not in self.objects:
            raise KeyError(key)
        return SimpleNamespace(read=lambda: self.objects[key], version_id=f"v{self.versions}",
                               close=lambda: None, release_conn=lambda: None)

    def put_object(self, bucket, key, stream, length, content_type):
        self.objects[key] = stream.read()
        self.versions += 1
        self.put_calls += 1
        return SimpleNamespace(version_id=f"v{self.versions}")

    def bucket_exists(self, bucket):
        return True

    def list_objects(self, bucket, recursive, include_version):
        return [SimpleNamespace(object_name=k, size=len(v)) for k, v in self.objects.items()]

    def get_bucket_versioning(self, bucket):
        return SimpleNamespace(status="Enabled")

    def get_object_lock_config(self, bucket):
        return SimpleNamespace(mode="COMPLIANCE", duration=(365, "Days"))


def test_n1_replication_creates_new_version_when_existing_object_is_different(monkeypatch):
    expected = b"immutable archive bytes"
    node = MemoryNode({"batches/one.json": b"tampered"})
    digest = hashlib.sha256(expected).hexdigest()
    version = replication._ensure_object(node, "batches/one.json", expected, digest, allow_new_version=True)
    assert node.put_calls == 1
    assert node.objects["batches/one.json"] == expected
    assert version == "v1"


def test_worm_replication_refuses_to_overwrite_different_existing_object():
    node = MemoryNode({"batches/one.json": b"immutable-old-bytes"})
    expected = b"replacement-bytes"
    digest = hashlib.sha256(expected).hexdigest()
    with pytest.raises(RuntimeError, match="immutable object differs"):
        replication._ensure_object(node, "batches/one.json", expected, digest, allow_new_version=False)
    assert node.put_calls == 0


def test_n1_restore_verifies_both_source_and_written_bytes(monkeypatch):
    expected = b"good-copy-from-n2"
    node = MemoryNode()
    monkeypatch.setattr(integrity, "_put_bytes", replication._put_bytes)
    monkeypatch.setattr(integrity, "_read_object", replication._read_object)
    version = integrity._restore_n1(node, "batches/one.json", expected, hashlib.sha256(expected).hexdigest())
    assert version == "v1"
    assert node.objects["batches/one.json"] == expected
    with pytest.raises(ValueError, match="does not match"):
        integrity._restore_n1(node, "batches/two.json", b"tampered", "0" * 64)
    assert "batches/two.json" not in node.objects


def test_storage_snapshot_checks_n1_versioning_and_cold_worm():
    n1 = storage_status._node_snapshot(MemoryNode({"a": b"x"}), "n1", 365)
    n2 = storage_status._node_snapshot(MemoryNode({"a": b"x"}), "n2", 365)
    assert n1["healthy"] is True
    assert n1["object_count"] == 1
    assert n2["healthy"] is True
    assert n2["object_lock_mode"] == "COMPLIANCE"

    short_retention = MemoryNode({"a": b"x"})
    short_retention.get_object_lock_config = lambda bucket: SimpleNamespace(mode="COMPLIANCE", duration=(30, "Days"))
    assert storage_status._node_snapshot(short_retention, "n2", 365)["healthy"] is False
