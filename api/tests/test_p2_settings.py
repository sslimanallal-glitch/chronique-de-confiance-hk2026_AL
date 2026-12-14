import pytest

from app.main import Settings


def test_settings_reject_obvious_default_secrets(monkeypatch):
    monkeypatch.setenv("HK_GENERATOR_PUBLIC_KEY_B64", "valid-placeholder")
    monkeypatch.setenv("HK_GENERATOR_KEY_FINGERPRINT", "0" * 64)
    monkeypatch.setenv("HK_JURY_TOKEN", "change-me-jury")
    monkeypatch.setenv("HK_APPROVAL_A", "approval-a")
    monkeypatch.setenv("HK_APPROVAL_B", "approval-b")
    monkeypatch.setenv("HK_HMAC_KEY", "h" * 32)
    monkeypatch.setenv("HK_MASTER_KEY", "m" * 32)
    monkeypatch.setenv("HK_DB_PASSWORD", "d" * 32)
    monkeypatch.setenv("HK_GRAFANA_ADMIN_PASSWORD", "g" * 32)
    monkeypatch.setenv("HK_MINIO_ROOT_USER", "admin")
    monkeypatch.setenv("HK_MINIO_ROOT_PASSWORD", "p" * 32)
    with pytest.raises(RuntimeError, match="HK_JURY_TOKEN"):
        Settings().validate()


def test_settings_reject_short_integrity_interval(monkeypatch):
    # Use the valid test key/fingerprint from the official local kit.
    monkeypatch.setenv("HK_GENERATOR_PUBLIC_KEY_B64",
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEa/hdX+hFmLEMphmewJzNfTXc1xlf3R3Hc3oMZwBu8lG5UvJe7B3u0fyhkYOJkEZjV9MUrft+l2C42a/I85qVrQ==")
    monkeypatch.setenv("HK_GENERATOR_KEY_FINGERPRINT",
        "d1c90cffe462bc92086e78e181b40a7f3b83435ce1d95ac2df8ce6ba4149adba")
    for name, value in {
        "HK_JURY_TOKEN": "j" * 48, "HK_APPROVAL_A": "a" * 48, "HK_APPROVAL_B": "b" * 48,
        "HK_HMAC_KEY": "h" * 48, "HK_MASTER_KEY": "m" * 48,
        "HK_DB_PASSWORD": "d" * 48, "HK_GRAFANA_ADMIN_PASSWORD": "g" * 48,
        "HK_MINIO_ROOT_USER": "admin", "HK_MINIO_ROOT_PASSWORD": "p" * 48,
        "HK_WORM_RETENTION_DAYS": "365", "HK_INTEGRITY_INTERVAL_SECONDS": "11",
    }.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError, match="HK_INTEGRITY_INTERVAL_SECONDS"):
        Settings().validate()
