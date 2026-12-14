from app.p2.privacy import redact_secrets, sanitize_event


def test_all_secret_families_are_redacted():
    raw = (
        "Authorization: Bearer HKDEV-token-1000-eyJhbGciOiJIUzI1NiJ9; "
        "password=HKDEV-pass-1000!; Cookie: session_id=HKDEV-cookie-1000; Path=/; "
        "api_key=HKDEV-apikey-1000-sk_test_51Hx; "
        "-----BEGIN PRIVATE KEY-----\nHKDEV-privkey-1000\n-----END PRIVATE KEY-----"
    )
    masked, counts = redact_secrets(raw)
    assert "HKDEV-" not in masked
    assert counts["token"] >= 1
    assert counts["password"] >= 1
    assert counts["cookie"] >= 1
    assert counts["key"] >= 1


def test_sanitize_event_pseudonymizes_all_identifiers():
    event = {
        "log_id": "d3b07384-d9a0-4f5a-b8d4-6f9f5f4e1a23", "timestamp": "2026-12-14T12:00:00Z",
        "source_type": "http", "source_node": "node-01", "src_ip": "198.51.100.12",
        "dst_ip": "203.0.113.11", "subject_id": "subject-001", "actor": "alice",
        "action": "read_profile", "status": 200, "free_text": "password=secret123",
        "event_type": "normal",
    }
    clean, personal, counts = sanitize_event(event, "unit-test-hmac-secret")
    assert "src_ip" not in clean and "subject_id" not in clean and "actor" not in clean
    assert clean["src_ip_pseudo"] != event["src_ip"]
    assert personal["src_ip"] == event["src_ip"]
    assert "secret123" not in clean["content_masked"]
    assert counts["password"] == 1


def test_additional_common_secret_formats_are_redacted():
    raw = "Authorization: Basic dXNlcjpwYXNz; x-api-key=abc123secret; "           "client_secret=oauthsecret; token=eyJhbGciOiJIUzI1NiJ9.abcdefghijk.zyxwvutsrq"
    masked, counts = redact_secrets(raw)
    assert "dXNlcjpwYXNz" not in masked
    assert "abc123secret" not in masked
    assert "oauthsecret" not in masked
    assert "eyJhbGciOiJIUzI1NiJ9" not in masked
    assert counts["token"] >= 2
    assert counts["key"] >= 2


def test_json_formatted_secrets_are_redacted():
    raw = '{"password":"json-secret-pass","token":"json-secret-token",' \
          '"api_key":"json-secret-key","cookie":"session_id=json-secret-cookie"}'
    masked, counts = redact_secrets(raw)
    assert "json-secret-" not in masked
    assert counts["password"] == 1
    assert counts["token"] >= 1
    assert counts["key"] == 1
    assert counts["cookie"] == 1
