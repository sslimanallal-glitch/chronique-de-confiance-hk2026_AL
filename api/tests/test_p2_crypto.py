import pytest
from app.p2.crypto import CryptoError, decrypt_personal, encrypt_personal, unwrap_dek, wrap_dek


def test_wrap_unwrap_and_personal_roundtrip():
    master = "unit-test-master-secret-long-enough"
    subject = "pseudonym-123"
    key_ref = "b1f2b3aa-42b1-4c5d-a19f-b9e9c9c5d122"
    dek = b"D" * 32
    wrapped = wrap_dek(master, subject, key_ref, dek)
    assert unwrap_dek(master, subject, key_ref, wrapped) == dek
    personal = {"src_ip": "198.51.100.5", "subject_id": "subject-05", "actor": "alice"}
    encrypted = encrypt_personal(dek, batch_id="5cb9d699-30b3-4bca-8a4e-9d1491112f15",
                                 log_id="b1a7c20f-3d0d-4521-9ea8-bf1835a15c0f",
                                 key_ref=key_ref, personal=personal)
    decrypted = decrypt_personal(dek, batch_id="5cb9d699-30b3-4bca-8a4e-9d1491112f15",
                                 log_id="b1a7c20f-3d0d-4521-9ea8-bf1835a15c0f",
                                 key_ref=key_ref, encrypted=encrypted)
    assert decrypted == personal


def test_wrapped_key_authentication_rejects_wrong_master_key():
    wrapped = wrap_dek("correct-master-secret-value", "subject-p", "key-ref-1", b"A" * 32)
    with pytest.raises(CryptoError):
        unwrap_dek("different-master-secret-value", "subject-p", "key-ref-1", wrapped)


def test_personal_ciphertext_is_authenticated_and_bound_to_key_reference():
    dek = b"Z" * 32
    personal = {"subject_id": "subject-private"}
    encrypted = encrypt_personal(dek, batch_id="batch-1", log_id="log-1", key_ref="key-a", personal=personal)
    with pytest.raises(CryptoError):
        decrypt_personal(dek, batch_id="batch-1", log_id="log-1", key_ref="key-b", encrypted=encrypted)
    tampered = dict(encrypted)
    tampered["ciphertext"] = tampered["ciphertext"][:-4] + "AAAA"
    with pytest.raises(CryptoError):
        decrypt_personal(dek, batch_id="batch-1", log_id="log-1", key_ref="key-a", encrypted=tampered)
