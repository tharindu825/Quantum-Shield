"""Decryption, password rotation, filename safety, and QS 1.x legacy adapter tests."""

from pathlib import Path
import pytest

import QuantumShieldS as qs_v1
from config.algorithms import EncryptionMode
from core.decryption import decrypt_file, decrypt_legacy_v1_file
from core.encryption import encrypt_file, rewrap_file_password


def test_wrong_password_rejected(tmp_path: Path, fast_argon2):
    src = tmp_path / "doc.txt"
    src.write_bytes(b"Secret payload")
    res = encrypt_file(src, mode=EncryptionMode.STANDARD_SECURE, password="Correct!Password1", argon2_params=fast_argon2)

    with pytest.raises(ValueError, match="Decryption failed"):
        decrypt_file(res.output_path, password="Wrong!Password999")


def test_password_change_via_dek_rewrap(tmp_path: Path, fast_argon2):
    src = tmp_path / "big_data.bin"
    payload = b"DEK-Rewrap-Verification-" * 1000
    src.write_bytes(payload)

    old_pw = "OldPassword!2026"
    new_pw = "NewRotated!Pass2026"
    res = encrypt_file(src, mode=EncryptionMode.STANDARD_SECURE, password=old_pw, argon2_params=fast_argon2)

    rewrap_file_password(
        res.output_path,
        new_password=new_pw,
        old_password=old_pw,
        argon2_params=fast_argon2,
    )

    with pytest.raises(ValueError):
        decrypt_file(res.output_path, password=old_pw)

    out = tmp_path / "restored.bin"
    decrypt_file(res.output_path, output_path=out, password=new_pw)
    assert out.read_bytes() == payload


def test_filename_with_embedded_qspq_preserved(tmp_path: Path, fast_argon2):
    src = tmp_path / "my.qspq.notes.txt"
    src.write_bytes(b"Filename check")
    res = encrypt_file(src, mode=EncryptionMode.STANDARD_SECURE, password="FileName!Safe2026", argon2_params=fast_argon2)
    src.unlink()

    dec = decrypt_file(res.output_path, password="FileName!Safe2026")
    assert dec.output_path.name == "my.qspq.notes.txt"
    assert dec.output_path.read_bytes() == b"Filename check"


def test_legacy_qs_v1_rejected_by_qspq_and_handled_explicitly(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(qs_v1, "MEMORY_COST", 16 * 1024)
    monkeypatch.setattr(qs_v1, "ITERATIONS", 1)
    monkeypatch.setattr(qs_v1, "PARALLELISM", 1)

    src = tmp_path / "legacy.qs.txt"
    src.write_bytes(b"Legacy v1 secret")
    salt = b"0123456789abcdef"
    pw = "LegacyV1!Pass2026"
    key = qs_v1.derive_key(pw.encode("utf-8"), salt)
    enc_path = Path(qs_v1.encrypt_file(key, salt, str(src), preserve_original=True))
    src.unlink()

    with pytest.raises(ValueError, match="Legacy QS 1.x"):
        decrypt_file(enc_path, password=pw)

    restored = decrypt_legacy_v1_file(enc_path, password=pw, preserve_original=True)
    assert restored.name == "legacy.qs.txt"
    assert restored.read_bytes() == b"Legacy v1 secret"
