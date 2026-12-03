"""Security, tampering, malformed header, concurrency, rate limiting, and audit tests."""

import concurrent.futures
import os
from pathlib import Path
import struct
import pytest

from config.algorithms import EncryptionMode
from config.settings import MAX_HEADER_SIZE
from core.decryption import decrypt_file
from core.encryption import encrypt_file
from core.file_format import CORE_HEADER_SIZE, QSPQ_MAGIC
from core.nonce_manager import NonceManager
from interface.cli import run_cli
from security.audit import run_security_audit
from security.integrity import verify_qspq_file
from security.password_security import AuthRateLimiter, estimate_password_strength


def test_file_tampering_truncation_and_trailing_data_rejected(tmp_path: Path, fast_argon2):
    src = tmp_path / "data.bin"
    src.write_bytes(os.urandom(40_000))
    pw = "TamperTest!Pass#2026"

    res = encrypt_file(
        src,
        mode=EncryptionMode.STANDARD_SECURE,
        password=pw,
        argon2_params=fast_argon2,
        chunk_size=8192,
    )
    raw = bytearray(res.output_path.read_bytes())

    # Verify untampered file succeeds
    assert verify_qspq_file(res.output_path, password=pw) == 40_000

    # 1. Tamper header byte (after magic)
    bad_hdr = bytearray(raw)
    bad_hdr[8] ^= 0x01
    p_hdr = tmp_path / "bad_hdr.qspq"
    p_hdr.write_bytes(bad_hdr)
    with pytest.raises(ValueError):
        decrypt_file(p_hdr, password=pw)

    # 2. Tamper ciphertext body near the end
    bad_ct = bytearray(raw)
    bad_ct[-10] ^= 0xFF
    p_ct = tmp_path / "bad_ct.qspq"
    p_ct.write_bytes(bad_ct)
    with pytest.raises(ValueError, match="Stream authentication failed"):
        decrypt_file(p_ct, password=pw)

    # 3. Truncated file (missing final TAG_FINAL chunk)
    p_trunc = tmp_path / "trunc.qspq"
    p_trunc.write_bytes(raw[:-200])
    with pytest.raises(ValueError, match="Truncated|truncated"):
        decrypt_file(p_trunc, password=pw)

    # 4. Trailing data appended after TAG_FINAL
    p_trail = tmp_path / "trail.qspq"
    p_trail.write_bytes(raw + b"TRAILING_GARBAGE")
    with pytest.raises(ValueError, match="Trailing"):
        decrypt_file(p_trail, password=pw)


def test_oversized_and_fuzzed_headers_rejected_immediately(tmp_path: Path):
    # Craft an oversized total_header_len > MAX_HEADER_SIZE
    oversized = struct.pack(
        ">4sBBBBBB16sIIH",
        QSPQ_MAGIC, 2, 2, 1, 1, 1, 0, b"A" * 16, 8192, MAX_HEADER_SIZE + 5000, 0
    )
    assert len(oversized) == CORE_HEADER_SIZE
    p = tmp_path / "oversized.qspq"
    p.write_bytes(oversized)
    with pytest.raises(ValueError, match="oversized"):
        decrypt_file(p, password="AnyPassword!2026")

    # Fuzz with arbitrary random bytes
    for i in range(10):
        fuzz = tmp_path / f"fuzz_{i}.qspq"
        fuzz.write_bytes(os.urandom(128))
        with pytest.raises(ValueError):
            decrypt_file(fuzz, password="AnyPassword!2026")


def test_concurrent_nonce_uniqueness():
    nm = NonceManager()

    def _gen(_):
        return nm.generate_unique_nonce(12, context_id=b"concurrent-test")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        nonces = list(ex.map(_gen, range(2000)))
    assert len(set(nonces)) == 2000


def test_password_strength_and_rate_limiter(tmp_path: Path, fast_argon2):
    assert not estimate_password_strength("short").valid
    assert not estimate_password_strength("password123").valid
    assert not estimate_password_strength("aaaaaaaaaaaaaaa").valid
    assert estimate_password_strength("Correct!Horse#Battery99").valid
    assert estimate_password_strength("correct horse battery staple moon").valid

    limiter = AuthRateLimiter(max_attempts=2, lockout_seconds=5)
    src = tmp_path / "lock.txt"
    src.write_bytes(b"locked")
    res = encrypt_file(src, mode=EncryptionMode.STANDARD_SECURE, password="Good!Password2026", argon2_params=fast_argon2)

    for _ in range(2):
        with pytest.raises(ValueError):
            decrypt_file(res.output_path, password="Wrong!Password1", rate_limiter=limiter, rate_limit_scope="s1")

    with pytest.raises(PermissionError, match="Too many failed"):
        decrypt_file(res.output_path, password="Good!Password2026", rate_limiter=limiter, rate_limit_scope="s1")


def test_security_audit_and_cli_smoke(tmp_path: Path):
    report = run_security_audit(target_folder=tmp_path)
    text = report.format_text()
    assert "ML-KEM-768" in text
    assert "PASS" in text

    assert run_cli(["license"]) == 0
    assert run_cli(["audit", "--folder", str(tmp_path)]) == 0


def test_gui_reset_clears_encryption_and_decryption_screens():
    from interface.dashboard import QuantumShieldApp, ensure_qapp

    ensure_qapp([])
    app = QuantumShieldApp()
    try:
        app.resize(720, 520)
        assert app.width() >= 680 and app.height() >= 480
        # Verify sidebar group collapse/expand and compact sidebar toggle
        hdr_btn, group_body, _ = app._group_headers[0]
        assert not group_body.isHidden()
        hdr_btn.click()
        assert group_body.isHidden()
        hdr_btn.click()
        assert not group_body.isHidden()

        assert not app.sidebar_collapsed
        app.toggle_sidebar()
        assert app.sidebar_collapsed and app.sidebar.maximumWidth() == 68
        app.toggle_sidebar()
        assert not app.sidebar_collapsed and app.sidebar.maximumWidth() == 255
        # Exercise all 10 navigation views
        for key in (
            "encrypt_file",
            "decrypt_file",
            "encrypt_folder",
            "decrypt_folder",
            "recovery",
            "pqc_keys",
            "license",
            "settings",
            "audit",
            "about",
        ):
            app._show_view(key)

        enc = app.encrypt_frame
        enc.drop_card.set_path("C:/fake/file.txt")
        enc.pw_row.setText("SecretPass!123")
        enc.confirm_row.setText("SecretPass!123")
        enc.pub_edit.setText("C:/fake/key.qspub")
        enc.progress.setValue(100)
        enc.status_lbl.setText("Encrypted -> file.txt.qspq")
        enc.reset()
        assert enc.drop_card.path() == ""
        assert enc.pw_row.text() == ""
        assert enc.confirm_row.text() == ""
        assert enc.pub_edit.text() == ""
        assert enc.progress.value() == 0
        assert enc.status_lbl.text() == "Ready."

        dec = app.decrypt_frame
        dec.configure_mode(folder_mode=False, recovery_mode=False)
        assert dec.drop_card.file_filter.startswith("All Files (*.*)")
        # Verify dynamic field enabling per Unlock Method
        dec.auth_radios["password"].setChecked(True)
        assert dec.pw_row.isEnabled() and not dec.priv_edit.isEnabled() and not dec.rec_edit.isEnabled()
        dec.auth_radios["pqc"].setChecked(True)
        assert not dec.pw_row.isEnabled() and dec.priv_edit.isEnabled() and dec.priv_pw_row.isEnabled() and not dec.rec_edit.isEnabled()
        dec.auth_radios["dual"].setChecked(True)
        assert dec.pw_row.isEnabled() and dec.priv_edit.isEnabled() and dec.priv_pw_row.isEnabled() and not dec.rec_edit.isEnabled()
        dec.auth_radios["recovery"].setChecked(True)
        assert not dec.pw_row.isEnabled() and not dec.priv_edit.isEnabled() and dec.rec_edit.isEnabled()
        dec.auth_radios["password"].setChecked(True)

        dec.drop_card.set_path("C:/fake/file.txt.qspq")
        dec.pw_row.setText("SecretPass!123")
        dec.priv_edit.setText("C:/fake/key.qskey")
        dec.priv_pw_row.setText("KeyPw!123")
        dec.rec_edit.setText("QSREC-ABC")
        dec.progress.setValue(100)
        dec.status_lbl.setText("Decrypted -> file.txt")
        dec.reset()
        assert dec.drop_card.path() == ""
        assert dec.pw_row.text() == ""
        assert dec.priv_edit.text() == ""
        assert dec.priv_pw_row.text() == ""
        assert dec.rec_edit.text() == ""
        assert dec.progress.value() == 0
        assert dec.status_lbl.text() == "Ready."
    finally:
        app.close()


def test_full_stream_verification_runs_before_source_deletion(tmp_path: Path, fast_argon2, monkeypatch):
    import core.encryption as enc_mod

    src = tmp_path / "sensitive.bin"
    payload = os.urandom(32_000)
    src.write_bytes(payload)

    verify_calls: list[bool] = []
    orig_verify = enc_mod._verify_written_qspq

    def _spy_verify(path, dek, expected_mode, verify_full_stream=False, expected_plaintext_size=None):
        verify_calls.append(verify_full_stream)
        return orig_verify(
            path,
            dek,
            expected_mode,
            verify_full_stream=verify_full_stream,
            expected_plaintext_size=expected_plaintext_size,
        )

    monkeypatch.setattr(enc_mod, "_verify_written_qspq", _spy_verify)

    # 1. When preserve_original=False, full stream verification MUST run before deleting source
    res = encrypt_file(
        src,
        mode=EncryptionMode.STANDARD_SECURE,
        password="Verify!BeforeDelete2026",
        preserve_original=False,
        argon2_params=fast_argon2,
        chunk_size=8192,
    )
    assert verify_calls == [True]
    assert not src.exists()
    assert res.output_path.is_file()
    assert res.deletion_notice is not None

    # 2. If post-write verification fails, source file MUST NOT be deleted and target is aborted
    src2 = tmp_path / "keep_on_error.bin"
    src2.write_bytes(payload)

    def _failing_verify(*args, **kwargs):
        raise IOError("Simulated disk corruption")

    monkeypatch.setattr(enc_mod, "_verify_written_qspq", _failing_verify)
    with pytest.raises(IOError, match="Simulated disk corruption"):
        encrypt_file(
            src2,
            mode=EncryptionMode.STANDARD_SECURE,
            password="Verify!BeforeDelete2026",
            preserve_original=False,
            argon2_params=fast_argon2,
        )
    assert src2.is_file()
    assert src2.read_bytes() == payload
    assert not tmp_path.joinpath("keep_on_error.bin.qspq").exists()
