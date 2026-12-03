"""Functional encryption tests across file types, modes, streaming, and folders."""

import os
from pathlib import Path
import pytest

from config.algorithms import EncryptionMode, KEMAlgorithm, SecurityProfile
from core.decryption import decrypt_file, decrypt_folder
from core.encryption import encrypt_file, encrypt_folder
from pqc.ml_kem import generate_mlkem_keypair
from recovery.recovery_generator import generate_recovery_key


@pytest.mark.parametrize(
    "filename,payload",
    [
        ("notes.txt", b"QuantumShield 2.0 sensitive text content.\nLine 2."),
        ("sample.pdf", b"%PDF-1.7\n" + os.urandom(4096) + b"\n%%EOF"),
        ("photo.png", b"\x89PNG\r\n\x1a\n" + os.urandom(8192)),
        ("clip.mp4", b"\x00\x00\x00\x18ftypmp42" + os.urandom(32768)),
        ("empty.bin", b""),
    ],
)
def test_mode1_file_types_roundtrip(tmp_path: Path, fast_argon2, filename: str, payload: bytes):
    src = tmp_path / filename
    src.write_bytes(payload)
    pw = "Strong!Passphrase#2026"

    res = encrypt_file(
        src,
        mode=EncryptionMode.STANDARD_SECURE,
        password=pw,
        argon2_params=fast_argon2,
        preserve_original=True,
    )
    assert res.output_path.is_file()
    assert src.is_file()  # Original preserved by default

    out_dec = tmp_path / f"restored_{filename}"
    dec = decrypt_file(res.output_path, output_path=out_dec, password=pw)
    assert dec.output_path.read_bytes() == payload


def test_multichunk_streaming_large_file(tmp_path: Path, fast_argon2):
    # Test multi-chunk secretstream boundary handling (chunk_size=8192, file ~100 KiB)
    payload = os.urandom(100 * 1024 + 137)
    src = tmp_path / "archive.tar"
    src.write_bytes(payload)

    res = encrypt_file(
        src,
        mode=EncryptionMode.STANDARD_SECURE,
        password="LargeFile!Stream#2026",
        argon2_params=fast_argon2,
        chunk_size=8192,
    )
    dec_path = tmp_path / "archive_restored.tar"
    decrypt_file(res.output_path, output_path=dec_path, password="LargeFile!Stream#2026")
    assert dec_path.read_bytes() == payload


def test_mode2_post_quantum_multi_recipient(tmp_path: Path, fast_argon2):
    alice = generate_mlkem_keypair(KEMAlgorithm.ML_KEM_768)
    bob = generate_mlkem_keypair(KEMAlgorithm.ML_KEM_1024)

    src = tmp_path / "report.docx"
    payload = b"Confidential PQC document " + os.urandom(2048)
    src.write_bytes(payload)

    res = encrypt_file(
        src,
        mode=EncryptionMode.POST_QUANTUM,
        profile=SecurityProfile.STANDARD,
        recipient_public_keys=[
            (KEMAlgorithm.ML_KEM_768, alice.public_key),
            (KEMAlgorithm.ML_KEM_1024, bob.public_key),
        ],
        argon2_params=fast_argon2,
    )

    out_alice = tmp_path / "alice_out.docx"
    out_bob = tmp_path / "bob_out.docx"
    decrypt_file(res.output_path, output_path=out_alice, pqc_private_key=alice.private_key)
    decrypt_file(res.output_path, output_path=out_bob, pqc_private_key=bob.private_key)
    assert out_alice.read_bytes() == payload
    assert out_bob.read_bytes() == payload


def test_mode3_maximum_protection_independent_and_dual_factor(tmp_path: Path, fast_argon2):
    kp = generate_mlkem_keypair(KEMAlgorithm.ML_KEM_768)
    pw = "MaxProtect!Pass#2026"
    payload = b"Top Secret Mode 3 Data"

    # Independent wrappers (default Mode 3)
    src1 = tmp_path / "indep.txt"
    src1.write_bytes(payload)
    res1 = encrypt_file(
        src1,
        mode=EncryptionMode.MAXIMUM_PROTECTION,
        password=pw,
        recipient_public_keys=[(KEMAlgorithm.ML_KEM_768, kp.public_key)],
        argon2_params=fast_argon2,
    )
    # Can unlock with password alone OR PQC key alone
    d1 = decrypt_file(res1.output_path, output_path=tmp_path / "d1.txt", password=pw)
    d2 = decrypt_file(res1.output_path, output_path=tmp_path / "d2.txt", pqc_private_key=kp.private_key)
    assert d1.output_path.read_bytes() == payload
    assert d2.output_path.read_bytes() == payload

    # Dual-factor Mode 3 (requires BOTH password + ML-KEM key)
    src2 = tmp_path / "dual.txt"
    src2.write_bytes(payload)
    res2 = encrypt_file(
        src2,
        mode=EncryptionMode.MAXIMUM_PROTECTION,
        password=pw,
        recipient_public_keys=[(KEMAlgorithm.ML_KEM_768, kp.public_key)],
        require_dual_factor=True,
        argon2_params=fast_argon2,
    )
    with pytest.raises(ValueError, match="BOTH"):
        decrypt_file(res2.output_path, password=pw)
    with pytest.raises(ValueError, match="BOTH"):
        decrypt_file(res2.output_path, pqc_private_key=kp.private_key)

    d3 = decrypt_file(
        res2.output_path,
        output_path=tmp_path / "d3.txt",
        password=pw,
        pqc_private_key=kp.private_key,
    )
    assert d3.output_path.read_bytes() == payload


def test_folder_encryption_and_decryption(tmp_path: Path, fast_argon2):
    folder = tmp_path / "vault"
    sub = folder / "nested"
    sub.mkdir(parents=True)
    (folder / "a.txt").write_bytes(b"Alpha")
    (sub / "b.bin").write_bytes(b"Beta" * 500)
    rec = generate_recovery_key()
    pw = "FolderVault!Key#2026"

    enc_res, enc_errs = encrypt_folder(
        folder,
        mode=EncryptionMode.STANDARD_SECURE,
        password=pw,
        recovery_key=rec,
        preserve_original=False,
        argon2_params=fast_argon2,
    )
    assert len(enc_res) == 2
    assert not enc_errs
    assert not (folder / "a.txt").exists()
    assert (folder / "a.txt.qspq").is_file()

    dec_res, dec_errs = decrypt_folder(folder, password=pw, preserve_original=True)
    assert len(dec_res) == 2
    assert not dec_errs
    assert (folder / "a.txt").read_bytes() == b"Alpha"
    assert (sub / "b.bin").read_bytes() == b"Beta" * 500
