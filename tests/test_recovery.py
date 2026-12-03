"""Recovery key generation, checksum validation, and independent recovery tests."""

import os
from pathlib import Path
import pytest

import QuantumShieldS as qs_v1
import RecoveryS as rec_v1
from config.algorithms import EncryptionMode, KEMAlgorithm
from core.decryption import decrypt_file
from core.encryption import add_recovery_to_file, encrypt_file
from pqc.ml_kem import generate_mlkem_keypair
from recovery.recovery_decrypt import recover_file
from recovery.recovery_generator import (
    generate_recovery_key,
    load_recovery_key_file,
    parse_recovery_key,
)


def test_recovery_key_checksum_detects_typos(tmp_path: Path):
    bundle = generate_recovery_key()
    secret, key_id = parse_recovery_key(bundle.formatted_key)
    assert secret == bundle.secret
    assert key_id == bundle.key_id

    # Flip one character in the formatted recovery key
    chars = list(bundle.formatted_key)
    chars[-1] = "A" if chars[-1] != "A" else "B"
    with pytest.raises(ValueError, match="checksum"):
        parse_recovery_key("".join(chars))

    qsrec_path = bundle.save_qsrec(tmp_path / "backup.qsrec")
    s2, k2 = load_recovery_key_file(qsrec_path)
    assert s2 == bundle.secret and k2 == bundle.key_id


def test_independent_recovery_mode1_and_mode3(tmp_path: Path, fast_argon2):
    rec = generate_recovery_key()
    kp = generate_mlkem_keypair(KEMAlgorithm.ML_KEM_768)
    src = tmp_path / "recover_me.txt"
    payload = b"Recovered independently without password or ML-KEM private key!"
    src.write_bytes(payload)

    res = encrypt_file(
        src,
        mode=EncryptionMode.MAXIMUM_PROTECTION,
        password="Forgotten!Password2026",
        recipient_public_keys=[(KEMAlgorithm.ML_KEM_768, kp.public_key)],
        recovery_key=rec,
        argon2_params=fast_argon2,
    )

    out_str = tmp_path / "from_str.txt"
    recover_file(res.output_path, rec.formatted_key, output_path=out_str)
    assert out_str.read_bytes() == payload

    qsrec = rec.save_qsrec(tmp_path / "safe.qsrec")
    out_file = tmp_path / "from_file.txt"
    recover_file(res.output_path, qsrec, output_path=out_file)
    assert out_file.read_bytes() == payload


def test_wrong_recovery_key_rejected(tmp_path: Path, fast_argon2):
    rec_good = generate_recovery_key()
    rec_bad = generate_recovery_key()
    src = tmp_path / "secret.bin"
    src.write_bytes(b"abc")

    res = encrypt_file(
        src,
        mode=EncryptionMode.STANDARD_SECURE,
        password="Strong!Password2026",
        recovery_key=rec_good,
        argon2_params=fast_argon2,
    )
    with pytest.raises(ValueError, match="Invalid recovery key"):
        recover_file(res.output_path, rec_bad.formatted_key)


def test_add_recovery_slot_without_reencrypting(tmp_path: Path, fast_argon2):
    src = tmp_path / "later.txt"
    src.write_bytes(b"Added recovery later")
    pw = "Strong!Password2026"
    res = encrypt_file(src, mode=EncryptionMode.STANDARD_SECURE, password=pw, argon2_params=fast_argon2)

    rec = generate_recovery_key()
    add_recovery_to_file(res.output_path, rec, password=pw)

    # Original password still works AND new recovery key works independently
    out_pw = tmp_path / "restored_pw.txt"
    decrypt_file(res.output_path, output_path=out_pw, password=pw)
    assert out_pw.read_bytes() == b"Added recovery later"

    out = tmp_path / "restored.txt"
    recover_file(res.output_path, rec.formatted_key, output_path=out)
    assert out.read_bytes() == b"Added recovery later"


def test_v1_recovery_fixed_in_quantumshields_and_recoverys(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(qs_v1, "MEMORY_COST", 16 * 1024)
    monkeypatch.setattr(qs_v1, "ITERATIONS", 1)
    monkeypatch.setattr(qs_v1, "PARALLELISM", 1)

    src = tmp_path / "v1_rec.txt"
    src.write_bytes(b"V1 Recovery Works!")
    rec_key = os.urandom(32)
    salt = os.urandom(16)
    pw_key = qs_v1.derive_key(b"V1!Passphrase2026", salt)
    enc = Path(qs_v1.encrypt_file(pw_key, salt, str(src), recovery_key=rec_key, preserve_original=True))
    src.unlink()

    restored1 = Path(qs_v1.decrypt_file_with_recovery(rec_key, str(enc), preserve_original=True))
    assert restored1.read_bytes() == b"V1 Recovery Works!"
    restored1.unlink()

    restored2 = Path(rec_v1.decrypt_file_with_recovery_key(rec_key, str(enc), preserve_original=True))
    assert restored2.read_bytes() == b"V1 Recovery Works!"
