"""Key derivation (Argon2id & HKDF-SHA256) and secure buffer zeroization."""

import os
import time
import hashlib
import argon2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config.settings import Argon2Params

KEY_SIZE = 32
SALT_SIZE = 16


def zeroize(buf: bytearray) -> None:
    """Overwrite mutable key buffer bytes with zeros."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def derive_password_master(
    password: str | bytes,
    salt: bytes,
    params: Argon2Params,
) -> bytearray:
    """Derive a 256-bit master secret from user password using Argon2id."""
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Salt must be {SALT_SIZE} bytes, got {len(salt)}.")
    params.validate()
    pw_bytes = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if not pw_bytes:
        raise ValueError("Password cannot be empty.")

    raw = argon2.low_level.hash_secret_raw(
        secret=pw_bytes,
        salt=salt,
        time_cost=params.iterations,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=KEY_SIZE,
        type=argon2.low_level.Type.ID,
    )
    return bytearray(raw)


def hkdf_derive(ikm: bytes, salt: bytes, info: bytes, length: int = KEY_SIZE) -> bytearray:
    """Derive a domain-separated subkey using HKDF-SHA256."""
    if not ikm:
        raise ValueError("Input key material cannot be empty.")
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt if salt else None,
        info=info,
    ).derive(bytes(ikm))
    return bytearray(derived)


def derive_password_wrapping_key(
    password: str | bytes,
    salt: bytes,
    params: Argon2Params,
    file_id: bytes,
) -> bytearray:
    """Derive domain-separated DEK-wrapping key from password via Argon2id + HKDF."""
    master = derive_password_master(password, salt, params)
    try:
        return hkdf_derive(master, salt=file_id, info=b"QS2-PWD-WRAP-v2")
    finally:
        zeroize(master)


def derive_pqc_wrapping_key(
    shared_secret: bytes,
    kem_ciphertext: bytes,
    file_id: bytes,
) -> bytearray:
    """Derive domain-separated DEK-wrapping key from an ML-KEM shared secret."""
    ct_hash = hashlib.sha256(kem_ciphertext).digest()
    return hkdf_derive(shared_secret, salt=file_id + ct_hash, info=b"QS2-MLKEM-WRAP-v2")


def derive_recovery_wrapping_key(
    recovery_secret: bytes,
    recovery_salt: bytes,
    file_id: bytes,
) -> bytearray:
    """Derive domain-separated DEK-wrapping key from a 256-bit recovery secret."""
    if len(recovery_secret) != KEY_SIZE:
        raise ValueError("Recovery secret must be 32 bytes.")
    return hkdf_derive(
        recovery_secret,
        salt=file_id + recovery_salt,
        info=b"QS2-RECOVERY-WRAP-v2",
    )


def derive_dual_factor_wrapping_key(
    password_master: bytes,
    kem_shared_secret: bytes,
    kem_ciphertext: bytes,
    file_id: bytes,
) -> bytearray:
    """Derive combined wrapping key requiring both password master and ML-KEM shared secret."""
    ct_hash = hashlib.sha256(kem_ciphertext).digest()
    combined = bytes(password_master) + bytes(kem_shared_secret)
    return hkdf_derive(combined, salt=file_id + ct_hash, info=b"QS2-DUAL-WRAP-v2")


def derive_header_auth_key(dek: bytes, file_id: bytes) -> bytearray:
    """Derive AEAD header-authentication key from the DEK."""
    return hkdf_derive(dek, salt=file_id, info=b"QS2-HEADER-AUTH-v2")


def derive_metadata_key(dek: bytes, file_id: bytes) -> bytearray:
    """Derive AEAD metadata-encryption key from the DEK."""
    return hkdf_derive(dek, salt=file_id, info=b"QS2-META-v2")


def benchmark_argon2(
    target_ms: int = 500,
    min_memory_kib: int = 256 * 1024,
    max_memory_kib: int = 512 * 1024,
    parallelism: int = 4,
) -> tuple[Argon2Params, float]:
    """Benchmark Argon2id on the host machine and return recommended parameters and elapsed ms."""
    salt = os.urandom(SALT_SIZE)
    test_pw = b"QuantumShield-Argon2-Benchmark-Key"

    mem = max_memory_kib
    t_cost = 3
    start = time.perf_counter()
    argon2.low_level.hash_secret_raw(
        secret=test_pw,
        salt=salt,
        time_cost=t_cost,
        memory_cost=mem,
        parallelism=parallelism,
        hash_len=KEY_SIZE,
        type=argon2.low_level.Type.ID,
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if elapsed_ms > target_ms * 2.5:
        mem = min_memory_kib
        start = time.perf_counter()
        argon2.low_level.hash_secret_raw(
            secret=test_pw,
            salt=salt,
            time_cost=t_cost,
            memory_cost=mem,
            parallelism=parallelism,
            hash_len=KEY_SIZE,
            type=argon2.low_level.Type.ID,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
    elif elapsed_ms < target_ms * 0.6:
        t_cost = 4
        start = time.perf_counter()
        argon2.low_level.hash_secret_raw(
            secret=test_pw,
            salt=salt,
            time_cost=t_cost,
            memory_cost=mem,
            parallelism=parallelism,
            hash_len=KEY_SIZE,
            type=argon2.low_level.Type.ID,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0

    params = Argon2Params(memory_kib=mem, iterations=t_cost, parallelism=parallelism)
    params.validate()
    return params, elapsed_ms
