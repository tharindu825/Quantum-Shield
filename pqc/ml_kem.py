"""NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 key encapsulation."""

from dataclasses import dataclass
import hashlib
from typing import Any

from cryptography.hazmat.primitives.asymmetric import mlkem

from config.algorithms import KEMAlgorithm

_KEM_CLASSES: dict[KEMAlgorithm, tuple[Any, Any, int, int, int]] = {
    # alg: (PrivCls, PubCls, pub_len, seed_len, ct_len)
    KEMAlgorithm.ML_KEM_768: (
        mlkem.MLKEM768PrivateKey,
        mlkem.MLKEM768PublicKey,
        1184,
        64,
        1088,
    ),
    KEMAlgorithm.ML_KEM_1024: (
        mlkem.MLKEM1024PrivateKey,
        mlkem.MLKEM1024PublicKey,
        1568,
        64,
        1568,
    ),
}


@dataclass(frozen=True)
class MLKEMKeyPair:
    """Serialized ML-KEM keypair (seed-based private key + raw public key)."""

    algorithm: KEMAlgorithm
    public_key: bytes
    private_key: bytes  # 64-byte FIPS 203 (d || z) seed
    key_id: bytes       # 8-byte SHA-256 fingerprint of public_key


def compute_key_id(public_key_bytes: bytes) -> bytes:
    """Return the 8-byte SHA-256 key identifier for a public key."""
    return hashlib.sha256(public_key_bytes).digest()[:8]


def _get_spec(algorithm: KEMAlgorithm) -> tuple[Any, Any, int, int, int]:
    if algorithm not in _KEM_CLASSES:
        raise ValueError(f"Unsupported ML-KEM algorithm: {algorithm}")
    return _KEM_CLASSES[algorithm]


def get_ciphertext_size(algorithm: KEMAlgorithm) -> int:
    """Return expected ML-KEM ciphertext size in bytes."""
    return _get_spec(algorithm)[4]


def get_public_key_size(algorithm: KEMAlgorithm) -> int:
    """Return expected ML-KEM public key size in bytes."""
    return _get_spec(algorithm)[2]


def generate_mlkem_keypair(algorithm: KEMAlgorithm = KEMAlgorithm.ML_KEM_768) -> MLKEMKeyPair:
    """Generate a new ML-KEM-768 or ML-KEM-1024 keypair."""
    priv_cls, _, _, _, _ = _get_spec(algorithm)
    priv = priv_cls.generate()
    pub_bytes = priv.public_key().public_bytes_raw()
    priv_bytes = priv.private_bytes_raw()
    return MLKEMKeyPair(
        algorithm=algorithm,
        public_key=pub_bytes,
        private_key=priv_bytes,
        key_id=compute_key_id(pub_bytes),
    )


def encapsulate(algorithm: KEMAlgorithm, public_key_bytes: bytes) -> tuple[bytes, bytes]:
    """Encapsulate a 32-byte shared secret under recipient's ML-KEM public key.

    Returns (ciphertext, shared_secret).
    """
    _, pub_cls, pub_len, _, _ = _get_spec(algorithm)
    if len(public_key_bytes) != pub_len:
        raise ValueError(
            f"Invalid {algorithm.label} public key length: expected {pub_len}, got {len(public_key_bytes)}."
        )
    pub = pub_cls.from_public_bytes(public_key_bytes)
    shared_secret, ciphertext = pub.encapsulate()
    return ciphertext, shared_secret


def decapsulate(
    algorithm: KEMAlgorithm,
    private_key_bytes: bytes,
    ciphertext: bytes,
) -> bytes:
    """Decapsulate an ML-KEM ciphertext using the 64-byte private seed."""
    priv_cls, _, _, seed_len, ct_len = _get_spec(algorithm)
    if len(private_key_bytes) != seed_len:
        raise ValueError(
            f"Invalid {algorithm.label} private seed length: expected {seed_len}, got {len(private_key_bytes)}."
        )
    if len(ciphertext) != ct_len:
        raise ValueError(
            f"Invalid {algorithm.label} ciphertext length: expected {ct_len}, got {len(ciphertext)}."
        )
    priv = priv_cls.from_seed_bytes(private_key_bytes)
    return priv.decapsulate(ciphertext)
