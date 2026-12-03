"""NIST FIPS 204 ML-DSA-65 and ML-DSA-87 digital signatures."""

from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from config.algorithms import SignatureAlgorithm
from pqc.ml_kem import compute_key_id

_DSA_CLASSES: dict[SignatureAlgorithm, tuple[Any, Any, int, int]] = {
    # alg: (PrivCls, PubCls, pub_len, seed_len)
    SignatureAlgorithm.ML_DSA_65: (
        mldsa.MLDSA65PrivateKey,
        mldsa.MLDSA65PublicKey,
        1952,
        32,
    ),
    SignatureAlgorithm.ML_DSA_87: (
        mldsa.MLDSA87PrivateKey,
        mldsa.MLDSA87PublicKey,
        2592,
        32,
    ),
}


@dataclass(frozen=True)
class MLDSAKeyPair:
    """Serialized ML-DSA keypair (32-byte seed private key + raw public key)."""

    algorithm: SignatureAlgorithm
    public_key: bytes
    private_key: bytes  # 32-byte FIPS 204 xi seed
    key_id: bytes


def _get_spec(algorithm: SignatureAlgorithm) -> tuple[Any, Any, int, int]:
    if algorithm not in _DSA_CLASSES:
        raise ValueError(f"Unsupported ML-DSA algorithm: {algorithm}")
    return _DSA_CLASSES[algorithm]


def generate_mldsa_keypair(
    algorithm: SignatureAlgorithm = SignatureAlgorithm.ML_DSA_65,
) -> MLDSAKeyPair:
    """Generate a new ML-DSA-65 or ML-DSA-87 signing keypair."""
    priv_cls, _, _, _ = _get_spec(algorithm)
    priv = priv_cls.generate()
    pub_bytes = priv.public_key().public_bytes_raw()
    priv_bytes = priv.private_bytes_raw()
    return MLDSAKeyPair(
        algorithm=algorithm,
        public_key=pub_bytes,
        private_key=priv_bytes,
        key_id=compute_key_id(pub_bytes),
    )


def sign_mldsa(
    algorithm: SignatureAlgorithm,
    private_key_bytes: bytes,
    message: bytes,
) -> bytes:
    """Sign message bytes with ML-DSA private seed."""
    priv_cls, _, _, seed_len = _get_spec(algorithm)
    if len(private_key_bytes) != seed_len:
        raise ValueError(
            f"Invalid {algorithm.value} private seed length: expected {seed_len}, got {len(private_key_bytes)}."
        )
    priv = priv_cls.from_seed_bytes(private_key_bytes)
    return priv.sign(message)


def verify_mldsa(
    algorithm: SignatureAlgorithm,
    public_key_bytes: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Verify an ML-DSA signature. Returns True if valid, False otherwise."""
    _, pub_cls, pub_len, _ = _get_spec(algorithm)
    if len(public_key_bytes) != pub_len:
        return False
    try:
        pub = pub_cls.from_public_bytes(public_key_bytes)
        pub.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False
