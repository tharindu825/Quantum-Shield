"""NIST FIPS 205 SLH-DSA (SPHINCS+) stateless hash-based digital signatures."""

from dataclasses import dataclass
from typing import Any

from pqcrypto import InvalidSignatureError
from pqcrypto.sign import (
    slh_dsa_sha2_128f,
    slh_dsa_sha2_128s,
    slh_dsa_sha2_256s,
    slh_dsa_shake_128f,
    slh_dsa_shake_128s,
    slh_dsa_shake_256s,
)

from config.algorithms import SignatureAlgorithm
from pqc.ml_kem import compute_key_id

_SLH_MODULES: dict[SignatureAlgorithm, Any] = {
    SignatureAlgorithm.SLH_DSA_SHA2_128S: slh_dsa_sha2_128s,
    SignatureAlgorithm.SLH_DSA_SHA2_128F: slh_dsa_sha2_128f,
    SignatureAlgorithm.SLH_DSA_SHAKE_128S: slh_dsa_shake_128s,
    SignatureAlgorithm.SLH_DSA_SHAKE_128F: slh_dsa_shake_128f,
    SignatureAlgorithm.SLH_DSA_SHA2_256S: slh_dsa_sha2_256s,
    SignatureAlgorithm.SLH_DSA_SHAKE_256S: slh_dsa_shake_256s,
}


@dataclass(frozen=True)
class SLHDSAKeyPair:
    """Serialized SLH-DSA keypair."""

    algorithm: SignatureAlgorithm
    public_key: bytes
    private_key: bytes
    key_id: bytes


def _get_mod(algorithm: SignatureAlgorithm) -> Any:
    if algorithm not in _SLH_MODULES:
        raise ValueError(f"Unsupported SLH-DSA algorithm: {algorithm}")
    return _SLH_MODULES[algorithm]


def generate_slhdsa_keypair(
    algorithm: SignatureAlgorithm = SignatureAlgorithm.SLH_DSA_SHAKE_128S,
) -> SLHDSAKeyPair:
    """Generate a new SLH-DSA signing keypair."""
    mod = _get_mod(algorithm)
    pub, priv = mod.keygen()
    return SLHDSAKeyPair(
        algorithm=algorithm,
        public_key=bytes(pub),
        private_key=bytes(priv),
        key_id=compute_key_id(bytes(pub)),
    )


def sign_slhdsa(
    algorithm: SignatureAlgorithm,
    private_key_bytes: bytes,
    message: bytes,
) -> bytes:
    """Sign message bytes using an SLH-DSA private key."""
    mod = _get_mod(algorithm)
    if len(private_key_bytes) != mod.SECRET_KEY_SIZE:
        raise ValueError(
            f"Invalid {algorithm.value} private key length: expected {mod.SECRET_KEY_SIZE}, got {len(private_key_bytes)}."
        )
    return bytes(mod.sign(private_key_bytes, message))


def verify_slhdsa(
    algorithm: SignatureAlgorithm,
    public_key_bytes: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Verify an SLH-DSA signature. Returns True if valid, False otherwise."""
    mod = _get_mod(algorithm)
    if len(public_key_bytes) != mod.PUBLIC_KEY_SIZE or len(signature) != mod.SIGNATURE_SIZE:
        return False
    try:
        mod.verify(public_key_bytes, message, signature)
        return True
    except (InvalidSignatureError, ValueError):
        return False
