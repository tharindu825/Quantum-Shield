"""Cryptographic algorithm identifiers and security profiles for QuantumShield 2.0."""

from dataclasses import dataclass
from enum import IntEnum, Enum


class EncryptionMode(IntEnum):
    """Supported QuantumShield 2.0 encryption modes."""

    STANDARD_SECURE = 1      # Password + Argon2id + XChaCha20-Poly1305
    POST_QUANTUM = 2         # ML-KEM + XChaCha20-Poly1305
    MAXIMUM_PROTECTION = 3   # Password + ML-KEM + XChaCha20-Poly1305


class SecurityProfile(IntEnum):
    """Security strength profiles aligned with NIST PQC categories."""

    STANDARD = 1   # NIST Category 3: ML-KEM-768, ML-DSA-65, Argon2id 256 MiB
    HIGH = 2       # NIST Category 5: ML-KEM-1024, ML-DSA-87, Argon2id 512 MiB


class KEMAlgorithm(IntEnum):
    """Post-quantum key encapsulation mechanism identifiers (NIST FIPS 203)."""

    NONE = 0
    ML_KEM_768 = 1
    ML_KEM_1024 = 2

    @property
    def label(self) -> str:
        return {
            KEMAlgorithm.NONE: "None",
            KEMAlgorithm.ML_KEM_768: "ML-KEM-768",
            KEMAlgorithm.ML_KEM_1024: "ML-KEM-1024",
        }[self]


class SignatureAlgorithm(str, Enum):
    """Post-quantum digital signature algorithms (NIST FIPS 204 & FIPS 205)."""

    ML_DSA_65 = "ML-DSA-65"
    ML_DSA_87 = "ML-DSA-87"
    SLH_DSA_SHA2_128S = "SLH-DSA-SHA2-128s"
    SLH_DSA_SHA2_128F = "SLH-DSA-SHA2-128f"
    SLH_DSA_SHAKE_128S = "SLH-DSA-SHAKE-128s"
    SLH_DSA_SHAKE_128F = "SLH-DSA-SHAKE-128f"
    SLH_DSA_SHA2_256S = "SLH-DSA-SHA2-256s"
    SLH_DSA_SHAKE_256S = "SLH-DSA-SHAKE-256s"


class CipherAlgorithm(IntEnum):
    """Symmetric AEAD cipher identifiers."""

    XCHACHA20_POLY1305_STREAM = 1  # libsodium crypto_secretstream_xchacha20poly1305
    CHACHA20_POLY1305 = 2          # RFC 8439 ChaCha20-Poly1305


class SlotType(IntEnum):
    """DEK key-wrapper slot types inside .qspq headers."""

    PASSWORD = 1     # Argon2id -> HKDF -> ChaCha20-Poly1305 wrap
    RECOVERY = 2     # 256-bit recovery secret -> HKDF -> ChaCha20-Poly1305 wrap
    PQC_KEM = 3      # ML-KEM shared secret -> HKDF -> ChaCha20-Poly1305 wrap
    DUAL_FACTOR = 4  # Combined (Password KEK || ML-KEM SS) -> HKDF -> wrap


class FileFormatVersion(tuple, Enum):
    """QuantumShield file format versions."""

    QS_1_X = (1, 0)
    QS_2_0 = (2, 0)
    QS_2_1 = (2, 1)
    QS_2_2 = (2, 2)


@dataclass(frozen=True)
class ProfileConfig:
    """Resolved cryptographic parameters for a security profile."""

    profile: SecurityProfile
    kem_algorithm: KEMAlgorithm
    signature_algorithm: SignatureAlgorithm
    argon2_memory_kib: int
    argon2_iterations: int
    argon2_parallelism: int
    description: str


_PROFILE_MAP: dict[SecurityProfile, ProfileConfig] = {
    SecurityProfile.STANDARD: ProfileConfig(
        profile=SecurityProfile.STANDARD,
        kem_algorithm=KEMAlgorithm.ML_KEM_768,
        signature_algorithm=SignatureAlgorithm.ML_DSA_65,
        argon2_memory_kib=256 * 1024,  # 256 MiB
        argon2_iterations=3,
        argon2_parallelism=4,
        description="NIST Category 3 balanced security (ML-KEM-768, ML-DSA-65, Argon2id 256 MiB)",
    ),
    SecurityProfile.HIGH: ProfileConfig(
        profile=SecurityProfile.HIGH,
        kem_algorithm=KEMAlgorithm.ML_KEM_1024,
        signature_algorithm=SignatureAlgorithm.ML_DSA_87,
        argon2_memory_kib=512 * 1024,  # 512 MiB
        argon2_iterations=4,
        argon2_parallelism=4,
        description="NIST Category 5 maximum security (ML-KEM-1024, ML-DSA-87, Argon2id 512 MiB)",
    ),
}


def get_profile_config(profile: SecurityProfile) -> ProfileConfig:
    """Return the resolved configuration for a given SecurityProfile."""
    if profile not in _PROFILE_MAP:
        raise ValueError(f"Unsupported security profile: {profile}")
    return _PROFILE_MAP[profile]
