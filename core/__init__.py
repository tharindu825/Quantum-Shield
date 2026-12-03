"""QuantumShield 2.0 core cryptographic engine."""

from core.decryption import (
    DecryptionResult,
    decrypt_file,
    decrypt_folder,
    decrypt_legacy_v1_file,
)
from core.encryption import (
    EncryptionResult,
    add_recovery_to_file,
    encrypt_file,
    encrypt_folder,
    rewrap_file_password,
)
from core.file_format import QSPQHeader, detect_file_format
from core.key_derivation import benchmark_argon2

__all__ = [
    "DecryptionResult",
    "EncryptionResult",
    "QSPQHeader",
    "add_recovery_to_file",
    "benchmark_argon2",
    "decrypt_file",
    "decrypt_folder",
    "decrypt_legacy_v1_file",
    "detect_file_format",
    "encrypt_file",
    "encrypt_folder",
    "rewrap_file_password",
]
