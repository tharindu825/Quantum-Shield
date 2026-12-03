"""Security utilities: password strength, safe file I/O, integrity, and audit."""

from security.audit import AuditFinding, AuditReport, run_security_audit
from security.integrity import (
    compute_sha256_file,
    inspect_qspq_header,
    sign_file_detached,
    verify_file_detached,
    verify_qspq_file,
)
from security.password_security import (
    AuthRateLimiter,
    PasswordAssessment,
    estimate_password_strength,
)
from security.secure_file_handling import (
    atomic_temp_file,
    build_decrypted_path,
    build_encrypted_path,
    optional_secure_delete,
)

__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuthRateLimiter",
    "PasswordAssessment",
    "atomic_temp_file",
    "build_decrypted_path",
    "build_encrypted_path",
    "compute_sha256_file",
    "estimate_password_strength",
    "inspect_qspq_header",
    "optional_secure_delete",
    "run_security_audit",
    "sign_file_detached",
    "verify_file_detached",
    "verify_qspq_file",
]
