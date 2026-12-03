"""QuantumShield 2.0 file and folder decryption engine (.qspq + explicit QS 1.x adapter)."""

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Callable, Optional

from config.algorithms import EncryptionMode, SecurityProfile
from config.settings import QSPQ_EXTENSION
from core.file_format import QSPQHeader, detect_file_format
from core.key_derivation import zeroize
from core.key_manager import (
    decrypt_header_metadata,
    unwrap_dek_with_credentials,
    verify_header_auth,
)
from core.streaming import ProgressCallback, decrypt_stream_chunks
from security.password_security import AuthRateLimiter
from security.secure_file_handling import (
    atomic_temp_file,
    build_decrypted_path,
    optional_secure_delete,
)


@dataclass(frozen=True)
class DecryptionResult:
    """Outcome summary for a decrypted file."""

    source_path: Path
    output_path: Path
    mode: EncryptionMode
    profile: SecurityProfile
    bytes_restored: int
    metadata: dict
    deletion_notice: Optional[str] = None


def decrypt_file(
    input_path: str | Path,
    output_path: Optional[str | Path] = None,
    password: Optional[str] = None,
    pqc_private_key: Optional[bytes] = None,
    recovery_secret: Optional[bytes] = None,
    recovery_key_id: Optional[bytes] = None,
    preserve_original: bool = True,
    rate_limiter: Optional[AuthRateLimiter] = None,
    rate_limit_scope: str = "decrypt",
    progress_cb: Optional[ProgressCallback] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> DecryptionResult:
    """Decrypt and verify a QuantumShield 2.0 (.qspq) file."""
    src = Path(input_path)
    if not src.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {src}")

    if rate_limiter:
        rate_limiter.check_allowed(rate_limit_scope)

    total_size = src.stat().st_size

    with open(src, "rb") as f_in:
        hdr, body_bytes = QSPQHeader.read_from_stream(f_in)

        try:
            dek = unwrap_dek_with_credentials(
                hdr,
                password=password,
                pqc_private_key=pqc_private_key,
                recovery_secret=recovery_secret,
                recovery_key_id=recovery_key_id,
            )
        except Exception:
            if rate_limiter:
                rate_limiter.record_failure(rate_limit_scope)
            raise

        try:
            verify_header_auth(hdr, body_bytes, bytes(dek))
            meta = decrypt_header_metadata(hdr, bytes(dek))
            if rate_limiter:
                rate_limiter.record_success(rate_limit_scope)

            dest = build_decrypted_path(
                src,
                output_path=output_path,
                original_name=meta.get("original_name") if output_path is None else None,
            )

            with atomic_temp_file(dest) as tmp_path:
                with open(tmp_path, "wb") as f_out:
                    bytes_restored = decrypt_stream_chunks(
                        f_in,
                        f_out,
                        bytes(dek),
                        hdr.stream_header,
                        hdr.file_id,
                        hdr.chunk_size,
                        total_ciphertext_end=total_size,
                        progress_cb=progress_cb,
                        cancel_check=cancel_check,
                    )
                    f_out.flush()
                    os.fsync(f_out.fileno())
            if not dest.is_file() or dest.stat().st_size != bytes_restored:
                raise IOError("Post-write verification failed: decrypted output size mismatch.")
        finally:
            zeroize(dek)

    deletion_notice = None
    if not preserve_original:
        deletion_notice = optional_secure_delete(src)

    return DecryptionResult(
        source_path=src,
        output_path=dest,
        mode=hdr.mode,
        profile=hdr.profile,
        bytes_restored=bytes_restored,
        metadata=meta,
        deletion_notice=deletion_notice,
    )


def decrypt_folder(
    folder_path: str | Path,
    password: Optional[str] = None,
    pqc_private_key: Optional[bytes] = None,
    recovery_secret: Optional[bytes] = None,
    recovery_key_id: Optional[bytes] = None,
    preserve_original: bool = True,
    rate_limiter: Optional[AuthRateLimiter] = None,
) -> tuple[list[DecryptionResult], list[tuple[Path, str]]]:
    """Recursively decrypt all .qspq files in a folder."""
    root_dir = Path(folder_path)
    if not root_dir.is_dir():
        raise NotADirectoryError(f"Folder not found: {root_dir}")

    results: list[DecryptionResult] = []
    errors: list[tuple[Path, str]] = []

    for dirpath, _, filenames in os.walk(root_dir):
        for fname in sorted(filenames):
            if not fname.endswith(QSPQ_EXTENSION):
                continue
            p = Path(dirpath) / fname
            try:
                res = decrypt_file(
                    input_path=p,
                    password=password,
                    pqc_private_key=pqc_private_key,
                    recovery_secret=recovery_secret,
                    recovery_key_id=recovery_key_id,
                    preserve_original=preserve_original,
                    rate_limiter=rate_limiter,
                    rate_limit_scope=str(p),
                )
                results.append(res)
            except Exception as exc:
                errors.append((p, str(exc)))
    return results, errors


def decrypt_legacy_v1_file(
    input_path: str | Path,
    password: Optional[str] = None,
    recovery_key: Optional[bytes] = None,
    preserve_original: bool = True,
) -> Path:
    """Explicitly decrypt a legacy QS 1.x (.qs) file without mixing formats."""
    fmt = detect_file_format(input_path)
    if fmt != "qs_v1":
        raise ValueError(f"File '{input_path}' is not a QS 1.x (.qs) archive (detected: {fmt}).")

    import QuantumShieldS as qs_v1

    p = str(input_path)
    if recovery_key is not None:
        return Path(qs_v1.decrypt_file_with_recovery(recovery_key, p, preserve_original=preserve_original))
    if not password:
        raise ValueError("Password or recovery key is required to decrypt a QS 1.x file.")

    with open(p, "rb") as f:
        header_type = f.read(1)
        if header_type not in (b"N", b"R"):
            raise ValueError("Unsupported QS 1.x header.")
        salt = f.read(qs_v1.SALT_SIZE)
    pw_key = qs_v1.derive_key(password.encode("utf-8"), salt)
    return Path(qs_v1.decrypt_file(pw_key, p, preserve_original=preserve_original))
