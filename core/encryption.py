"""QuantumShield 2.0 file and folder encryption engine (.qspq)."""

from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Callable, Optional, Sequence

from config.algorithms import (
    CipherAlgorithm,
    EncryptionMode,
    KEMAlgorithm,
    SecurityProfile,
    SlotType,
    get_profile_config,
)
from config.settings import (
    Argon2Params,
    DEFAULT_CHUNK_SIZE,
    QuantumShieldSettings,
)
from core.file_format import (
    FLAG_DUAL_FACTOR,
    FLAG_HAS_RECOVERY,
    FORMAT_MAJOR,
    FORMAT_MINOR,
    KeyWrapperSlot,
    QSPQHeader,
)
from core.key_derivation import zeroize
from core.key_manager import (
    build_dual_factor_slot,
    build_password_slot,
    build_pqc_slot,
    decrypt_header_metadata,
    encrypt_header_metadata,
    seal_header_auth,
    unwrap_dek_with_credentials,
    verify_header_auth,
)
from core.nonce_manager import get_nonce_manager
from core.streaming import (
    ProgressCallback,
    decrypt_stream_chunks,
    encrypt_stream_chunks,
    init_push_stream,
)
from recovery.recovery_encrypt import create_recovery_wrapper_slot
from recovery.recovery_generator import RecoveryKeyBundle
from security.password_security import estimate_password_strength
from security.secure_file_handling import (
    atomic_temp_file,
    build_encrypted_path,
    optional_secure_delete,
)

_SKIP_EXTENSIONS = {".qspq", ".qs", ".qsrec", ".qslic", ".lic", ".qskey", ".qspub", ".qssig"}


@dataclass(frozen=True)
class EncryptionResult:
    """Outcome summary for an encrypted file."""

    source_path: Path
    output_path: Path
    mode: EncryptionMode
    profile: SecurityProfile
    bytes_processed: int
    has_recovery: bool
    recipient_count: int
    deletion_notice: Optional[str] = None


def _resolve_kem_alg(
    profile: SecurityProfile,
    kem_algorithm: Optional[KEMAlgorithm],
) -> KEMAlgorithm:
    if kem_algorithm is not None and kem_algorithm != KEMAlgorithm.NONE:
        return kem_algorithm
    return get_profile_config(profile).kem_algorithm


def _verify_written_qspq(
    path: Path,
    dek: bytes,
    expected_mode: EncryptionMode,
    verify_full_stream: bool = False,
    expected_plaintext_size: Optional[int] = None,
) -> None:
    """Re-open written .qspq and verify header auth (and optionally every stream chunk)."""
    total_size = path.stat().st_size
    with open(path, "rb") as f:
        hdr, body = QSPQHeader.read_from_stream(f)
        if hdr.mode != expected_mode:
            raise IOError("Post-write verification failed: mode mismatch.")
        verify_header_auth(hdr, body, dek)
        decrypt_header_metadata(hdr, dek)
        if verify_full_stream:
            verified_bytes = decrypt_stream_chunks(
                f,
                None,
                dek,
                hdr.stream_header,
                hdr.file_id,
                hdr.chunk_size,
                total_ciphertext_end=total_size,
            )
            if expected_plaintext_size is not None and verified_bytes != expected_plaintext_size:
                raise IOError(
                    f"Post-write stream verification byte count mismatch: "
                    f"expected {expected_plaintext_size}, verified {verified_bytes}."
                )


def encrypt_file(
    input_path: str | Path,
    output_path: Optional[str | Path] = None,
    mode: EncryptionMode = EncryptionMode.STANDARD_SECURE,
    profile: SecurityProfile = SecurityProfile.STANDARD,
    password: Optional[str] = None,
    recipient_public_keys: Optional[Sequence[tuple[KEMAlgorithm, bytes]] | Sequence[bytes]] = None,
    recovery_key: Optional[RecoveryKeyBundle | str | bytes] = None,
    preserve_original: bool = True,
    require_dual_factor: bool = False,
    argon2_params: Optional[Argon2Params] = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    enforce_password_policy: bool = True,
    progress_cb: Optional[ProgressCallback] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> EncryptionResult:
    """Encrypt a single file into the QuantumShield 2.0 (.qspq) format."""
    src = Path(input_path)
    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")

    if mode in (EncryptionMode.STANDARD_SECURE, EncryptionMode.MAXIMUM_PROTECTION):
        if not password:
            raise ValueError(f"Mode {mode.name} requires a password.")
        if enforce_password_policy:
            assessment = estimate_password_strength(password)
            if not assessment.valid:
                raise ValueError("Weak password rejected: " + " ".join(assessment.feedback))

    normalized_recipients: list[tuple[KEMAlgorithm, bytes]] = []
    if recipient_public_keys:
        default_kem = get_profile_config(profile).kem_algorithm
        for item in recipient_public_keys:
            if isinstance(item, tuple):
                normalized_recipients.append((item[0], item[1]))
            else:
                normalized_recipients.append((default_kem, item))

    if mode in (EncryptionMode.POST_QUANTUM, EncryptionMode.MAXIMUM_PROTECTION):
        if not normalized_recipients:
            raise ValueError(f"Mode {mode.name} requires at least one ML-KEM recipient public key.")

    if require_dual_factor and mode != EncryptionMode.MAXIMUM_PROTECTION:
        raise ValueError("Dual-factor wrapping is only valid in MAXIMUM_PROTECTION (Mode 3).")

    resolved_argon2 = argon2_params or get_profile_config(profile)
    if not isinstance(resolved_argon2, Argon2Params):
        cfg = resolved_argon2
        resolved_argon2 = Argon2Params(
            memory_kib=cfg.argon2_memory_kib,
            iterations=cfg.argon2_iterations,
            parallelism=cfg.argon2_parallelism,
        )
    resolved_argon2.validate()

    nm = get_nonce_manager()
    file_id = nm.generate_file_id()
    dek = nm.generate_dek()

    try:
        state, stream_header = init_push_stream(bytes(dek))

        flags = 0
        if require_dual_factor:
            flags |= FLAG_DUAL_FACTOR
        if recovery_key is not None:
            flags |= FLAG_HAS_RECOVERY

        header = QSPQHeader(
            version_major=FORMAT_MAJOR,
            version_minor=FORMAT_MINOR,
            mode=mode,
            profile=profile,
            cipher_id=CipherAlgorithm.XCHACHA20_POLY1305_STREAM,
            flags=flags,
            file_id=file_id,
            chunk_size=chunk_size,
            meta_nonce=b"",
            meta_ciphertext=b"",
            slots=[],
            stream_header=stream_header,
        )
        core_aad = header.core_aad()

        meta = {
            "original_name": src.name,
            "original_size": src.stat().st_size,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "dual_factor": require_dual_factor,
        }
        header.meta_nonce, header.meta_ciphertext = encrypt_header_metadata(
            bytes(dek), file_id, core_aad, meta
        )

        slots: list[KeyWrapperSlot] = []
        if mode == EncryptionMode.STANDARD_SECURE:
            assert password is not None
            slots.append(build_password_slot(bytes(dek), password, resolved_argon2, file_id, core_aad))
        elif mode == EncryptionMode.POST_QUANTUM:
            for kem_alg, pub_bytes in normalized_recipients:
                alg = _resolve_kem_alg(profile, kem_alg)
                slots.append(build_pqc_slot(bytes(dek), alg, pub_bytes, file_id, core_aad))
        elif mode == EncryptionMode.MAXIMUM_PROTECTION:
            assert password is not None
            if require_dual_factor:
                for kem_alg, pub_bytes in normalized_recipients:
                    alg = _resolve_kem_alg(profile, kem_alg)
                    slots.append(
                        build_dual_factor_slot(
                            bytes(dek), password, resolved_argon2, alg, pub_bytes, file_id, core_aad
                        )
                    )
            else:
                slots.append(build_password_slot(bytes(dek), password, resolved_argon2, file_id, core_aad))
                for kem_alg, pub_bytes in normalized_recipients:
                    alg = _resolve_kem_alg(profile, kem_alg)
                    slots.append(build_pqc_slot(bytes(dek), alg, pub_bytes, file_id, core_aad))

        if recovery_key is not None:
            slots.append(create_recovery_wrapper_slot(bytes(dek), recovery_key, file_id, core_aad))

        header.slots = slots
        seal_header_auth(header, bytes(dek))
        header_bytes = header.to_bytes()

        dest = build_encrypted_path(src, output_path)
        total_size = src.stat().st_size

        with atomic_temp_file(dest) as tmp_path:
            with open(src, "rb") as f_in, open(tmp_path, "wb") as f_out:
                f_out.write(header_bytes)
                bytes_done = encrypt_stream_chunks(
                    f_in,
                    f_out,
                    state,
                    file_id,
                    chunk_size,
                    total_size=total_size,
                    progress_cb=progress_cb,
                    cancel_check=cancel_check,
                )
                f_out.flush()
                os.fsync(f_out.fileno())
            _verify_written_qspq(
                tmp_path,
                bytes(dek),
                mode,
                verify_full_stream=not preserve_original,
                expected_plaintext_size=bytes_done,
            )

        deletion_notice = None
        if not preserve_original:
            deletion_notice = optional_secure_delete(src)

        return EncryptionResult(
            source_path=src,
            output_path=dest,
            mode=mode,
            profile=profile,
            bytes_processed=bytes_done,
            has_recovery=recovery_key is not None,
            recipient_count=len(normalized_recipients),
            deletion_notice=deletion_notice,
        )
    finally:
        zeroize(dek)


def encrypt_folder(
    folder_path: str | Path,
    mode: EncryptionMode = EncryptionMode.STANDARD_SECURE,
    profile: SecurityProfile = SecurityProfile.STANDARD,
    password: Optional[str] = None,
    recipient_public_keys: Optional[Sequence[tuple[KEMAlgorithm, bytes]] | Sequence[bytes]] = None,
    recovery_key: Optional[RecoveryKeyBundle | str | bytes] = None,
    preserve_original: bool = True,
    require_dual_factor: bool = False,
    argon2_params: Optional[Argon2Params] = None,
    enforce_password_policy: bool = True,
) -> tuple[list[EncryptionResult], list[tuple[Path, str]]]:
    """Recursively encrypt eligible files in a folder."""
    root_dir = Path(folder_path)
    if not root_dir.is_dir():
        raise NotADirectoryError(f"Folder not found: {root_dir}")

    results: list[EncryptionResult] = []
    errors: list[tuple[Path, str]] = []

    for dirpath, _, filenames in os.walk(root_dir):
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            if p.suffix.lower() in _SKIP_EXTENSIONS or fname == "recovery.key" or fname.startswith(".qs"):
                continue
            try:
                res = encrypt_file(
                    input_path=p,
                    mode=mode,
                    profile=profile,
                    password=password,
                    recipient_public_keys=recipient_public_keys,
                    recovery_key=recovery_key,
                    preserve_original=preserve_original,
                    require_dual_factor=require_dual_factor,
                    argon2_params=argon2_params,
                    enforce_password_policy=enforce_password_policy,
                )
                results.append(res)
            except Exception as exc:
                errors.append((p, str(exc)))
    return results, errors


def _rewrite_qspq_header(
    p: Path,
    mutate_header,
    password: Optional[str] = None,
    pqc_private_key: Optional[bytes] = None,
    recovery_secret: Optional[bytes] = None,
) -> Path:
    """Shared helper to unwrap DEK, update header slots/flags, copy stream, and verify."""
    if not p.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {p}")

    with atomic_temp_file(p) as tmp_path:
        with open(p, "rb") as f_in:
            hdr, body = QSPQHeader.read_from_stream(f_in)
            payload_offset = f_in.tell()

            dek = unwrap_dek_with_credentials(
                hdr,
                password=password,
                pqc_private_key=pqc_private_key,
                recovery_secret=recovery_secret,
            )
            try:
                verify_header_auth(hdr, body, bytes(dek))
                mutate_header(hdr, bytes(dek))
                seal_header_auth(hdr, bytes(dek))
                new_header_bytes = hdr.to_bytes()

                with open(tmp_path, "wb") as f_out:
                    f_out.write(new_header_bytes)
                    f_in.seek(payload_offset)
                    while True:
                        buf = f_in.read(1024 * 1024)
                        if not buf:
                            break
                        f_out.write(buf)
                    f_out.flush()
                    os.fsync(f_out.fileno())
                _verify_written_qspq(tmp_path, bytes(dek), hdr.mode)
            finally:
                zeroize(dek)
    return p


def rewrap_file_password(
    qspq_path: str | Path,
    new_password: str,
    old_password: Optional[str] = None,
    pqc_private_key: Optional[bytes] = None,
    recovery_secret: Optional[bytes] = None,
    argon2_params: Optional[Argon2Params] = None,
    enforce_password_policy: bool = True,
) -> Path:
    """Change or set the password wrapper on a .qspq file WITHOUT re-encrypting the payload."""
    if enforce_password_policy:
        assessment = estimate_password_strength(new_password)
        if not assessment.valid:
            raise ValueError("Weak new password rejected: " + " ".join(assessment.feedback))

    def _mutate(hdr: QSPQHeader, dek: bytes) -> None:
        resolved_params = argon2_params
        if resolved_params is None:
            cfg = get_profile_config(hdr.profile)
            resolved_params = Argon2Params(
                memory_kib=cfg.argon2_memory_kib,
                iterations=cfg.argon2_iterations,
                parallelism=cfg.argon2_parallelism,
            )
        new_slot = build_password_slot(
            dek, new_password, resolved_params, hdr.file_id, hdr.core_aad()
        )
        other_slots = [s for s in hdr.slots if s.slot_type != SlotType.PASSWORD]
        hdr.slots = [new_slot] + other_slots
        if hdr.mode == EncryptionMode.POST_QUANTUM:
            hdr.mode = EncryptionMode.MAXIMUM_PROTECTION

    return _rewrite_qspq_header(
        Path(qspq_path),
        _mutate,
        password=old_password,
        pqc_private_key=pqc_private_key,
        recovery_secret=recovery_secret,
    )


def add_recovery_to_file(
    qspq_path: str | Path,
    recovery_key: RecoveryKeyBundle | str | bytes,
    password: Optional[str] = None,
    pqc_private_key: Optional[bytes] = None,
) -> Path:
    """Attach or rotate a recovery wrapper slot on an existing .qspq file without re-encrypting."""

    def _mutate(hdr: QSPQHeader, dek: bytes) -> None:
        rec_slot = create_recovery_wrapper_slot(
            dek, recovery_key, hdr.file_id, hdr.core_aad()
        )
        hdr.flags |= FLAG_HAS_RECOVERY
        other_slots = [s for s in hdr.slots if s.slot_type != SlotType.RECOVERY]
        hdr.slots = other_slots + [rec_slot]

    return _rewrite_qspq_header(
        Path(qspq_path),
        _mutate,
        password=password,
        pqc_private_key=pqc_private_key,
    )
