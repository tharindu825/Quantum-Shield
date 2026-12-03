"""DEK generation, key wrapping/unwrapping across Password/PQC/Recovery slots, and header auth."""

import json
from typing import Optional
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from config.algorithms import KEMAlgorithm, SlotType
from config.settings import Argon2Params
from core.file_format import (
    AEAD_TAG_SIZE,
    DEK_SIZE,
    DualFactorSlotPayload,
    KeyWrapperSlot,
    PQCSlotPayload,
    PasswordSlotPayload,
    QSPQHeader,
    RecoverySlotPayload,
    WRAP_NONCE_SIZE,
)
from core.key_derivation import (
    derive_dual_factor_wrapping_key,
    derive_header_auth_key,
    derive_metadata_key,
    derive_password_master,
    derive_password_wrapping_key,
    derive_pqc_wrapping_key,
    derive_recovery_wrapping_key,
    zeroize,
)
from core.nonce_manager import get_nonce_manager
from pqc.ml_kem import compute_key_id, decapsulate, encapsulate


def _wrap_dek(wrapping_key: bytearray | bytes, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
    nonce = get_nonce_manager().generate_unique_nonce(WRAP_NONCE_SIZE, context_id=b"dek-wrap")
    ct = ChaCha20Poly1305(bytes(wrapping_key)).encrypt(nonce, dek, aad)
    return nonce, ct


def _unwrap_dek(wrapping_key: bytearray | bytes, nonce: bytes, wrapped_dek: bytes, aad: bytes) -> bytearray:
    pt = ChaCha20Poly1305(bytes(wrapping_key)).decrypt(nonce, wrapped_dek, aad)
    if len(pt) != DEK_SIZE:
        raise ValueError("Unwrapped DEK has invalid length.")
    return bytearray(pt)


def build_password_slot(
    dek: bytes,
    password: str,
    argon2_params: Argon2Params,
    file_id: bytes,
    core_aad: bytes,
) -> KeyWrapperSlot:
    """Wrap DEK using an Argon2id + HKDF password-derived key."""
    salt = get_nonce_manager().generate_salt(16)
    wk = derive_password_wrapping_key(password, salt, argon2_params, file_id)
    try:
        nonce, wrapped = _wrap_dek(wk, dek, core_aad + bytes([SlotType.PASSWORD]))
    finally:
        zeroize(wk)
    payload = PasswordSlotPayload(
        salt=salt,
        argon2=argon2_params,
        nonce=nonce,
        wrapped_dek=wrapped,
    ).pack()
    return KeyWrapperSlot(slot_type=SlotType.PASSWORD, payload=payload)


def build_pqc_slot(
    dek: bytes,
    kem_algorithm: KEMAlgorithm,
    recipient_public_key: bytes,
    file_id: bytes,
    core_aad: bytes,
) -> KeyWrapperSlot:
    """Wrap DEK for an ML-KEM recipient public key."""
    kem_ct, ss = encapsulate(kem_algorithm, recipient_public_key)
    key_id = compute_key_id(recipient_public_key)
    wk = derive_pqc_wrapping_key(ss, kem_ct, file_id)
    try:
        nonce, wrapped = _wrap_dek(wk, dek, core_aad + bytes([SlotType.PQC_KEM]) + key_id)
    finally:
        zeroize(wk)
    payload = PQCSlotPayload(
        kem_algorithm=kem_algorithm,
        recipient_key_id=key_id,
        kem_ciphertext=kem_ct,
        nonce=nonce,
        wrapped_dek=wrapped,
    ).pack()
    return KeyWrapperSlot(slot_type=SlotType.PQC_KEM, payload=payload)


def build_dual_factor_slot(
    dek: bytes,
    password: str,
    argon2_params: Argon2Params,
    kem_algorithm: KEMAlgorithm,
    recipient_public_key: bytes,
    file_id: bytes,
    core_aad: bytes,
) -> KeyWrapperSlot:
    """Wrap DEK requiring BOTH password and ML-KEM recipient private key to unwrap."""
    salt = get_nonce_manager().generate_salt(16)
    pw_master = derive_password_master(password, salt, argon2_params)
    kem_ct, ss = encapsulate(kem_algorithm, recipient_public_key)
    key_id = compute_key_id(recipient_public_key)
    try:
        wk = derive_dual_factor_wrapping_key(pw_master, ss, kem_ct, file_id)
        try:
            nonce, wrapped = _wrap_dek(wk, dek, core_aad + bytes([SlotType.DUAL_FACTOR]) + key_id)
        finally:
            zeroize(wk)
    finally:
        zeroize(pw_master)
    payload = DualFactorSlotPayload(
        salt=salt,
        argon2=argon2_params,
        kem_algorithm=kem_algorithm,
        recipient_key_id=key_id,
        kem_ciphertext=kem_ct,
        nonce=nonce,
        wrapped_dek=wrapped,
    ).pack()
    return KeyWrapperSlot(slot_type=SlotType.DUAL_FACTOR, payload=payload)


def build_recovery_slot(
    dek: bytes,
    recovery_secret: bytes,
    recovery_key_id: bytes,
    file_id: bytes,
    core_aad: bytes,
) -> KeyWrapperSlot:
    """Wrap DEK using a 256-bit recovery secret."""
    rec_salt = get_nonce_manager().generate_salt(16)
    wk = derive_recovery_wrapping_key(recovery_secret, rec_salt, file_id)
    try:
        nonce, wrapped = _wrap_dek(wk, dek, core_aad + bytes([SlotType.RECOVERY]) + recovery_key_id)
    finally:
        zeroize(wk)
    payload = RecoverySlotPayload(
        recovery_salt=rec_salt,
        key_id=recovery_key_id,
        nonce=nonce,
        wrapped_dek=wrapped,
    ).pack()
    return KeyWrapperSlot(slot_type=SlotType.RECOVERY, payload=payload)


def encrypt_header_metadata(
    dek: bytes,
    file_id: bytes,
    core_aad: bytes,
    metadata: dict,
) -> tuple[bytes, bytes]:
    """Encrypt file metadata JSON using DEK-derived metadata key."""
    meta_key = derive_metadata_key(dek, file_id)
    nonce = get_nonce_manager().generate_unique_nonce(WRAP_NONCE_SIZE, context_id=b"meta")
    plaintext = json.dumps(metadata, separators=(",", ":"), sort_keys=True).encode("utf-8")
    try:
        ct = ChaCha20Poly1305(bytes(meta_key)).encrypt(nonce, plaintext, core_aad)
    finally:
        zeroize(meta_key)
    return nonce, ct


def decrypt_header_metadata(header: QSPQHeader, dek: bytes) -> dict:
    """Decrypt and parse header metadata using DEK."""
    meta_key = derive_metadata_key(dek, header.file_id)
    try:
        pt = ChaCha20Poly1305(bytes(meta_key)).decrypt(
            header.meta_nonce, header.meta_ciphertext, header.core_aad()
        )
        return json.loads(pt.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Failed to authenticate or decrypt header metadata.") from exc
    finally:
        zeroize(meta_key)


def seal_header_auth(header: QSPQHeader, dek: bytes) -> None:
    """Compute and attach AEAD header authentication tag covering the full header body."""
    body = header.body_bytes_for_auth()
    auth_key = derive_header_auth_key(dek, header.file_id)
    nonce = get_nonce_manager().generate_unique_nonce(WRAP_NONCE_SIZE, context_id=b"hdr-auth")
    try:
        tag = ChaCha20Poly1305(bytes(auth_key)).encrypt(nonce, b"", body)
        if len(tag) != AEAD_TAG_SIZE:
            raise RuntimeError("Unexpected header auth tag length.")
    finally:
        zeroize(auth_key)
    header.header_auth_nonce = nonce
    header.header_auth_tag = tag


def verify_header_auth(header: QSPQHeader, body_bytes: bytes, dek: bytes) -> None:
    """Verify AEAD header authentication tag; raises ValueError if header was modified."""
    auth_key = derive_header_auth_key(dek, header.file_id)
    try:
        ChaCha20Poly1305(bytes(auth_key)).decrypt(
            header.header_auth_nonce,
            header.header_auth_tag,
            body_bytes,
        )
    except Exception as exc:
        raise ValueError("Header integrity verification failed - file header may have been tampered with.") from exc
    finally:
        zeroize(auth_key)


def unwrap_dek_with_credentials(
    header: QSPQHeader,
    password: Optional[str] = None,
    pqc_private_key: Optional[bytes] = None,
    recovery_secret: Optional[bytes] = None,
    recovery_key_id: Optional[bytes] = None,
) -> bytearray:
    """Attempt to unwrap the DEK from matching slots using provided credentials."""
    core_aad = header.core_aad()

    # 1. Recovery slot (works independently of password/PQC)
    if recovery_secret is not None:
        rec_slots = [s for s in header.slots if s.slot_type == SlotType.RECOVERY]
        if not rec_slots:
            raise ValueError("This file does not have a recovery wrapper enabled.")
        for slot in rec_slots:
            parsed = RecoverySlotPayload.unpack(slot.payload)
            if recovery_key_id is not None and parsed.key_id != recovery_key_id:
                continue
            wk = derive_recovery_wrapping_key(recovery_secret, parsed.recovery_salt, header.file_id)
            try:
                return _unwrap_dek(wk, parsed.nonce, parsed.wrapped_dek, core_aad + bytes([SlotType.RECOVERY]) + parsed.key_id)
            except Exception:
                continue
            finally:
                zeroize(wk)
        raise ValueError("Invalid recovery key for this file.")

    # 2. Dual-factor slots (if present and no independent slots succeed)
    dual_slots = [s for s in header.slots if s.slot_type == SlotType.DUAL_FACTOR]
    if dual_slots and password is not None and pqc_private_key is not None:
        for slot in dual_slots:
            parsed = DualFactorSlotPayload.unpack(slot.payload)
            pw_master = derive_password_master(password, parsed.salt, parsed.argon2)
            try:
                ss = decapsulate(parsed.kem_algorithm, pqc_private_key, parsed.kem_ciphertext)
                wk = derive_dual_factor_wrapping_key(pw_master, ss, parsed.kem_ciphertext, header.file_id)
                try:
                    return _unwrap_dek(
                        wk,
                        parsed.nonce,
                        parsed.wrapped_dek,
                        core_aad + bytes([SlotType.DUAL_FACTOR]) + parsed.recipient_key_id,
                    )
                except Exception:
                    continue
                finally:
                    zeroize(wk)
            except Exception:
                continue
            finally:
                zeroize(pw_master)

    # 3. Independent PQC ML-KEM slot
    if pqc_private_key is not None:
        pqc_slots = [s for s in header.slots if s.slot_type == SlotType.PQC_KEM]
        for slot in pqc_slots:
            parsed = PQCSlotPayload.unpack(slot.payload)
            try:
                ss = decapsulate(parsed.kem_algorithm, pqc_private_key, parsed.kem_ciphertext)
            except Exception:
                continue
            wk = derive_pqc_wrapping_key(ss, parsed.kem_ciphertext, header.file_id)
            try:
                return _unwrap_dek(
                    wk,
                    parsed.nonce,
                    parsed.wrapped_dek,
                    core_aad + bytes([SlotType.PQC_KEM]) + parsed.recipient_key_id,
                )
            except Exception:
                continue
            finally:
                zeroize(wk)

    # 4. Independent Password slot
    if password is not None:
        pw_slots = [s for s in header.slots if s.slot_type == SlotType.PASSWORD]
        for slot in pw_slots:
            parsed = PasswordSlotPayload.unpack(slot.payload)
            wk = derive_password_wrapping_key(password, parsed.salt, parsed.argon2, header.file_id)
            try:
                return _unwrap_dek(wk, parsed.nonce, parsed.wrapped_dek, core_aad + bytes([SlotType.PASSWORD]))
            except Exception:
                continue
            finally:
                zeroize(wk)

    if dual_slots and (password is None or pqc_private_key is None):
        raise ValueError("This file requires BOTH password and ML-KEM private key (dual-factor Mode 3).")
    raise ValueError("Decryption failed: invalid credentials or no matching key slot found.")
