"""Recovery key DEK wrapping helpers for .qspq encryption."""

from core.file_format import KeyWrapperSlot
from core.key_manager import build_recovery_slot
from recovery.recovery_generator import RecoveryKeyBundle, parse_recovery_key


def create_recovery_wrapper_slot(
    dek: bytes,
    recovery_key: RecoveryKeyBundle | str | bytes,
    file_id: bytes,
    core_aad: bytes,
) -> KeyWrapperSlot:
    """Create a RecoverySlotPayload wrapping the DEK independently of user passwords."""
    if isinstance(recovery_key, RecoveryKeyBundle):
        secret, key_id = recovery_key.secret, recovery_key.key_id
    else:
        secret, key_id = parse_recovery_key(recovery_key)
    return build_recovery_slot(dek, secret, key_id, file_id, core_aad)
