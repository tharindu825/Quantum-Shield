"""Independent recovery-key decryption workflow for .qspq and legacy .qs files."""

from pathlib import Path
from typing import Optional

from core.decryption import DecryptionResult, decrypt_file, decrypt_folder
from core.streaming import ProgressCallback
from recovery.recovery_generator import load_recovery_key_file, parse_recovery_key


def _resolve_recovery_input(
    recovery_key_or_path: str | Path | bytes,
) -> tuple[bytes, bytes]:
    if isinstance(recovery_key_or_path, Path) or (
        isinstance(recovery_key_or_path, str) and Path(recovery_key_or_path).is_file()
    ):
        return load_recovery_key_file(recovery_key_or_path)
    return parse_recovery_key(recovery_key_or_path)


def recover_file(
    input_path: str | Path,
    recovery_key_or_path: str | Path | bytes,
    output_path: Optional[str | Path] = None,
    preserve_original: bool = True,
    progress_cb: Optional[ProgressCallback] = None,
) -> DecryptionResult:
    """Decrypt a .qspq file using only the recovery key (no password required)."""
    secret, key_id = _resolve_recovery_input(recovery_key_or_path)
    return decrypt_file(
        input_path=input_path,
        output_path=output_path,
        recovery_secret=secret,
        recovery_key_id=key_id,
        preserve_original=preserve_original,
        progress_cb=progress_cb,
    )


def recover_folder(
    folder_path: str | Path,
    recovery_key_or_path: str | Path | bytes,
    preserve_original: bool = True,
) -> tuple[list[DecryptionResult], list[tuple[Path, str]]]:
    """Recover all .qspq files in a folder using the recovery key."""
    secret, key_id = _resolve_recovery_input(recovery_key_or_path)
    return decrypt_folder(
        folder_path=folder_path,
        recovery_secret=secret,
        recovery_key_id=key_id,
        preserve_original=preserve_original,
    )
