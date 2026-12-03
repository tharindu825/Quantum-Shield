"""Safe file I/O, atomic writes, path normalization, and optional secure deletion."""

from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
from typing import Iterator

from config.settings import LEGACY_QS_EXTENSION, QSPQ_EXTENSION


def build_encrypted_path(input_path: str | Path, output_path: str | Path | None = None) -> Path:
    """Resolve destination .qspq path for encryption."""
    if output_path is not None:
        return Path(output_path)
    src = Path(input_path)
    return src.with_name(src.name + QSPQ_EXTENSION)


def build_decrypted_path(
    input_path: str | Path,
    output_path: str | Path | None = None,
    original_name: str | None = None,
) -> Path:
    """Resolve destination path for decryption without corrupting embedded extensions."""
    if output_path is not None:
        return Path(output_path)
    src = Path(input_path)
    if original_name:
        safe_name = os.path.basename(original_name)
        if safe_name and safe_name not in (".", ".."):
            return src.with_name(safe_name)
    if src.name.endswith(QSPQ_EXTENSION):
        return src.with_name(src.name.removesuffix(QSPQ_EXTENSION))
    if src.name.endswith(LEGACY_QS_EXTENSION):
        return src.with_name(src.name.removesuffix(LEGACY_QS_EXTENSION))
    return src.with_name(src.name + ".decrypted")


@contextmanager
def atomic_temp_file(target_path: str | Path) -> Iterator[Path]:
    """Yield a temporary file path in target's directory; atomically replace on clean exit."""
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_str = tempfile.mkstemp(prefix=".qs2_tmp_", dir=str(target.parent))
    os.close(fd)
    tmp_path = Path(tmp_str)
    try:
        yield tmp_path
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def optional_secure_delete(file_path: str | Path, passes: int = 1) -> str:
    """Best-effort overwrite and delete with honest SSD/cloud-sync limitation notice.

    Never claims guaranteed permanent unrecoverability on flash/COW/cloud-synced storage.
    """
    target = Path(file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found for deletion: {target}")

    file_size = target.stat().st_size
    chunk_size = 1024 * 1024
    with open(target, "r+b") as f:
        for _ in range(max(1, passes)):
            f.seek(0)
            remaining = file_size
            while remaining > 0:
                to_write = min(chunk_size, remaining)
                f.write(os.urandom(to_write))
                remaining -= to_write
            f.flush()
            os.fsync(f.fileno())
    target.unlink()
    return (
        f"Deleted '{target.name}' after best-effort {max(1, passes)}-pass overwrite. "
        "Note: SSD wear-leveling, NTFS journaling, or cloud sync may retain prior blocks."
    )
