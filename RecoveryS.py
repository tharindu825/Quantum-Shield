import os
import hmac
import hashlib
import tempfile
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# Constants matching QS 1.x format
SALT_SIZE = 16
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
HMAC_SIZE = 32


def compute_hmac(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-SHA256 for QS 1.x integrity check."""
    return hmac.new(key, data, hashlib.sha256).digest()


def _write_atomic(target_path: str, payload: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(target_path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".qs_rec_", dir=parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def secure_delete(file_path: str) -> None:
    """Best-effort overwrite and delete (not guaranteed unrecoverable on SSDs or cloud sync)."""
    if os.path.isfile(file_path):
        file_size = os.path.getsize(file_path)
        chunk_size = 1024 * 1024
        with open(file_path, 'r+b') as f:
            f.seek(0)
            remaining = file_size
            while remaining > 0:
                to_write = min(chunk_size, remaining)
                f.write(os.urandom(to_write))
                remaining -= to_write
            f.flush()
            os.fsync(f.fileno())
        os.remove(file_path)
        print(f"Removed {file_path}.")


def decrypt_file_with_recovery_key(
    recovery_key: bytes,
    input_path: str,
    preserve_original: bool = True,
) -> str:
    """Decrypt a QS 1.x file using the 32-byte recovery key by unwrapping the file key."""
    if len(recovery_key) != KEY_SIZE:
        raise ValueError("Recovery key must be 32 bytes.")

    with open(input_path, 'rb') as f:
        data = f.read()

    wrapped_key_len = KEY_SIZE + TAG_SIZE
    min_len = 1 + SALT_SIZE + NONCE_SIZE + wrapped_key_len + NONCE_SIZE + HMAC_SIZE + TAG_SIZE
    if len(data) < min_len or data[0:1] != b'R':
        raise ValueError("File is not enabled for QS 1.x recovery or is truncated/malformed.")

    salt = data[1:1 + SALT_SIZE]
    recovery_nonce = data[1 + SALT_SIZE:1 + SALT_SIZE + NONCE_SIZE]
    wrapped_key = data[1 + SALT_SIZE + NONCE_SIZE:1 + SALT_SIZE + NONCE_SIZE + wrapped_key_len]

    offset = 1 + SALT_SIZE + NONCE_SIZE + wrapped_key_len
    file_nonce = data[offset:offset + NONCE_SIZE]
    hmac_value = data[offset + NONCE_SIZE:offset + NONCE_SIZE + HMAC_SIZE]
    file_ciphertext = data[offset + NONCE_SIZE + HMAC_SIZE:]

    chacha_recovery = ChaCha20Poly1305(recovery_key)
    try:
        password_key = chacha_recovery.decrypt(recovery_nonce, wrapped_key, None)
    except Exception as e:
        raise ValueError(f"Failed to unwrap key with recovery key: {e}") from e

    data_to_verify = recovery_nonce + wrapped_key + salt + file_nonce + file_ciphertext
    computed_hmac = compute_hmac(password_key, data_to_verify)
    if not hmac.compare_digest(hmac_value, computed_hmac):
        raise ValueError("Integrity check failed - file may have been tampered with")

    chacha_file = ChaCha20Poly1305(password_key)
    try:
        plaintext = chacha_file.decrypt(file_nonce, file_ciphertext, None)
    except Exception as e:
        raise ValueError(f"Decryption failed: {e}") from e

    original_path = input_path.removesuffix('.qs') if input_path.endswith('.qs') else input_path + '.recovered'
    _write_atomic(original_path, plaintext)

    if not preserve_original:
        secure_delete(input_path)
    return original_path


def recover_folder(
    recovery_key: bytes,
    folder_path: str,
    preserve_original: bool = True,
) -> tuple[int, int]:
    """Recover all QS 1.x encrypted files in a folder."""
    error_count = 0
    total_files = 0
    for root, _, files in os.walk(folder_path):
        for file in files:
            if file.endswith('.qs'):
                total_files += 1
                file_path = os.path.join(root, file)
                try:
                    decrypt_file_with_recovery_key(
                        recovery_key, file_path, preserve_original=preserve_original
                    )
                    print(f"Recovered: {file_path}")
                except Exception as e:
                    print(f"Error recovering {file_path}: {str(e)}")
                    error_count += 1
    return total_files, error_count


def main():
    """Main function for the QS 1.x recovery program."""
    print("\n--- QuantumShield File Recovery (QS 1.x Legacy) ---")
    print("For .qspq files (QuantumShield 2.0), use `python main.py recover`.")

    recovery_key_path = input("Enter the path to the recovery.key file (or 64-char hex): ").strip()
    if os.path.isfile(recovery_key_path):
        with open(recovery_key_path, 'rb') as f:
            recovery_key = f.read()
    else:
        try:
            recovery_key = bytes.fromhex(recovery_key_path)
        except ValueError:
            print(f"Error: Recovery key file not found at '{recovery_key_path}'")
            input("Press Enter to exit...")
            return

    folder_path = input("Enter the path to the folder with encrypted files: ").strip()
    if not os.path.isdir(folder_path):
        print(f"Error: Path '{folder_path}' is not a valid directory.")
        input("Press Enter to exit...")
        return

    preserve_choice = input("Preserve encrypted .qs files after recovery? (Y/n): ").strip().lower()
    preserve_original = preserve_choice != 'n'

    try:
        print(f"\nStarting recovery for folder: {folder_path}")
        total_files, error_count = recover_folder(
            recovery_key, folder_path, preserve_original=preserve_original
        )

        if error_count == 0:
            print(f"\nRecovery completed successfully for all {total_files} files!")
        else:
            print(f"\nRecovery completed with errors: {error_count} out of {total_files} files failed.")
    except Exception as e:
        print(f"\nAn unexpected error occurred: {str(e)}")
    finally:
        input("\nPress Enter to exit...")


if __name__ == "__main__":
    main()
