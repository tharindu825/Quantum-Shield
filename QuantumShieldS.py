import os
import sys
import re
import json
import hmac
import hashlib
import ctypes
import tempfile
import threading
from datetime import datetime, timezone
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from getpass import getpass
import argon2

# Constants
SALT_SIZE = 16
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
HMAC_SIZE = 32
ITERATIONS = 2  # Preserved for QS 1.x compatibility; QS 2.0 stores benchmarked params in .qspq headers
MEMORY_COST = 512 * 1024  # 512 MiB (QS 1.x format)
PARALLELISM = 4
MIN_PASSWORD_LENGTH = 12
LICENSE_FILE_NAME = "license_QS-20250717073721-96d18271.lic"
NONCE_LOG_FILE = "nonce_log.dat"  # Hex-encoded nonce log for legacy v1 recovery wrapping
_NONCE_LOCK = threading.Lock()

# Update with your actual public key
LICENSE_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA/rQ0eNgrZyekGHZR51zxQF6nQTdNct0ku8Kt0gM42ug=
-----END PUBLIC KEY-----"""

class LicenseError(Exception):
    """Custom exception for license-related errors"""
    pass

def get_base_path():
    """Get the base path for the application"""
    if getattr(sys, 'frozen', False):
        return sys._MEIPASS
    return os.path.dirname(os.path.abspath(__file__))

def validate_license() -> bool:
    """Validate the license file's signature and expiration date."""
    try:
        possible_paths = [
            os.path.join(get_base_path(), LICENSE_FILE_NAME),
            os.path.join(os.path.dirname(sys.executable), LICENSE_FILE_NAME),
            os.path.join(os.getcwd(), LICENSE_FILE_NAME),
            os.path.join(os.path.expanduser("~"), LICENSE_FILE_NAME)
        ]
        
        license_path = None
        for path in possible_paths:
            if os.path.exists(path):
                license_path = path
                break
                
        if not license_path:
            raise LicenseError(
                f"License file not found. Please ensure {LICENSE_FILE_NAME} "
                f"exists in one of these locations:\n" + 
                "\n".join(possible_paths)
            )

        with open(license_path, 'rb') as f:
            license_data = f.read()

        if len(license_data) < 64:
            raise LicenseError("License file is corrupted (too short)")

        signature = license_data[:64]
        content = license_data[64:]

        public_key = serialization.load_pem_public_key(
            LICENSE_PUBLIC_KEY,
            backend=default_backend()
        )
        public_key.verify(signature, content)

        license_info = json.loads(content.decode())
        
        # Validate required fields
        required_fields = ['issued_to', 'expiry', 'features']
        for field in required_fields:
            if field not in license_info:
                raise LicenseError(f"Missing required field: {field}")

        # Parse and validate dates
        expiry_date = datetime.fromisoformat(license_info['expiry']).astimezone(timezone.utc)
        current_date = datetime.now(timezone.utc)
        
        if expiry_date < current_date:
            raise LicenseError(f"License expired on {expiry_date.strftime('%Y-%m-%d %H:%M UTC')}")

        # Validate features
        required_features = {"encryption", "decryption", "quantum_resistant"}
        if not required_features.issubset(set(license_info.get('features', []))):
            missing = required_features - set(license_info['features'])
            raise LicenseError(f"Missing required features: {', '.join(missing)}")

        print(f"\nValid license for: {license_info['issued_to']}")
        print(f"Expiration: {expiry_date.strftime('%Y-%m-%d %H:%M UTC')}")
        return True

    except LicenseError as e:
        print(f"\nLICENSE ERROR: {str(e)}")
        return False
    except Exception as e:
        print(f"\nVALIDATION ERROR: {str(e)}")
        return False

def validate_password(password: str) -> bool:
    """Validate password strength requirements (supports passphrases and all symbols)."""
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long")
        return False

    if len(set(password)) < 5:
        print("Password has too many repeated characters.")
        return False

    classes = sum([
        bool(re.search(r'[A-Z]', password)),
        bool(re.search(r'[a-z]', password)),
        bool(re.search(r'\d', password)),
        bool(re.search(r'[^A-Za-z0-9]', password)),
    ])
    if classes < 3 and len(password) < 20:
        print("Password must include at least 3 character classes (upper, lower, digit, symbol/space) or be a 20+ character passphrase.")
        return False

    return True

def derive_key(password: bytes, salt: bytes) -> bytes:
    """Derive key using Argon2id."""
    return argon2.low_level.hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=ITERATIONS,
        memory_cost=MEMORY_COST,
        parallelism=PARALLELISM,
        hash_len=KEY_SIZE,
        type=argon2.low_level.Type.ID
    )

def secure_delete(file_path: str, passes: int = 1):
    """Best-effort overwrite and delete. Note: Not guaranteed unrecoverable on SSDs, COW, or cloud-synced folders."""
    if os.path.isfile(file_path):
        file_size = os.path.getsize(file_path)
        chunk_size = 1024 * 1024

        with open(file_path, 'r+b') as f:
            for _ in range(max(1, passes)):
                f.seek(0)
                remaining = file_size
                while remaining > 0:
                    to_write = min(chunk_size, remaining)
                    f.write(os.urandom(to_write))
                    remaining -= to_write
                f.flush()
                os.fsync(f.fileno())

        os.remove(file_path)
        print(f"Removed {file_path} (best-effort overwrite; SSDs/cloud-sync may retain prior blocks).")
    else:
        print(f"Warning: {file_path} not found for deletion.")

def _read_nonce_set(log_file: str) -> set[str]:
    if not os.path.exists(log_file):
        return set()
    with open(log_file, 'r', encoding='ascii', errors='ignore') as f:
        return {line.strip() for line in f if line.strip()}

def generate_unique_nonce(log_file: str) -> bytes:
    """Thread-safe unique 96-bit nonce generator using hex-encoded log."""
    with _NONCE_LOCK:
        used = _read_nonce_set(log_file)
        for _ in range(16):
            nonce = os.urandom(NONCE_SIZE)
            nonce_hex = nonce.hex()
            if nonce_hex not in used:
                with open(log_file, 'a', encoding='ascii') as f:
                    f.write(nonce_hex + '\n')
                    f.flush()
                return nonce
    raise ValueError("Unable to generate unique nonce after multiple attempts.")

def compute_hmac(key: bytes, data: bytes) -> bytes:
    """Compute HMAC for QS 1.x format compatibility."""
    return hmac.new(key, data, hashlib.sha256).digest()

def _write_atomic(target_path: str, payload: bytes):
    """Write payload to a temporary file, fsync, and atomically replace target_path."""
    parent = os.path.dirname(os.path.abspath(target_path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".qs_tmp_", dir=parent)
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

def _set_hidden_attribute(path: str, hidden: bool) -> None:
    if sys.platform == "win32":
        FILE_ATTRIBUTE_HIDDEN = 0x02
        FILE_ATTRIBUTE_NORMAL = 0x80
        attrs = FILE_ATTRIBUTE_HIDDEN if hidden else FILE_ATTRIBUTE_NORMAL
        ctypes.windll.kernel32.SetFileAttributesW(path, attrs)

def encrypt_file(password_key: bytes, salt: bytes, input_path: str, recovery_key: bytes = None, preserve_original: bool = True):
    """Encrypt a file with ChaCha20-Poly1305, with optional recovery key wrapping."""
    nonce_log_path = os.path.join(get_base_path(), NONCE_LOG_FILE)
    file_nonce = generate_unique_nonce(nonce_log_path)

    chacha_file = ChaCha20Poly1305(password_key)
    with open(input_path, 'rb') as f:
        plaintext = f.read()
    file_ciphertext = chacha_file.encrypt(file_nonce, plaintext, None)

    data_to_sign = salt + file_nonce + file_ciphertext

    if recovery_key:
        if len(recovery_key) != KEY_SIZE:
            raise ValueError("Recovery key must be 32 bytes.")
        recovery_nonce = generate_unique_nonce(nonce_log_path)
        chacha_recovery = ChaCha20Poly1305(recovery_key)
        wrapped_key = chacha_recovery.encrypt(recovery_nonce, password_key, None)
        data_to_sign = recovery_nonce + wrapped_key + data_to_sign
        header = b'R' + salt + recovery_nonce + wrapped_key
    else:
        header = b'N' + salt

    hmac_value = compute_hmac(password_key, data_to_sign)
    encrypted_path = input_path + '.qs'
    _write_atomic(encrypted_path, header + file_nonce + hmac_value + file_ciphertext)

    if not os.path.isfile(encrypted_path) or os.path.getsize(encrypted_path) < len(header) + NONCE_SIZE + HMAC_SIZE + TAG_SIZE:
        raise IOError("Encrypted output verification failed.")

    if not preserve_original:
        secure_delete(input_path)
    return encrypted_path

def _parse_qs_v1(data: bytes):
    """Parse and bounds-check QS 1.x file layout."""
    if len(data) < 1 + SALT_SIZE + NONCE_SIZE + HMAC_SIZE + TAG_SIZE:
        raise ValueError("Encrypted file is truncated or malformed.")
    file_type = data[0:1]
    if file_type == b'N':
        salt = data[1:1 + SALT_SIZE]
        offset = 1 + SALT_SIZE
        recovery_nonce = None
        wrapped_key = None
        file_nonce = data[offset:offset + NONCE_SIZE]
        hmac_value = data[offset + NONCE_SIZE:offset + NONCE_SIZE + HMAC_SIZE]
        file_ciphertext = data[offset + NONCE_SIZE + HMAC_SIZE:]
        data_to_verify = salt + file_nonce + file_ciphertext
    elif file_type == b'R':
        wrapped_key_len = KEY_SIZE + TAG_SIZE
        min_len = 1 + SALT_SIZE + NONCE_SIZE + wrapped_key_len + NONCE_SIZE + HMAC_SIZE + TAG_SIZE
        if len(data) < min_len:
            raise ValueError("Recovery-enabled encrypted file is truncated or malformed.")
        salt = data[1:1 + SALT_SIZE]
        recovery_nonce = data[1 + SALT_SIZE:1 + SALT_SIZE + NONCE_SIZE]
        wrapped_key = data[1 + SALT_SIZE + NONCE_SIZE:1 + SALT_SIZE + NONCE_SIZE + wrapped_key_len]
        offset = 1 + SALT_SIZE + NONCE_SIZE + wrapped_key_len
        file_nonce = data[offset:offset + NONCE_SIZE]
        hmac_value = data[offset + NONCE_SIZE:offset + NONCE_SIZE + HMAC_SIZE]
        file_ciphertext = data[offset + NONCE_SIZE + HMAC_SIZE:]
        data_to_verify = recovery_nonce + wrapped_key + salt + file_nonce + file_ciphertext
    else:
        raise ValueError("Unknown file format.")
    return file_type, salt, recovery_nonce, wrapped_key, file_nonce, hmac_value, file_ciphertext, data_to_verify

def decrypt_file(password_key: bytes, input_path: str, preserve_original: bool = True):
    """Decrypt a QS 1.x file with ChaCha20-Poly1305 and verify integrity."""
    with open(input_path, 'rb') as f:
        data = f.read()

    _, _, _, _, file_nonce, hmac_value, file_ciphertext, data_to_verify = _parse_qs_v1(data)

    computed_hmac = compute_hmac(password_key, data_to_verify)
    if not hmac.compare_digest(hmac_value, computed_hmac):
        raise ValueError("Integrity check failed - wrong password or file tampered")

    chacha = ChaCha20Poly1305(password_key)
    try:
        plaintext = chacha.decrypt(file_nonce, file_ciphertext, None)
    except Exception:
        raise ValueError("Decryption failed - possible tampering or wrong key")

    original_path = input_path.removesuffix('.qs') if input_path.endswith('.qs') else input_path + '.decrypted'
    _write_atomic(original_path, plaintext)

    if not preserve_original:
        secure_delete(input_path)
    return original_path

def decrypt_file_with_recovery(recovery_key: bytes, input_path: str, preserve_original: bool = True):
    """Decrypt a QS 1.x recovery-enabled file using the 32-byte recovery key."""
    if len(recovery_key) != KEY_SIZE:
        raise ValueError("Recovery key must be 32 bytes.")
    with open(input_path, 'rb') as f:
        data = f.read()

    file_type, _, recovery_nonce, wrapped_key, file_nonce, hmac_value, file_ciphertext, data_to_verify = _parse_qs_v1(data)
    if file_type != b'R' or recovery_nonce is None or wrapped_key is None:
        raise ValueError("File does not contain recovery-key metadata.")

    try:
        password_key = ChaCha20Poly1305(recovery_key).decrypt(recovery_nonce, wrapped_key, None)
    except Exception as exc:
        raise ValueError("Failed to unwrap file key with the provided recovery key.") from exc

    computed_hmac = compute_hmac(password_key, data_to_verify)
    if not hmac.compare_digest(hmac_value, computed_hmac):
        raise ValueError("Integrity check failed - file may have been tampered with")

    try:
        plaintext = ChaCha20Poly1305(password_key).decrypt(file_nonce, file_ciphertext, None)
    except Exception as exc:
        raise ValueError("Decryption failed - possible tampering") from exc

    original_path = input_path.removesuffix('.qs') if input_path.endswith('.qs') else input_path + '.decrypted'
    _write_atomic(original_path, plaintext)

    if not preserve_original:
        secure_delete(input_path)
    return original_path

def process_folder(action: str, password: bytes = None, folder_path: str = "", recovery_key: bytes = None, preserve_original: bool = True):
    """Process all files in a folder for encrypt, decrypt, or recover."""
    error_count = 0
    total_files = 0
    for root, _, files in os.walk(folder_path):
        for file in files:
            if file == "recovery.key" or file.endswith('.qsrec') or file.endswith('.qslic') or file.endswith('.lic'):
                continue

            if (action == 'encrypt' and not file.endswith('.qs')) or (action in ('decrypt', 'recover') and file.endswith('.qs')):
                total_files += 1
                file_path = os.path.join(root, file)

                try:
                    if action == 'encrypt':
                        salt = os.urandom(SALT_SIZE)
                        password_key = derive_key(password, salt)
                        encrypt_file(password_key, salt, file_path, recovery_key, preserve_original=preserve_original)
                        print(f"Encrypted: {file_path}")
                    elif action == 'decrypt':
                        with open(file_path, 'rb') as f:
                            file_type = f.read(1)
                            if file_type not in (b'N', b'R'):
                                raise ValueError("Unsupported or legacy pre-1.x format.")
                            salt = f.read(SALT_SIZE)
                            if len(salt) != SALT_SIZE:
                                raise ValueError("Truncated header salt.")
                        password_key = derive_key(password, salt)
                        decrypt_file(password_key, file_path, preserve_original=preserve_original)
                        print(f"Decrypted: {file_path}")
                    elif action == 'recover':
                        decrypt_file_with_recovery(recovery_key, file_path, preserve_original=preserve_original)
                        print(f"Recovered: {file_path}")
                except Exception as e:
                    print(f"Error processing {file_path}: {str(e)}")
                    error_count += 1
                    continue
    return total_files, error_count

def main():
    """Simplified CLI interface with enhanced user feedback"""
    try:
        print("\nQuantumShield Encryption Module (Enhanced Version)")
        print("------------------------------------------------")
        print("Checking license...")
        
        if not validate_license():
            print("Valid license required to use this software.")
            input("Press Enter to exit...")
            return

        # Simplified action selection
        while True:
            action = input("\nChoose action [E]ncrypt / [D]ecrypt / [R]ecover: ").strip().lower()
            if action in ['e', 'd', 'r']:
                action = {'e': 'encrypt', 'd': 'decrypt', 'r': 'recover'}[action]
                break
            print("Invalid choice. Please press E, D, or R.")

        folder_path = input("\nFolder path: ").strip()
        if not os.path.exists(folder_path):
            print(f"Error: Path '{folder_path}' does not exist.")
            input("Press Enter to exit...")
            return

        preserve_choice = input("Preserve original files after operation? (Y/n): ").strip().lower()
        preserve_original = preserve_choice != 'n'

        password_bytes = None
        recovery_key = None

        if action in ('encrypt', 'decrypt'):
            print("\nNote: Strong passwords or long passphrases are critical for security.")
            while True:
                password = getpass("\nEnter password: ")
                if action == "encrypt" and not validate_password(password):
                    continue
                if action == "encrypt":
                    password_confirm = getpass("Confirm password: ")
                    if password != password_confirm:
                        print("Passwords do not match. Please try again.")
                        continue
                break
            password_bytes = password.encode('utf-8')

        if action == 'encrypt':
            recovery_choice = input("Do you want to generate a recovery key? (y/n): ").strip().lower()
            if recovery_choice == 'y':
                recovery_key = os.urandom(KEY_SIZE)
                default_rec_path = os.path.join(os.path.expanduser("~"), "QuantumShield_recovery.key")
                rec_input = input(f"Save recovery key to separate safe path [{default_rec_path}]: ").strip()
                recovery_key_path = rec_input or default_rec_path
                if os.path.exists(recovery_key_path):
                    _set_hidden_attribute(recovery_key_path, False)
                _write_atomic(recovery_key_path, recovery_key)
                print(f"\nRecovery key saved to: {recovery_key_path}")
                print("IMPORTANT: Keep this recovery key separate from the encrypted files.")
        elif action == 'recover':
            rec_path = input("\nEnter path to recovery.key file: ").strip()
            if not os.path.isfile(rec_path):
                print(f"Error: Recovery key file not found at '{rec_path}'.")
                return
            with open(rec_path, 'rb') as f:
                recovery_key = f.read()

        try:
            print(f"\nProcessing {action} for folder: {folder_path}")
            total_files, error_count = process_folder(
                action, password_bytes, folder_path, recovery_key, preserve_original=preserve_original
            )

            if error_count == 0:
                print(f"\nOperation '{action}' completed successfully for all {total_files} files!")
            else:
                print(f"\nOperation '{action}' completed with errors: {error_count} out of {total_files} files failed.")

            if preserve_original:
                print("Original files were preserved.")
            else:
                print("Original files were removed (note: SSDs and cloud folders may retain previous copies).")

        except Exception as e:
            print(f"\nOperation failed: {str(e)}")

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
    except Exception as e:
        print(f"\nUnexpected error: {str(e)}")
    
    finally:
        input("\nPress Enter to exit...")

if __name__ == "__main__":
    main()
