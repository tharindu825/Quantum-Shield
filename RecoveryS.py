import os
import sys
from getpass import getpass
import argon2
import hmac
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# Constants from the original script
SALT_SIZE = 16
KEY_SIZE = 32
NONCE_SIZE = 12
ITERATIONS = 2
MEMORY_COST = 512 * 1024
PARALLELISM = 4

def derive_key_for_recovery(recovery_key: bytes, salt: bytes) -> bytes:
    """Derive key using Argon2id with the recovery key."""
    return argon2.low_level.hash_secret_raw(
        secret=recovery_key,
        salt=salt,
        time_cost=ITERATIONS,
        memory_cost=MEMORY_COST,
        parallelism=PARALLELISM,
        hash_len=KEY_SIZE,
        type=argon2.low_level.Type.ID
    )

def compute_hmac(key: bytes, data: bytes) -> bytes:
    """Compute HMAC for integrity check."""
    return hmac.new(key, data, hashlib.sha256).digest()

def decrypt_file_with_recovery_key(recovery_key: bytes, input_path: str):
    """Decrypt a file using the recovery key by unwrapping the original encryption key."""
    with open(input_path, 'rb') as f:
        data = f.read()

    file_type = data[0:1]
    if file_type != b'R':
        raise ValueError("File is not enabled for recovery or has an unknown format.")

    # Extract data from the file
    salt = data[1:1+SALT_SIZE]
    recovery_nonce_len = NONCE_SIZE
    wrapped_key_len = KEY_SIZE + 16  # Key size + Poly1305 tag

    recovery_nonce = data[1+SALT_SIZE : 1+SALT_SIZE+recovery_nonce_len]
    wrapped_key = data[1+SALT_SIZE+recovery_nonce_len : 1+SALT_SIZE+recovery_nonce_len+wrapped_key_len]
    
    offset = 1+SALT_SIZE+recovery_nonce_len+wrapped_key_len
    file_nonce = data[offset : offset+NONCE_SIZE]
    hmac_value = data[offset+NONCE_SIZE : offset+NONCE_SIZE+32]
    file_ciphertext = data[offset+NONCE_SIZE+32:]

    # Unwrap (decrypt) the original password_key
    chacha_recovery = ChaCha20Poly1305(recovery_key)
    try:
        password_key = chacha_recovery.decrypt(recovery_nonce, wrapped_key, None)
    except Exception as e:
        raise ValueError(f"Failed to unwrap key with recovery key: {e}")

    # Verify integrity
    data_to_verify = recovery_nonce + wrapped_key + salt + file_nonce + file_ciphertext
    computed_hmac = compute_hmac(password_key, data_to_verify)
    if not hmac.compare_digest(hmac_value, computed_hmac):
        raise ValueError("Integrity check failed - file may have been tampered with")

    # Decrypt file content with the unwrapped key
    chacha_file = ChaCha20Poly1305(password_key)
    try:
        plaintext = chacha_file.decrypt(file_nonce, file_ciphertext, None)
    except Exception as e:
        raise ValueError(f"Decryption failed: {e}")

    original_path = input_path.replace('.qs', '')
    with open(original_path, 'wb') as f:
        f.write(plaintext)

    secure_delete(input_path)
    return original_path

def secure_delete(file_path: str):
    """Securely delete a file with a 7-pass overwrite."""
    if os.path.isfile(file_path):
        file_size = os.path.getsize(file_path)
        with open(file_path, 'wb') as f:
            for _ in range(7):
                f.seek(0)
                f.write(os.urandom(file_size))
                f.flush()
                os.fsync(f.fileno())
        os.remove(file_path)
        print(f"Securely deleted {file_path}.")

def recover_folder(recovery_key: bytes, folder_path: str):
    """Recover all encrypted files in a folder."""
    error_count = 0
    total_files = 0
    for root, _, files in os.walk(folder_path):
        for file in files:
            if file.endswith('.qs'):
                total_files += 1
                file_path = os.path.join(root, file)
                try:
                    decrypt_file_with_recovery_key(recovery_key, file_path)
                    print(f"Recovered: {file_path}")
                except Exception as e:
                    print(f"Error recovering {file_path}: {str(e)}")
                    error_count += 1
    return total_files, error_count

def main():
    """Main function for the recovery program."""
    print("\n--- QuantumShield File Recovery ---")
    print("This program is for recovering encrypted files when the password is lost.")
    
    recovery_key_path = input("Enter the path to the recovery.key file: ").strip()
    if not os.path.isfile(recovery_key_path):
        print(f"Error: Recovery key file not found at '{recovery_key_path}'")
        input("Press Enter to exit...")
        return

    with open(recovery_key_path, 'rb') as f:
        recovery_key = f.read()

    folder_path = input("Enter the path to the folder with encrypted files: ").strip()
    if not os.path.isdir(folder_path):
        print(f"Error: Path '{folder_path}' is not a valid directory.")
        input("Press Enter to exit...")
        return

    try:
        print(f"\nStarting recovery for folder: {folder_path}")
        total_files, error_count = recover_folder(recovery_key, folder_path)
        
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
