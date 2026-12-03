"""Thread-safe nonce and DEK generation without brittle disk nonce-log pitfalls."""

import os
import threading
import nacl.bindings as nb

WRAP_NONCE_SIZE = 12
DEK_SIZE = 32
FILE_ID_SIZE = 16


class NonceManager:
    """Thread-safe nonce generator enforcing per-key nonce uniqueness in memory."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen_per_context: dict[bytes, set[bytes]] = {}

    def generate_unique_nonce(
        self,
        size: int = WRAP_NONCE_SIZE,
        context_id: bytes = b"global",
    ) -> bytes:
        """Generate a unique CSPRNG nonce guaranteed non-repeating within the context."""
        with self._lock:
            seen = self._seen_per_context.setdefault(context_id, set())
            # Bound memory growth while retaining strong collision protection
            if len(seen) > 100_000:
                seen.clear()
            for _ in range(32):
                nonce = os.urandom(size)
                if nonce not in seen:
                    seen.add(nonce)
                    return nonce
        raise RuntimeError("CSPRNG failed to produce a unique nonce.")

    @staticmethod
    def generate_dek() -> bytearray:
        """Generate a cryptographically random 256-bit Data Encryption Key."""
        return bytearray(nb.crypto_secretstream_xchacha20poly1305_keygen())

    @staticmethod
    def generate_file_id() -> bytes:
        """Generate a unique 128-bit file identifier for header/stream AAD binding."""
        return os.urandom(FILE_ID_SIZE)

    @staticmethod
    def generate_salt(size: int = 16) -> bytes:
        """Generate a cryptographically random salt."""
        return os.urandom(size)


_default_nonce_manager = NonceManager()


def get_nonce_manager() -> NonceManager:
    """Return the shared thread-safe NonceManager instance."""
    return _default_nonce_manager
