"""Authenticated streaming encryption & decryption using libsodium secretstream."""

import os
import struct
from typing import BinaryIO, Callable, Optional
import nacl.bindings as nb

from config.settings import MAX_CHUNK_SIZE, MIN_CHUNK_SIZE

_CHUNK_LEN_STRUCT = struct.Struct(">I")
_AAD_STRUCT = struct.Struct(">16sQ")

ProgressCallback = Callable[[int, int], None]


def init_push_stream(dek: bytes) -> tuple[nb.crypto_secretstream_xchacha20poly1305_state, bytes]:
    """Initialize a libsodium XChaCha20-Poly1305 push stream with the 256-bit DEK."""
    if len(dek) != nb.crypto_secretstream_xchacha20poly1305_KEYBYTES:
        raise ValueError("DEK must be 32 bytes.")
    state = nb.crypto_secretstream_xchacha20poly1305_state()
    stream_header = nb.crypto_secretstream_xchacha20poly1305_init_push(state, bytes(dek))
    return state, stream_header


def encrypt_stream_chunks(
    src: BinaryIO,
    dst: BinaryIO,
    state: nb.crypto_secretstream_xchacha20poly1305_state,
    file_id: bytes,
    chunk_size: int,
    total_size: int = 0,
    progress_cb: Optional[ProgressCallback] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> int:
    """Encrypt plaintext from src to dst in authenticated chunks with sequence AAD.

    Always emits a final chunk carrying TAG_FINAL (including for 0-byte files).
    Returns total plaintext bytes processed.
    """
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ValueError(f"Chunk size {chunk_size} out of safe bounds.")

    bytes_done = 0
    chunk_index = 0

    first = src.read(chunk_size)
    if not first:
        aad = _AAD_STRUCT.pack(file_id, chunk_index)
        ct = nb.crypto_secretstream_xchacha20poly1305_push(
            state,
            b"",
            aad,
            nb.crypto_secretstream_xchacha20poly1305_TAG_FINAL,
        )
        dst.write(_CHUNK_LEN_STRUCT.pack(len(ct)))
        dst.write(ct)
        if progress_cb:
            progress_cb(0, total_size)
        return 0

    current = first
    while True:
        if cancel_check and cancel_check():
            raise InterruptedError("Encryption cancelled by user.")
        nxt = src.read(chunk_size)
        is_final = len(nxt) == 0
        tag = (
            nb.crypto_secretstream_xchacha20poly1305_TAG_FINAL
            if is_final
            else nb.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE
        )
        aad = _AAD_STRUCT.pack(file_id, chunk_index)
        ct = nb.crypto_secretstream_xchacha20poly1305_push(state, current, aad, tag)
        dst.write(_CHUNK_LEN_STRUCT.pack(len(ct)))
        dst.write(ct)

        bytes_done += len(current)
        chunk_index += 1
        if progress_cb:
            progress_cb(bytes_done, total_size)

        if is_final:
            break
        current = nxt

    return bytes_done


def decrypt_stream_chunks(
    src: BinaryIO,
    dst: Optional[BinaryIO],
    dek: bytes,
    stream_header: bytes,
    file_id: bytes,
    chunk_size: int,
    total_ciphertext_end: int = 0,
    progress_cb: Optional[ProgressCallback] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> int:
    """Decrypt and verify authenticated chunks from src, writing plaintext to dst (if provided).

    Detects chunk modification, chunk reordering, truncation (missing TAG_FINAL),
    and trailing data appended after TAG_FINAL.
    """
    if len(dek) != nb.crypto_secretstream_xchacha20poly1305_KEYBYTES:
        raise ValueError("DEK must be 32 bytes.")
    if len(stream_header) != nb.crypto_secretstream_xchacha20poly1305_HEADERBYTES:
        raise ValueError("Invalid stream header size.")

    state = nb.crypto_secretstream_xchacha20poly1305_state()
    nb.crypto_secretstream_xchacha20poly1305_init_pull(state, stream_header, bytes(dek))

    max_frame_size = chunk_size + nb.crypto_secretstream_xchacha20poly1305_ABYTES
    chunk_index = 0
    total_plaintext = 0
    saw_final = False

    while True:
        if cancel_check and cancel_check():
            raise InterruptedError("Decryption cancelled by user.")

        len_bytes = src.read(_CHUNK_LEN_STRUCT.size)
        if not len_bytes:
            break
        if len(len_bytes) != _CHUNK_LEN_STRUCT.size:
            raise ValueError("Truncated chunk length prefix in encrypted stream.")

        (ct_len,) = _CHUNK_LEN_STRUCT.unpack(len_bytes)
        if ct_len < nb.crypto_secretstream_xchacha20poly1305_ABYTES or ct_len > max_frame_size:
            raise ValueError(f"Invalid encrypted chunk size {ct_len} (expected <= {max_frame_size}).")

        ct = src.read(ct_len)
        if len(ct) != ct_len:
            raise ValueError("Truncated encrypted chunk payload.")

        aad = _AAD_STRUCT.pack(file_id, chunk_index)
        try:
            plaintext, tag = nb.crypto_secretstream_xchacha20poly1305_pull(state, ct, aad)
        except Exception as exc:
            raise ValueError(
                f"Stream authentication failed at chunk {chunk_index} - file corrupted or tampered."
            ) from exc

        if dst is not None and plaintext:
            dst.write(plaintext)
        total_plaintext += len(plaintext)
        chunk_index += 1

        if progress_cb and total_ciphertext_end > 0:
            progress_cb(min(src.tell(), total_ciphertext_end), total_ciphertext_end)

        if tag == nb.crypto_secretstream_xchacha20poly1305_TAG_FINAL:
            saw_final = True
            trailing = src.read(1)
            if trailing:
                raise ValueError("Trailing unauthenticated data found after final stream chunk.")
            break

    if not saw_final:
        raise ValueError("Encrypted file is truncated (missing final authenticated chunk).")

    return total_plaintext
