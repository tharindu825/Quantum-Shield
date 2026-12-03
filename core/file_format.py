"""QuantumShield 2.0 (.qspq) binary file format parser and serializer."""

from dataclasses import dataclass, field
import struct
from pathlib import Path
from typing import BinaryIO, Literal

from config.algorithms import (
    CipherAlgorithm,
    EncryptionMode,
    KEMAlgorithm,
    SecurityProfile,
    SlotType,
)
from config.settings import (
    Argon2Params,
    MAX_CHUNK_SIZE,
    MAX_HEADER_SIZE,
    MAX_SLOTS,
    MIN_CHUNK_SIZE,
)

QSPQ_MAGIC = b"QSPQ"
FORMAT_MAJOR = 2
FORMAT_MINOR = 2

# Fixed Core: magic(4s) major(B) minor(B) mode(B) profile(B) cipher(B) flags(B)
#             file_id(16s) chunk_size(I) total_header_len(I) reserved(H) = 36 bytes
_CORE_STRUCT = struct.Struct(">4sBBBBBB16sIIH")
CORE_HEADER_SIZE = _CORE_STRUCT.size  # 36 bytes
STREAM_HEADER_SIZE = 24
WRAP_NONCE_SIZE = 12
AEAD_TAG_SIZE = 16
DEK_SIZE = 32
WRAPPED_DEK_SIZE = DEK_SIZE + AEAD_TAG_SIZE  # 48 bytes
KEY_ID_SIZE = 8
SALT_SIZE = 16
HEADER_AUTH_SIZE = WRAP_NONCE_SIZE + AEAD_TAG_SIZE  # 28 bytes

FLAG_DUAL_FACTOR = 0x01
FLAG_HAS_RECOVERY = 0x02


@dataclass(frozen=True)
class KeyWrapperSlot:
    """Serialized DEK wrapper slot inside a .qspq header."""

    slot_type: SlotType
    payload: bytes


@dataclass(frozen=True)
class PasswordSlotPayload:
    """Payload layout for SlotType.PASSWORD."""

    salt: bytes            # 16B
    argon2: Argon2Params   # memory_kib(I), iterations(I), parallelism(B)
    nonce: bytes           # 12B
    wrapped_dek: bytes     # 48B

    _STRUCT = struct.Struct(">16sIIB12s48s")

    def pack(self) -> bytes:
        self.argon2.validate()
        if len(self.salt) != SALT_SIZE or len(self.nonce) != WRAP_NONCE_SIZE or len(self.wrapped_dek) != WRAPPED_DEK_SIZE:
            raise ValueError("Invalid PasswordSlotPayload field lengths.")
        return self._STRUCT.pack(
            self.salt,
            self.argon2.memory_kib,
            self.argon2.iterations,
            self.argon2.parallelism,
            self.nonce,
            self.wrapped_dek,
        )

    @classmethod
    def unpack(cls, data: bytes) -> "PasswordSlotPayload":
        if len(data) != cls._STRUCT.size:
            raise ValueError("Malformed password wrapper slot length.")
        salt, mem, iters, par, nonce, wrapped = cls._STRUCT.unpack(data)
        params = Argon2Params(memory_kib=mem, iterations=iters, parallelism=par)
        params.validate()
        return cls(salt=salt, argon2=params, nonce=nonce, wrapped_dek=wrapped)


@dataclass(frozen=True)
class RecoverySlotPayload:
    """Payload layout for SlotType.RECOVERY."""

    recovery_salt: bytes   # 16B
    key_id: bytes          # 8B
    nonce: bytes           # 12B
    wrapped_dek: bytes     # 48B

    _STRUCT = struct.Struct(">16s8s12s48s")

    def pack(self) -> bytes:
        if (
            len(self.recovery_salt) != SALT_SIZE
            or len(self.key_id) != KEY_ID_SIZE
            or len(self.nonce) != WRAP_NONCE_SIZE
            or len(self.wrapped_dek) != WRAPPED_DEK_SIZE
        ):
            raise ValueError("Invalid RecoverySlotPayload field lengths.")
        return self._STRUCT.pack(self.recovery_salt, self.key_id, self.nonce, self.wrapped_dek)

    @classmethod
    def unpack(cls, data: bytes) -> "RecoverySlotPayload":
        if len(data) != cls._STRUCT.size:
            raise ValueError("Malformed recovery wrapper slot length.")
        salt, key_id, nonce, wrapped = cls._STRUCT.unpack(data)
        return cls(recovery_salt=salt, key_id=key_id, nonce=nonce, wrapped_dek=wrapped)


@dataclass(frozen=True)
class PQCSlotPayload:
    """Payload layout for SlotType.PQC_KEM."""

    kem_algorithm: KEMAlgorithm
    recipient_key_id: bytes  # 8B
    kem_ciphertext: bytes
    nonce: bytes             # 12B
    wrapped_dek: bytes       # 48B

    _HDR = struct.Struct(">B8sH")

    def pack(self) -> bytes:
        if (
            len(self.recipient_key_id) != KEY_ID_SIZE
            or len(self.nonce) != WRAP_NONCE_SIZE
            or len(self.wrapped_dek) != WRAPPED_DEK_SIZE
        ):
            raise ValueError("Invalid PQCSlotPayload field lengths.")
        return (
            self._HDR.pack(int(self.kem_algorithm), self.recipient_key_id, len(self.kem_ciphertext))
            + self.kem_ciphertext
            + self.nonce
            + self.wrapped_dek
        )

    @classmethod
    def unpack(cls, data: bytes) -> "PQCSlotPayload":
        if len(data) < cls._HDR.size + WRAP_NONCE_SIZE + WRAPPED_DEK_SIZE:
            raise ValueError("Malformed PQC wrapper slot: too short.")
        alg_id, key_id, ct_len = cls._HDR.unpack(data[: cls._HDR.size])
        expected_len = cls._HDR.size + ct_len + WRAP_NONCE_SIZE + WRAPPED_DEK_SIZE
        if len(data) != expected_len:
            raise ValueError("Malformed PQC wrapper slot length mismatch.")
        ct_start = cls._HDR.size
        ct_end = ct_start + ct_len
        nonce_end = ct_end + WRAP_NONCE_SIZE
        return cls(
            kem_algorithm=KEMAlgorithm(alg_id),
            recipient_key_id=key_id,
            kem_ciphertext=data[ct_start:ct_end],
            nonce=data[ct_end:nonce_end],
            wrapped_dek=data[nonce_end:],
        )


@dataclass(frozen=True)
class DualFactorSlotPayload:
    """Payload layout for SlotType.DUAL_FACTOR (requires both password & ML-KEM key)."""

    salt: bytes
    argon2: Argon2Params
    kem_algorithm: KEMAlgorithm
    recipient_key_id: bytes
    kem_ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes

    _HDR = struct.Struct(">16sIIBB8sH")

    def pack(self) -> bytes:
        self.argon2.validate()
        if (
            len(self.salt) != SALT_SIZE
            or len(self.recipient_key_id) != KEY_ID_SIZE
            or len(self.nonce) != WRAP_NONCE_SIZE
            or len(self.wrapped_dek) != WRAPPED_DEK_SIZE
        ):
            raise ValueError("Invalid DualFactorSlotPayload field lengths.")
        return (
            self._HDR.pack(
                self.salt,
                self.argon2.memory_kib,
                self.argon2.iterations,
                self.argon2.parallelism,
                int(self.kem_algorithm),
                self.recipient_key_id,
                len(self.kem_ciphertext),
            )
            + self.kem_ciphertext
            + self.nonce
            + self.wrapped_dek
        )

    @classmethod
    def unpack(cls, data: bytes) -> "DualFactorSlotPayload":
        if len(data) < cls._HDR.size + WRAP_NONCE_SIZE + WRAPPED_DEK_SIZE:
            raise ValueError("Malformed dual-factor wrapper slot: too short.")
        salt, mem, iters, par, alg_id, key_id, ct_len = cls._HDR.unpack(data[: cls._HDR.size])
        expected_len = cls._HDR.size + ct_len + WRAP_NONCE_SIZE + WRAPPED_DEK_SIZE
        if len(data) != expected_len:
            raise ValueError("Malformed dual-factor wrapper slot length mismatch.")
        params = Argon2Params(memory_kib=mem, iterations=iters, parallelism=par)
        params.validate()
        ct_start = cls._HDR.size
        ct_end = ct_start + ct_len
        nonce_end = ct_end + WRAP_NONCE_SIZE
        return cls(
            salt=salt,
            argon2=params,
            kem_algorithm=KEMAlgorithm(alg_id),
            recipient_key_id=key_id,
            kem_ciphertext=data[ct_start:ct_end],
            nonce=data[ct_end:nonce_end],
            wrapped_dek=data[nonce_end:],
        )


@dataclass
class QSPQHeader:
    """In-memory representation of a QuantumShield 2.0 (.qspq) file header."""

    version_major: int
    version_minor: int
    mode: EncryptionMode
    profile: SecurityProfile
    cipher_id: CipherAlgorithm
    flags: int
    file_id: bytes
    chunk_size: int
    meta_nonce: bytes
    meta_ciphertext: bytes
    slots: list[KeyWrapperSlot] = field(default_factory=list)
    stream_header: bytes = b""
    header_auth_nonce: bytes = b""
    header_auth_tag: bytes = b""

    def core_aad(self) -> bytes:
        """Return immutable file-identity AAD (magic, version, cipher, file_id, chunk_size).

        Mutable fields such as mode/flags are authenticated by header_auth_tag so
        adding recovery or rotating password slots never invalidates existing slots.
        """
        return struct.pack(
            ">4sBBB16sI",
            QSPQ_MAGIC,
            self.version_major,
            self.version_minor,
            int(self.cipher_id),
            self.file_id,
            self.chunk_size,
        )

    def body_bytes_for_auth(self) -> bytes:
        """Serialize core + metadata + slots + stream_header (everything covered by header_auth_tag)."""
        if not (1 <= len(self.slots) <= MAX_SLOTS):
            raise ValueError(f"Slot count must be between 1 and {MAX_SLOTS}.")
        if len(self.meta_nonce) != WRAP_NONCE_SIZE or len(self.meta_ciphertext) > 4096:
            raise ValueError("Invalid metadata encryption block.")
        if len(self.stream_header) != STREAM_HEADER_SIZE:
            raise ValueError("Invalid secretstream header size.")

        var_parts = [
            struct.pack(">12sH", self.meta_nonce, len(self.meta_ciphertext)),
            self.meta_ciphertext,
            struct.pack(">B", len(self.slots)),
        ]
        for slot in self.slots:
            if len(slot.payload) > 65535:
                raise ValueError("Wrapper slot exceeds maximum size.")
            var_parts.append(struct.pack(">BH", int(slot.slot_type), len(slot.payload)))
            var_parts.append(slot.payload)
        var_parts.append(self.stream_header)
        var_bytes = b"".join(var_parts)

        total_header_len = CORE_HEADER_SIZE + len(var_bytes) + HEADER_AUTH_SIZE
        if total_header_len > MAX_HEADER_SIZE:
            raise ValueError(f"Serialized header ({total_header_len}B) exceeds MAX_HEADER_SIZE ({MAX_HEADER_SIZE}B).")

        core = _CORE_STRUCT.pack(
            QSPQ_MAGIC,
            self.version_major,
            self.version_minor,
            int(self.mode),
            int(self.profile),
            int(self.cipher_id),
            self.flags,
            self.file_id,
            self.chunk_size,
            total_header_len,
            0,
        )
        return core + var_bytes

    def to_bytes(self) -> bytes:
        """Serialize complete header including header authentication tag."""
        if len(self.header_auth_nonce) != WRAP_NONCE_SIZE or len(self.header_auth_tag) != AEAD_TAG_SIZE:
            raise ValueError("Header authentication tag has not been computed.")
        return self.body_bytes_for_auth() + self.header_auth_nonce + self.header_auth_tag

    @classmethod
    def read_from_stream(cls, fh: BinaryIO) -> tuple["QSPQHeader", bytes]:
        """Strictly parse and bounds-check a .qspq header from a binary stream.

        Returns (QSPQHeader, authenticated_body_bytes).
        """
        core_bytes = fh.read(CORE_HEADER_SIZE)
        if len(core_bytes) < CORE_HEADER_SIZE:
            raise ValueError("File is too short to be a valid .qspq archive.")

        (
            magic,
            v_maj,
            v_min,
            mode_val,
            prof_val,
            cipher_val,
            flags,
            file_id,
            chunk_size,
            total_header_len,
            reserved,
        ) = _CORE_STRUCT.unpack(core_bytes)

        if magic != QSPQ_MAGIC:
            if magic[:1] in (b"N", b"R"):
                raise ValueError("Legacy QS 1.x format detected; use QS 1.x decryption mode instead of .qspq.")
            raise ValueError("Invalid file magic; not a QuantumShield .qspq file.")
        if v_maj != 2 or v_min not in (0, 1, 2):
            raise ValueError(f"Unsupported .qspq format version {v_maj}.{v_min}.")
        if reserved != 0:
            raise ValueError("Malformed .qspq header: non-zero reserved field.")
        if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
            raise ValueError(f"Invalid chunk size in header: {chunk_size}.")

        min_total = CORE_HEADER_SIZE + 14 + 1 + STREAM_HEADER_SIZE + HEADER_AUTH_SIZE
        if not (min_total <= total_header_len <= MAX_HEADER_SIZE):
            raise ValueError(
                f"Malformed or oversized .qspq header ({total_header_len} bytes); rejected before key derivation."
            )

        remaining_len = total_header_len - CORE_HEADER_SIZE
        rest = fh.read(remaining_len)
        if len(rest) != remaining_len:
            raise ValueError("Truncated .qspq header.")

        body_without_auth = core_bytes + rest[:-HEADER_AUTH_SIZE]
        auth_block = rest[-HEADER_AUTH_SIZE:]
        header_auth_nonce = auth_block[:WRAP_NONCE_SIZE]
        header_auth_tag = auth_block[WRAP_NONCE_SIZE:]

        pos = 0
        end_var = len(rest) - HEADER_AUTH_SIZE

        if pos + 14 > end_var:
            raise ValueError("Truncated metadata block in header.")
        meta_nonce = rest[pos : pos + WRAP_NONCE_SIZE]
        pos += WRAP_NONCE_SIZE
        (meta_ct_len,) = struct.unpack(">H", rest[pos : pos + 2])
        pos += 2
        if meta_ct_len > 4096 or pos + meta_ct_len + 1 > end_var:
            raise ValueError("Malformed metadata ciphertext length in header.")
        meta_ciphertext = rest[pos : pos + meta_ct_len]
        pos += meta_ct_len

        slot_count = rest[pos]
        pos += 1
        if not (1 <= slot_count <= MAX_SLOTS):
            raise ValueError(f"Invalid slot count in header: {slot_count}.")

        slots: list[KeyWrapperSlot] = []
        for _ in range(slot_count):
            if pos + 3 > end_var:
                raise ValueError("Truncated key wrapper slot header.")
            slot_type_val, slot_len = struct.unpack(">BH", rest[pos : pos + 3])
            pos += 3
            if pos + slot_len > end_var:
                raise ValueError("Truncated key wrapper slot payload.")
            slots.append(KeyWrapperSlot(slot_type=SlotType(slot_type_val), payload=rest[pos : pos + slot_len]))
            pos += slot_len

        if pos + STREAM_HEADER_SIZE != end_var:
            raise ValueError("Malformed header layout: trailing or missing stream header bytes.")
        stream_header = rest[pos : pos + STREAM_HEADER_SIZE]

        hdr = cls(
            version_major=v_maj,
            version_minor=v_min,
            mode=EncryptionMode(mode_val),
            profile=SecurityProfile(prof_val),
            cipher_id=CipherAlgorithm(cipher_val),
            flags=flags,
            file_id=file_id,
            chunk_size=chunk_size,
            meta_nonce=meta_nonce,
            meta_ciphertext=meta_ciphertext,
            slots=slots,
            stream_header=stream_header,
            header_auth_nonce=header_auth_nonce,
            header_auth_tag=header_auth_tag,
        )
        return hdr, body_without_auth


def detect_file_format(path: str | Path) -> Literal["qspq_v2", "qs_v1", "unknown"]:
    """Inspect magic bytes to distinguish .qspq (v2) from legacy .qs (1.x) files."""
    p = Path(path)
    if not p.is_file():
        return "unknown"
    with open(p, "rb") as f:
        head = f.read(4)
    if head == QSPQ_MAGIC:
        return "qspq_v2"
    if p.name.endswith(".qs") and head[:1] in (b"N", b"R"):
        return "qs_v1"
    return "unknown"
