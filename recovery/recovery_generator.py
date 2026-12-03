"""Cryptographically random 256-bit recovery key generation, formatting, and export."""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path

from security.secure_file_handling import atomic_temp_file

RECOVERY_SECRET_SIZE = 32
_CHECKSUM_SIZE = 4


@dataclass(frozen=True)
class RecoveryKeyBundle:
    """256-bit recovery secret with checksummed human-readable key and 8-byte key ID."""

    secret: bytes
    key_id: bytes
    formatted_key: str
    created_at: str

    def save_qsrec(self, target_path: str | Path) -> Path:
        """Export recovery key to an external .qsrec JSON file safely."""
        target = Path(target_path)
        payload = {
            "format": "QuantumShield-Recovery-2.0",
            "key_id": self.key_id.hex(),
            "recovery_key": self.formatted_key,
            "created_at": self.created_at,
            "warning": "Store this file separately from encrypted files. Anyone with this key can decrypt protected files.",
        }
        with atomic_temp_file(target) as tmp:
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return target


def compute_recovery_key_id(secret: bytes) -> bytes:
    """Compute non-secret 8-byte identifier for a recovery secret."""
    if len(secret) != RECOVERY_SECRET_SIZE:
        raise ValueError("Recovery secret must be 32 bytes.")
    return hashlib.sha256(b"QS2-REC-ID:" + secret).digest()[:8]


def format_recovery_key(secret: bytes) -> str:
    """Encode 32-byte recovery secret + 4-byte checksum as grouped Base32 string."""
    if len(secret) != RECOVERY_SECRET_SIZE:
        raise ValueError("Recovery secret must be 32 bytes.")
    checksum = hashlib.sha256(b"QS2-REC-CHK:" + secret).digest()[:_CHECKSUM_SIZE]
    b32 = base64.b32encode(secret + checksum).decode("ascii").rstrip("=")
    groups = [b32[i : i + 5] for i in range(0, len(b32), 5)]
    return "QSREC-" + "-".join(groups)


def parse_recovery_key(key_input: str | bytes) -> tuple[bytes, bytes]:
    """Parse a formatted QSREC-... string (or 64-char hex / 32 raw bytes) -> (secret, key_id)."""
    if isinstance(key_input, bytes):
        if len(key_input) == RECOVERY_SECRET_SIZE:
            return key_input, compute_recovery_key_id(key_input)
        text = key_input.decode("utf-8", errors="strict").strip()
    else:
        text = key_input.strip()

    if text.upper().startswith("QSREC-"):
        body = text[6:].replace("-", "").replace(" ", "").upper()
        pad = (-len(body)) % 8
        try:
            raw = base64.b32decode(body + ("=" * pad), casefold=True)
        except Exception as exc:
            raise ValueError("Invalid recovery key encoding.") from exc
        if len(raw) != RECOVERY_SECRET_SIZE + _CHECKSUM_SIZE:
            raise ValueError("Invalid recovery key length.")
        secret = raw[:RECOVERY_SECRET_SIZE]
        chk = raw[RECOVERY_SECRET_SIZE:]
        expected = hashlib.sha256(b"QS2-REC-CHK:" + secret).digest()[:_CHECKSUM_SIZE]
        if chk != expected or format_recovery_key(secret).replace("-", "") != ("QSREC" + body):
            raise ValueError("Recovery key checksum failed — please check for typos.")
        return secret, compute_recovery_key_id(secret)

    # Support 64-char hex fallback
    clean_hex = text.replace("-", "").replace(" ", "")
    if len(clean_hex) == 64:
        try:
            secret = bytes.fromhex(clean_hex)
            return secret, compute_recovery_key_id(secret)
        except ValueError:
            pass

    raise ValueError("Unrecognized recovery key format (expected QSREC-... or 64-char hex).")


def load_recovery_key_file(path: str | Path) -> tuple[bytes, bytes]:
    """Load a .qsrec JSON file or legacy raw 32-byte recovery.key file."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Recovery key file not found: {p}")
    raw_bytes = p.read_bytes()
    if len(raw_bytes) == RECOVERY_SECRET_SIZE and not raw_bytes.lstrip().startswith(b"{"):
        return raw_bytes, compute_recovery_key_id(raw_bytes)
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
        if "recovery_key" in doc:
            return parse_recovery_key(doc["recovery_key"])
    except Exception:
        pass
    return parse_recovery_key(raw_bytes)


def generate_recovery_key() -> RecoveryKeyBundle:
    """Generate a fresh 256-bit cryptographically random recovery key bundle."""
    secret = os.urandom(RECOVERY_SECRET_SIZE)
    return RecoveryKeyBundle(
        secret=secret,
        key_id=compute_recovery_key_id(secret),
        formatted_key=format_recovery_key(secret),
        created_at=datetime.now(timezone.utc).isoformat(),
    )
