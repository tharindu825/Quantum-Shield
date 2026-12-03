"""File integrity verification and post-quantum detached file signatures (.qssig)."""

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Optional

from config.algorithms import SignatureAlgorithm
from core.file_format import QSPQHeader, detect_file_format
from core.key_derivation import zeroize
from core.key_manager import unwrap_dek_with_credentials, verify_header_auth
from core.streaming import decrypt_stream_chunks
from pqc.ml_dsa import sign_mldsa, verify_mldsa
from pqc.slh_dsa import sign_slhdsa, verify_slhdsa


def compute_sha256_file(path: str | Path) -> bytes:
    """Stream-compute SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.digest()


def inspect_qspq_header(path: str | Path) -> dict:
    """Safely parse public metadata from a .qspq header without decrypting."""
    fmt = detect_file_format(path)
    if fmt != "qspq_v2":
        raise ValueError(f"Expected .qspq v2 format, found: {fmt}")
    with open(path, "rb") as f:
        hdr, _ = QSPQHeader.read_from_stream(f)
    return {
        "format": f"{hdr.version_major}.{hdr.version_minor}",
        "mode": hdr.mode.name,
        "profile": hdr.profile.name,
        "cipher": hdr.cipher_id.name,
        "chunk_size": hdr.chunk_size,
        "file_id": hdr.file_id.hex(),
        "slot_types": [s.slot_type.name for s in hdr.slots],
    }


def verify_qspq_file(
    path: str | Path,
    password: Optional[str] = None,
    pqc_private_key: Optional[bytes] = None,
    recovery_secret: Optional[bytes] = None,
) -> int:
    """Cryptographically verify header auth + every AEAD stream chunk without writing plaintext."""
    p = Path(path)
    total_size = p.stat().st_size
    with open(p, "rb") as f:
        hdr, body = QSPQHeader.read_from_stream(f)
        dek = unwrap_dek_with_credentials(
            hdr,
            password=password,
            pqc_private_key=pqc_private_key,
            recovery_secret=recovery_secret,
        )
        try:
            verify_header_auth(hdr, body, bytes(dek))
            return decrypt_stream_chunks(
                f,
                None,
                bytes(dek),
                hdr.stream_header,
                hdr.file_id,
                hdr.chunk_size,
                total_ciphertext_end=total_size,
            )
        finally:
            zeroize(dek)


def sign_file_detached(
    file_path: str | Path,
    private_key: bytes,
    algorithm: SignatureAlgorithm = SignatureAlgorithm.ML_DSA_65,
    output_sig_path: Optional[str | Path] = None,
    signer_label: str = "",
) -> Path:
    """Create a post-quantum detached signature (.qssig) over a file's SHA-256 digest."""
    target = Path(file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File to sign not found: {target}")

    digest = compute_sha256_file(target)
    msg = b"QS2-FILE-SIG-v2:" + digest + target.name.encode("utf-8")
    if algorithm in (SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87):
        sig = sign_mldsa(algorithm, private_key, msg)
    else:
        sig = sign_slhdsa(algorithm, private_key, msg)

    sig_doc = {
        "format": "QuantumShield-Signature-2.0",
        "file_name": target.name,
        "file_size": target.stat().st_size,
        "sha256": digest.hex(),
        "algorithm": algorithm.value,
        "signer": signer_label,
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }
    out = Path(output_sig_path) if output_sig_path else target.with_name(target.name + ".qssig")
    out.write_text(json.dumps(sig_doc, indent=2), encoding="utf-8")
    return out


def verify_file_detached(
    file_path: str | Path,
    sig_path: str | Path,
    public_key: bytes,
) -> tuple[bool, str]:
    """Verify a .qssig detached post-quantum signature against file_path."""
    target = Path(file_path)
    sig_file = Path(sig_path)
    if not target.is_file():
        return False, f"Target file not found: {target}"
    if not sig_file.is_file():
        return False, f"Signature file not found: {sig_file}"

    doc = json.loads(sig_file.read_text(encoding="utf-8"))
    if doc.get("format") != "QuantumShield-Signature-2.0":
        return False, "Unsupported .qssig signature format."

    actual_digest = compute_sha256_file(target)
    if actual_digest.hex() != doc.get("sha256"):
        return False, "File SHA-256 mismatch — file content has changed."

    alg = SignatureAlgorithm(doc["algorithm"])
    sig = base64.b64decode(doc["signature_b64"])
    # Verify against recorded filename or current filename
    msg = b"QS2-FILE-SIG-v2:" + actual_digest + doc["file_name"].encode("utf-8")
    ok = (
        verify_mldsa(alg, public_key, msg, sig)
        if alg in (SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87)
        else verify_slhdsa(alg, public_key, msg, sig)
    )
    if not ok:
        return False, f"{alg.value} digital signature verification failed."
    return True, f"Verified valid {alg.value} signature (SHA-256: {actual_digest.hex()[:16]}...)."
