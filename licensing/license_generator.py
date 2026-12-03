"""Post-quantum ML-DSA / SLH-DSA license generator (issuer-side tool)."""

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Optional
import uuid

from config.algorithms import SignatureAlgorithm
from pqc.ml_dsa import sign_mldsa
from pqc.slh_dsa import sign_slhdsa

LICENSE_DOMAIN_PREFIX = b"QS2-LICENSE-v2:"
LICENSE_FORMAT_VERSION = "2.0"


def canonical_license_payload(payload: dict) -> bytes:
    """Serialize license payload deterministically for signing/verification."""
    body = {k: v for k, v in payload.items() if k != "signature"}
    canonical = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return LICENSE_DOMAIN_PREFIX + canonical


def generate_license(
    issued_to: str,
    private_key: bytes,
    algorithm: SignatureAlgorithm = SignatureAlgorithm.ML_DSA_65,
    valid_days: int = 365,
    permitted_features: Optional[list[str]] = None,
    max_devices: int = 3,
    software_edition: str = "Professional",
    license_id: Optional[str] = None,
) -> dict:
    """Create and sign a QuantumShield 2.0 license dictionary."""
    if not issued_to.strip():
        raise ValueError("issued_to cannot be empty.")
    if valid_days < 1:
        raise ValueError("valid_days must be at least 1.")
    if max_devices < 1:
        raise ValueError("max_devices must be at least 1.")

    now = datetime.now(timezone.utc)
    exp = now + timedelta(days=valid_days)
    features = permitted_features or [
        "encryption",
        "decryption",
        "post_quantum",
        "recovery",
        "key_management",
        "security_audit",
    ]

    lic_id = license_id or f"QS2-{now.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
    payload = {
        "format_version": LICENSE_FORMAT_VERSION,
        "license_id": lic_id,
        "issued_to": issued_to.strip(),
        "issue_date": now.isoformat(),
        "expiration_date": exp.isoformat(),
        "permitted_features": sorted(set(features)),
        "max_devices": int(max_devices),
        "software_edition": software_edition,
        "signature_algorithm": algorithm.value,
    }

    msg = canonical_license_payload(payload)
    if algorithm in (SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87):
        sig = sign_mldsa(algorithm, private_key, msg)
    else:
        sig = sign_slhdsa(algorithm, private_key, msg)
    payload["signature"] = base64.b64encode(sig).decode("ascii")
    return payload


def save_license_file(license_doc: dict, output_path: str | Path) -> Path:
    """Write signed .qslic license file to disk."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(license_doc, indent=2), encoding="utf-8")
    return out
