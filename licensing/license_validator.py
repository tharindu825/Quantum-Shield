"""Post-quantum ML-DSA / SLH-DSA license validator (public verification key only)."""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Optional

from config.algorithms import SignatureAlgorithm
from licensing.license_generator import LICENSE_FORMAT_VERSION, canonical_license_payload
from pqc.ml_dsa import verify_mldsa
from pqc.slh_dsa import verify_slhdsa

# Embedded ML-DSA-65 public verification key (private signing key is NEVER shipped).
DEFAULT_LICENSE_PUBLIC_KEY_B64 = (
    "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"
)

REQUIRED_FIELDS = (
    "format_version",
    "license_id",
    "issued_to",
    "issue_date",
    "expiration_date",
    "permitted_features",
    "max_devices",
    "software_edition",
    "signature_algorithm",
    "signature",
)


class LicenseValidationError(Exception):
    """Raised when a license is missing, tampered, malformed, or expired."""


@dataclass(frozen=True)
class ValidatedLicense:
    """Verified QuantumShield 2.0 license information."""

    license_id: str
    issued_to: str
    issue_date: datetime
    expiration_date: datetime
    permitted_features: frozenset[str]
    max_devices: int
    software_edition: str
    format_version: str
    signature_algorithm: SignatureAlgorithm
    source_path: Optional[Path] = None


def _parse_utc(iso_str: str) -> datetime:
    dt = datetime.fromisoformat(iso_str)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_license_dict(
    license_doc: dict,
    public_key_bytes: Optional[bytes] = None,
    expected_algorithm: Optional[SignatureAlgorithm] = None,
    required_features: Optional[set[str]] = None,
    now: Optional[datetime] = None,
    source_path: Optional[Path] = None,
) -> ValidatedLicense:
    """Validate a QuantumShield 2.0 license structure, ML-DSA/SLH-DSA signature, and dates."""
    for field in REQUIRED_FIELDS:
        if field not in license_doc:
            raise LicenseValidationError(f"Missing required license field: {field}")

    if str(license_doc["format_version"]) != LICENSE_FORMAT_VERSION:
        raise LicenseValidationError(
            f"Unsupported license format version: {license_doc['format_version']}"
        )

    try:
        alg = SignatureAlgorithm(license_doc["signature_algorithm"])
    except ValueError as exc:
        raise LicenseValidationError(
            f"Unsupported signature algorithm: {license_doc['signature_algorithm']}"
        ) from exc

    if expected_algorithm is not None and alg != expected_algorithm:
        raise LicenseValidationError(
            f"License algorithm {alg.value} does not match expected {expected_algorithm.value}."
        )

    pub = public_key_bytes or base64.b64decode(DEFAULT_LICENSE_PUBLIC_KEY_B64)
    try:
        sig = base64.b64decode(license_doc["signature"], validate=True)
    except Exception as exc:
        raise LicenseValidationError("License signature is not valid Base64.") from exc

    msg = canonical_license_payload(license_doc)
    is_valid_sig = (
        verify_mldsa(alg, pub, msg, sig)
        if alg in (SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87)
        else verify_slhdsa(alg, pub, msg, sig)
    )
    if not is_valid_sig:
        raise LicenseValidationError("Post-quantum digital signature verification failed (license tampered or untrusted).")

    issue_dt = _parse_utc(license_doc["issue_date"])
    exp_dt = _parse_utc(license_doc["expiration_date"])
    current = now or datetime.now(timezone.utc)

    if exp_dt < current:
        raise LicenseValidationError(
            f"License expired on {exp_dt.strftime('%Y-%m-%d %H:%M UTC')}."
        )
    if issue_dt > exp_dt:
        raise LicenseValidationError("License issue_date is after expiration_date.")

    max_devices = int(license_doc["max_devices"])
    if max_devices < 1:
        raise LicenseValidationError("License max_devices must be >= 1.")

    features = frozenset(str(f) for f in license_doc.get("permitted_features", []))
    if required_features:
        missing = set(required_features) - set(features)
        if missing:
            raise LicenseValidationError(
                f"License missing required features: {', '.join(sorted(missing))}"
            )

    return ValidatedLicense(
        license_id=str(license_doc["license_id"]),
        issued_to=str(license_doc["issued_to"]),
        issue_date=issue_dt,
        expiration_date=exp_dt,
        permitted_features=features,
        max_devices=max_devices,
        software_edition=str(license_doc["software_edition"]),
        format_version=str(license_doc["format_version"]),
        signature_algorithm=alg,
        source_path=source_path,
    )


def validate_license_file(
    license_path: str | Path,
    public_key_bytes: Optional[bytes] = None,
    required_features: Optional[set[str]] = None,
) -> ValidatedLicense:
    """Load and validate a .qslic file from disk."""
    p = Path(license_path)
    if not p.is_file():
        raise LicenseValidationError(f"License file not found: {p}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise LicenseValidationError(f"Corrupted license JSON in {p.name}: {exc}") from exc
    return validate_license_dict(
        doc,
        public_key_bytes=public_key_bytes,
        required_features=required_features,
        source_path=p,
    )
