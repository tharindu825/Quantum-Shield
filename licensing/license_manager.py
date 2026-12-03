"""License discovery, activation, and feature gating manager."""

from pathlib import Path
import shutil
import sys
from typing import Optional

from licensing.license_validator import (
    LicenseValidationError,
    ValidatedLicense,
    validate_license_file,
)


class LicenseManager:
    """Discovers and validates QuantumShield 2.0 .qslic files."""

    def __init__(self, extra_search_dirs: Optional[list[Path]] = None) -> None:
        self.extra_search_dirs = extra_search_dirs or []

    def search_paths(self) -> list[Path]:
        project_root = Path(__file__).resolve().parent.parent
        candidates: list[Path] = []
        search_dirs = [
            *self.extra_search_dirs,
            Path.cwd(),
            Path(sys.executable).resolve().parent,
            project_root,
            Path.home() / ".quantumshield",
        ]
        seen: set[Path] = set()
        for d in search_dirs:
            if d.is_dir():
                for f in sorted(d.glob("*.qslic")):
                    resolved = f.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        candidates.append(resolved)
        return candidates

    def get_active_license(
        self,
        required_features: Optional[set[str]] = None,
        public_key_bytes: Optional[bytes] = None,
    ) -> ValidatedLicense:
        """Return the first valid .qslic license, or raise LicenseValidationError."""
        paths = self.search_paths()
        if not paths:
            raise LicenseValidationError(
                "No QuantumShield 2.0 (.qslic) license file found. "
                "Import a valid ML-DSA signed .qslic license in License Management."
            )
        last_err: Optional[Exception] = None
        for p in paths:
            try:
                return validate_license_file(
                    p,
                    public_key_bytes=public_key_bytes,
                    required_features=required_features,
                )
            except LicenseValidationError as exc:
                last_err = exc
                continue
        raise LicenseValidationError(str(last_err or "No valid license found."))

    def check_status(self) -> tuple[bool, Optional[ValidatedLicense], str]:
        """Return (is_valid, ValidatedLicense_or_None, status_message)."""
        try:
            lic = self.get_active_license()
            return True, lic, (
                f"Valid {lic.software_edition} license ({lic.license_id}) for {lic.issued_to}, "
                f"signed with {lic.signature_algorithm.value}, expires {lic.expiration_date.strftime('%Y-%m-%d')}."
            )
        except LicenseValidationError as exc:
            return False, None, str(exc)

    def install_license(self, source_path: str | Path) -> ValidatedLicense:
        """Validate a .qslic file and copy it into ~/.quantumshield/."""
        src = Path(source_path)
        validated = validate_license_file(src)
        target_dir = Path.home() / ".quantumshield"
        target_dir.mkdir(parents=True, exist_ok=True)
        dest = target_dir / src.name
        if src.resolve() != dest.resolve():
            shutil.copy2(src, dest)
        return validated
