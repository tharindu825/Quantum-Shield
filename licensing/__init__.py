"""Quantum-resistant ML-DSA / SLH-DSA licensing package."""

from licensing.license_generator import generate_license, save_license_file
from licensing.license_manager import LicenseManager
from licensing.license_validator import (
    LicenseValidationError,
    ValidatedLicense,
    validate_license_dict,
    validate_license_file,
)

__all__ = [
    "LicenseManager",
    "LicenseValidationError",
    "ValidatedLicense",
    "generate_license",
    "save_license_file",
    "validate_license_dict",
    "validate_license_file",
]
