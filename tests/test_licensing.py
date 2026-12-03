"""Quantum-resistant ML-DSA and SLH-DSA licensing tests."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

from config.algorithms import SignatureAlgorithm
from licensing.license_generator import generate_license, save_license_file
from licensing.license_validator import (
    LicenseValidationError,
    validate_license_dict,
    validate_license_file,
)
from pqc.ml_dsa import generate_mldsa_keypair
from pqc.slh_dsa import generate_slhdsa_keypair


def test_shipped_mldsa_license_validates():
    lic_path = Path(__file__).resolve().parent.parent / "license_QS2_Tharindu.qslic"
    assert lic_path.is_file()
    lic = validate_license_file(lic_path, required_features={"encryption", "decryption", "post_quantum"})
    assert lic.issued_to == "Tharindu"
    assert lic.signature_algorithm == SignatureAlgorithm.ML_DSA_65


@pytest.mark.parametrize(
    "alg",
    [
        SignatureAlgorithm.ML_DSA_65,
        SignatureAlgorithm.ML_DSA_87,
        SignatureAlgorithm.SLH_DSA_SHAKE_128F,
    ],
)
def test_license_generation_tamper_and_expiry(tmp_path: Path, alg: SignatureAlgorithm):
    if alg in (SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87):
        kp = generate_mldsa_keypair(alg)
    else:
        kp = generate_slhdsa_keypair(alg)

    doc = generate_license(
        issued_to="Acme Corp",
        private_key=kp.private_key,
        algorithm=alg,
        valid_days=30,
        max_devices=10,
        software_edition="Enterprise",
    )
    lic_file = save_license_file(doc, tmp_path / "test.qslic")
    verified = validate_license_file(lic_file, public_key_bytes=kp.public_key)
    assert verified.issued_to == "Acme Corp"
    assert verified.max_devices == 10

    # Tampered issued_to must fail signature verification
    tampered = dict(doc)
    tampered["issued_to"] = "Attacker"
    with pytest.raises(LicenseValidationError, match="signature verification failed"):
        validate_license_dict(tampered, public_key_bytes=kp.public_key)

    # Expired license must fail
    future = datetime.now(timezone.utc) + timedelta(days=365)
    with pytest.raises(LicenseValidationError, match="expired"):
        validate_license_dict(doc, public_key_bytes=kp.public_key, now=future)

    # Missing required feature must fail
    with pytest.raises(LicenseValidationError, match="Missing required" if False else "missing required features"):
        validate_license_dict(doc, public_key_bytes=kp.public_key, required_features={"nonexistent_feature"})


def test_standalone_license_generator_cli_workflow(tmp_path: Path):
    from generate_license_key import main as gen_main

    issuer_dir = tmp_path / "issuer"
    rc1 = gen_main([
        "init-issuer",
        "--label", "vendor",
        "--alg", "ML-DSA-65",
        "--out-dir", str(issuer_dir),
        "--passphrase", "Issuer!Secret2026",
    ])
    assert rc1 == 0

    priv_files = list(issuer_dir.glob("*.qskey"))
    pub_files = list(issuer_dir.glob("*.qspub"))
    assert len(priv_files) == 1 and len(pub_files) == 1

    lic_out = tmp_path / "customer.qslic"
    rc2 = gen_main([
        "issue",
        "--issued-to", "Customer A",
        "--key", str(priv_files[0]),
        "--passphrase", "Issuer!Secret2026",
        "--days", "180",
        "--max-devices", "5",
        "--edition", "Enterprise",
        "-o", str(lic_out),
    ])
    assert rc2 == 0 and lic_out.is_file()

    rc3 = gen_main(["verify", str(lic_out), "--pub", str(pub_files[0])])
    assert rc3 == 0
