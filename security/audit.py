"""Security posture and environment audit for QuantumShield 2.0."""

from dataclasses import dataclass
from importlib import metadata
import os
from pathlib import Path
from typing import Optional

from config.algorithms import KEMAlgorithm, SignatureAlgorithm
from config.settings import QuantumShieldSettings
from core.file_format import detect_file_format
from pqc.ml_dsa import generate_mldsa_keypair, sign_mldsa, verify_mldsa
from pqc.ml_kem import decapsulate, encapsulate, generate_mlkem_keypair
from pqc.slh_dsa import generate_slhdsa_keypair, sign_slhdsa, verify_slhdsa


@dataclass(frozen=True)
class AuditFinding:
    """Single security audit check outcome."""

    category: str
    status: str   # "PASS", "WARN", "FAIL", "INFO"
    summary: str


@dataclass(frozen=True)
class AuditReport:
    """Complete QuantumShield 2.0 security audit report."""

    findings: tuple[AuditFinding, ...]

    def format_text(self) -> str:
        lines = ["QuantumShield 2.0 Security Audit Report", "=" * 42]
        for f in self.findings:
            lines.append(f"[{f.status:4s}] {f.category}: {f.summary}")
        return "\n".join(lines)


def _pkg_version(name: str, import_name: Optional[str] = None) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        if import_name:
            try:
                mod = __import__(import_name)
                return str(getattr(mod, "__version__", "bundled"))
            except Exception:
                pass
        return "not installed"


def run_security_audit(
    target_folder: Optional[str | Path] = None,
    settings: Optional[QuantumShieldSettings] = None,
) -> AuditReport:
    """Run live dependency, PQC self-test, licensing, and storage checks."""
    cfg = settings or QuantumShieldSettings()
    findings: list[AuditFinding] = []

    # 1. Dependency versions
    deps = {
        "cryptography": _pkg_version("cryptography", "cryptography"),
        "pqcrypto": _pkg_version("pqcrypto", "pqcrypto"),
        "pynacl": _pkg_version("pynacl", "nacl"),
        "argon2-cffi": _pkg_version("argon2-cffi", "argon2"),
    }
    missing = [k for k, v in deps.items() if v == "not installed"]
    if missing:
        findings.append(AuditFinding("Dependencies", "FAIL", f"Missing libraries: {', '.join(missing)}"))
    else:
        ver_str = ", ".join(f"{k}=={v}" for k, v in deps.items())
        findings.append(AuditFinding("Dependencies", "PASS", ver_str))

    # 2. PQC live self-tests (ML-KEM-768, ML-DSA-65, SLH-DSA)
    try:
        kp_kem = generate_mlkem_keypair(KEMAlgorithm.ML_KEM_768)
        ct, ss1 = encapsulate(KEMAlgorithm.ML_KEM_768, kp_kem.public_key)
        ss2 = decapsulate(KEMAlgorithm.ML_KEM_768, kp_kem.private_key, ct)
        assert ss1 == ss2

        kp_dsa = generate_mldsa_keypair(SignatureAlgorithm.ML_DSA_65)
        sig = sign_mldsa(SignatureAlgorithm.ML_DSA_65, kp_dsa.private_key, b"audit-test")
        assert verify_mldsa(SignatureAlgorithm.ML_DSA_65, kp_dsa.public_key, b"audit-test", sig)

        kp_slh = generate_slhdsa_keypair(SignatureAlgorithm.SLH_DSA_SHAKE_128F)
        ssig = sign_slhdsa(SignatureAlgorithm.SLH_DSA_SHAKE_128F, kp_slh.private_key, b"audit-test")
        assert verify_slhdsa(SignatureAlgorithm.SLH_DSA_SHAKE_128F, kp_slh.public_key, b"audit-test", ssig)

        findings.append(AuditFinding("PQC Primitives", "PASS", "ML-KEM-768, ML-DSA-65, and SLH-DSA self-tests passed."))
    except Exception as exc:
        findings.append(AuditFinding("PQC Primitives", "FAIL", f"PQC self-test error: {exc}"))

    # 3. Argon2id settings
    mem_mib = cfg.argon2_memory_kib // 1024
    if mem_mib >= 256 and cfg.argon2_iterations >= 3:
        findings.append(
            AuditFinding("Argon2id KDF", "PASS", f"{mem_mib} MiB, {cfg.argon2_iterations} iterations, p={cfg.argon2_parallelism}")
        )
    else:
        findings.append(
            AuditFinding("Argon2id KDF", "WARN", f"Low Argon2id settings ({mem_mib} MiB, t={cfg.argon2_iterations}); recommend >=256 MiB, t>=3.")
        )

    # 4. File preservation policy
    if cfg.preserve_original:
        findings.append(AuditFinding("File Handling", "PASS", "Original files preserved by default; atomic temp-file writes enabled."))
    else:
        findings.append(AuditFinding("File Handling", "WARN", "preserve_original=False: deleted files may persist on SSDs/cloud-sync."))

    # 5. License status
    from licensing.license_manager import LicenseManager

    lic_ok, _, lic_msg = LicenseManager().check_status()
    findings.append(AuditFinding("ML-DSA License", "PASS" if lic_ok else "WARN", lic_msg))

    # 6. Cloud-sync path awareness
    check_path = str(Path(target_folder).resolve() if target_folder else Path.cwd().resolve()).lower()
    if any(token in check_path for token in ("onedrive", "dropbox", "google drive", "icloud")):
        findings.append(
            AuditFinding(
                "Storage Warning",
                "WARN",
                "Workspace/target appears inside a cloud-synced folder; plaintext file deletion cannot purge remote sync history.",
            )
        )

    # 7. Optional target folder inspection
    if target_folder:
        folder = Path(target_folder)
        if folder.is_dir():
            qspq_count = 0
            legacy_qs_count = 0
            exposed_keys: list[str] = []
            for dirpath, _, filenames in os.walk(folder):
                for fname in filenames:
                    p = Path(dirpath) / fname
                    if fname == "recovery.key" or fname.endswith(".qsrec") or fname.endswith(".qskey"):
                        exposed_keys.append(str(p))
                    elif fname.endswith(".qspq") and detect_file_format(p) == "qspq_v2":
                        qspq_count += 1
                    elif fname.endswith(".qs") and detect_file_format(p) == "qs_v1":
                        legacy_qs_count += 1

            findings.append(
                AuditFinding("Folder Scan", "INFO", f"Found {qspq_count} .qspq (v2) files and {legacy_qs_count} legacy .qs (v1) files.")
            )
            if legacy_qs_count > 0:
                findings.append(
                    AuditFinding("Legacy Files", "WARN", f"{legacy_qs_count} QS 1.x .qs files should be migrated to .qspq (v2).")
                )
            if exposed_keys:
                findings.append(
                    AuditFinding(
                        "Key Exposure",
                        "WARN",
                        f"Found {len(exposed_keys)} key/recovery file(s) inside target folder; move keys to a separate safe location.",
                    )
                )
        else:
            findings.append(AuditFinding("Folder Scan", "FAIL", f"Target folder does not exist: {folder}"))

    return AuditReport(findings=tuple(findings))
