"""Command-line interface for QuantumShield 2.0."""

import argparse
from getpass import getpass
from pathlib import Path
from typing import Optional, Sequence

from config.algorithms import EncryptionMode, KEMAlgorithm, SecurityProfile, SignatureAlgorithm
from config.settings import QuantumShieldSettings
from core.decryption import decrypt_file, decrypt_folder, decrypt_legacy_v1_file
from core.encryption import encrypt_file, encrypt_folder, rewrap_file_password
from licensing.license_manager import LicenseManager
from pqc.pqc_manager import PQCKeyManager
from recovery.recovery_decrypt import recover_file, recover_folder
from recovery.recovery_generator import generate_recovery_key
from security.audit import run_security_audit
from security.integrity import inspect_qspq_header, sign_file_detached, verify_file_detached


def _resolve_mode(val: str) -> EncryptionMode:
    mapping = {
        "1": EncryptionMode.STANDARD_SECURE,
        "standard": EncryptionMode.STANDARD_SECURE,
        "2": EncryptionMode.POST_QUANTUM,
        "pqc": EncryptionMode.POST_QUANTUM,
        "3": EncryptionMode.MAXIMUM_PROTECTION,
        "max": EncryptionMode.MAXIMUM_PROTECTION,
    }
    key = val.strip().lower()
    if key not in mapping:
        raise ValueError(f"Unknown encryption mode: {val}")
    return mapping[key]


def _resolve_profile(val: str) -> SecurityProfile:
    key = val.strip().lower()
    if key in ("1", "standard", "std"):
        return SecurityProfile.STANDARD
    if key in ("2", "high", "max"):
        return SecurityProfile.HIGH
    raise ValueError(f"Unknown security profile: {val}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="quantumshield",
        description="QuantumShield 2.0 — Post-Quantum File Encryption System (NIST FIPS 203/204/205)",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("gui", help="Launch the QuantumShield 2.0 desktop GUI")

    # encrypt
    enc = sub.add_parser("encrypt", help="Encrypt a file or folder to .qspq")
    enc.add_argument("target", help="File or folder path to encrypt")
    enc.add_argument("-o", "--output", help="Output .qspq path (single file only)")
    enc.add_argument("-m", "--mode", default="1", help="1=standard, 2=pqc, 3=max (default: 1)")
    enc.add_argument("-p", "--profile", default="standard", help="standard (Cat 3) or high (Cat 5)")
    enc.add_argument("--password", help="Encryption password (prompted securely if omitted)")
    enc.add_argument("--recipient", action="append", default=[], help="Recipient .qspub file (repeatable)")
    enc.add_argument("--recovery", action="store_true", help="Enable 256-bit recovery key wrapper")
    enc.add_argument("--recovery-out", help="Optional path to save .qsrec recovery key file")
    enc.add_argument("--dual-factor", action="store_true", help="Require BOTH password and ML-KEM key in Mode 3")
    enc.add_argument("--delete-original", action="store_true", help="Delete original after verified encryption")

    # decrypt
    dec = sub.add_parser("decrypt", help="Decrypt a .qspq file/folder (or legacy .qs with --legacy-v1)")
    dec.add_argument("target", help="Encrypted file or folder path")
    dec.add_argument("-o", "--output", help="Output path (single file only)")
    dec.add_argument("--password", help="Decryption password")
    dec.add_argument("--key", help="Recipient ML-KEM private key (.qskey)")
    dec.add_argument("--key-password", help="Passphrase for .qskey keystore")
    dec.add_argument("--legacy-v1", action="store_true", help="Decrypt legacy QS 1.x .qs file")
    dec.add_argument("--delete-encrypted", action="store_true", help="Remove encrypted file after decryption")

    # recover
    rec = sub.add_parser("recover", help="Recover .qspq file or folder using a recovery key")
    rec.add_argument("target", help="Encrypted .qspq file or folder")
    rec.add_argument("--recovery-key", required=True, help="QSREC-... key string or .qsrec/.key file path")
    rec.add_argument("-o", "--output", help="Output path (single file only)")

    # change-password
    cpw = sub.add_parser("change-password", help="Rotate password on .qspq via DEK rewrapping")
    cpw.add_argument("target", help="Target .qspq file")

    # inspect
    insp = sub.add_parser("inspect", help="Inspect public header fields of a .qspq file")
    insp.add_argument("target", help="Target .qspq file")

    # keygen
    kg = sub.add_parser("keygen", help="Generate ML-KEM, ML-DSA, or SLH-DSA keypair")
    kg.add_argument("label", help="Key label")
    kg.add_argument(
        "--alg",
        default="ML-KEM-768",
        choices=["ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHA2-128s"],
    )
    kg.add_argument("--keystore-dir", help="Optional custom keystore directory")

    # sign / verify
    sg = sub.add_parser("sign", help="Create a detached PQC signature (.qssig)")
    sg.add_argument("file", help="File to sign")
    sg.add_argument("--key", required=True, help="Signing .qskey private key path")

    vf = sub.add_parser("verify", help="Verify a detached PQC signature (.qssig)")
    vf.add_argument("file", help="Original file")
    vf.add_argument("--sig", required=True, help=".qssig file path")
    vf.add_argument("--pub", required=True, help="Signer .qspub public key path")

    # license
    lic = sub.add_parser("license", help="Check or install ML-DSA license")
    lic.add_argument("--install", help="Install a .qslic file")

    # audit
    aud = sub.add_parser("audit", help="Run QuantumShield 2.0 security audit")
    aud.add_argument("--folder", help="Optional folder to scan")

    return parser


def run_cli(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None or args.command == "gui":
        from interface.dashboard import launch_gui
        return launch_gui()

    settings = QuantumShieldSettings.load()

    if args.command == "license":
        mgr = LicenseManager()
        if args.install:
            installed = mgr.install_license(args.install)
            print(f"Installed valid license {installed.license_id} for {installed.issued_to}.")
            return 0
        ok, _, msg = mgr.check_status()
        print(msg)
        return 0 if ok else 1

    if args.command == "audit":
        report = run_security_audit(target_folder=args.folder, settings=settings)
        print(report.format_text())
        return 0

    if args.command == "inspect":
        info = inspect_qspq_header(args.target)
        for k, v in info.items():
            print(f"{k}: {v}")
        return 0

    if args.command == "keygen":
        pw = getpass("Passphrase to protect private key (.qskey): ")
        confirm = getpass("Confirm passphrase: ")
        if pw != confirm:
            print("Passphrases do not match.")
            return 1
        mgr = PQCKeyManager(keystore_dir=args.keystore_dir or settings.keystore_dir)
        if args.alg.startswith("ML-KEM"):
            alg = KEMAlgorithm.ML_KEM_1024 if "1024" in args.alg else KEMAlgorithm.ML_KEM_768
            pub_p, priv_p, _ = mgr.create_kem_keypair(args.label, pw, alg)
        else:
            pub_p, priv_p, _ = mgr.create_signing_keypair(args.label, pw, SignatureAlgorithm(args.alg))
        print(f"Public key : {pub_p}")
        print(f"Private key: {priv_p}")
        return 0

    if args.command == "sign":
        pw = getpass("Keystore passphrase: ")
        ktype, alg_name, priv, _ = PQCKeyManager.load_private_key(args.key, pw)
        if ktype != "SIG":
            print("Error: Provided key is not a signing key.")
            return 1
        out = sign_file_detached(args.file, priv, SignatureAlgorithm(alg_name))
        print(f"Signature written to: {out}")
        return 0

    if args.command == "verify":
        bundle = PQCKeyManager.load_public_key(args.pub)
        ok, msg = verify_file_detached(args.file, args.sig, bundle.public_key)
        print(msg)
        return 0 if ok else 1

    # Operations below require a valid ML-DSA license
    LicenseManager().get_active_license()

    if args.command == "encrypt":
        mode = _resolve_mode(args.mode)
        profile = _resolve_profile(args.profile)
        pw = args.password
        if mode in (EncryptionMode.STANDARD_SECURE, EncryptionMode.MAXIMUM_PROTECTION) and not pw:
            pw = getpass("Enter encryption password: ")
            confirm = getpass("Confirm password: ")
            if pw != confirm:
                print("Passwords do not match.")
                return 1

        recipients = []
        for pub_path in args.recipient:
            b = PQCKeyManager.load_public_key(pub_path)
            if b.key_type != "KEM":
                raise ValueError(f"Key '{pub_path}' is not an ML-KEM key.")
            kem_alg = KEMAlgorithm.ML_KEM_1024 if "1024" in b.algorithm else KEMAlgorithm.ML_KEM_768
            recipients.append((kem_alg, b.public_key))

        rec_bundle = generate_recovery_key() if args.recovery else None
        target = Path(args.target)
        preserve = not args.delete_original

        if target.is_dir():
            res_list, errs = encrypt_folder(
                target,
                mode=mode,
                profile=profile,
                password=pw,
                recipient_public_keys=recipients or None,
                recovery_key=rec_bundle,
                preserve_original=preserve,
                require_dual_factor=args.dual_factor,
                argon2_params=settings.get_argon2_params(),
            )
            print(f"Encrypted {len(res_list)} file(s), {len(errs)} error(s).")
            for p, err in errs:
                print(f"  ERROR {p}: {err}")
        else:
            res = encrypt_file(
                target,
                output_path=args.output,
                mode=mode,
                profile=profile,
                password=pw,
                recipient_public_keys=recipients or None,
                recovery_key=rec_bundle,
                preserve_original=preserve,
                require_dual_factor=args.dual_factor,
                argon2_params=settings.get_argon2_params(),
            )
            print(f"Encrypted: {res.output_path}")

        if rec_bundle is not None:
            print(f"\nRECOVERY KEY (store separately!):\n{rec_bundle.formatted_key}")
            if args.recovery_out:
                rec_bundle.save_qsrec(args.recovery_out)
                print(f"Saved recovery file to: {args.recovery_out}")
        return 0

    if args.command == "decrypt":
        target = Path(args.target)
        preserve = not args.delete_encrypted
        if args.legacy_v1:
            pw = args.password or getpass("Enter legacy QS 1.x password: ")
            out = decrypt_legacy_v1_file(target, password=pw, preserve_original=preserve)
            print(f"Restored legacy QS 1.x file: {out}")
            return 0

        pqc_priv = None
        if args.key:
            kpw = args.key_password or getpass("Enter .qskey passphrase: ")
            ktype, _, pqc_priv, _ = PQCKeyManager.load_private_key(args.key, kpw)
            if ktype != "KEM":
                raise ValueError("Selected key is not an ML-KEM private key.")

        pw = args.password
        if pw is None and pqc_priv is None:
            pw = getpass("Enter decryption password: ")

        if target.is_dir():
            res_list, errs = decrypt_folder(
                target, password=pw, pqc_private_key=pqc_priv, preserve_original=preserve
            )
            print(f"Decrypted {len(res_list)} file(s), {len(errs)} error(s).")
            for p, err in errs:
                print(f"  ERROR {p}: {err}")
        else:
            res = decrypt_file(
                target, output_path=args.output, password=pw, pqc_private_key=pqc_priv, preserve_original=preserve
            )
            print(f"Decrypted: {res.output_path}")
        return 0

    if args.command == "recover":
        target = Path(args.target)
        if target.is_dir():
            res_list, errs = recover_folder(target, args.recovery_key)
            print(f"Recovered {len(res_list)} file(s), {len(errs)} error(s).")
        else:
            res = recover_file(target, args.recovery_key, output_path=args.output)
            print(f"Recovered: {res.output_path}")
        return 0

    if args.command == "change-password":
        old_pw = getpass("Current password: ")
        new_pw = getpass("New password: ")
        confirm = getpass("Confirm new password: ")
        if new_pw != confirm:
            print("New passwords do not match.")
            return 1
        rewrap_file_password(args.target, new_password=new_pw, old_password=old_pw)
        print("Password updated via DEK rewrap without re-encrypting payload.")
        return 0

    return 0
