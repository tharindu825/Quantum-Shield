"""Standalone QuantumShield 2.0 License Key & Issuer Keypair Generator (Vendor/Admin Tool).

Keep issuer private signing keys (.qskey) strictly outside the distributed application.
Only the corresponding public verification key belongs in licensing/license_validator.py.

Usage examples:
  Interactive mode:
    python generate_license_key.py

  1) Generate an ML-DSA-65 issuer keypair (kept private by the vendor):
    python generate_license_key.py init-issuer --label qs2-issuer --out-dir ./issuer_keys

  2) Issue a signed .qslic license file:
    python generate_license_key.py issue --issued-to "Alice" --key ./issuer_keys/qs2-issuer_<id>.qskey --days 365 --edition Professional --max-devices 3

  3) Verify a .qslic license against an issuer public key (.qspub):
    python generate_license_key.py verify license_Alice.qslic --pub ./issuer_keys/qs2-issuer_<id>.qspub
"""

import argparse
import base64
from getpass import getpass
from pathlib import Path
import sys
from typing import Optional, Sequence

from config.algorithms import SignatureAlgorithm
from licensing.license_generator import generate_license, save_license_file
from licensing.license_validator import validate_license_file
from pqc.pqc_manager import PQCKeyManager

DEFAULT_FEATURES = [
    "encryption",
    "decryption",
    "post_quantum",
    "recovery",
    "key_management",
    "security_audit",
]

SUPPORTED_ALGS = [
    SignatureAlgorithm.ML_DSA_65.value,
    SignatureAlgorithm.ML_DSA_87.value,
    SignatureAlgorithm.SLH_DSA_SHAKE_128S.value,
    SignatureAlgorithm.SLH_DSA_SHA2_128S.value,
]


def init_issuer_keypair(
    label: str,
    passphrase: str,
    out_dir: str | Path,
    algorithm: SignatureAlgorithm = SignatureAlgorithm.ML_DSA_65,
) -> tuple[Path, Path, str]:
    """Generate an encrypted issuer signing keypair (.qskey + .qspub) and Base64 public key."""
    mgr = PQCKeyManager(keystore_dir=Path(out_dir))
    pub_path, priv_path, bundle = mgr.create_signing_keypair(label, passphrase, algorithm)
    pub_b64 = base64.b64encode(bundle.public_key).decode("ascii")
    return pub_path, priv_path, pub_b64


def issue_license_file(
    issued_to: str,
    issuer_priv_path: str | Path,
    passphrase: str,
    output_path: Optional[str | Path] = None,
    valid_days: int = 365,
    max_devices: int = 3,
    edition: str = "QuantumShield 2.0 Professional",
    features: Optional[list[str]] = None,
) -> Path:
    """Unlock issuer private key (.qskey), sign a .qslic license, and write it to disk."""
    ktype, alg_name, priv_bytes, _ = PQCKeyManager.load_private_key(issuer_priv_path, passphrase)
    if ktype != "SIG":
        raise ValueError("Selected .qskey is not a signing keypair.")
    alg = SignatureAlgorithm(alg_name)
    doc = generate_license(
        issued_to=issued_to,
        private_key=priv_bytes,
        algorithm=alg,
        valid_days=valid_days,
        permitted_features=features or DEFAULT_FEATURES,
        max_devices=max_devices,
        software_edition=edition,
    )
    if output_path is None:
        safe_user = "".join(c if c.isalnum() or c in "-_" else "_" for c in issued_to).strip("_") or "user"
        output_path = Path(f"license_{doc['license_id']}_{safe_user}.qslic")
    return save_license_file(doc, output_path)


def verify_issued_license(
    license_path: str | Path,
    issuer_pub_path: Optional[str | Path] = None,
) -> None:
    """Verify a .qslic license against an issuer .qspub (or embedded default public key)."""
    pub_bytes = None
    if issuer_pub_path is not None:
        bundle = PQCKeyManager.load_public_key(issuer_pub_path)
        if bundle.key_type != "SIG":
            raise ValueError("Selected .qspub is not a signing public key.")
        pub_bytes = bundle.public_key
    lic = validate_license_file(license_path, public_key_bytes=pub_bytes)
    print(f"VALID LICENSE")
    print(f"  License ID : {lic.license_id}")
    print(f"  Issued To  : {lic.issued_to}")
    print(f"  Edition    : {lic.software_edition}")
    print(f"  Algorithm  : {lic.signature_algorithm.value}")
    print(f"  Expires    : {lic.expiration_date.strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"  Max Devices: {lic.max_devices}")
    print(f"  Features   : {', '.join(sorted(lic.permitted_features))}")


def _prompt_passphrase(prompt: str) -> str:
    """Prompt for a passphrase, echoing '*' on Windows TTY so typing is visibly confirmed."""
    if sys.platform == "win32" and sys.stdin.isatty():
        import msvcrt

        sys.stdout.write(prompt)
        sys.stdout.flush()
        chars: list[str] = []
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                sys.stdout.write("\n")
                sys.stdout.flush()
                return "".join(chars)
            if ch == "\x03":
                raise KeyboardInterrupt
            if ch == "\x08":
                if chars:
                    chars.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
            elif ch in ("\x00", "\xe0"):
                msvcrt.getwch()  # consume extended key scan code
            elif ch.isprintable():
                chars.append(ch)
                sys.stdout.write("*")
                sys.stdout.flush()
    return getpass(prompt)


def _interactive_wizard() -> int:
    print("\n=== QuantumShield 2.0 License Key Generator (Issuer Tool) ===")
    print("1) Generate new issuer signing keypair (ML-DSA / SLH-DSA)")
    print("2) Issue a signed .qslic license file")
    print("3) Verify an existing .qslic license file")
    choice = input("\nSelect option [1/2/3]: ").strip()

    if choice == "1":
        label = input("Issuer label [qs2-issuer]: ").strip() or "qs2-issuer"
        alg_in = input(f"Algorithm ({', '.join(SUPPORTED_ALGS)}) [ML-DSA-65]: ").strip() or "ML-DSA-65"
        out_dir = input("Output directory [./issuer_keys]: ").strip() or "./issuer_keys"
        pw = _prompt_passphrase("Passphrase to encrypt issuer private key (.qskey): ")
        confirm = _prompt_passphrase("Confirm passphrase: ")
        if not pw or pw != confirm:
            print("Error: Passphrases empty or do not match.")
            return 1
        pub_p, priv_p, pub_b64 = init_issuer_keypair(label, pw, out_dir, SignatureAlgorithm(alg_in))
        print(f"\nIssuer Public Key (.qspub) : {pub_p}")
        print(f"Issuer Private Key (.qskey): {priv_p}  [KEEP SECRET — DO NOT SHIP]")
        print("\nTo trust this issuer in QuantumShield 2.0, set DEFAULT_LICENSE_PUBLIC_KEY_B64")
        print(f"in licensing/license_validator.py to:\n\n{pub_b64}\n")
        return 0

    if choice == "2":
        priv_path = input("Path to issuer private key (.qskey): ").strip()
        pw = _prompt_passphrase("Issuer keystore passphrase: ")
        issued_to = input("Issued to (user or organization): ").strip()
        days_s = input("Validity in days [365]: ").strip() or "365"
        devices_s = input("Max devices [3]: ").strip() or "3"
        edition = input("Edition [QuantumShield 2.0 Professional]: ").strip() or "QuantumShield 2.0 Professional"
        out = input("Output .qslic path (leave blank for auto-name): ").strip() or None
        saved = issue_license_file(
            issued_to=issued_to,
            issuer_priv_path=priv_path,
            passphrase=pw,
            output_path=out,
            valid_days=int(days_s),
            max_devices=int(devices_s),
            edition=edition,
        )
        print(f"\nSigned license saved to: {saved}")
        return 0

    if choice == "3":
        lic_path = input("Path to .qslic file: ").strip()
        pub_path = input("Path to issuer .qspub (leave blank for embedded default key): ").strip() or None
        verify_issued_license(lic_path, pub_path)
        return 0

    print("Invalid choice.")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="generate_license_key.py",
        description="QuantumShield 2.0 Post-Quantum License Generator (ML-DSA / SLH-DSA)",
    )
    sub = parser.add_subparsers(dest="command")

    init_p = sub.add_parser("init-issuer", help="Generate a new issuer signing keypair")
    init_p.add_argument("--label", default="qs2-issuer", help="Issuer key label")
    init_p.add_argument("--alg", default="ML-DSA-65", choices=SUPPORTED_ALGS)
    init_p.add_argument("--out-dir", default="./issuer_keys", help="Directory to store .qskey/.qspub")
    init_p.add_argument("--passphrase", help="Keystore passphrase (prompted if omitted)")

    issue_p = sub.add_parser("issue", help="Generate and sign a .qslic license file")
    issue_p.add_argument("--issued-to", required=True, help="Licensed user or organization")
    issue_p.add_argument("--key", required=True, help="Path to issuer .qskey private key")
    issue_p.add_argument("--passphrase", help="Issuer keystore passphrase (prompted if omitted)")
    issue_p.add_argument("--days", type=int, default=365, help="Validity period in days")
    issue_p.add_argument("--max-devices", type=int, default=3, help="Maximum permitted devices")
    issue_p.add_argument("--edition", default="QuantumShield 2.0 Professional", help="Software edition")
    issue_p.add_argument(
        "--features",
        nargs="+",
        default=DEFAULT_FEATURES,
        help="Permitted feature flags",
    )
    issue_p.add_argument("-o", "--output", help="Output .qslic file path")

    ver_p = sub.add_parser("verify", help="Verify a .qslic license file")
    ver_p.add_argument("license", help="Path to .qslic license file")
    ver_p.add_argument("--pub", help="Optional issuer .qspub file (defaults to embedded key)")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        return _interactive_wizard()

    if args.command == "init-issuer":
        pw = args.passphrase
        if not pw:
            pw = _prompt_passphrase("Passphrase to encrypt issuer private key (.qskey): ")
            confirm = _prompt_passphrase("Confirm passphrase: ")
            if not pw or pw != confirm:
                print("Error: Passphrases empty or do not match.")
                return 1
        pub_p, priv_p, pub_b64 = init_issuer_keypair(
            args.label, pw, args.out_dir, SignatureAlgorithm(args.alg)
        )
        print(f"Issuer Public Key (.qspub) : {pub_p}")
        print(f"Issuer Private Key (.qskey): {priv_p}")
        print(f"Base64 Public Key:\n{pub_b64}")
        return 0

    if args.command == "issue":
        pw = args.passphrase or _prompt_passphrase("Issuer keystore passphrase: ")
        out = issue_license_file(
            issued_to=args.issued_to,
            issuer_priv_path=args.key,
            passphrase=pw,
            output_path=args.output,
            valid_days=args.days,
            max_devices=args.max_devices,
            edition=args.edition,
            features=args.features,
        )
        print(f"Signed license generated: {out}")
        return 0

    if args.command == "verify":
        verify_issued_license(args.license, args.pub)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
