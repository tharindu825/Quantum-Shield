"""Build standalone Windows executable (dist/QuantumShield.exe) via PyInstaller."""

from pathlib import Path
import shutil
import subprocess
import sys


def build() -> int:
    root = Path(__file__).resolve().parent
    ico = root / "QuantumShieldS Icon" / "ChatGPT Image Jul 22, 2025, 02_04_18 PM - Copy.ico"
    png = root / "QuantumShieldS Icon" / "ChatGPT Image Jul 22, 2025, 02_04_18 PM - Copy.png"
    check_svg = root / "interface" / "check.svg"
    lic_file = root / "license_QS2_Tharindu.qslic"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "QuantumShield",
        "--collect-all",
        "pqcrypto",
        "--collect-all",
        "nacl",
        "--collect-all",
        "argon2",
        "--collect-all",
        "cryptography",
        "--copy-metadata",
        "cryptography",
        "--copy-metadata",
        "pqcrypto",
        "--copy-metadata",
        "pynacl",
        "--copy-metadata",
        "argon2-cffi",
        "--hidden-import",
        "_cffi_backend",
        "--add-data",
        f"{check_svg};interface",
        "--add-data",
        f"{png};QuantumShieldS Icon",
        "--add-data",
        f"{ico};QuantumShieldS Icon",
        "--exclude-module",
        "PySide6.QtWebEngineCore",
        "--exclude-module",
        "PySide6.QtWebEngineWidgets",
        "--exclude-module",
        "PySide6.QtWebEngineQuick",
        "--exclude-module",
        "PySide6.QtPdf",
        "--exclude-module",
        "PySide6.Qt3DCore",
        "--exclude-module",
        "PySide6.Qt3DRender",
        "--exclude-module",
        "PySide6.QtQuick",
        "--exclude-module",
        "PySide6.QtQml",
        "--exclude-module",
        "tkinter",
    ]
    if ico.is_file():
        cmd.extend(["--icon", str(ico)])
    cmd.append(str(root / "main.py"))

    print("Running:", " ".join(cmd))
    res = subprocess.run(cmd, cwd=root)
    if res.returncode != 0:
        return res.returncode

    dist_dir = root / "dist"
    if lic_file.is_file():
        shutil.copy2(lic_file, dist_dir / lic_file.name)
        print(f"Copied license to {dist_dir / lic_file.name}")

    exe_path = dist_dir / "QuantumShield.exe"
    if exe_path.is_file():
        size_mb = exe_path.stat().st_size / (1024 * 1024)
        print(f"\nBuild complete: {exe_path} ({size_mb:.1f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(build())
