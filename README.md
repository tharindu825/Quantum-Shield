# QuantumShield 2.0

Post-quantum-resistant file and folder encryption system built in Python 3 using NIST-standardized post-quantum cryptography and authenticated streaming encryption.

## Features

- **NIST Post-Quantum Cryptography**:
  - **FIPS 203 (`ML-KEM-768` / `ML-KEM-1024`)**: Recipient key encapsulation for public-key and hybrid encryption.
  - **FIPS 204 (`ML-DSA-65` / `ML-DSA-87`)**: Post-quantum digital signatures for software licensing and detached file signing (`.qssig`).
  - **FIPS 205 (`SLH-DSA`)**: Stateless hash-based post-quantum signatures.
- **DEK-Based `.qspq` v2.2 Architecture**:
  - Each file uses a fresh random 256-bit Data Encryption Key (DEK).
  - Supports **Mode 1 (Standard Secure: Password + Argon2id)**, **Mode 2 (Post-Quantum: ML-KEM)**, and **Mode 3 (Maximum Protection: Password + ML-KEM)** with independent wrappers or optional dual-factor split knowledge.
  - Password rotation (`change-password`) and recovery attachment rewrap the DEK without re-encrypting file payloads.
- **Authenticated Streaming (`libsodium` XChaCha20-Poly1305)**:
  - Chunked streaming encryption via `crypto_secretstream_xchacha20poly1305` with sequence-bound AAD, `TAG_FINAL` truncation checks, and atomic temporary-file writes.
- **Independent 256-bit Recovery Key System**:
  - Checksummed `QSREC-...` keys and `.qsrec` export stored separately from encrypted files.
- **Safe File Handling**:
  - Preserves original files by default and verifies `.qspq` headers before finalizing writes.

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Usage

Launch the desktop GUI:

```powershell
.\.venv\Scripts\python.exe main.py
```

CLI examples:

```powershell
# Generate an ML-KEM-768 recipient keypair
.\.venv\Scripts\python.exe main.py keygen alice --alg ML-KEM-768

# Encrypt a file in Mode 3 (Password + ML-KEM) with recovery key
.\.venv\Scripts\python.exe main.py encrypt secret.pdf -m 3 --recipient <path-to-alice.qspub> --recovery

# Decrypt a file
.\.venv\Scripts\python.exe main.py decrypt secret.pdf.qspq

# Recover without password
.\.venv\Scripts\python.exe main.py recover secret.pdf.qspq --recovery-key <QSREC-... or .qsrec>

# Run security audit
.\.venv\Scripts\python.exe main.py audit
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

> **Security Note**: No encryption software can guarantee absolute unbreakability. Before commercial release, arrange an independent cryptographic and application-security assessment.
