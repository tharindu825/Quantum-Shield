"""High-level PQC key lifecycle, encrypted keystore, and signature manager."""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from config.algorithms import KEMAlgorithm, SignatureAlgorithm
from config.settings import Argon2Params, QuantumShieldSettings
from core.key_derivation import derive_password_master, hkdf_derive, zeroize
from pqc.ml_dsa import generate_mldsa_keypair, sign_mldsa, verify_mldsa
from pqc.ml_kem import compute_key_id, generate_mlkem_keypair
from pqc.slh_dsa import generate_slhdsa_keypair, sign_slhdsa, verify_slhdsa


@dataclass(frozen=True)
class PublicKeyBundle:
    """Exportable public key bundle (.qspub)."""

    key_type: str       # "KEM" or "SIG"
    algorithm: str      # e.g. "ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHAKE-128s"
    key_id_hex: str
    label: str
    created_at: str
    public_key: bytes

    def to_json(self) -> str:
        return json.dumps(
            {
                "format": "QuantumShield-PublicKey-2.0",
                "key_type": self.key_type,
                "algorithm": self.algorithm,
                "key_id": self.key_id_hex,
                "label": self.label,
                "created_at": self.created_at,
                "public_key_b64": base64.b64encode(self.public_key).decode("ascii"),
            },
            indent=2,
        )

    @classmethod
    def from_json(cls, raw: str) -> "PublicKeyBundle":
        data = json.loads(raw)
        if data.get("format") != "QuantumShield-PublicKey-2.0":
            raise ValueError("Unsupported public key bundle format.")
        pub = base64.b64decode(data["public_key_b64"])
        expected_id = compute_key_id(pub).hex()
        if data.get("key_id") != expected_id:
            raise ValueError("Public key bundle fingerprint mismatch.")
        return cls(
            key_type=data["key_type"],
            algorithm=data["algorithm"],
            key_id_hex=expected_id,
            label=data.get("label", ""),
            created_at=data.get("created_at", ""),
            public_key=pub,
        )


def _wrap_private_key_bytes(
    private_key: bytes,
    password: str,
    params: Argon2Params,
    aad: bytes,
) -> dict:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    master = derive_password_master(password, salt, params)
    try:
        enc_key = hkdf_derive(master, salt=salt, info=b"QS2-KEYSTORE-WRAP-v2")
        try:
            ct = ChaCha20Poly1305(bytes(enc_key)).encrypt(nonce, private_key, aad)
        finally:
            zeroize(enc_key)
    finally:
        zeroize(master)
    return {
        "kdf": "Argon2id",
        "argon2": {
            "memory_kib": params.memory_kib,
            "iterations": params.iterations,
            "parallelism": params.parallelism,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
        },
        "cipher": "ChaCha20-Poly1305",
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }


def _unwrap_private_key_bytes(enc_block: dict, password: str, aad: bytes) -> bytes:
    a2 = enc_block["argon2"]
    params = Argon2Params(
        memory_kib=int(a2["memory_kib"]),
        iterations=int(a2["iterations"]),
        parallelism=int(a2["parallelism"]),
    )
    salt = base64.b64decode(a2["salt_b64"])
    nonce = base64.b64decode(enc_block["nonce_b64"])
    ct = base64.b64decode(enc_block["ciphertext_b64"])

    master = derive_password_master(password, salt, params)
    try:
        enc_key = hkdf_derive(master, salt=salt, info=b"QS2-KEYSTORE-WRAP-v2")
        try:
            return ChaCha20Poly1305(bytes(enc_key)).decrypt(nonce, ct, aad)
        except Exception as exc:
            raise ValueError("Failed to unlock private key: wrong password or corrupted keystore.") from exc
        finally:
            zeroize(enc_key)
    finally:
        zeroize(master)


class PQCKeyManager:
    """Manages ML-KEM and ML-DSA / SLH-DSA keys in an encrypted local keystore."""

    def __init__(self, keystore_dir: Optional[str | Path] = None, argon2_params: Optional[Argon2Params] = None) -> None:
        settings = QuantumShieldSettings()
        self.keystore_dir = Path(keystore_dir) if keystore_dir else Path(settings.keystore_dir)
        self.keystore_dir.mkdir(parents=True, exist_ok=True)
        self.argon2_params = argon2_params or settings.get_argon2_params()

    def create_kem_keypair(
        self,
        label: str,
        password: str,
        algorithm: KEMAlgorithm = KEMAlgorithm.ML_KEM_768,
    ) -> tuple[Path, Path, PublicKeyBundle]:
        """Generate an ML-KEM keypair and save encrypted .qskey + public .qspub."""
        kp = generate_mlkem_keypair(algorithm)
        return self._save_keypair(
            key_type="KEM",
            algorithm_name=algorithm.label,
            key_id_hex=kp.key_id.hex(),
            label=label,
            public_key=kp.public_key,
            private_key=kp.private_key,
            password=password,
        )

    def create_signing_keypair(
        self,
        label: str,
        password: str,
        algorithm: SignatureAlgorithm = SignatureAlgorithm.ML_DSA_65,
    ) -> tuple[Path, Path, PublicKeyBundle]:
        """Generate an ML-DSA or SLH-DSA signing keypair and save .qskey + .qspub."""
        if algorithm in (SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87):
            kp = generate_mldsa_keypair(algorithm)
        else:
            kp = generate_slhdsa_keypair(algorithm)
        return self._save_keypair(
            key_type="SIG",
            algorithm_name=algorithm.value,
            key_id_hex=kp.key_id.hex(),
            label=label,
            public_key=kp.public_key,
            private_key=kp.private_key,
            password=password,
        )

    def _save_keypair(
        self,
        key_type: str,
        algorithm_name: str,
        key_id_hex: str,
        label: str,
        public_key: bytes,
        private_key: bytes,
        password: str,
    ) -> tuple[Path, Path, PublicKeyBundle]:
        safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in label).strip("_") or "key"
        created_at = datetime.now(timezone.utc).isoformat()
        bundle = PublicKeyBundle(
            key_type=key_type,
            algorithm=algorithm_name,
            key_id_hex=key_id_hex,
            label=label,
            created_at=created_at,
            public_key=public_key,
        )
        pub_path = self.keystore_dir / f"{safe_label}_{key_id_hex}.qspub"
        priv_path = self.keystore_dir / f"{safe_label}_{key_id_hex}.qskey"

        aad = f"{key_type}|{algorithm_name}|{key_id_hex}".encode("utf-8")
        enc_block = _wrap_private_key_bytes(private_key, password, self.argon2_params, aad)
        priv_doc = {
            "format": "QuantumShield-PrivateKey-2.0",
            "key_type": key_type,
            "algorithm": algorithm_name,
            "key_id": key_id_hex,
            "label": label,
            "created_at": created_at,
            "public_key_b64": base64.b64encode(public_key).decode("ascii"),
            "encrypted_private_key": enc_block,
        }

        pub_path.write_text(bundle.to_json(), encoding="utf-8")
        priv_path.write_text(json.dumps(priv_doc, indent=2), encoding="utf-8")
        return pub_path, priv_path, bundle

    @staticmethod
    def load_public_key(pub_path: str | Path) -> PublicKeyBundle:
        return PublicKeyBundle.from_json(Path(pub_path).read_text(encoding="utf-8"))

    @staticmethod
    def load_private_key(priv_path: str | Path, password: str) -> tuple[str, str, bytes, bytes]:
        """Load and decrypt a .qskey file. Returns (key_type, algorithm_name, private_key, public_key)."""
        doc = json.loads(Path(priv_path).read_text(encoding="utf-8"))
        if doc.get("format") != "QuantumShield-PrivateKey-2.0":
            raise ValueError("Unsupported private key format.")
        aad = f"{doc['key_type']}|{doc['algorithm']}|{doc['key_id']}".encode("utf-8")
        priv = _unwrap_private_key_bytes(doc["encrypted_private_key"], password, aad)
        pub = base64.b64decode(doc["public_key_b64"])
        return doc["key_type"], doc["algorithm"], priv, pub

    def list_keys(self) -> list[dict]:
        """List all .qspub and .qskey entries in the keystore directory."""
        entries: list[dict] = []
        for p in sorted(self.keystore_dir.glob("*.qspub")):
            try:
                b = self.load_public_key(p)
                has_priv = p.with_suffix(".qskey").is_file()
                entries.append(
                    {
                        "label": b.label,
                        "key_type": b.key_type,
                        "algorithm": b.algorithm,
                        "key_id": b.key_id_hex,
                        "pub_path": str(p),
                        "priv_path": str(p.with_suffix(".qskey")) if has_priv else None,
                    }
                )
            except Exception:
                continue
        return entries

    @staticmethod
    def sign_data(algorithm: SignatureAlgorithm, private_key: bytes, data: bytes) -> bytes:
        if algorithm in (SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87):
            return sign_mldsa(algorithm, private_key, data)
        return sign_slhdsa(algorithm, private_key, data)

    @staticmethod
    def verify_data(
        algorithm: SignatureAlgorithm,
        public_key: bytes,
        data: bytes,
        signature: bytes,
    ) -> bool:
        if algorithm in (SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87):
            return verify_mldsa(algorithm, public_key, data, signature)
        return verify_slhdsa(algorithm, public_key, data, signature)
