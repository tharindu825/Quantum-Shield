"""Runtime and security settings for QuantumShield 2.0."""

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
from typing import Optional

from config.algorithms import EncryptionMode, SecurityProfile, get_profile_config

QSPQ_EXTENSION = ".qspq"
LEGACY_QS_EXTENSION = ".qs"
DEFAULT_CHUNK_SIZE = 1024 * 1024        # 1 MiB streaming chunks
MIN_CHUNK_SIZE = 4 * 1024               # 4 KiB
MAX_CHUNK_SIZE = 64 * 1024 * 1024       # 64 MiB
MAX_HEADER_SIZE = 1024 * 1024           # 1 MiB strict header cap
MAX_SLOTS = 16                          # Strict bound on wrapper slots per file
DEFAULT_MIN_PASSWORD_LENGTH = 12


@dataclass(frozen=True)
class Argon2Params:
    """Argon2id KDF parameters stored per password slot in .qspq metadata."""

    memory_kib: int = 256 * 1024
    iterations: int = 3
    parallelism: int = 4

    def validate(self) -> None:
        if not (8 * 1024 <= self.memory_kib <= 2 * 1024 * 1024):
            raise ValueError(
                f"Argon2 memory_kib ({self.memory_kib}) outside safe bounds [8192, 2097152]."
            )
        if not (1 <= self.iterations <= 100):
            raise ValueError(f"Argon2 iterations ({self.iterations}) outside safe bounds [1, 100].")
        if not (1 <= self.parallelism <= 64):
            raise ValueError(f"Argon2 parallelism ({self.parallelism}) outside safe bounds [1, 64].")


@dataclass
class QuantumShieldSettings:
    """User-configurable application settings."""

    default_mode: EncryptionMode = EncryptionMode.MAXIMUM_PROTECTION
    default_profile: SecurityProfile = SecurityProfile.STANDARD
    argon2_memory_kib: int = 256 * 1024
    argon2_iterations: int = 3
    argon2_parallelism: int = 4
    chunk_size: int = DEFAULT_CHUNK_SIZE
    preserve_original: bool = True
    min_password_length: int = DEFAULT_MIN_PASSWORD_LENGTH
    auth_max_attempts: int = 5
    auth_lockout_seconds: int = 30
    require_dual_factor_mode3: bool = False
    keystore_dir: str = ""

    def __post_init__(self) -> None:
        if not self.keystore_dir:
            self.keystore_dir = str(Path.home() / ".quantumshield" / "keys")

    def get_argon2_params(self) -> Argon2Params:
        params = Argon2Params(
            memory_kib=self.argon2_memory_kib,
            iterations=self.argon2_iterations,
            parallelism=self.argon2_parallelism,
        )
        params.validate()
        return params

    def apply_profile(self, profile: SecurityProfile) -> None:
        cfg = get_profile_config(profile)
        self.default_profile = profile
        self.argon2_memory_kib = cfg.argon2_memory_kib
        self.argon2_iterations = cfg.argon2_iterations
        self.argon2_parallelism = cfg.argon2_parallelism

    @classmethod
    def default_config_path(cls) -> Path:
        return Path.home() / ".quantumshield" / "settings.json"

    def save(self, path: Optional[Path] = None) -> Path:
        target = path or self.default_config_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        data = asdict(self)
        data["default_mode"] = int(self.default_mode)
        data["default_profile"] = int(self.default_profile)
        target.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "QuantumShieldSettings":
        target = path or cls.default_config_path()
        if not target.is_file():
            return cls()
        raw = json.loads(target.read_text(encoding="utf-8"))
        raw["default_mode"] = EncryptionMode(raw.get("default_mode", EncryptionMode.MAXIMUM_PROTECTION))
        raw["default_profile"] = SecurityProfile(raw.get("default_profile", SecurityProfile.STANDARD))
        return cls(**{k: v for k, v in raw.items() if k in cls.__dataclass_fields__})
