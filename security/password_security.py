"""Password strength estimation, policy validation, and authentication rate limiting."""

from dataclasses import dataclass
import math
import re
import threading
import time

COMMON_WEAK_PASSWORDS = frozenset({
    "password",
    "password123",
    "123456789012",
    "qwertyuiop12",
    "admin1234567",
    "quantumshield",
    "letmein12345",
    "welcome12345",
})


@dataclass(frozen=True)
class PasswordAssessment:
    """Result of password strength analysis."""

    valid: bool
    score: int              # 0..100
    entropy_bits: float
    label: str              # "Weak", "Fair", "Strong", "Very Strong"
    feedback: tuple[str, ...]


def estimate_password_strength(
    password: str,
    min_length: int = 12,
) -> PasswordAssessment:
    """Assess password/passphrase strength without brittle symbol whitelists."""
    feedback: list[str] = []
    if not password:
        return PasswordAssessment(False, 0, 0.0, "Weak", ("Password cannot be empty.",))

    lower_pw = password.lower().strip()
    if lower_pw in COMMON_WEAK_PASSWORDS:
        return PasswordAssessment(
            False, 5, 10.0, "Weak", ("Avoid common or predictable passwords.",)
        )

    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_other = bool(re.search(r"[^A-Za-z0-9]", password))

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_other:
        pool += 33

    pool = max(pool, 1)
    unique_ratio = len(set(password)) / len(password)
    raw_entropy = len(password) * math.log2(pool)
    adjusted_entropy = raw_entropy * (0.5 + 0.5 * unique_ratio)

    if len(password) < min_length:
        feedback.append(f"Use at least {min_length} characters.")
    if len(set(password)) < 5:
        feedback.append("Avoid repeating the same few characters.")
        adjusted_entropy = min(adjusted_entropy, 25.0)
    if re.search(r"(.)\1{3,}", password):
        feedback.append("Avoid long runs of identical characters.")
        adjusted_entropy *= 0.85

    classes = sum([has_lower, has_upper, has_digit, has_other])
    if classes < 3 and len(password) < 20:
        feedback.append(
            "Mix at least 3 character types (upper, lower, digits, symbols/spaces) or use a 20+ character passphrase."
        )

    score = int(max(0, min(100, (adjusted_entropy / 90.0) * 100)))
    if score < 40:
        label = "Weak"
    elif score < 65:
        label = "Fair"
    elif score < 85:
        label = "Strong"
    else:
        label = "Very Strong"

    is_valid = (
        len(password) >= min_length
        and len(set(password)) >= 5
        and (classes >= 3 or len(password) >= 20)
        and adjusted_entropy >= 45.0
    )
    return PasswordAssessment(
        valid=is_valid,
        score=score,
        entropy_bits=round(adjusted_entropy, 1),
        label=label,
        feedback=tuple(feedback),
    )


class AuthRateLimiter:
    """Thread-safe rate limiter with progressive lockout after repeated failed attempts."""

    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 30) -> None:
        self.max_attempts = max(1, max_attempts)
        self.lockout_seconds = max(1, lockout_seconds)
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    def check_allowed(self, scope: str = "default") -> None:
        """Raise PermissionError if the scope is currently locked out."""
        with self._lock:
            now = time.monotonic()
            until = self._locked_until.get(scope, 0.0)
            if now < until:
                wait_s = int(math.ceil(until - now))
                raise PermissionError(
                    f"Too many failed authentication attempts. Wait {wait_s}s before retrying."
                )

    def record_failure(self, scope: str = "default") -> int:
        """Record a failed attempt and trigger lockout if threshold reached."""
        with self._lock:
            count = self._failures.get(scope, 0) + 1
            self._failures[scope] = count
            if count >= self.max_attempts:
                multiplier = 2 ** max(0, count - self.max_attempts)
                duration = min(self.lockout_seconds * multiplier, 600)
                self._locked_until[scope] = time.monotonic() + duration
            return count

    def record_success(self, scope: str = "default") -> None:
        """Reset failure counters after successful authentication."""
        with self._lock:
            self._failures.pop(scope, None)
            self._locked_until.pop(scope, None)
