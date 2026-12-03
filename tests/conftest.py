"""Shared pytest fixtures for QuantumShield 2.0 tests."""

import pytest
from config.settings import Argon2Params


@pytest.fixture
def fast_argon2() -> Argon2Params:
    """Fast Argon2id parameters for unit test throughput (real Argon2id KDF)."""
    return Argon2Params(memory_kib=16 * 1024, iterations=1, parallelism=1)
