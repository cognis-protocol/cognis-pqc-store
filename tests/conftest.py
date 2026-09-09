# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Shared fixtures.

The package is importable from ``src`` without installing it, so the suite can
be run straight out of a checkout::

    python -m pytest tests -q
"""

from __future__ import annotations

import pathlib
import sys

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import pytest  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

from cognis_pqc_store import KeyPair, generate_keypair  # noqa: E402


def _classical_pair() -> KeyPair:
    secret = X25519PrivateKey.generate()
    return KeyPair(secret.private_bytes_raw(), secret.public_key().public_bytes_raw())


@pytest.fixture(scope="session")
def keypair() -> KeyPair:
    return generate_keypair(allow_classical_fallback=True)


@pytest.fixture(scope="session")
def other_keypair() -> KeyPair:
    return generate_keypair(allow_classical_fallback=True)


@pytest.fixture(scope="session")
def classical_keypair() -> KeyPair:
    return _classical_pair()
