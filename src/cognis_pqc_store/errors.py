# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Exception hierarchy.

Every exception raised by this package derives from :class:`CognisPqcError`.
Messages never contain key material, passphrases or plaintext.
"""

from __future__ import annotations

__all__ = [
    "CognisPqcError",
    "FormatError",
    "DecryptionError",
    "KeyError_",
    "KeyfileError",
    "KemUnavailableError",
    "PolicyError",
]


class CognisPqcError(Exception):
    """Base class for every error raised by cognis-pqc-store."""


class FormatError(CognisPqcError):
    """The input is not a well-formed container (bad magic, version, lengths)."""


class DecryptionError(CognisPqcError):
    """Authentication failed.

    Raised for a wrong key, a wrong AAD, tampered ciphertext, a tampered
    header, a truncated stream or a reordered chunk. The cause is deliberately
    not distinguished: telling an attacker *why* a decryption failed is a
    side channel.
    """


class KeyfileError(CognisPqcError):
    """The key file is missing, malformed, or of an unsupported version."""


# Kept for symmetry with KeyfileError; separate so callers can catch either.
KeyError_ = KeyfileError


class KemUnavailableError(CognisPqcError):
    """No ML-KEM-768 provider is installed, and classical fallback was not allowed."""


class PolicyError(CognisPqcError):
    """A caller-requested guarantee cannot be met.

    Examples: ``require_pq=True`` on a classical-only container,
    ``require_constant_time_kem=True`` with only a pure-Python KEM available,
    or a payload larger than the single-shot limit.
    """
