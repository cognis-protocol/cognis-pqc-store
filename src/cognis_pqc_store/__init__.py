# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""cognis-pqc-store -- hybrid post-quantum encryption for data at rest.

X25519 + ML-KEM-768 (FIPS 203) key agreement, HKDF-SHA256 key derivation,
AES-256-GCM authenticated encryption. Built for local AI data: a personal
assistant's notes, transcripts, embeddings and model artefacts sitting on a
disk that may be copied, backed up or stolen years before it is attacked.

Honest scope: this is hybrid post-quantum protection following NIST FIPS 203
(implementation not FIPS-validated). It reduces risk. It offers no absolute
guarantees, it has had no external audit, and it does nothing about a
compromised running machine.

    from cognis_pqc_store import generate_keypair, encrypt, decrypt

    kp = generate_keypair()
    blob = encrypt(kp.public_key, b"secret", aad=b"note:42")
    assert decrypt(kp, blob, aad=b"note:42") == b"secret"
"""

from __future__ import annotations

from .errors import (
    CognisPqcError,
    DecryptionError,
    FormatError,
    KemUnavailableError,
    KeyfileError,
    PolicyError,
)
from .files import SUGGESTED_SUFFIX, decrypt_file, encrypt_file, file_info
from .hybrid import (
    DEFAULT_CHUNK_SIZE,
    FORMAT_VERSION,
    MAGIC,
    Header,
    StreamCipher,
    decrypt,
    encrypt,
    is_legacy,
    is_v2,
)
from .hybrid import inspect as inspect_container
from .hybrid import stream_decryptor, stream_encryptor
from .kem import ALGORITHM as KEM_ALGORITHM
from .kem import InsecureKemWarning
from .kem import available as pq_available
from .kem import backend_info as kem_backend_info
from .keys import (
    KeyPair,
    PublicKey,
    generate_keypair,
    keyfile_info,
    load_keypair,
    load_public_key,
    save_keypair,
    save_public_key,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    # keys
    "PublicKey",
    "KeyPair",
    "generate_keypair",
    "save_keypair",
    "load_keypair",
    "save_public_key",
    "load_public_key",
    "keyfile_info",
    # bytes
    "encrypt",
    "decrypt",
    "inspect_container",
    "is_v2",
    "is_legacy",
    # files
    "encrypt_file",
    "decrypt_file",
    "file_info",
    "SUGGESTED_SUFFIX",
    # streaming (low level)
    "stream_encryptor",
    "stream_decryptor",
    "StreamCipher",
    "Header",
    # provider and format facts
    "pq_available",
    "kem_backend_info",
    "KEM_ALGORITHM",
    "MAGIC",
    "FORMAT_VERSION",
    "DEFAULT_CHUNK_SIZE",
    "status",
    # errors
    "CognisPqcError",
    "FormatError",
    "DecryptionError",
    "KeyfileError",
    "KemUnavailableError",
    "PolicyError",
    # warnings
    "InsecureKemWarning",
]


def status() -> dict:
    """Honest one-call summary, suitable for a status endpoint or a UI panel.

    Reports what is actually installed and active. It never claims a
    post-quantum mode that is not available.
    """
    backend = kem_backend_info()
    return {
        "library": "cognis-pqc-store",
        "version": __version__,
        "container_format": f"cognis-pqc-store/v{FORMAT_VERSION}",
        "suite": (
            "x25519+ml-kem-768/hkdf-sha256/aes-256-gcm"
            if backend["available"]
            else "x25519/hkdf-sha256/aes-256-gcm (no post-quantum protection)"
        ),
        "post_quantum": backend["available"],
        "kem": backend,
        "audited": False,
        "fips_validated": False,
        "note": (
            "Hybrid post-quantum protection following NIST FIPS 203 (implementation "
            "not FIPS-validated). Secure while at least one of X25519 and ML-KEM-768 "
            "holds. No absolute guarantees, no external audit, no protection for a "
            "compromised running machine."
        ),
    }
