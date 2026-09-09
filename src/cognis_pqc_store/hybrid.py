# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Hybrid X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM.

Container format v2. Every field of the header is authenticated twice: it is
mixed into the HKDF ``info`` (so a modified header derives a different key)
and it is covered by the AEAD associated data (so a modified header fails the
tag check). There is no unauthenticated metadata anywhere in the container.

Header, big-endian, immediately at offset 0::

    offset  size  field         meaning
    0       7     magic         b"CGXPQC1"
    7       1     version       0x02
    8       1     suite         0x01 hybrid (X25519 + ML-KEM-768)
                                0x02 classical only (X25519)
    9       1     mode          0x01 single-shot, 0x02 chunked stream
    10      1     reserved      0x00, must be zero
    11      4     chunk_size    uint32, plaintext bytes per frame; 0 in mode 1
    15      16    kdf_salt      random HKDF salt
    31      2     len(eph_pk)   uint16, always 32
    33      32    eph_pk        ephemeral X25519 public key
    65      2     len(kem_ct)   uint16, 1088 in the hybrid suite, 0 otherwise
    67      N     kem_ct        ML-KEM-768 ciphertext

Body, mode 0x01 (single-shot)::

    header || nonce(12 random) || AES-256-GCM(plaintext) || tag(16)

Body, mode 0x02 (chunked stream), the STREAM construction::

    header || frame_0 || frame_1 || ... || frame_last

    frame_i = AES-256-GCM(plaintext chunk i) || tag(16)
    nonce_i = counter_i as 11 bytes big-endian || 0x00, or 0x01 on the last frame

The counter rules out reordering and duplication of frames, and the last-frame
flag rules out truncation: cutting the file short makes the new final frame
fail its tag check.

Key schedule::

    ikm  = x25519_shared_secret (32) || ml_kem_shared_secret (32, hybrid only)
    key  = HKDF-SHA256(ikm, salt=kdf_salt, info=b"...aead-key" || header, len=32)
    aad  = SHA-256(header) || caller_aad

Both shared secrets are fixed length, so their concatenation is unambiguous.
The construction is safe as long as *either* X25519 or ML-KEM-768 still holds,
which is the point of a hybrid.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from typing import BinaryIO, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import kem
from .errors import DecryptionError, FormatError, KemUnavailableError, PolicyError
from .keys import KeyPair, PublicKey

__all__ = [
    "MAGIC",
    "FORMAT_VERSION",
    "SUITE_HYBRID",
    "SUITE_CLASSICAL",
    "MODE_SEALED",
    "MODE_STREAM",
    "DEFAULT_CHUNK_SIZE",
    "TAG_LEN",
    "Header",
    "StreamCipher",
    "encrypt",
    "decrypt",
    "inspect",
    "is_v2",
    "is_legacy",
    "read_header",
    "stream_encryptor",
    "stream_decryptor",
]

MAGIC = b"CGXPQC1"
FORMAT_VERSION = 2

SUITE_HYBRID = 0x01
SUITE_CLASSICAL = 0x02
_SUITE_NAMES = {
    SUITE_HYBRID: "x25519+ml-kem-768/hkdf-sha256/aes-256-gcm",
    SUITE_CLASSICAL: "x25519/hkdf-sha256/aes-256-gcm",
}

MODE_SEALED = 0x01
MODE_STREAM = 0x02
_MODE_NAMES = {MODE_SEALED: "sealed", MODE_STREAM: "stream"}

TAG_LEN = 16
NONCE_LEN = 12
X25519_LEN = 32
KDF_SALT_LEN = 16

DEFAULT_CHUNK_SIZE = 64 * 1024
MIN_CHUNK_SIZE = 1024
MAX_CHUNK_SIZE = 4 * 1024 * 1024
MAX_FRAMES = 2 ** 32
# Single-shot refuses very large payloads: they must be held in memory twice,
# and the streaming API exists exactly for them.
MAX_SEALED_PLAINTEXT = 1 << 30

_FIXED = struct.Struct(">7sBBBBI16s")
_U16 = struct.Struct(">H")
_FIXED_LEN = _FIXED.size  # 31
MAX_HEADER_LEN = _FIXED_LEN + 2 + X25519_LEN + 2 + kem.ML_KEM_768_CT_LEN

_KDF_INFO = b"cognis-pqc-store/v2/hkdf-sha256/aead-key"

# Marker of the pre-package Cognis backend format (base64 of a JSON envelope).
_LEGACY_PREFIX = b"PQC1:"


@dataclass(frozen=True)
class Header:
    version: int
    suite: int
    mode: int
    chunk_size: int
    kdf_salt: bytes
    eph_pk: bytes
    kem_ct: bytes

    @property
    def hybrid(self) -> bool:
        return self.suite == SUITE_HYBRID

    @property
    def suite_name(self) -> str:
        return _SUITE_NAMES.get(self.suite, "unknown")

    def to_bytes(self) -> bytes:
        return b"".join(
            (
                _FIXED.pack(
                    MAGIC, self.version, self.suite, self.mode, 0, self.chunk_size, self.kdf_salt
                ),
                _U16.pack(len(self.eph_pk)),
                self.eph_pk,
                _U16.pack(len(self.kem_ct)),
                self.kem_ct,
            )
        )

    @classmethod
    def parse(cls, data: bytes) -> Tuple["Header", int]:
        """Parse a header from the start of ``data``; return it and its length."""
        if len(data) < _FIXED_LEN:
            raise FormatError("truncated container: header is shorter than 31 bytes")
        magic, version, suite, mode, reserved, chunk_size, kdf_salt = _FIXED.unpack_from(data, 0)
        if magic != MAGIC:
            raise FormatError("not a cognis-pqc-store container (bad magic)")
        if version != FORMAT_VERSION:
            raise FormatError(f"unsupported container version: {version}")
        if suite not in _SUITE_NAMES:
            raise FormatError(f"unknown suite: {suite}")
        if mode not in _MODE_NAMES:
            raise FormatError(f"unknown mode: {mode}")
        if reserved != 0:
            raise FormatError("reserved header byte is not zero")

        offset = _FIXED_LEN
        eph_pk, offset = _take_field(data, offset, "ephemeral public key")
        if len(eph_pk) != X25519_LEN:
            raise FormatError("ephemeral public key must be 32 bytes")
        kem_ct, offset = _take_field(data, offset, "ML-KEM ciphertext")

        if suite == SUITE_HYBRID and len(kem_ct) != kem.ML_KEM_768_CT_LEN:
            raise FormatError(
                f"hybrid suite requires a {kem.ML_KEM_768_CT_LEN}-byte ML-KEM ciphertext"
            )
        if suite == SUITE_CLASSICAL and kem_ct:
            raise FormatError("classical suite must not carry an ML-KEM ciphertext")
        if mode == MODE_SEALED and chunk_size != 0:
            raise FormatError("single-shot mode must declare chunk_size 0")
        if mode == MODE_STREAM and not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
            raise FormatError(f"chunk_size out of range: {chunk_size}")

        return cls(version, suite, mode, chunk_size, kdf_salt, eph_pk, kem_ct), offset


def _take_field(data: bytes, offset: int, what: str) -> Tuple[bytes, int]:
    if len(data) < offset + 2:
        raise FormatError(f"truncated container: no length for the {what}")
    (size,) = _U16.unpack_from(data, offset)
    offset += 2
    if len(data) < offset + size:
        raise FormatError(f"truncated container: {what} is shorter than declared")
    return bytes(data[offset : offset + size]), offset + size


def _derive_key(ikm: bytes, header_bytes: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=_KDF_INFO + header_bytes,
    ).derive(ikm)


def _aad(header_bytes: bytes, caller_aad: bytes) -> bytes:
    return hashlib.sha256(header_bytes).digest() + bytes(caller_aad)


def _encapsulate(
    recipient: PublicKey,
    mode: int,
    chunk_size: int,
    allow_classical_fallback: bool,
    require_constant_time_kem: bool,
) -> Tuple[Header, bytes, bytes]:
    """Sender side: build the header and derive the AEAD key."""
    if not isinstance(recipient, PublicKey):
        raise TypeError("recipient must be a PublicKey")
    eph = X25519PrivateKey.generate()
    x_shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient.x25519_pk))

    kem_ct = b""
    suite = SUITE_CLASSICAL
    ikm = x_shared
    if recipient.has_pq:
        try:
            backend = kem.get_backend(require_constant_time=require_constant_time_kem)
        except KemUnavailableError:
            # No provider at all. A PolicyError (provider present but not
            # constant time) is deliberately NOT caught here: silently
            # downgrading to classical would defeat the request.
            if not allow_classical_fallback:
                raise
            backend = None
        if backend is not None:
            kem_ss, kem_ct = backend.encaps(recipient.mlkem_ek)
            if len(kem_ss) != kem.ML_KEM_768_SS_LEN or len(kem_ct) != kem.ML_KEM_768_CT_LEN:
                raise PolicyError("ML-KEM provider returned unexpected lengths")
            suite = SUITE_HYBRID
            ikm = x_shared + kem_ss
    elif not allow_classical_fallback:
        raise PolicyError(
            "recipient has no ML-KEM public key; pass allow_classical_fallback=True "
            "to encrypt with X25519 only, and understand that this is not "
            "post-quantum protected"
        )

    header = Header(
        version=FORMAT_VERSION,
        suite=suite,
        mode=mode,
        chunk_size=chunk_size,
        kdf_salt=os.urandom(KDF_SALT_LEN),
        eph_pk=eph.public_key().public_bytes_raw(),
        kem_ct=kem_ct,
    )
    header_bytes = header.to_bytes()
    return header, header_bytes, _derive_key(ikm, header_bytes, header.kdf_salt)


def _decapsulate(keypair: KeyPair, header: Header, header_bytes: bytes, require_pq: bool) -> bytes:
    """Recipient side: re-derive the AEAD key from the header."""
    if not isinstance(keypair, KeyPair):
        raise TypeError("keypair must be a KeyPair")
    if require_pq and not header.hybrid:
        raise PolicyError(
            "require_pq=True but this container was written with the classical "
            "X25519-only suite"
        )
    try:
        x_sk = X25519PrivateKey.from_private_bytes(keypair.x25519_sk)
        x_shared = x_sk.exchange(X25519PublicKey.from_public_bytes(header.eph_pk))
    except Exception as exc:  # noqa: BLE001 - never echo key material
        raise DecryptionError("could not complete the X25519 exchange") from exc

    ikm = x_shared
    if header.hybrid:
        if keypair.mlkem_dk is None:
            raise DecryptionError("container is hybrid but this key pair has no ML-KEM half")
        backend = kem.get_backend()
        # ML-KEM decapsulation never fails loudly: on a bad ciphertext FIPS 203
        # returns an unrelated shared secret (implicit rejection). The AES-GCM
        # tag below is what actually rejects a wrong key or a modified header.
        try:
            kem_ss = backend.decaps(keypair.mlkem_dk, header.kem_ct)
        except Exception as exc:  # noqa: BLE001
            raise DecryptionError("ML-KEM decapsulation rejected the ciphertext") from exc
        ikm = x_shared + kem_ss
    return _derive_key(ikm, header_bytes, header.kdf_salt)


# --------------------------------------------------------------------------
# Single-shot API
# --------------------------------------------------------------------------
def encrypt(
    recipient: PublicKey,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    allow_classical_fallback: bool = False,
    require_constant_time_kem: bool = False,
) -> bytes:
    """Encrypt ``plaintext`` for ``recipient``. Returns a self-describing container.

    ``aad`` binds the container to its context (a record id, a file path, a
    tenant). It is **not** stored: the same value must be supplied to
    :func:`decrypt`. Using it is what stops a ciphertext from being moved from
    one record to another and still decrypting.
    """
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise TypeError("plaintext must be bytes")
    plaintext = bytes(plaintext)
    if len(plaintext) > MAX_SEALED_PLAINTEXT:
        raise PolicyError(
            "payload too large for the single-shot API; use encrypt_file / stream_encryptor"
        )
    _header, header_bytes, key = _encapsulate(
        recipient, MODE_SEALED, 0, allow_classical_fallback, require_constant_time_kem
    )
    nonce = os.urandom(NONCE_LEN)
    body = AESGCM(key).encrypt(nonce, plaintext, _aad(header_bytes, aad))
    return header_bytes + nonce + body


def decrypt(
    keypair: KeyPair,
    container: bytes,
    *,
    aad: bytes = b"",
    require_pq: bool = False,
) -> bytes:
    """Decrypt a single-shot container. Raises on any modification."""
    if not isinstance(container, (bytes, bytearray, memoryview)):
        raise TypeError("container must be bytes")
    container = bytes(container)
    header, header_len = Header.parse(container)
    if header.mode != MODE_SEALED:
        raise FormatError("this container is a stream; use decrypt_file / stream_decryptor")
    header_bytes = container[:header_len]
    rest = container[header_len:]
    if len(rest) < NONCE_LEN + TAG_LEN:
        raise FormatError("truncated container: body is shorter than nonce + tag")
    key = _decapsulate(keypair, header, header_bytes, require_pq)
    try:
        return AESGCM(key).decrypt(
            rest[:NONCE_LEN], rest[NONCE_LEN:], _aad(header_bytes, aad)
        )
    except InvalidTag as exc:
        raise DecryptionError(
            "authentication failed: wrong key, wrong aad, or the container was modified"
        ) from exc


# --------------------------------------------------------------------------
# Streaming API (used by files.py)
# --------------------------------------------------------------------------
class StreamCipher:
    """One key, many frames. Low level: :mod:`cognis_pqc_store.files` wraps it."""

    __slots__ = ("_aead", "_aad", "_chunk_size")

    def __init__(self, key: bytes, header_bytes: bytes, caller_aad: bytes, chunk_size: int) -> None:
        self._aead = AESGCM(key)
        self._aad = _aad(header_bytes, caller_aad)
        self._chunk_size = chunk_size

    @property
    def chunk_size(self) -> int:
        return self._chunk_size

    @property
    def frame_size(self) -> int:
        return self._chunk_size + TAG_LEN

    @staticmethod
    def _nonce(counter: int, last: bool) -> bytes:
        if counter < 0 or counter >= MAX_FRAMES:
            raise PolicyError("stream frame counter exhausted")
        return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")

    def seal(self, counter: int, chunk: bytes, last: bool) -> bytes:
        if len(chunk) > self._chunk_size:
            raise PolicyError("chunk larger than the declared chunk size")
        return self._aead.encrypt(self._nonce(counter, last), bytes(chunk), self._aad)

    def open(self, counter: int, frame: bytes, last: bool) -> bytes:
        if len(frame) < TAG_LEN:
            raise FormatError("truncated frame")
        try:
            return self._aead.decrypt(self._nonce(counter, last), bytes(frame), self._aad)
        except InvalidTag as exc:
            raise DecryptionError(
                "authentication failed: wrong key, wrong aad, or the stream was "
                "modified, reordered or truncated"
            ) from exc

    def __repr__(self) -> str:  # never render the key
        return f"StreamCipher(chunk_size={self._chunk_size})"

    __str__ = __repr__


def stream_encryptor(
    recipient: PublicKey,
    *,
    aad: bytes = b"",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    allow_classical_fallback: bool = False,
    require_constant_time_kem: bool = False,
) -> Tuple[bytes, StreamCipher]:
    """Return ``(header_bytes, cipher)``. Write the header first, then frames."""
    if not (MIN_CHUNK_SIZE <= int(chunk_size) <= MAX_CHUNK_SIZE):
        raise PolicyError(f"chunk_size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}")
    chunk_size = int(chunk_size)
    _header, header_bytes, key = _encapsulate(
        recipient, MODE_STREAM, chunk_size, allow_classical_fallback, require_constant_time_kem
    )
    return header_bytes, StreamCipher(key, header_bytes, aad, chunk_size)


def stream_decryptor(
    keypair: KeyPair,
    header: Header,
    header_bytes: bytes,
    *,
    aad: bytes = b"",
    require_pq: bool = False,
) -> StreamCipher:
    if header.mode != MODE_STREAM:
        raise FormatError("this container is single-shot; use decrypt()")
    key = _decapsulate(keypair, header, header_bytes, require_pq)
    return StreamCipher(key, header_bytes, aad, header.chunk_size)


def read_header(stream: BinaryIO) -> Tuple[Header, bytes]:
    """Read exactly one header from a binary stream positioned at its start."""
    fixed = stream.read(_FIXED_LEN)
    if len(fixed) < _FIXED_LEN:
        raise FormatError("truncated container: header is shorter than 31 bytes")
    # Fail on the magic before trusting any length field that follows it.
    if bytes(fixed[: len(MAGIC)]) != MAGIC:
        raise FormatError("not a cognis-pqc-store container (bad magic)")
    buffer = bytearray(fixed)
    for _ in range(2):  # two length-prefixed fields
        size_raw = stream.read(2)
        if len(size_raw) < 2:
            raise FormatError("truncated container: missing a header field length")
        (size,) = _U16.unpack(size_raw)
        if len(buffer) + 2 + size > MAX_HEADER_LEN:
            raise FormatError("header field length is out of range")
        field = stream.read(size)
        if len(field) < size:
            raise FormatError("truncated container: header field is shorter than declared")
        buffer += size_raw + field
    header, consumed = Header.parse(bytes(buffer))
    if consumed != len(buffer):  # pragma: no cover - defensive
        raise FormatError("header contains trailing bytes")
    return header, bytes(buffer)


# --------------------------------------------------------------------------
# Inspection
# --------------------------------------------------------------------------
def is_v2(container: bytes) -> bool:
    """True if ``container`` starts with the v2 magic. Says nothing about validity."""
    return isinstance(container, (bytes, bytearray)) and bytes(container[: len(MAGIC)]) == MAGIC


def is_legacy(blob) -> bool:
    """True for a value written by the pre-package Cognis backend (``PQC1:`` prefix).

    Accepts ``str`` or ``bytes``. See README, *Migrating from the v1 format*.
    """
    if isinstance(blob, str):
        return blob.startswith("PQC1:")
    if isinstance(blob, (bytes, bytearray)):
        return bytes(blob[: len(_LEGACY_PREFIX)]) == _LEGACY_PREFIX
    return False


def inspect(container: bytes) -> dict:
    """Describe a container without any key. Header only; nothing is decrypted."""
    header, header_len = Header.parse(bytes(container))
    info = {
        "format": "cognis-pqc-store/v2",
        "version": header.version,
        "suite": header.suite_name,
        "hybrid": header.hybrid,
        "mode": _MODE_NAMES[header.mode],
        "header_bytes": header_len,
        "container_bytes": len(container),
    }
    if header.mode == MODE_STREAM:
        info["chunk_size"] = header.chunk_size
    else:
        body = len(container) - header_len
        info["plaintext_bytes"] = max(0, body - NONCE_LEN - TAG_LEN)
    return info
