# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Single-shot container: round trip, tampering, key separation, nonces."""

from __future__ import annotations

import pytest

from cognis_pqc_store import (
    DecryptionError,
    FormatError,
    PolicyError,
    decrypt,
    encrypt,
    inspect_container,
    is_legacy,
    is_v2,
    kem_backend_info,
    pq_available,
    status,
)
from cognis_pqc_store import hybrid
from cognis_pqc_store.hybrid import Header

MESSAGE = b"personal data that must not leak, even in fifteen years"

requires_pq = pytest.mark.skipif(
    not pq_available(), reason="no ML-KEM-768 provider installed"
)


def _seal(keypair, payload=MESSAGE, **kwargs):
    kwargs.setdefault("allow_classical_fallback", True)
    return encrypt(keypair.public_key, payload, **kwargs)


# --------------------------------------------------------------------------
# Round trip
# --------------------------------------------------------------------------
def test_roundtrip_bytes(keypair):
    blob = _seal(keypair)
    assert blob != MESSAGE
    assert MESSAGE not in blob
    assert decrypt(keypair, blob) == MESSAGE


def test_roundtrip_empty_payload(keypair):
    blob = _seal(keypair, b"")
    assert decrypt(keypair, blob) == b""


def test_roundtrip_unicode_payload(keypair):
    payload = "ünïcode · ελληνικά · 漢字 · العربية".encode("utf-8")
    assert decrypt(keypair, _seal(keypair, payload)) == payload


def test_roundtrip_with_aad(keypair):
    blob = _seal(keypair, aad=b"chunk:42")
    assert decrypt(keypair, blob, aad=b"chunk:42") == MESSAGE


def test_roundtrip_binary_payload(keypair):
    payload = bytes(range(256)) * 40
    assert decrypt(keypair, _seal(keypair, payload)) == payload


@requires_pq
def test_hybrid_suite_is_used_when_a_kem_is_available(keypair):
    info = inspect_container(_seal(keypair))
    assert info["hybrid"] is True
    assert info["suite"].startswith("x25519+ml-kem-768")
    assert status()["post_quantum"] is True


def test_classical_recipient_requires_an_explicit_opt_in(classical_keypair):
    with pytest.raises(PolicyError):
        encrypt(classical_keypair.public_key, MESSAGE)
    blob = encrypt(classical_keypair.public_key, MESSAGE, allow_classical_fallback=True)
    assert inspect_container(blob)["hybrid"] is False
    assert decrypt(classical_keypair, blob) == MESSAGE


# --------------------------------------------------------------------------
# Tampering
# --------------------------------------------------------------------------
def test_tampered_ciphertext_is_rejected(keypair):
    blob = bytearray(_seal(keypair))
    blob[-1] ^= 0x01
    with pytest.raises(DecryptionError):
        decrypt(keypair, bytes(blob))


def test_tampered_tag_is_rejected(keypair):
    blob = bytearray(_seal(keypair))
    blob[-9] ^= 0x80
    with pytest.raises(DecryptionError):
        decrypt(keypair, bytes(blob))


def test_tampered_ephemeral_key_is_rejected(keypair):
    blob = bytearray(_seal(keypair))
    blob[40] ^= 0x01  # inside eph_pk, which starts at offset 33
    with pytest.raises(DecryptionError):
        decrypt(keypair, bytes(blob))


def test_tampered_kdf_salt_is_rejected(keypair):
    blob = bytearray(_seal(keypair))
    blob[20] ^= 0x01  # inside kdf_salt, offsets 15..30
    with pytest.raises(DecryptionError):
        decrypt(keypair, bytes(blob))


@requires_pq
def test_downgrading_the_suite_byte_is_rejected(keypair):
    blob = bytearray(_seal(keypair))
    assert blob[8] == hybrid.SUITE_HYBRID
    blob[8] = hybrid.SUITE_CLASSICAL
    with pytest.raises(FormatError):
        decrypt(keypair, bytes(blob))


def test_bad_magic_is_rejected(keypair):
    blob = bytearray(_seal(keypair))
    blob[0] ^= 0xFF
    with pytest.raises(FormatError):
        decrypt(keypair, bytes(blob))


def test_bad_version_is_rejected(keypair):
    blob = bytearray(_seal(keypair))
    blob[7] = 99
    with pytest.raises(FormatError):
        decrypt(keypair, bytes(blob))


def test_reserved_byte_must_be_zero(keypair):
    blob = bytearray(_seal(keypair))
    blob[10] = 1
    with pytest.raises(FormatError):
        decrypt(keypair, bytes(blob))


def test_truncated_container_is_rejected(keypair):
    blob = _seal(keypair)
    for cut in (0, 10, len(blob) // 2, len(blob) - 1):
        with pytest.raises((FormatError, DecryptionError)):
            decrypt(keypair, blob[:cut])


def test_appended_bytes_are_rejected(keypair):
    with pytest.raises(DecryptionError):
        decrypt(keypair, _seal(keypair) + b"\x00")


def test_wrong_aad_is_rejected(keypair):
    blob = _seal(keypair, aad=b"record:1")
    with pytest.raises(DecryptionError):
        decrypt(keypair, blob, aad=b"record:2")
    with pytest.raises(DecryptionError):
        decrypt(keypair, blob)


# --------------------------------------------------------------------------
# Key separation
# --------------------------------------------------------------------------
def test_another_key_cannot_decrypt(keypair, other_keypair):
    blob = _seal(keypair)
    with pytest.raises(DecryptionError):
        decrypt(other_keypair, blob)


def test_classical_key_cannot_open_a_hybrid_container(keypair, classical_keypair):
    blob = _seal(keypair)
    if not pq_available():
        pytest.skip("no ML-KEM provider; the container is classical too")
    with pytest.raises(DecryptionError):
        decrypt(classical_keypair, blob)


def test_require_pq_rejects_a_classical_container(classical_keypair):
    blob = encrypt(classical_keypair.public_key, MESSAGE, allow_classical_fallback=True)
    with pytest.raises(PolicyError):
        decrypt(classical_keypair, blob, require_pq=True)


# --------------------------------------------------------------------------
# Randomisation
# --------------------------------------------------------------------------
def test_same_plaintext_produces_different_containers(keypair):
    blobs = [_seal(keypair) for _ in range(5)]
    assert len({bytes(b) for b in blobs}) == 5


def test_every_message_gets_a_fresh_nonce_and_a_fresh_ephemeral_key(keypair):
    nonces, ephemerals, salts = set(), set(), set()
    for _ in range(8):
        blob = _seal(keypair)
        header, header_len = Header.parse(blob)
        nonces.add(blob[header_len : header_len + hybrid.NONCE_LEN])
        ephemerals.add(header.eph_pk)
        salts.add(header.kdf_salt)
    assert len(nonces) == 8
    assert len(ephemerals) == 8
    assert len(salts) == 8


# --------------------------------------------------------------------------
# Introspection and limits
# --------------------------------------------------------------------------
def test_inspect_needs_no_key(keypair):
    blob = _seal(keypair)
    info = inspect_container(blob)
    assert info["format"] == "cognis-pqc-store/v2"
    assert info["mode"] == "sealed"
    assert info["plaintext_bytes"] == len(MESSAGE)
    assert info["container_bytes"] == len(blob)


def test_header_layout_matches_the_documented_table(keypair):
    blob = _seal(keypair)
    assert blob[0:7] == hybrid.MAGIC
    assert blob[7] == hybrid.FORMAT_VERSION
    assert blob[9] == hybrid.MODE_SEALED
    assert blob[10] == 0
    assert int.from_bytes(blob[11:15], "big") == 0  # chunk_size, unused here
    assert int.from_bytes(blob[31:33], "big") == 32  # len(eph_pk)
    header, header_len = Header.parse(blob)
    assert header.kdf_salt == blob[15:31]
    assert header.eph_pk == blob[33:65]
    assert int.from_bytes(blob[65:67], "big") == len(header.kem_ct)
    assert header_len == 67 + len(header.kem_ct)


def test_is_v2_and_is_legacy(keypair):
    blob = _seal(keypair)
    assert is_v2(blob) is True
    assert is_legacy(blob) is False
    assert is_legacy("PQC1:eyJ4IjogMX0=") is True
    assert is_legacy(b"PQC1:eyJ4IjogMX0=") is True
    assert is_legacy("plain text row") is False
    assert is_legacy(None) is False


def test_single_shot_size_guard(keypair, monkeypatch):
    monkeypatch.setattr(hybrid, "MAX_SEALED_PLAINTEXT", 16)
    with pytest.raises(PolicyError):
        _seal(keypair, b"x" * 17)


def test_non_bytes_input_is_a_type_error(keypair):
    with pytest.raises(TypeError):
        encrypt(keypair.public_key, "a string", allow_classical_fallback=True)
    with pytest.raises(TypeError):
        decrypt(keypair, "not bytes")


def test_backend_info_is_honest():
    info = kem_backend_info()
    assert set(info) >= {"available", "provider", "algorithm", "constant_time", "note"}
    assert info["algorithm"] == "ML-KEM-768"
    if info["available"] and info["provider"] == "kyber-py":
        assert info["constant_time"] is False
        assert "not constant" in info["note"].lower()
