# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Chunked file encryption: round trips, large files, and stream integrity."""

from __future__ import annotations

import os

import pytest

from cognis_pqc_store import (
    DecryptionError,
    FormatError,
    PolicyError,
    decrypt_file,
    encrypt_file,
    file_info,
)
from cognis_pqc_store.hybrid import MIN_CHUNK_SIZE, TAG_LEN, read_header

CHUNK = MIN_CHUNK_SIZE  # 1 KiB, so the tests exercise many frames cheaply


def _encrypt(keypair, tmp_path, payload: bytes, *, chunk_size=CHUNK, aad=b""):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(payload)
    sealed = tmp_path / "plain.bin.pqc"
    report = encrypt_file(
        str(plain),
        str(sealed),
        keypair.public_key,
        aad=aad,
        chunk_size=chunk_size,
        allow_classical_fallback=True,
    )
    return plain, sealed, report


def _roundtrip(keypair, tmp_path, payload: bytes, *, chunk_size=CHUNK, aad=b""):
    _plain, sealed, report = _encrypt(keypair, tmp_path, payload, chunk_size=chunk_size, aad=aad)
    out = tmp_path / "restored.bin"
    back = decrypt_file(str(sealed), str(out), keypair, aad=aad)
    assert out.read_bytes() == payload
    assert report["plaintext_bytes"] == len(payload)
    assert back["plaintext_bytes"] == len(payload)
    return sealed, out


# --------------------------------------------------------------------------
# Round trips
# --------------------------------------------------------------------------
def test_small_file_roundtrip(keypair, tmp_path):
    _roundtrip(keypair, tmp_path, b"a short note about a person")


def test_empty_file_roundtrip(keypair, tmp_path):
    _roundtrip(keypair, tmp_path, b"")


def test_exact_chunk_multiple_roundtrip(keypair, tmp_path):
    _roundtrip(keypair, tmp_path, bytes(range(256)) * 4 * 3)  # 3 * 1024 bytes


def test_one_byte_over_a_chunk_roundtrip(keypair, tmp_path):
    _roundtrip(keypair, tmp_path, os.urandom(CHUNK + 1))


def test_large_file_roundtrip_in_chunks(keypair, tmp_path):
    payload = os.urandom(3 * 1024 * 1024)  # 3 MiB
    sealed, _out = _roundtrip(keypair, tmp_path, payload, chunk_size=64 * 1024)
    info = file_info(str(sealed))
    assert info["chunk_size"] == 64 * 1024
    assert info["plaintext_bytes_estimate"] == len(payload)
    # Bounded overhead: one header plus 16 bytes per frame.
    frames = (len(payload) + 64 * 1024 - 1) // (64 * 1024)
    assert info["container_bytes"] == info["header_bytes"] + len(payload) + frames * TAG_LEN


def test_roundtrip_with_aad(keypair, tmp_path):
    _roundtrip(keypair, tmp_path, b"bound to a context", aad=b"vault:notes")


def test_ciphertext_does_not_contain_the_plaintext(keypair, tmp_path):
    payload = b"SECRET-MARKER-0123456789" * 100
    _plain, sealed, _ = _encrypt(keypair, tmp_path, payload)
    assert b"SECRET-MARKER" not in sealed.read_bytes()


# --------------------------------------------------------------------------
# Integrity
# --------------------------------------------------------------------------
def _corrupt(path, offset, value=None):
    raw = bytearray(path.read_bytes())
    raw[offset] = value if value is not None else raw[offset] ^ 0x01
    path.write_bytes(bytes(raw))


def test_flipped_bit_in_a_frame_is_rejected(keypair, tmp_path):
    _plain, sealed, _ = _encrypt(keypair, tmp_path, os.urandom(4 * CHUNK))
    with open(str(sealed), "rb") as handle:
        _header, header_bytes = read_header(handle)
    _corrupt(sealed, len(header_bytes) + 5)
    out = tmp_path / "restored.bin"
    with pytest.raises(DecryptionError):
        decrypt_file(str(sealed), str(out), keypair)
    assert not out.exists()


def test_truncated_stream_is_rejected(keypair, tmp_path):
    _plain, sealed, _ = _encrypt(keypair, tmp_path, os.urandom(4 * CHUNK))
    raw = sealed.read_bytes()
    sealed.write_bytes(raw[: len(raw) - (CHUNK + TAG_LEN)])
    out = tmp_path / "restored.bin"
    with pytest.raises(DecryptionError):
        decrypt_file(str(sealed), str(out), keypair)
    assert not out.exists()


def test_reordered_frames_are_rejected(keypair, tmp_path):
    _plain, sealed, _ = _encrypt(keypair, tmp_path, os.urandom(4 * CHUNK))
    with open(str(sealed), "rb") as handle:
        _header, header_bytes = read_header(handle)
    raw = sealed.read_bytes()
    head, body = raw[: len(header_bytes)], raw[len(header_bytes) :]
    frame = CHUNK + TAG_LEN
    swapped = body[frame : 2 * frame] + body[:frame] + body[2 * frame :]
    sealed.write_bytes(head + swapped)
    out = tmp_path / "restored.bin"
    with pytest.raises(DecryptionError):
        decrypt_file(str(sealed), str(out), keypair)
    assert not out.exists()


def test_dropped_last_frame_is_rejected(keypair, tmp_path):
    _plain, sealed, _ = _encrypt(keypair, tmp_path, os.urandom(3 * CHUNK))
    raw = sealed.read_bytes()
    sealed.write_bytes(raw[: len(raw) - (CHUNK + TAG_LEN)])
    out = tmp_path / "restored.bin"
    with pytest.raises((DecryptionError, FormatError)):
        decrypt_file(str(sealed), str(out), keypair)


def test_wrong_key_is_rejected(keypair, other_keypair, tmp_path):
    _plain, sealed, _ = _encrypt(keypair, tmp_path, b"private")
    out = tmp_path / "restored.bin"
    with pytest.raises(DecryptionError):
        decrypt_file(str(sealed), str(out), other_keypair)
    assert not out.exists()


def test_wrong_aad_is_rejected(keypair, tmp_path):
    _plain, sealed, _ = _encrypt(keypair, tmp_path, b"private", aad=b"vault:a")
    out = tmp_path / "restored.bin"
    with pytest.raises(DecryptionError):
        decrypt_file(str(sealed), str(out), keypair, aad=b"vault:b")


def test_not_a_container(keypair, tmp_path):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"just a normal file, not a container at all")
    with pytest.raises(FormatError):
        decrypt_file(str(junk), str(tmp_path / "out.bin"), keypair)


# --------------------------------------------------------------------------
# Output handling
# --------------------------------------------------------------------------
def test_existing_output_is_not_overwritten_by_default(keypair, tmp_path):
    _plain, sealed, _ = _encrypt(keypair, tmp_path, b"payload")
    out = tmp_path / "restored.bin"
    out.write_bytes(b"do not lose me")
    with pytest.raises(PolicyError):
        decrypt_file(str(sealed), str(out), keypair)
    assert out.read_bytes() == b"do not lose me"
    decrypt_file(str(sealed), str(out), keypair, overwrite=True)
    assert out.read_bytes() == b"payload"


def test_no_temporary_files_are_left_behind(keypair, tmp_path):
    _roundtrip(keypair, tmp_path, os.urandom(2 * CHUNK))
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_source_and_destination_must_differ(keypair, tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"x")
    with pytest.raises(PolicyError):
        encrypt_file(str(plain), str(plain), keypair.public_key, allow_classical_fallback=True)


def test_chunk_size_bounds(keypair, tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"x")
    for bad in (0, 16, 64 * 1024 * 1024):
        with pytest.raises(PolicyError):
            encrypt_file(
                str(plain),
                str(tmp_path / "out.pqc"),
                keypair.public_key,
                chunk_size=bad,
                allow_classical_fallback=True,
            )


def test_file_info_needs_no_key(keypair, tmp_path):
    _plain, sealed, _ = _encrypt(keypair, tmp_path, b"payload")
    info = file_info(str(sealed))
    assert info["mode"] == "stream"
    assert info["format"] == "cognis-pqc-store/v2"
    assert info["chunk_size"] == CHUNK
