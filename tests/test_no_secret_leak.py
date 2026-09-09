# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Nothing that renders an object may render a private key.

A key that reaches a log file or a crash report has to be treated as burned,
so ``repr``, ``str``, f-strings, ``%``-formatting and exception messages are
all checked, not just ``repr``.
"""

from __future__ import annotations

import base64
import logging
import traceback

import pytest

from cognis_pqc_store import (
    DecryptionError,
    decrypt,
    encrypt,
    load_keypair,
    save_keypair,
    stream_encryptor,
)

TEST_N = 2 ** 14


def _secret_forms(keypair):
    forms = []
    for secret in (keypair.x25519_sk, keypair.mlkem_dk):
        if secret:
            forms.append(base64.b64encode(secret).decode("ascii"))
            forms.append(secret.hex())
            forms.append(str(secret))
    return forms


def _assert_clean(text: str, keypair) -> None:
    for form in _secret_forms(keypair):
        assert form not in text


def test_keypair_repr_and_str_are_redacted(keypair):
    for rendered in (repr(keypair), str(keypair), f"{keypair}", "%s" % (keypair,)):
        _assert_clean(rendered, keypair)
        assert "redacted" in rendered
        assert keypair.fingerprint() in rendered


def test_public_key_repr_carries_no_private_material(keypair):
    rendered = repr(keypair.public_key)
    _assert_clean(rendered, keypair)
    assert keypair.fingerprint() in rendered


def test_logging_a_keypair_is_safe(keypair, caplog):
    with caplog.at_level(logging.DEBUG):
        logging.getLogger("cognis.test").info("owner key: %s", keypair)
        logging.getLogger("cognis.test").info("owner key: %r", keypair)
    _assert_clean(caplog.text, keypair)


def test_stream_cipher_repr_carries_no_key(keypair):
    _header, cipher = stream_encryptor(keypair.public_key, allow_classical_fallback=True)
    assert repr(cipher) == str(cipher)
    assert "chunk_size" in repr(cipher)
    _assert_clean(repr(cipher), keypair)


def test_failed_decryption_message_carries_no_key(keypair, other_keypair):
    blob = encrypt(keypair.public_key, b"payload", allow_classical_fallback=True)
    with pytest.raises(DecryptionError) as caught:
        decrypt(other_keypair, blob)
    rendered = "".join(
        traceback.format_exception(type(caught.value), caught.value, caught.value.__traceback__)
    )
    _assert_clean(rendered, keypair)
    _assert_clean(rendered, other_keypair)


def test_protected_keyfile_contains_no_plain_private_key(keypair, tmp_path):
    path = tmp_path / "owner.key"
    save_keypair(keypair, str(path), passphrase="a passphrase", scrypt_n=TEST_N)
    raw = path.read_text(encoding="utf-8")
    _assert_clean(raw, keypair)
    assert "x25519_sk" not in raw
    assert "mlkem_dk" not in raw
    # ...and it is still the same key once opened.
    assert load_keypair(str(path), passphrase="a passphrase").x25519_sk == keypair.x25519_sk


def test_unprotected_keyfile_is_honest_about_holding_the_key(keypair, tmp_path):
    path = tmp_path / "owner.key"
    save_keypair(keypair, str(path))
    raw = path.read_text(encoding="utf-8")
    # Documented behaviour: without a passphrase the file *is* the secret.
    assert base64.b64encode(keypair.x25519_sk).decode("ascii") in raw


def test_ciphertext_reveals_nothing_about_the_key(keypair):
    blob = encrypt(keypair.public_key, b"payload", allow_classical_fallback=True)
    for secret in (keypair.x25519_sk, keypair.mlkem_dk):
        if secret:
            assert secret not in blob
