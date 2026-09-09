# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""CLI smoke tests. The CLI is run as a real subprocess, as a user would."""

from __future__ import annotations

import base64
import json
import os
import pathlib
import subprocess
import sys

import pytest

import cognis_pqc_store
from cognis_pqc_store import load_keypair, pq_available

SRC = str(pathlib.Path(cognis_pqc_store.__file__).resolve().parents[1])
PASSPHRASE_ENV = "COGNIS_PQC_PASSPHRASE"  # nosec B105 - the variable's name, not a value

# `cognis-pqc keygen` refuses to write a key with no post-quantum half unless
# it is asked to (--allow-classical). That refusal is correct and is tested
# elsewhere, but it means every test below that generates a key needs a
# provider to be installed. Marked rather than worked around, so a fresh clone
# is green on a machine without liboqs or kyber-py, and so the reason is
# visible in the skip report instead of looking like six broken tests.
requires_pq = pytest.mark.skipif(
    not pq_available(), reason="no ML-KEM-768 provider installed; `keygen` declines"
)


def run(*args, passphrase=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC + os.pathsep + env.get("PYTHONPATH", "")
    env.pop(PASSPHRASE_ENV, None)
    if passphrase is not None:
        env[PASSPHRASE_ENV] = passphrase
    return subprocess.run(
        [sys.executable, "-m", "cognis_pqc_store.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        input="",
        timeout=300,
    )


def test_version():
    result = run("--version")
    assert result.returncode == 0
    assert cognis_pqc_store.__version__ in result.stdout


def test_status_reports_the_active_provider():
    result = run("status")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["library"] == "cognis-pqc-store"
    assert payload["audited"] is False
    assert "post_quantum" in payload


@requires_pq
def test_keygen_encrypt_decrypt_roundtrip(tmp_path):
    key = tmp_path / "owner.key"
    pub = tmp_path / "owner.pub"
    plain = tmp_path / "notes.txt"
    sealed = tmp_path / "notes.txt.pqc"
    restored = tmp_path / "restored.txt"
    plain.write_text("a private note\n", encoding="utf-8")

    keygen = run("keygen", "--out", str(key), "--public-out", str(pub), "--no-passphrase")
    assert keygen.returncode == 0, keygen.stderr
    assert json.loads(keygen.stdout)["protection"] == "none"
    assert key.exists() and pub.exists()

    enc = run("encrypt", "--recipient", str(pub), "--in", str(plain), "--out", str(sealed))
    assert enc.returncode == 0, enc.stderr
    assert json.loads(enc.stdout)["plaintext_bytes"] == len(plain.read_bytes())

    info = run("info", "--in", str(sealed), "--key", str(key))
    assert info.returncode == 0, info.stderr
    payload = json.loads(info.stdout)
    assert payload["container"]["format"] == "cognis-pqc-store/v2"
    assert len(payload["key"]["fingerprint"]) == 32
    assert payload["key"]["protection"] == "none"

    dec = run("decrypt", "--key", str(key), "--in", str(sealed), "--out", str(restored))
    assert dec.returncode == 0, dec.stderr
    assert restored.read_text(encoding="utf-8") == "a private note\n"


@requires_pq
def test_passphrase_protected_roundtrip(tmp_path):
    key = tmp_path / "owner.key"
    plain = tmp_path / "notes.txt"
    sealed = tmp_path / "notes.pqc"
    restored = tmp_path / "restored.txt"
    plain.write_text("protected", encoding="utf-8")
    secret = "a passphrase only the owner knows"

    keygen = run("keygen", "--out", str(key), passphrase=secret)
    assert keygen.returncode == 0, keygen.stderr
    assert json.loads(keygen.stdout)["protection"] == "passphrase"

    enc = run("encrypt", "--recipient", str(key), "--in", str(plain), "--out", str(sealed))
    assert enc.returncode == 0, enc.stderr

    missing = run("decrypt", "--key", str(key), "--in", str(sealed), "--out", str(restored))
    assert missing.returncode == 1
    assert "error:" in missing.stderr
    assert not restored.exists()

    dec = run(
        "decrypt", "--key", str(key), "--in", str(sealed), "--out", str(restored),
        passphrase=secret,
    )
    assert dec.returncode == 0, dec.stderr
    assert restored.read_text(encoding="utf-8") == "protected"


@requires_pq
def test_decrypt_with_the_wrong_key_fails_cleanly(tmp_path):
    key = tmp_path / "a.key"
    other = tmp_path / "b.key"
    plain = tmp_path / "p.txt"
    sealed = tmp_path / "p.pqc"
    plain.write_text("x", encoding="utf-8")
    assert run("keygen", "--out", str(key), "--no-passphrase").returncode == 0
    assert run("keygen", "--out", str(other), "--no-passphrase").returncode == 0
    assert run(
        "encrypt", "--recipient", str(key), "--in", str(plain), "--out", str(sealed)
    ).returncode == 0

    result = run("decrypt", "--key", str(other), "--in", str(sealed), "--out", str(tmp_path / "o"))
    assert result.returncode == 1
    assert "error:" in result.stderr
    assert "Traceback" not in result.stderr
    assert not (tmp_path / "o").exists()


def test_keygen_without_a_passphrase_source_fails_instead_of_hanging(tmp_path):
    result = run("keygen", "--out", str(tmp_path / "owner.key"))
    assert result.returncode == 1
    assert "error:" in result.stderr


@requires_pq
def test_keygen_does_not_overwrite_without_force(tmp_path):
    key = tmp_path / "owner.key"
    assert run("keygen", "--out", str(key), "--no-passphrase").returncode == 0
    first = key.read_bytes()
    again = run("keygen", "--out", str(key), "--no-passphrase")
    assert again.returncode == 1
    assert key.read_bytes() == first
    assert run("keygen", "--out", str(key), "--no-passphrase", "--force").returncode == 0
    assert key.read_bytes() != first


@requires_pq
def test_encrypt_does_not_overwrite_without_force(tmp_path):
    key = tmp_path / "owner.key"
    plain = tmp_path / "p.txt"
    sealed = tmp_path / "p.pqc"
    plain.write_text("x", encoding="utf-8")
    sealed.write_bytes(b"existing")
    assert run("keygen", "--out", str(key), "--no-passphrase").returncode == 0
    result = run("encrypt", "--recipient", str(key), "--in", str(plain), "--out", str(sealed))
    assert result.returncode == 1
    assert sealed.read_bytes() == b"existing"


@requires_pq
def test_require_constant_time_kem_is_honoured_by_keygen(tmp_path):
    """The flag maps onto require_constant_time_kem=True and is not cosmetic.

    The outcome depends on which provider is installed, so the test asks the
    library which one is live and expects the matching answer: liboqs writes
    the key, kyber-py is refused with one line and no key file left behind.
    """
    key = tmp_path / "ct.key"
    result = run("keygen", "--out", str(key), "--no-passphrase", "--require-constant-time-kem")
    if cognis_pqc_store.kem_backend_info()["constant_time"]:
        assert result.returncode == 0, result.stderr
        assert key.exists()
    else:
        assert result.returncode == 1
        assert "error:" in result.stderr
        assert "Traceback" not in result.stderr
        assert not key.exists()


@requires_pq
def test_cli_never_prints_key_material(tmp_path):
    key = tmp_path / "owner.key"
    keygen = run("keygen", "--out", str(key), "--no-passphrase")
    assert keygen.returncode == 0
    rendered = keygen.stdout + keygen.stderr
    assert "x25519_sk" not in rendered
    assert "mlkem_dk" not in rendered
    pair = load_keypair(str(key))
    for secret in (pair.x25519_sk, pair.mlkem_dk):
        if secret:
            assert base64.b64encode(secret).decode("ascii") not in rendered
            assert secret.hex() not in rendered
