# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Key files: round trip, passphrase wrap, and the metadata binding."""

from __future__ import annotations

import base64
import json

import pytest

from cognis_pqc_store import (
    DecryptionError,
    KeyfileError,
    PolicyError,
    decrypt,
    encrypt,
    keyfile_info,
    load_keypair,
    load_public_key,
    pq_available,
    save_keypair,
    save_public_key,
)
from cognis_pqc_store import kem, keys

requires_pq = pytest.mark.skipif(
    not pq_available(), reason="no ML-KEM-768 provider installed"
)

# scrypt cost used only in tests; the shipped default lives in keys.SCRYPT_N.
TEST_N = 2 ** 14
# The cost an earlier internal version hard-coded. Key files written at this
# level exist and must keep opening after the default was raised.
LEGACY_N = 2 ** 15
PASSPHRASE = "correct horse battery staple"


def _save(keypair, path, passphrase=None):
    save_keypair(keypair, str(path), passphrase=passphrase, scrypt_n=TEST_N)
    return str(path)


def test_unprotected_keyfile_roundtrip(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key")
    loaded = load_keypair(path)
    assert loaded.x25519_sk == keypair.x25519_sk
    assert loaded.mlkem_dk == keypair.mlkem_dk
    assert loaded.fingerprint() == keypair.fingerprint()


def test_protected_keyfile_roundtrip(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)
    loaded = load_keypair(path, passphrase=PASSPHRASE)
    assert loaded.x25519_sk == keypair.x25519_sk
    assert loaded.mlkem_dk == keypair.mlkem_dk


def test_loaded_key_decrypts_what_the_original_encrypted(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)
    blob = encrypt(keypair.public_key, b"round trip", allow_classical_fallback=True)
    assert decrypt(load_keypair(path, passphrase=PASSPHRASE), blob) == b"round trip"


def test_wrong_passphrase_is_rejected(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)
    with pytest.raises(DecryptionError):
        load_keypair(path, passphrase=PASSPHRASE + "!")


def test_missing_passphrase_is_reported(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)
    with pytest.raises(KeyfileError):
        load_keypair(path)


def test_passphrase_on_an_unprotected_file_is_reported(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key")
    with pytest.raises(KeyfileError):
        load_keypair(path, passphrase=PASSPHRASE)


def test_empty_passphrase_is_refused(keypair, tmp_path):
    with pytest.raises(PolicyError):
        save_keypair(keypair, str(tmp_path / "owner.key"), passphrase="", scrypt_n=TEST_N)


def _rewrite(path, mutate):
    with open(path, "r", encoding="utf-8") as handle:
        document = json.load(handle)
    mutate(document)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)


def test_swapping_the_public_key_breaks_the_binding(keypair, other_keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)

    def mutate(document):
        document["public"] = other_keypair.public_key.to_dict()

    _rewrite(path, mutate)
    with pytest.raises(DecryptionError):
        load_keypair(path, passphrase=PASSPHRASE)


def test_downgrading_the_kdf_parameters_breaks_the_binding(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)

    def mutate(document):
        # Still inside the accepted range, so the guard below is the binding
        # itself and not the range check.
        document["kdf"]["n"] = 2 ** 15

    _rewrite(path, mutate)
    with pytest.raises(DecryptionError):
        load_keypair(path, passphrase=PASSPHRASE)


def test_absurd_kdf_parameters_are_refused_before_any_work(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)

    def mutate(document):
        document["kdf"]["n"] = 2 ** 30

    _rewrite(path, mutate)
    with pytest.raises(KeyfileError):
        load_keypair(path, passphrase=PASSPHRASE)


def test_tampered_wrapped_private_block_is_rejected(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)

    def mutate(document):
        raw = bytearray(document["private"]["ciphertext"].encode("ascii"))
        raw[10] = ord("A") if raw[10] != ord("A") else ord("B")
        document["private"]["ciphertext"] = raw.decode("ascii")

    _rewrite(path, mutate)
    with pytest.raises((DecryptionError, KeyfileError)):
        load_keypair(path, passphrase=PASSPHRASE)


def test_public_half_reads_without_a_passphrase(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)
    public = load_public_key(path)
    assert public.x25519_pk == keypair.x25519_pk
    assert public.fingerprint() == keypair.fingerprint()


def test_public_only_keyfile(keypair, tmp_path):
    path = str(tmp_path / "owner.pub")
    save_public_key(keypair.public_key, path)
    assert load_public_key(path).fingerprint() == keypair.fingerprint()
    with pytest.raises(KeyfileError):
        load_keypair(path)


def test_keyfile_info_reports_metadata_only(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)
    info = keyfile_info(path)
    assert info["protection"] == "passphrase"
    assert info["fingerprint"] == keypair.fingerprint()
    assert info["kdf"]["name"] == "scrypt"
    rendered = json.dumps(info)
    assert "x25519_sk" not in rendered
    assert "mlkem_dk" not in rendered


def test_not_a_keyfile(tmp_path):
    path = tmp_path / "junk.json"
    path.write_text('{"format": "something else"}', encoding="utf-8")
    with pytest.raises(KeyfileError):
        load_keypair(str(path))
    with pytest.raises(KeyfileError):
        load_keypair(str(tmp_path / "missing.key"))


def test_default_scrypt_cost_is_the_raised_one(keypair, tmp_path):
    """A new key file is written at the current default, and opens at it.

    Two derivations at 128 MiB, so this is the slowest test in the suite by
    design: the cost is the protection, and a default nobody ever exercises is
    a default nobody notices is broken.
    """
    assert keys.SCRYPT_N == 2 ** 17
    assert keys.SCRYPT_R == 8 and keys.SCRYPT_P == 1

    path = str(tmp_path / "default.key")
    save_keypair(keypair, path, passphrase=PASSPHRASE)
    assert keyfile_info(path)["kdf"]["n"] == 2 ** 17
    assert load_keypair(path, passphrase=PASSPHRASE).fingerprint() == keypair.fingerprint()


def test_a_keyfile_written_at_the_old_cost_still_opens(keypair, tmp_path):
    """Raising the default must not strand existing files.

    The reader takes n/r/p from the file, not from the constant, so a key file
    written before the default moved keeps opening -- at its own cost, which is
    the honest behaviour: re-wrapping it is what raises its protection.
    """
    path = str(tmp_path / "legacy.key")
    save_keypair(keypair, path, passphrase=PASSPHRASE, scrypt_n=LEGACY_N)

    with open(path, "r", encoding="utf-8") as handle:
        assert json.load(handle)["kdf"]["n"] == LEGACY_N

    loaded = load_keypair(path, passphrase=PASSPHRASE)
    assert loaded.x25519_sk == keypair.x25519_sk
    assert loaded.mlkem_dk == keypair.mlkem_dk
    assert keyfile_info(path)["kdf"]["n"] == LEGACY_N


def test_rewrapping_an_old_keyfile_raises_its_cost(keypair, tmp_path):
    """The migration path for an old file: load it, save it again."""
    old = str(tmp_path / "old.key")
    new = str(tmp_path / "new.key")
    save_keypair(keypair, old, passphrase=PASSPHRASE, scrypt_n=LEGACY_N)

    reloaded = load_keypair(old, passphrase=PASSPHRASE)
    save_keypair(reloaded, new, passphrase=PASSPHRASE, scrypt_n=2 ** 16)

    assert keyfile_info(new)["kdf"]["n"] == 2 ** 16
    assert load_keypair(new, passphrase=PASSPHRASE).fingerprint() == keypair.fingerprint()


def test_keyfile_write_is_atomic(keypair, tmp_path):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []
    assert load_keypair(path, passphrase=PASSPHRASE).fingerprint() == keypair.fingerprint()


# --------------------------------------------------------------------------
# scrypt parameter bounds
#
# All three numbers come from the file and none of their cost is paid by
# whoever wrote it. n was already bounded; r and p were not, and they are the
# cheap ones to abuse: r = 4096 asks scrypt for 8 GiB, p = 4096 asks it to run
# for an afternoon. Each of these must fail as a KeyfileError -- if the range
# check ever regresses, the same case fails as a MemoryError, or does not
# finish at all, which is exactly what the test is here to catch.
# --------------------------------------------------------------------------
@pytest.mark.parametrize("field, value", [("r", 4096), ("p", 4096), ("r", 0), ("p", 0)])
def test_absurd_scrypt_r_or_p_is_refused_before_any_work(keypair, tmp_path, field, value):
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)

    def mutate(document):
        document["kdf"][field] = value

    _rewrite(path, mutate)
    with pytest.raises(KeyfileError):
        load_keypair(path, passphrase=PASSPHRASE)


def test_scrypt_memory_product_is_bounded(keypair, tmp_path):
    """n and r are individually legal here; together they are 16 GiB."""
    path = _save(keypair, tmp_path / "owner.key", PASSPHRASE)

    def mutate(document):
        document["kdf"]["n"] = 2 ** 22
        document["kdf"]["r"] = 32

    _rewrite(path, mutate)
    with pytest.raises(KeyfileError):
        load_keypair(path, passphrase=PASSPHRASE)


@pytest.mark.parametrize(
    "params",
    [
        {"scrypt_n": 2 ** 13},  # below the floor: was written, then unreadable
        {"scrypt_n": 2 ** 30},
        {"scrypt_r": 4096},
        {"scrypt_p": 4096},
        {"scrypt_r": 0},
    ],
)
def test_saving_parameters_that_could_not_be_opened_is_refused(keypair, tmp_path, params):
    """The write side takes the same range as the read side.

    Otherwise the package happily produces a key file it then refuses to open,
    which is how the floor on n was first noticed: ``scrypt_n=2**13`` wrote a
    perfectly well-formed file that ``load_keypair`` rejected.
    """
    path = tmp_path / "unopenable.key"
    kwargs = {"scrypt_n": TEST_N}
    kwargs.update(params)
    with pytest.raises(KeyfileError):
        save_keypair(keypair, str(path), passphrase=PASSPHRASE, **kwargs)
    assert not path.exists()
    assert [p.name for p in tmp_path.iterdir()] == []


def test_the_shipped_defaults_are_inside_the_accepted_range():
    """The bounds must never be tightened past the package's own defaults."""
    keys._check_scrypt_params(keys.SCRYPT_N, keys.SCRYPT_R, keys.SCRYPT_P)
    assert keys.SCRYPT_MAX_R >= keys.SCRYPT_R and keys.SCRYPT_MAX_P >= keys.SCRYPT_P


# --------------------------------------------------------------------------
# The two halves of a key file have to belong to each other
#
# An unprotected key file has nothing binding its public block to its private
# block, so a file could carry a stranger's public key next to your private
# key: the fingerprint would be the stranger's, save_public_key would hand out
# the stranger's key, and every container encrypted for it would fail to open
# with no explanation.
# --------------------------------------------------------------------------
def test_a_public_key_that_does_not_belong_to_the_private_key_is_refused(
    keypair, other_keypair, tmp_path
):
    path = _save(keypair, tmp_path / "owner.key")  # unprotected: no AEAD binding

    def mutate(document):
        document["public"]["x25519_pk"] = other_keypair.public_key.to_dict()["x25519_pk"]

    _rewrite(path, mutate)
    with pytest.raises(KeyfileError):
        load_keypair(path)


@requires_pq
def test_an_mlkem_public_key_that_does_not_belong_to_the_private_key_is_refused(
    keypair, other_keypair, tmp_path
):
    path = _save(keypair, tmp_path / "owner.key")

    def mutate(document):
        document["public"]["mlkem_ek"] = other_keypair.public_key.to_dict()["mlkem_ek"]

    _rewrite(path, mutate)
    with pytest.raises(KeyfileError):
        load_keypair(path)


@requires_pq
def test_the_encapsulation_key_is_recoverable_from_the_decapsulation_key(keypair):
    """FIPS 203 embeds ek inside dk; the consistency check above relies on it.

    If a provider ever stops emitting the standard encoding, this fails first
    and names the reason, instead of every key file suddenly looking corrupt.
    """
    assert kem.ek_from_dk(keypair.mlkem_dk) == keypair.mlkem_ek


# --------------------------------------------------------------------------
# ... and dk is checked against itself, not only against the public block
#
# FIPS 203 stores H(ek) inside dk. Comparing the ek slice of dk with the public
# block catches a public block that was swapped; it cannot catch a dk that was
# edited together with the public block, because both sides of that comparison
# come from the same file. The embedded hash does not move with them.
# --------------------------------------------------------------------------
def _flip_byte(raw: bytes, index: int) -> bytes:
    return raw[:index] + bytes([raw[index] ^ 0x01]) + raw[index + 1 :]


def _damage_dk(document, offset):
    """Flip one bit of the stored decapsulation key; return the damaged bytes."""
    dk = base64.b64decode(document["private"]["mlkem_dk"])
    damaged = _flip_byte(dk, offset)
    document["private"]["mlkem_dk"] = base64.b64encode(damaged).decode("ascii")
    return damaged


@requires_pq
def test_a_decapsulation_key_with_a_damaged_hash_is_refused(keypair, tmp_path):
    """A bit flipped inside H(ek) - bytes 2336..2368 of dk - is a corrupt key file."""
    path = _save(keypair, tmp_path / "owner.key")  # unprotected: no AEAD binding

    def mutate(document):
        _damage_dk(document, kem.ML_KEM_768_DK_HASH_OFFSET + 5)

    _rewrite(path, mutate)
    with pytest.raises(KeyfileError):
        load_keypair(path)


@requires_pq
def test_a_damaged_dk_with_a_matching_public_block_is_refused(keypair, tmp_path):
    """The case the embedded hash is there for.

    dk's ek region is edited *and* the public block is edited to agree with it,
    so the slice comparison alone would pass. H(ek) still disagrees, so the key
    file is refused instead of being loaded and handed to the KEM.
    """
    path = _save(keypair, tmp_path / "owner.key")

    def mutate(document):
        damaged = _damage_dk(document, kem.ML_KEM_768_DK_EK_OFFSET + 5)
        document["public"]["mlkem_ek"] = base64.b64encode(
            damaged[
                kem.ML_KEM_768_DK_EK_OFFSET : kem.ML_KEM_768_DK_EK_OFFSET
                + kem.ML_KEM_768_EK_LEN
            ]
        ).decode("ascii")

    _rewrite(path, mutate)
    with pytest.raises(KeyfileError):
        load_keypair(path)


@requires_pq
def test_check_dk_consistency_accepts_a_real_key_and_returns_its_ek(keypair):
    """If a provider ever stops emitting the standard encoding, this fails first.

    Named here rather than left implicit: the guard above refuses every key file
    written by a provider whose dk does not carry a correct H(ek), so a provider
    that deviates has to be visible as one failing test, not as every key file
    suddenly looking corrupt.
    """
    assert kem.check_dk_consistency(keypair.mlkem_dk) == keypair.mlkem_ek


@requires_pq
def test_a_short_decapsulation_key_is_refused(keypair):
    """Length is checked before the hash, and raises the same way."""
    with pytest.raises(ValueError):
        kem.check_dk_consistency(keypair.mlkem_dk[:-1])


def test_a_consistent_keyfile_still_loads(keypair, tmp_path):
    """The guard rejects mismatches, not ordinary files."""
    for passphrase in (None, PASSPHRASE):
        path = _save(keypair, tmp_path / f"ok-{bool(passphrase)}.key", passphrase)
        assert load_keypair(path, passphrase=passphrase).fingerprint() == keypair.fingerprint()
