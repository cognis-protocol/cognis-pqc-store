# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Key pairs and key files.

A key pair holds one X25519 pair (classical) and one ML-KEM-768 pair
(post-quantum). Both are needed for the hybrid suite; a pair without the
ML-KEM half can still be used, but only in the classical-only suite, and only
when the caller explicitly allows that.

Key file layout (JSON, UTF-8):

    {
      "format": "cognis-pqc-store/keyfile",
      "version": 2,
      "created_utc": "2026-01-01T00:00:00Z",
      "suite": "x25519+ml-kem-768",
      "protection": "passphrase" | "none",
      "kdf": {"name": "scrypt", "n": 131072, "r": 8, "p": 1, "salt": "<b64>"},
      "public": {"x25519_pk": "<b64>", "mlkem_ek": "<b64>"},
      "private": {"nonce": "<b64>", "ciphertext": "<b64>"}   # protected
                 | {"x25519_sk": "<b64>", "mlkem_dk": "<b64>"}  # unprotected
    }

Every field except ``private`` is authenticated: the canonical JSON encoding
of those fields is used as the AES-GCM associated data of the wrapped private
half. Swapping the public key or downgrading the scrypt parameters therefore
makes the file fail to open instead of failing silently.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import kem
from .errors import DecryptionError, KeyfileError, PolicyError

__all__ = [
    "PublicKey",
    "KeyPair",
    "generate_keypair",
    "save_keypair",
    "load_keypair",
    "save_public_key",
    "load_public_key",
    "keyfile_info",
    "KEYFILE_FORMAT",
    "KEYFILE_VERSION",
    "SCRYPT_N",
    "SCRYPT_R",
    "SCRYPT_P",
    # Both ends of every bound, so a caller that wants to know what this package
    # will open can read it rather than guess it. Exporting only the maxima left
    # the floor invisible.
    "SCRYPT_MIN_N",
    "SCRYPT_MAX_N",
    "SCRYPT_MIN_R",
    "SCRYPT_MAX_R",
    "SCRYPT_MIN_P",
    "SCRYPT_MAX_P",
]

KEYFILE_FORMAT = "cognis-pqc-store/keyfile"
KEYFILE_VERSION = 2
SUITE_NAME = "x25519+ml-kem-768"

X25519_LEN = 32

# scrypt parameters for the passphrase wrap. n * r * 128 = 128 MiB at these
# values, in the range current guidance asks for and well above the 32 MiB an
# earlier internal version used. It costs roughly a second per derivation,
# which is the point: that second is charged to every guess an offline attacker
# makes against a stolen key file.
#
# The parameters actually used are written into the key file and authenticated
# as associated data, so raising this default does not strand existing files:
# a key file written at 2**15 still opens, at 2**15, because the reader takes
# the cost from the file rather than from this constant. Callers who need a
# cheaper wrap (tests, embedded targets) pass `scrypt_n` explicitly.
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_SALT_LEN = 16

# Bounds on the scrypt parameters, applied identically when reading and when
# writing. Bounding `n` alone is not enough, because none of the three costs is
# paid by whoever wrote the file: `r = 4096` asks scrypt for gigabytes of RAM
# (MemoryError, or the OOM killer picking a process), and `p = 4096` simply
# never returns. Both are reachable by anyone who can hand you a key file, so
# all three are checked before a single byte of work is done.
SCRYPT_MIN_N = 2 ** 14
SCRYPT_MAX_N = 2 ** 22
SCRYPT_MIN_R = 1
SCRYPT_MAX_R = 32
SCRYPT_MIN_P = 1
SCRYPT_MAX_P = 16
# scrypt's memory is 128 * n * r bytes. The individual bounds above still admit
# silly combinations (n = 2**22 together with r = 32 is 16 GiB), so the product
# is bounded too. The shipped default, 2**17 * 8, is 128 MiB.
SCRYPT_MAX_MEMORY = 2 * 1024 ** 3

_WRAP_INFO = b"cognis-pqc-store/v2/keyfile-wrap"


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise KeyfileError("key file field is not a base64 string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001 - message must stay generic
        raise KeyfileError("key file field is not valid base64") from exc


def _check_len(name: str, raw: bytes, expected: int) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise KeyfileError(f"{name}: expected bytes")
    if len(raw) != expected:
        raise KeyfileError(f"{name}: expected {expected} bytes, got {len(raw)}")
    return bytes(raw)


@dataclass(frozen=True, repr=False)
class PublicKey:
    """The public half. Safe to copy, publish and log."""

    x25519_pk: bytes
    mlkem_ek: Optional[bytes] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "x25519_pk", _check_len("x25519_pk", self.x25519_pk, X25519_LEN))
        if self.mlkem_ek is not None:
            object.__setattr__(
                self,
                "mlkem_ek",
                _check_len("mlkem_ek", self.mlkem_ek, kem.ML_KEM_768_EK_LEN),
            )

    @property
    def has_pq(self) -> bool:
        return self.mlkem_ek is not None

    def fingerprint(self) -> str:
        """Stable short identifier: first 16 bytes of SHA-256 over both public keys."""
        digest = sha256(b"cognis-pqc-store/v2/fpr" + self.x25519_pk + (self.mlkem_ek or b"")).digest()
        return digest[:16].hex()

    def to_dict(self) -> Dict[str, str]:
        out = {"x25519_pk": _b64e(self.x25519_pk)}
        if self.mlkem_ek is not None:
            out["mlkem_ek"] = _b64e(self.mlkem_ek)
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PublicKey":
        if not isinstance(data, dict) or "x25519_pk" not in data:
            raise KeyfileError("public key block is missing x25519_pk")
        ek = data.get("mlkem_ek")
        return cls(_b64d(data["x25519_pk"]), _b64d(ek) if ek else None)

    def __repr__(self) -> str:
        return f"PublicKey(fingerprint={self.fingerprint()}, pq={self.has_pq})"

    __str__ = __repr__


@dataclass(frozen=True, repr=False, eq=False)
class KeyPair:
    """Public and private halves.

    ``__repr__`` and ``__str__`` never render private material, so a stray
    ``print(keypair)``, ``logging.info("%s", keypair)`` or a traceback that
    formats locals cannot leak a key.
    """

    x25519_sk: bytes
    x25519_pk: bytes
    mlkem_ek: Optional[bytes] = None
    mlkem_dk: Optional[bytes] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "x25519_sk", _check_len("x25519_sk", self.x25519_sk, X25519_LEN))
        object.__setattr__(self, "x25519_pk", _check_len("x25519_pk", self.x25519_pk, X25519_LEN))
        if (self.mlkem_ek is None) != (self.mlkem_dk is None):
            raise KeyfileError("ML-KEM key halves must be present or absent together")
        if self.mlkem_ek is not None:
            object.__setattr__(
                self, "mlkem_ek", _check_len("mlkem_ek", self.mlkem_ek, kem.ML_KEM_768_EK_LEN)
            )
            object.__setattr__(
                self, "mlkem_dk", _check_len("mlkem_dk", self.mlkem_dk, kem.ML_KEM_768_DK_LEN)
            )

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self.x25519_pk, self.mlkem_ek)

    @property
    def has_pq(self) -> bool:
        return self.mlkem_dk is not None

    def fingerprint(self) -> str:
        return self.public_key.fingerprint()

    def __repr__(self) -> str:
        return (
            f"KeyPair(fingerprint={self.fingerprint()}, pq={self.has_pq}, "
            f"private=<redacted>)"
        )

    __str__ = __repr__


def generate_keypair(
    *,
    allow_classical_fallback: bool = False,
    require_constant_time_kem: bool = False,
) -> KeyPair:
    """Generate a fresh hybrid key pair.

    :param allow_classical_fallback: if no ML-KEM provider is installed,
        produce an X25519-only pair instead of raising. Off by default: a
        package called *pqc-store* should not quietly hand back a key that
        has no post-quantum half.
    :param require_constant_time_kem: refuse a pure-Python KEM provider.
    """
    x_sk = X25519PrivateKey.generate()
    x_pk = x_sk.public_key().public_bytes_raw()
    if allow_classical_fallback and not kem.available():
        return KeyPair(x_sk.private_bytes_raw(), x_pk)
    backend = kem.get_backend(require_constant_time=require_constant_time_kem)
    ek, dk = backend.keygen()
    return KeyPair(x_sk.private_bytes_raw(), x_pk, ek, dk)


def _meta(public: PublicKey, protection: str, kdf: Optional[dict]) -> Dict[str, Any]:
    meta: Dict[str, Any] = {
        "format": KEYFILE_FORMAT,
        "version": KEYFILE_VERSION,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "suite": SUITE_NAME if public.has_pq else "x25519",
        "protection": protection,
        "public": public.to_dict(),
    }
    if kdf is not None:
        meta["kdf"] = kdf
    return meta


def _canonical(meta: Dict[str, Any]) -> bytes:
    """Deterministic encoding of the authenticated metadata.

    Used as AES-GCM associated data. Any new top-level key added to the file
    in a future version must go through here too, or the binding weakens.
    """
    return _WRAP_INFO + json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _check_scrypt_params(n: int, r: int, p: int) -> None:
    """Refuse parameters that are too weak, too expensive, or simply unusable.

    Runs before scrypt is called, on both paths, so a hostile or corrupt key
    file produces a :class:`KeyfileError` rather than a multi-gigabyte
    allocation, a process that never returns, or a traceback from deep inside
    the KDF.
    """
    if n < SCRYPT_MIN_N or n > SCRYPT_MAX_N or n & (n - 1):
        raise KeyfileError(
            "scrypt n out of the accepted range: expected a power of two between "
            f"{SCRYPT_MIN_N} and {SCRYPT_MAX_N}, got {n}"
        )
    if r < SCRYPT_MIN_R or r > SCRYPT_MAX_R:
        raise KeyfileError(
            f"scrypt r out of the accepted range: expected {SCRYPT_MIN_R}..{SCRYPT_MAX_R}, got {r}"
        )
    if p < SCRYPT_MIN_P or p > SCRYPT_MAX_P:
        raise KeyfileError(
            f"scrypt p out of the accepted range: expected {SCRYPT_MIN_P}..{SCRYPT_MAX_P}, got {p}"
        )
    if 128 * n * r > SCRYPT_MAX_MEMORY:
        raise KeyfileError(
            "scrypt parameters ask for more memory than this package will allocate: "
            f"128 * n * r is {128 * n * r} bytes, the limit is {SCRYPT_MAX_MEMORY}"
        )


def _coerce_scrypt_params(n: Any, r: Any, p: Any) -> tuple:
    try:
        return int(n), int(r), int(p)
    except (TypeError, ValueError) as exc:
        raise KeyfileError("malformed scrypt parameters") from exc


def _derive_wrap_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise PolicyError("passphrase must be a non-empty string")
    _check_scrypt_params(n, r, p)
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def _check_keypair_binding(keypair: "KeyPair") -> None:
    """Verify that the public half really belongs to the private half.

    An unprotected key file has nothing binding its two halves together: the
    private block is in the clear and the public block is next to it, so anyone
    who can write the file can leave a public key that is not the one the
    private key produces. Nothing would notice. The fingerprint would be a
    stranger's, ``save_public_key`` would hand that stranger's key to whoever
    encrypts for you, and the resulting containers would never open.

    Both halves are therefore re-derived from the private key and compared.
    X25519 by public-key derivation; ML-KEM-768 by the encapsulation key that
    FIPS 203 embeds inside every decapsulation key, which needs no provider.

    The ML-KEM half is checked twice, and the order matters. First the
    decapsulation key is checked against itself -- FIPS 203 also embeds
    ``H(ek)``, so a ``dk`` whose ``ek`` region was edited is detectable on its
    own. Only then is that embedded ``ek`` compared with the file's public
    block. Without the first check, editing ``dk``'s ``ek`` region *and* the
    public block to match would pass: both sides of the comparison come from the
    same file, and an attacker who can write one can write the other. The stored
    hash is the part that does not move with them.
    """
    try:
        derived_pk = X25519PrivateKey.from_private_bytes(keypair.x25519_sk).public_key()
    except Exception as exc:  # noqa: BLE001 - message must stay generic
        raise KeyfileError("x25519 private key is not a valid X25519 scalar") from exc
    if derived_pk.public_bytes_raw() != keypair.x25519_pk:
        raise KeyfileError(
            "key file is inconsistent: the X25519 public key is not the one this "
            "private key produces"
        )
    if keypair.mlkem_dk is None or keypair.mlkem_ek is None:
        return
    try:
        embedded_ek = kem.check_dk_consistency(keypair.mlkem_dk)
    except ValueError as exc:
        raise KeyfileError(f"key file is inconsistent: {exc}") from exc
    if embedded_ek != keypair.mlkem_ek:
        raise KeyfileError(
            "key file is inconsistent: the ML-KEM-768 encapsulation key is not the one "
            "embedded in this decapsulation key"
        )


def save_keypair(
    keypair: KeyPair,
    path: str,
    *,
    passphrase: Optional[str] = None,
    scrypt_n: int = SCRYPT_N,
    scrypt_r: int = SCRYPT_R,
    scrypt_p: int = SCRYPT_P,
) -> None:
    """Write a key file atomically.

    With ``passphrase`` the private half is wrapped with AES-256-GCM under a
    scrypt-derived key. Without one the private half is written in the clear:
    the file itself is then the only secret, so it must live on an encrypted
    volume with restrictive permissions.

    :raises KeyfileError: the two halves of ``keypair`` do not belong together,
        or the scrypt parameters are outside the range :func:`load_keypair`
        accepts. The second check is the important one: writing a file this
        package would then refuse to open is worse than refusing to write it.
    """
    _check_keypair_binding(keypair)
    private: Dict[str, str]
    if passphrase is None:
        meta = _meta(keypair.public_key, "none", None)
        private = {"x25519_sk": _b64e(keypair.x25519_sk)}
        if keypair.mlkem_dk is not None:
            private["mlkem_dk"] = _b64e(keypair.mlkem_dk)
    else:
        scrypt_n, scrypt_r, scrypt_p = _coerce_scrypt_params(scrypt_n, scrypt_r, scrypt_p)
        _check_scrypt_params(scrypt_n, scrypt_r, scrypt_p)
        salt = os.urandom(SCRYPT_SALT_LEN)
        kdf = {"name": "scrypt", "n": scrypt_n, "r": scrypt_r, "p": scrypt_p, "salt": _b64e(salt)}
        meta = _meta(keypair.public_key, "passphrase", kdf)
        wrap_key = _derive_wrap_key(passphrase, salt, scrypt_n, scrypt_r, scrypt_p)
        inner = {"x25519_sk": _b64e(keypair.x25519_sk)}
        if keypair.mlkem_dk is not None:
            inner["mlkem_dk"] = _b64e(keypair.mlkem_dk)
        nonce = os.urandom(12)
        blob = AESGCM(wrap_key).encrypt(
            nonce, json.dumps(inner, sort_keys=True).encode("utf-8"), _canonical(meta)
        )
        private = {"nonce": _b64e(nonce), "ciphertext": _b64e(blob)}

    document = dict(meta)
    document["private"] = private
    _atomic_write_json(path, document)


def _atomic_write_json(path: str, document: Dict[str, Any]) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".keyfile-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        # Best effort. On Windows only the read-only bit is affected, so the
        # real protection there is NTFS ACLs plus a passphrase.
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_document(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except FileNotFoundError as exc:
        raise KeyfileError(f"key file not found: {path}") from exc
    except (OSError, ValueError) as exc:
        raise KeyfileError("key file is not readable JSON") from exc
    if not isinstance(document, dict):
        raise KeyfileError("key file is not a JSON object")
    if document.get("format") != KEYFILE_FORMAT:
        raise KeyfileError("not a cognis-pqc-store key file")
    if document.get("version") != KEYFILE_VERSION:
        raise KeyfileError(f"unsupported key file version: {document.get('version')!r}")
    return document


def save_public_key(public: PublicKey, path: str) -> None:
    """Write a public-only key file. Safe to hand to whoever encrypts for you."""
    _atomic_write_json(path, _meta(public, "public-only", None))


def load_public_key(path: str) -> PublicKey:
    """Read only the public half, from a full or a public-only key file.

    Never needs a passphrase: the public block is not encrypted.
    """
    return PublicKey.from_dict(_read_document(path).get("public", {}))


def keyfile_info(path: str) -> Dict[str, Any]:
    """Metadata about a key file. Contains no secret material."""
    document = _read_document(path)
    public = PublicKey.from_dict(document.get("public", {}))
    info = {
        "path": os.path.abspath(path),
        "version": document.get("version"),
        "suite": document.get("suite"),
        "protection": document.get("protection"),
        "created_utc": document.get("created_utc"),
        "fingerprint": public.fingerprint(),
        "has_pq": public.has_pq,
    }
    kdf = document.get("kdf")
    if isinstance(kdf, dict):
        info["kdf"] = {k: kdf.get(k) for k in ("name", "n", "r", "p")}
    return info


def load_keypair(path: str, *, passphrase: Optional[str] = None) -> KeyPair:
    """Read a key file and return the full pair.

    :raises KeyfileError: the file is malformed, a passphrase is required and
        was not supplied, the scrypt parameters are outside the accepted range,
        or the public half in the file is not the one the private half
        produces.
    :raises DecryptionError: the passphrase is wrong, or the file was tampered
        with (including any change to the public key or the scrypt parameters).
    """
    document = _read_document(path)
    public = PublicKey.from_dict(document.get("public", {}))
    protection = document.get("protection")
    private = document.get("private")
    if not isinstance(private, dict):
        raise KeyfileError("key file has no private block")

    if protection == "none":
        if passphrase is not None:
            raise KeyfileError("this key file is not passphrase-protected")
        inner = private
    elif protection == "passphrase":
        if passphrase is None:
            raise KeyfileError("this key file is passphrase-protected; supply a passphrase")
        kdf = document.get("kdf")
        if not isinstance(kdf, dict) or kdf.get("name") != "scrypt":
            raise KeyfileError("unsupported or missing key derivation parameters")
        try:
            raw_n, raw_r, raw_p, raw_salt = kdf["n"], kdf["r"], kdf["p"], kdf["salt"]
        except KeyError as exc:
            raise KeyfileError("malformed scrypt parameters") from exc
        n, r, p = _coerce_scrypt_params(raw_n, raw_r, raw_p)
        # Before the salt is even decoded: these three numbers come from the
        # file, and a bad one costs memory or time rather than an exception.
        _check_scrypt_params(n, r, p)
        wrap_key = _derive_wrap_key(passphrase, _b64d(raw_salt), n, r, p)
        meta = {k: v for k, v in document.items() if k != "private"}
        try:
            plain = AESGCM(wrap_key).decrypt(
                _b64d(private["nonce"]), _b64d(private["ciphertext"]), _canonical(meta)
            )
        except InvalidTag as exc:
            raise DecryptionError(
                "could not open the key file: wrong passphrase, or the file was modified"
            ) from exc
        except KeyError as exc:
            raise KeyfileError("private block is missing nonce or ciphertext") from exc
        try:
            inner = json.loads(plain.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise KeyfileError("wrapped private block is not valid JSON") from exc
        if not isinstance(inner, dict):
            raise KeyfileError("wrapped private block is not a JSON object")
    else:
        raise KeyfileError(f"unknown protection mode: {protection!r}")

    if "x25519_sk" not in inner:
        raise KeyfileError("private block is missing x25519_sk")
    mlkem_dk = _b64d(inner["mlkem_dk"]) if inner.get("mlkem_dk") else None
    if (mlkem_dk is None) != (public.mlkem_ek is None):
        raise KeyfileError("key file mixes an ML-KEM public key with no private key, or vice versa")
    keypair = KeyPair(_b64d(inner["x25519_sk"]), public.x25519_pk, public.mlkem_ek, mlkem_dk)
    # The AEAD binding already ties the public block to the private one on a
    # passphrase-protected file. An unprotected file has no such binding, so
    # the halves are checked against each other here for both.
    _check_keypair_binding(keypair)
    return keypair
