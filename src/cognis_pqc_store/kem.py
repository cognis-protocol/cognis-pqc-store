# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""ML-KEM-768 (FIPS 203) provider resolution.

Two providers are supported, in this order of preference:

1. ``liboqs-python`` (``import oqs``) -- bindings to the liboqs C library.
   This is the provider to use for anything real: the primitive is
   implemented in C and written to be constant time.
2. ``kyber-py`` (``import kyber_py``) -- a pure-Python implementation.
   Its own upstream documentation states plainly that it is an educational
   implementation, that it is **not** constant time, and that it should not
   be used for cryptographic applications. We therefore expose
   ``constant_time=False`` for it and let the caller refuse it via
   ``require_constant_time_kem=True``.

Nothing here hides which provider is in use, and nothing here falls back
silently. :func:`backend_info` is the honest answer -- it names the provider,
says whether it is constant time, and, when ``liboqs`` could not be loaded,
carries the reason it could not. On top of that, the first time a non
constant-time provider is resolved in a process, an :class:`InsecureKemWarning`
is emitted, and :func:`get_backend` with ``require_constant_time=True`` refuses
that provider outright.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import importlib
import importlib.util
import logging
import os
import platform
import sys
import threading
import warnings
from hashlib import sha3_256
from pathlib import Path
from typing import List, Optional, Tuple

from .errors import KemUnavailableError, PolicyError

__all__ = [
    "ML_KEM_768_EK_LEN",
    "ML_KEM_768_DK_LEN",
    "ML_KEM_768_CT_LEN",
    "ML_KEM_768_SS_LEN",
    "InsecureKemWarning",
    "KemBackend",
    "available",
    "backend_info",
    "check_dk_consistency",
    "ek_from_dk",
    "get_backend",
    "reset_cache",
]


class InsecureKemWarning(UserWarning):
    """The active ML-KEM provider is not constant time.

    Emitted once per process, the first time such a provider is resolved.
    Turn it into an error where that matters::

        warnings.simplefilter("error", InsecureKemWarning)

    or, better, pass ``require_constant_time_kem=True`` and get a
    :class:`~cognis_pqc_store.errors.PolicyError` you can catch.
    """


# FIPS 203, ML-KEM-768 parameter set. Lengths are validated everywhere the
# corresponding blobs cross a trust boundary.
ML_KEM_768_EK_LEN = 1184
ML_KEM_768_DK_LEN = 2400
ML_KEM_768_CT_LEN = 1088
ML_KEM_768_SS_LEN = 32

ALGORITHM = "ML-KEM-768"

# FIPS 203 fixes the encoding of a decapsulation key:
#
#     dk = dk_PKE || ek || H(ek) || z
#
# For ML-KEM-768 that is 1152 || 1184 || 32 || 32 = 2400 bytes, and H is
# SHA3-256. The encapsulation key is therefore a slice of the decapsulation key,
# recoverable without a provider and without any secret operation -- which is
# what lets a key file be checked for self-consistency (see
# keys._check_keypair_binding). The embedded H(ek) makes that check stronger
# than a slice comparison: it ties the ek half of dk to itself, so a dk whose
# ek region was edited is caught even when the file's public block was edited to
# match (see check_dk_consistency).
ML_KEM_768_DK_EK_OFFSET = 1152
ML_KEM_768_DK_HASH_OFFSET = 2336
ML_KEM_768_DK_HASH_LEN = 32

# Repeated in every message about the weak provider, so the fix is always one
# copy-paste away from wherever the user is reading.
INSTALL_HINT = (
    "Install the constant-time provider: `pip install cognis-pqc-store[liboqs]`. "
    "liboqs-python is a binding to the liboqs C library, so it needs that library "
    "present: on first import it will try to build it, which requires CMake and a C "
    "compiler, or you can install a prebuilt liboqs and point liboqs-python at it."
)

# How much of an import traceback message we are willing to repeat. Loader
# errors can be long and can name local paths; this is diagnostic text, not
# something to paste into a public issue without reading it first.
_ERROR_TEXT_LIMIT = 300


def _describe_exception(exc: BaseException) -> str:
    text = " ".join(f"{type(exc).__name__}: {exc}".split())
    # Reasons reach status APIs: do not let them carry the install or home path.
    for secret_path, label in (
        (os.environ.get("OQS_INSTALL_PATH"), "$OQS_INSTALL_PATH"),
        (str(Path.home()), "~"),
    ):
        if secret_path:
            text = text.replace(secret_path, label)
    if len(text) > _ERROR_TEXT_LIMIT:
        text = text[: _ERROR_TEXT_LIMIT - 3] + "..."
    return text


# --- liboqs-python import guard ---------------------------------------------
#
# ``import oqs`` is not a passive import. When liboqs-python cannot load the
# liboqs shared library it tries to *install* it, right there inside the import:
# it shells out to ``git clone`` (network), then CMake and a compiler, and when
# any of that fails it raises ``SystemExit`` -- which ``except Exception`` does
# not catch, so a host process (a web server resolving its at-rest provider)
# would simply exit. It also attaches a ``StreamHandler(sys.stdout)`` to its
# logger and logs a line on import, which corrupts any machine-readable output
# (``cognis-pqc status --json``).
#
# So the import is guarded: we only import ``oqs`` once we have ourselves loaded
# the same shared library liboqs-python would load, from the same places it
# looks, which is exactly the condition under which its auto-install never runs.
# Anything that still goes wrong, ``SystemExit`` included, becomes the recorded
# reason for falling back.

_OQS_LOGGER_NAME = "oqs.oqs"  # liboqs-python: logging.getLogger(__name__) in oqs/oqs.py


#
# Pinning. When ``OQS_INSTALL_PATH`` is set it is a *pin*, not a hint: it must be
# absolute, the library is looked for only there, and after the import we check
# that liboqs-python really loaded that file -- it consults the system library
# path *first*, so any ``oqs.dll`` on ``PATH`` would otherwise silently replace
# the vetted build -- and, when a digest is pinned (``OQS_SHA256``, or a
# ``SHA256`` file in the install directory), that the file hashes to it. Any
# mismatch is a fallback with a reason. Without ``OQS_INSTALL_PATH`` the
# liboqs-python defaults apply (system library path, then ``~/_oqs``).
#
# Reasons never contain filesystem paths: they travel into status APIs and UIs,
# and an install path usually carries a user name.

_ENV_INSTALL = "OQS_INSTALL_PATH"
_ENV_SHA256 = "OQS_SHA256"
_SHA256_FILE = "SHA256"


def _pinned_install_dir() -> Optional[Path]:
    configured = os.environ.get(_ENV_INSTALL)
    return Path(configured) if configured else None


def _local_library_paths(base: Path) -> List[Path]:
    system = platform.system()
    if system == "Windows":
        return [base / "bin" / "oqs.dll", base / "bin" / "liboqs.dll"]
    if system == "Darwin":
        return [base / "lib" / "liboqs.dylib"]
    return [base / "lib" / "liboqs.so", base / "lib64" / "liboqs.so"]


def _liboqs_candidates() -> List[Path]:
    """Libraries that may be loaded: the pinned install only, or liboqs-python's defaults."""
    pinned = _pinned_install_dir()
    if pinned is not None:
        return _local_library_paths(pinned)
    found: List[Path] = []
    for name in ("liboqs", "oqs"):
        try:
            hit = ctypes.util.find_library(name)
        except Exception:  # noqa: BLE001 - lookup failure just means "not found"
            hit = None
        if hit:
            found.append(Path(hit))
    return found + _local_library_paths(Path.home() / "_oqs")


def _load_library(path: Path) -> None:
    """Load ``path`` the way liboqs-python does. Raises ``OSError`` on failure."""
    loader = ctypes.WinDLL if platform.system() == "Windows" else ctypes.CDLL
    loader(str(path))


def _same_file(a, b) -> bool:
    try:
        return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(
            os.path.realpath(str(b))
        )
    except (OSError, ValueError):
        return False


def _pinned_sha256(base: Path) -> Optional[str]:
    """The pinned digest of the library: ``$OQS_SHA256``, else ``<install>/SHA256``."""
    value = os.environ.get(_ENV_SHA256)
    if not value:
        try:
            with open(base / _SHA256_FILE, encoding="ascii") as fh:
                value = fh.read()
        except (OSError, UnicodeDecodeError):
            return None
    value = value.strip().split()[0].lower() if value.strip() else ""
    return value or None


def _file_sha256(path) -> str:
    from hashlib import sha256

    digest = sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _liboqs_library_problem() -> Optional[str]:
    """``None`` when a liboqs shared library loads; otherwise why ``oqs`` is not imported."""
    pinned = _pinned_install_dir()
    if pinned is not None and not pinned.is_absolute():
        return f"{_ENV_INSTALL} must be an absolute path; liboqs-python was not imported"
    for path in _liboqs_candidates():
        try:
            _load_library(path)
        except OSError:
            continue
        return None
    where = _ENV_INSTALL if pinned is not None else (
        f"the system library path or ~/_oqs (set {_ENV_INSTALL} to a liboqs install)"
    )
    return (
        f"liboqs shared library not found under {where}; liboqs-python was not "
        "imported, because on import it would try to download and build liboqs itself"
    )


def _loaded_library_name(module) -> Optional[str]:
    native = getattr(module, "native", None)
    if native is None:
        native = getattr(sys.modules.get("oqs.oqs"), "native", None)
    try:
        return getattr(native(), "_name", None) if native is not None else None
    except Exception:  # noqa: BLE001 - unknown means "cannot verify"
        return None


def _verify_pinned_library(module) -> Optional[str]:
    """After import: ``None`` if liboqs came from the pinned install (and digest)."""
    pinned = _pinned_install_dir()
    if pinned is None:
        return None
    loaded = _loaded_library_name(module)
    if not loaded:
        return "could not determine which liboqs library liboqs-python loaded"
    expected = [p for p in _local_library_paths(pinned) if _same_file(p, loaded)]
    if not expected:
        return (
            f"liboqs-python loaded a liboqs library from outside {_ENV_INSTALL} "
            "(another copy on the system library path took precedence)"
        )
    want = _pinned_sha256(pinned)
    if want is None:
        return None
    try:
        have = _file_sha256(expected[0])
    except OSError:
        return "the pinned liboqs library could not be read to check its SHA-256"
    if have != want:
        return f"liboqs library SHA-256 does not match the pinned value ({_ENV_SHA256})"
    return None


def _import_oqs_quietly():
    """Import ``oqs`` without letting it write to stdout. Returns the module."""
    oqs_logger = logging.getLogger(_OQS_LOGGER_NAME)
    was_disabled = oqs_logger.disabled
    oqs_logger.disabled = True  # drops the import-time "faulthandler is disabled" line
    try:
        module = importlib.import_module("oqs")
    finally:
        # Detach the handler(s) liboqs-python points at stdout/stderr; its records
        # still propagate to the host application's own logging configuration.
        for handler in list(oqs_logger.handlers):
            stream = getattr(handler, "stream", None)
            if stream is not None and stream in (
                sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__
            ):
                oqs_logger.removeHandler(handler)
        oqs_logger.disabled = was_disabled
    return module


class KemBackend:
    """Adapter interface. Both concrete backends normalise to the same shape.

    ``encaps`` returns ``(shared_secret, ciphertext)`` -- note that liboqs
    returns them the other way round, which is exactly the kind of detail
    that belongs in an adapter and nowhere else.
    """

    provider = "none"
    constant_time = False

    def keygen(self) -> Tuple[bytes, bytes]:  # pragma: no cover - interface
        raise NotImplementedError

    def encaps(self, ek: bytes) -> Tuple[bytes, bytes]:  # pragma: no cover
        raise NotImplementedError

    def decaps(self, dk: bytes, ct: bytes) -> bytes:  # pragma: no cover
        raise NotImplementedError


class _OqsBackend(KemBackend):
    provider = "liboqs-python"
    constant_time = True

    _CANDIDATE_NAMES = ("ML-KEM-768", "Kyber768")

    def __init__(self, module, alg_name: str) -> None:
        self._oqs = module
        self._alg = alg_name

    @classmethod
    def try_load(cls) -> Tuple[Optional["_OqsBackend"], Optional[str]]:
        """Return ``(backend, reason_it_is_unavailable)``.

        The reason is kept and reported. A user who installed the ``liboqs``
        extra and still ended up on the pure-Python provider needs to be told
        why -- most often the C library did not build, and the traceback that
        said so was swallowed at import time.
        """
        oqs = sys.modules.get("oqs")
        if oqs is None:
            try:
                spec = importlib.util.find_spec("oqs")
            except (ImportError, ValueError) as exc:
                return None, _describe_exception(exc)
            if spec is None:
                return None, "ModuleNotFoundError: No module named 'oqs'"
            problem = _liboqs_library_problem()
            if problem is not None:
                return None, problem
            try:
                oqs = _import_oqs_quietly()
            except (Exception, SystemExit) as exc:  # noqa: BLE001 - SystemExit: see guard
                # KeyboardInterrupt/GeneratorExit are deliberately not caught.
                return None, _describe_exception(exc)
        problem = _verify_pinned_library(oqs)
        if problem is not None:
            return None, problem
        try:
            enabled = set(oqs.get_enabled_kem_mechanisms())
        except Exception:  # noqa: BLE001 - not fatal, try the names anyway
            enabled = set()
        reason: Optional[str] = None
        for name in cls._CANDIDATE_NAMES:
            if not enabled or name in enabled:
                try:
                    with oqs.KeyEncapsulation(name):
                        pass
                except Exception as exc:  # noqa: BLE001 - reported below
                    reason = f"{name} -> {_describe_exception(exc)}"
                    continue
                return cls(oqs, name), None
        return None, reason or (
            "liboqs-python imported, but no ML-KEM-768 mechanism is enabled in "
            "this liboqs build."
        )

    def keygen(self) -> Tuple[bytes, bytes]:
        with self._oqs.KeyEncapsulation(self._alg) as kem:
            ek = bytes(kem.generate_keypair())
            dk = bytes(kem.export_secret_key())
        return ek, dk

    def encaps(self, ek: bytes) -> Tuple[bytes, bytes]:
        with self._oqs.KeyEncapsulation(self._alg) as kem:
            ct, ss = kem.encap_secret(ek)
        return bytes(ss), bytes(ct)

    def decaps(self, dk: bytes, ct: bytes) -> bytes:
        with self._oqs.KeyEncapsulation(self._alg, bytes(dk)) as kem:
            return bytes(kem.decap_secret(ct))


class _KyberPyBackend(KemBackend):
    provider = "kyber-py"
    constant_time = False

    def __init__(self, ml_kem) -> None:
        self._kem = ml_kem

    @classmethod
    def try_load(cls) -> Tuple[Optional["_KyberPyBackend"], Optional[str]]:
        try:
            from kyber_py.ml_kem import ML_KEM_768  # type: ignore
        except Exception as exc:  # noqa: BLE001 - reported, not acted upon
            return None, _describe_exception(exc)
        return cls(ML_KEM_768), None

    def keygen(self) -> Tuple[bytes, bytes]:
        ek, dk = self._kem.keygen()
        return bytes(ek), bytes(dk)

    def encaps(self, ek: bytes) -> Tuple[bytes, bytes]:
        ss, ct = self._kem.encaps(bytes(ek))
        return bytes(ss), bytes(ct)

    def decaps(self, dk: bytes, ct: bytes) -> bytes:
        return bytes(self._kem.decaps(bytes(dk), bytes(ct)))


_cache: dict = {
    "resolved": False,
    "backend": None,
    "liboqs_error": None,
    "kyber_py_error": None,
    "warned": False,
}


def reset_cache() -> None:
    """Forget the resolved provider, including the one-time warning.

    Only useful in tests: after this the next resolution warns again.
    """
    _cache["resolved"] = False
    _cache["backend"] = None
    _cache["liboqs_error"] = None
    _cache["kyber_py_error"] = None
    _cache["warned"] = False


def _warn_once(backend: Optional[KemBackend]) -> None:
    """Say out loud, exactly once per process, that the KEM is not constant time.

    A silent downgrade is the failure mode this package exists to avoid: a
    caller who installed the ``liboqs`` extra, watched its C build fail, and
    got the educational pure-Python implementation instead has no other signal
    that anything changed.
    """
    if _cache["warned"] or backend is None or backend.constant_time:
        return
    reason = _cache["liboqs_error"]
    warnings.warn(
        f"cognis-pqc-store is using the {backend.provider!r} ML-KEM-768 provider, a "
        f"pure-Python implementation that is NOT constant time and whose own upstream "
        f"documentation says it should not be used for cryptographic applications. "
        f"Encryption still works and the data is still hybrid-protected, but timing "
        f"side channels are not defended against."
        + (f" liboqs-python was not usable here: {reason}." if reason else "")
        + f" {INSTALL_HINT}",
        InsecureKemWarning,
        stacklevel=3,
    )
    # Set only after warn() returns: if a caller has escalated this warning to
    # an exception (simplefilter("error", InsecureKemWarning)), warn() raises
    # right here and this line never runs, so the next call warns -- and
    # raises -- again instead of silently falling through as "already warned".
    _cache["warned"] = True


_resolve_lock = threading.RLock()


def _resolve() -> Optional[KemBackend]:
    # One resolution at a time: the guarded import toggles the oqs logger and
    # loads native code; two threads racing through it would undo each other.
    with _resolve_lock:
        if not _cache["resolved"]:
            backend, oqs_error = _OqsBackend.try_load()
            kyber_error = None
            if backend is None:
                backend, kyber_error = _KyberPyBackend.try_load()
            _cache["backend"] = backend
            _cache["liboqs_error"] = oqs_error
            _cache["kyber_py_error"] = kyber_error
            _cache["resolved"] = True
        _warn_once(_cache["backend"])
        return _cache["backend"]


def _constant_time_expected() -> bool:
    """The operator pinned a liboqs install, so a constant-time provider is expected."""
    return bool(os.environ.get("OQS_INSTALL_PATH"))


def ek_from_dk(dk: bytes) -> bytes:
    """Return the encapsulation key that FIPS 203 embeds in ``dk``.

    Pure byte handling: no provider is consulted, nothing is decapsulated, and
    the result is public material. Both supported providers emit standard
    FIPS 203 encodings -- ``liboqs`` through ``export_secret_key()`` and
    ``kyber-py`` through ``keygen()`` -- so if this ever stops matching the
    encapsulation key that came out of the same ``keygen`` call, the provider
    is not emitting the standard encoding and that is worth failing over
    rather than working around.

    :raises ValueError: ``dk`` is not an ML-KEM-768 decapsulation key length.
    """
    if not isinstance(dk, (bytes, bytearray, memoryview)):
        raise ValueError("decapsulation key must be bytes")
    dk = bytes(dk)
    if len(dk) != ML_KEM_768_DK_LEN:
        raise ValueError(
            f"decapsulation key must be {ML_KEM_768_DK_LEN} bytes, got {len(dk)}"
        )
    return dk[ML_KEM_768_DK_EK_OFFSET : ML_KEM_768_DK_EK_OFFSET + ML_KEM_768_EK_LEN]


def check_dk_consistency(dk: bytes) -> bytes:
    """Verify a decapsulation key against the hash it carries; return its ``ek``.

    FIPS 203 stores ``H(ek)`` inside ``dk`` (bytes 2336..2368 for ML-KEM-768,
    with ``H`` = SHA3-256) precisely so that a decapsulation key can be checked
    without a provider and without the secret half taking part in the decision.
    :func:`ek_from_dk` alone only *slices* those bytes out; it cannot tell an
    edited ``ek`` region from an authentic one, because it has nothing to compare
    against. Comparing the slice against the stored hash does, and that is the
    difference between catching a corrupted or doctored key file and handing the
    corrupted key to the KEM.

    Pure byte handling: no provider, no decapsulation, and both inputs to the
    comparison are public material. The check is therefore safe to run eagerly,
    on every load.

    :returns: the encapsulation key embedded in ``dk``.
    :raises ValueError: ``dk`` is the wrong length, or the encapsulation key it
        embeds does not hash to the digest it also embeds.
    """
    ek = ek_from_dk(dk)
    dk = bytes(dk)
    stored = dk[ML_KEM_768_DK_HASH_OFFSET : ML_KEM_768_DK_HASH_OFFSET + ML_KEM_768_DK_HASH_LEN]
    if sha3_256(ek).digest() != stored:
        raise ValueError(
            "the ML-KEM-768 decapsulation key is not self-consistent: the "
            "encapsulation key it embeds does not match the SHA3-256 digest "
            "embedded next to it (FIPS 203: dk = dk_PKE || ek || H(ek) || z). "
            "The key file is corrupt or was modified."
        )
    return ek


def available() -> bool:
    """True if some ML-KEM-768 provider could be loaded."""
    return _resolve() is not None


def backend_info() -> dict:
    """Honest description of the active provider. Safe to log and to show in a UI.

    ``liboqs_error`` and the tail of ``note`` carry the reason ``liboqs-python``
    could not be loaded, when there is one. That text comes from the import
    machinery, so it can name local paths: it is diagnostic output for the
    operator, not something to paste into a public issue unread.
    """
    backend = _resolve()
    oqs_error = _cache["liboqs_error"]
    kyber_error = _cache["kyber_py_error"]
    if backend is None:
        details = []
        if oqs_error:
            details.append(f"liboqs-python: {oqs_error}")
        if kyber_error:
            details.append(f"kyber-py: {kyber_error}")
        return {
            "available": False,
            "provider": None,
            "algorithm": ALGORITHM,
            "constant_time": False,
            "constant_time_expected": _constant_time_expected(),
            "degraded": _constant_time_expected(),
            "liboqs_error": oqs_error,
            "note": (
                "No ML-KEM-768 provider could be loaded, so there is no "
                "post-quantum protection: only classical X25519 is available, and "
                "encryption refuses to run unless you ask for it explicitly. "
                + (" ".join(details) + " " if details else "")
                + INSTALL_HINT
            ),
        }
    if backend.constant_time:
        note = "liboqs (C). Written to be constant time."
    else:
        note = (
            "kyber-py is a pure-Python, NOT constant-time implementation. Its "
            "upstream documentation states it is an educational resource and "
            "should not be used for cryptographic applications. Use it only "
            "where an attacker cannot measure your timing; prefer liboqs-python. "
            + (f"liboqs-python was not usable here: {oqs_error}. " if oqs_error else "")
            + INSTALL_HINT
        )
    return {
        "available": True,
        "provider": backend.provider,
        "algorithm": ALGORITHM,
        "constant_time": backend.constant_time,
        # True when OQS_INSTALL_PATH pins a liboqs install: a monitor should then
        # treat a non constant-time provider as a degradation (HEALTH: NOTE), not
        # as the normal state of a machine that never had liboqs.
        "constant_time_expected": _constant_time_expected(),
        "degraded": _constant_time_expected() and not backend.constant_time,
        "liboqs_error": oqs_error,
        "note": note,
    }


def get_backend(*, require_constant_time: bool = False) -> KemBackend:
    """Return the active provider, or raise.

    :raises KemUnavailableError: no provider is installed.
    :raises PolicyError: a provider is installed but is not constant time and
        the caller asked for one that is.
    """
    backend = _resolve()
    oqs_error = _cache["liboqs_error"]
    if backend is None:
        raise KemUnavailableError(
            "No ML-KEM-768 provider is installed, so this operation has no "
            "post-quantum half to work with. "
            + (f"liboqs-python was not usable here: {oqs_error}. " if oqs_error else "")
            + INSTALL_HINT
            + " A pure-Python fallback is also available (`pip install kyber-py`), but "
            "it is not constant time."
        )
    if require_constant_time and not backend.constant_time:
        raise PolicyError(
            f"require_constant_time_kem=True, but the active ML-KEM-768 provider is "
            f"{backend.provider!r}, a pure-Python implementation that is not constant "
            f"time. "
            + (f"liboqs-python was not usable here: {oqs_error}. " if oqs_error else "")
            + INSTALL_HINT
            + " Alternatively drop require_constant_time_kem if your threat model "
            "genuinely has no timing observer."
        )
    return backend
