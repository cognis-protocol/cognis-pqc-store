# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Provider resolution: what it reports, what it warns about, what it refuses.

The failure mode under test is the quiet one. Someone installs the ``liboqs``
extra, its C build fails on their machine, the package falls through to the
educational pure-Python KEM, and nothing anywhere says so. That is exactly the
kind of downgrade this package exists to make impossible, so it is checked
three ways: the reason is kept and reported, a warning is emitted once, and a
caller who asked for a constant-time provider gets an exception rather than a
weaker one.
"""

from __future__ import annotations

import warnings

import pytest

from cognis_pqc_store import (
    InsecureKemWarning,
    KemUnavailableError,
    PolicyError,
    decrypt,
    encrypt,
    generate_keypair,
    inspect_container,
    kem,
    kem_backend_info,
)

# Every message that mentions the weak provider has to carry the fix.
INSTALL_MARKER = "cognis-pqc-store[liboqs]"


def _info() -> dict:
    """Resolve the provider without letting its one-time warning escape."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", InsecureKemWarning)
        return kem_backend_info()


def _require_weak_provider() -> dict:
    info = _info()
    if not info["available"]:
        pytest.skip("no ML-KEM-768 provider is installed at all")
    if info["constant_time"]:
        pytest.skip(f"{info['provider']} is constant time; nothing to warn about")
    return info


def test_backend_info_always_carries_a_note_and_the_liboqs_verdict():
    info = _info()
    assert set(info) >= {
        "available",
        "provider",
        "algorithm",
        "constant_time",
        "liboqs_error",
        "note",
    }
    assert isinstance(info["note"], str) and info["note"].strip()


def test_the_reason_liboqs_was_not_used_is_kept_and_reported():
    info = _info()
    if info["provider"] == "liboqs-python":
        assert info["liboqs_error"] is None
        pytest.skip("liboqs-python is active; there is no fallback to explain")

    # Anything else means liboqs was tried and did not work. The import error
    # is the single most useful piece of diagnostics here, so it is preserved
    # verbatim and repeated inside the human-readable note.
    assert info["constant_time"] is False
    assert info["liboqs_error"], "the reason liboqs was not used must be recorded"
    assert info["liboqs_error"] in info["note"]
    assert INSTALL_MARKER in info["note"]
    assert "CMake" in info["note"]


def test_a_non_constant_time_provider_warns_exactly_once():
    _require_weak_provider()

    kem.reset_cache()
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            kem.available()
            kem.backend_info()
            kem.get_backend()
            kem.available()
        raised = [w for w in caught if issubclass(w.category, InsecureKemWarning)]
        assert len(raised) == 1, "one warning per process, not one per call"
        message = str(raised[0].message)
        assert "not constant time" in message.lower()
        assert INSTALL_MARKER in message
    finally:
        # Leave the cache resolved and already-warned, so no later test in the
        # session is surprised by a warning this one armed.
        kem.reset_cache()
        _info()


def test_reset_cache_re_arms_the_warning():
    """Only tests reset the cache, and they must get a repeatable warning."""
    _require_weak_provider()

    try:
        for _ in range(2):
            kem.reset_cache()
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                kem.available()
            assert [w for w in caught if issubclass(w.category, InsecureKemWarning)]
    finally:
        kem.reset_cache()
        _info()


def test_error_filter_raises_on_every_call_not_only_the_first():
    """A caller who escalates the warning to an exception must see it every time.

    Regression test: ``_cache["warned"]`` must be set only *after*
    ``warnings.warn`` returns. If it were set first, ``simplefilter("error",
    ...)`` -- which raises at the ``warn`` call itself -- would still leave the
    flag armed (the exception unwinds past a line that already ran), so only
    the first call would ever raise and every call after it would silently
    proceed on the insecure backend instead of raising again.
    """
    _require_weak_provider()

    kem.reset_cache()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", InsecureKemWarning)
            with pytest.raises(InsecureKemWarning):
                kem.available()
            with pytest.raises(InsecureKemWarning):
                kem.available()
    finally:
        kem.reset_cache()
        _info()


def test_require_constant_time_refuses_the_pure_python_provider():
    info = _info()
    if info["constant_time"]:
        pytest.skip(f"{info['provider']} is constant time; nothing to refuse")

    expected = PolicyError if info["available"] else KemUnavailableError
    with pytest.raises(expected) as excinfo:
        kem.get_backend(require_constant_time=True)

    message = str(excinfo.value)
    assert INSTALL_MARKER in message, "the error must say how to fix it"
    assert "CMake" in message
    if info["available"]:
        assert info["provider"] in message


def test_require_constant_time_kem_reaches_the_public_api():
    """The policy has to hold where callers actually stand, not only in kem.py."""
    info = _require_weak_provider()
    assert info["provider"]  # resolved, weak, and reported as such

    with pytest.raises(PolicyError):
        generate_keypair(require_constant_time_kem=True)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", InsecureKemWarning)
        recipient = generate_keypair().public_key
    with pytest.raises(PolicyError):
        encrypt(recipient, b"payload", require_constant_time_kem=True)


def test_a_weak_provider_still_works_when_the_caller_accepts_it():
    """Honesty is the requirement, not refusal: the default path must still run."""
    _require_weak_provider()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", InsecureKemWarning)
        pair = generate_keypair()
        blob = encrypt(pair.public_key, b"payload", aad=b"ctx")
    assert decrypt(pair, blob, aad=b"ctx") == b"payload"
    assert inspect_container(blob)["suite"].startswith("x25519+ml-kem-768")
