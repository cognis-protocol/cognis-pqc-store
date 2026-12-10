# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""The liboqs-python import guard.

``import oqs`` without a loadable liboqs makes liboqs-python try to download
(``git clone``) and build liboqs inside the import, and raise ``SystemExit`` if
that fails. Neither may happen inside a host process: with no library present
``oqs`` is not imported at all, and a ``SystemExit`` that still escapes the
import becomes a recorded reason and a fallback, never a process exit. The
import must also leave stdout alone, or ``--json`` output stops being JSON.

These tests run the same on a machine with or without liboqs-python installed:
the module lookup and the library loader are replaced, nothing is downloaded,
built or loaded.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest

from cognis_pqc_store import InsecureKemWarning, kem


class _Spec:
    """Stand-in for ``importlib.util.find_spec('oqs')`` finding the package."""

    name = "oqs"


@pytest.fixture(autouse=True)
def _fresh_resolution(monkeypatch):
    kem.reset_cache()
    monkeypatch.delitem(sys.modules, "oqs", raising=False)
    monkeypatch.delenv("OQS_SHA256", raising=False)
    # Any attempt at the clone/CMake/compiler path fails the test loudly.
    def _no_subprocess(*args, **kwargs):  # pragma: no cover - must never run
        raise AssertionError(f"subprocess started during provider resolution: {args!r}")

    monkeypatch.setattr(subprocess, "run", _no_subprocess)
    monkeypatch.setattr(subprocess, "Popen", _no_subprocess)
    yield
    kem.reset_cache()


def _resolve_recording():
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        info = kem.backend_info()
    return info, [w for w in caught if issubclass(w.category, InsecureKemWarning)]


def test_pinned_install_path_is_the_only_place_looked_at(monkeypatch, tmp_path):
    monkeypatch.setenv("OQS_INSTALL_PATH", str(tmp_path))
    foreign = str(tmp_path.parent / "elsewhere" / "oqs.dll")
    monkeypatch.setattr(kem.ctypes.util, "find_library", lambda name: foreign)
    candidates = kem._liboqs_candidates()
    assert candidates and all(str(p).startswith(str(tmp_path)) for p in candidates)
    problem = kem._liboqs_library_problem()
    assert problem is not None and "OQS_INSTALL_PATH" in problem
    # P2-1: the reason reaches status APIs, so it never names the path.
    assert str(tmp_path) not in problem and str(Path.home()) not in problem


def test_relative_install_path_is_refused(monkeypatch):
    monkeypatch.setenv("OQS_INSTALL_PATH", "relative_oqs")
    problem = kem._liboqs_library_problem()
    assert problem and "absolute" in problem


def _fake_oqs(loaded_from):
    return SimpleNamespace(native=lambda: SimpleNamespace(_name=str(loaded_from)))


def _pinned_lib(tmp_path, content=b"pinned liboqs build"):
    lib = kem._local_library_paths(tmp_path)[0]
    lib.parent.mkdir(parents=True, exist_ok=True)
    lib.write_bytes(content)
    return lib


def test_library_loaded_from_outside_the_pin_is_rejected(monkeypatch, tmp_path):
    pin = tmp_path / "pin"
    _pinned_lib(pin)
    foreign = _pinned_lib(tmp_path / "foreign")
    monkeypatch.setenv("OQS_INSTALL_PATH", str(pin))
    monkeypatch.setattr(kem.importlib.util, "find_spec", lambda name, *a: _Spec())
    monkeypatch.setattr(kem, "_liboqs_library_problem", lambda: None)
    monkeypatch.setattr(kem, "_import_oqs_quietly", lambda: _fake_oqs(foreign))

    info, _ = _resolve_recording()
    assert info["provider"] != "liboqs-python"
    assert "outside OQS_INSTALL_PATH" in info["liboqs_error"]
    assert str(tmp_path) not in info["note"]
    assert info["constant_time_expected"] is True and info["degraded"] is True


def test_pinned_sha256_is_enforced(monkeypatch, tmp_path):
    lib = _pinned_lib(tmp_path)
    monkeypatch.setenv("OQS_INSTALL_PATH", str(tmp_path))
    good = hashlib.sha256(lib.read_bytes()).hexdigest()
    # 1) digest from the environment
    monkeypatch.setenv("OQS_SHA256", good.upper())
    assert kem._verify_pinned_library(_fake_oqs(lib)) is None
    monkeypatch.setenv("OQS_SHA256", "0" * 64)
    problem = kem._verify_pinned_library(_fake_oqs(lib))
    assert problem and "SHA-256" in problem and str(tmp_path) not in problem
    # 2) digest from the SHA256 file next to the library
    monkeypatch.delenv("OQS_SHA256")
    (tmp_path / "SHA256").write_text(good + "  bin/oqs.dll\n", encoding="ascii")
    assert kem._verify_pinned_library(_fake_oqs(lib)) is None
    (tmp_path / "SHA256").write_text("f" * 64 + "\n", encoding="ascii")
    assert "SHA-256" in kem._verify_pinned_library(_fake_oqs(lib))
    # 3) through resolution: mismatch falls back
    monkeypatch.setattr(kem.importlib.util, "find_spec", lambda name, *a: _Spec())
    monkeypatch.setattr(kem, "_liboqs_library_problem", lambda: None)
    monkeypatch.setattr(kem, "_import_oqs_quietly", lambda: _fake_oqs(lib))
    info, _ = _resolve_recording()
    assert info["provider"] != "liboqs-python" and "SHA-256" in info["liboqs_error"]


def test_exception_text_is_scrubbed_of_paths(monkeypatch, tmp_path):
    monkeypatch.setenv("OQS_INSTALL_PATH", str(tmp_path))
    text = kem._describe_exception(OSError(f"cannot open {tmp_path}\\bin\\oqs.dll in {Path.home()}"))
    assert str(tmp_path) not in text and str(Path.home()) not in text


def test_not_degraded_without_a_pin(monkeypatch, tmp_path):
    monkeypatch.delenv("OQS_INSTALL_PATH", raising=False)
    monkeypatch.setattr(kem.importlib.util, "find_spec", lambda name, *a: None)
    info, _ = _resolve_recording()
    assert info["constant_time_expected"] is False and info["degraded"] is False


def test_missing_library_means_oqs_is_never_imported(monkeypatch, tmp_path):
    monkeypatch.setenv("OQS_INSTALL_PATH", str(tmp_path))  # empty: no bin/, no lib/
    monkeypatch.setattr(kem.ctypes.util, "find_library", lambda name: None)
    monkeypatch.setattr(kem.importlib.util, "find_spec", lambda name, *a: _Spec())

    def _must_not_import():  # pragma: no cover - must never run
        raise AssertionError("oqs imported although no liboqs library is loadable")

    monkeypatch.setattr(kem, "_import_oqs_quietly", _must_not_import)

    info, insecure = _resolve_recording()
    assert "oqs" not in sys.modules
    assert info["provider"] != "liboqs-python"
    assert "liboqs shared library not found" in info["liboqs_error"]
    assert str(tmp_path) not in info["note"]
    assert info["degraded"] is True  # pinned install expected, not loaded -> NOTE
    if info["provider"] == "kyber-py":
        assert info["constant_time"] is False
        assert insecure and "liboqs shared library not found" in str(insecure[0].message)


def test_system_exit_from_the_import_becomes_a_fallback(monkeypatch):
    monkeypatch.setattr(kem.importlib.util, "find_spec", lambda name, *a: _Spec())
    monkeypatch.setattr(kem, "_liboqs_library_problem", lambda: None)

    def _exits():
        raise SystemExit("Could not load liboqs shared library")

    monkeypatch.setattr(kem, "_import_oqs_quietly", _exits)

    info, insecure = _resolve_recording()  # would end the test run if not caught
    assert info["provider"] != "liboqs-python"
    assert info["liboqs_error"].startswith("SystemExit: Could not load liboqs")
    assert info["liboqs_error"] in info["note"]
    if info["provider"] == "kyber-py":
        assert insecure


def test_keyboard_interrupt_is_not_swallowed(monkeypatch):
    monkeypatch.setattr(kem.importlib.util, "find_spec", lambda name, *a: _Spec())
    monkeypatch.setattr(kem, "_liboqs_library_problem", lambda: None)

    def _interrupted():
        raise KeyboardInterrupt

    monkeypatch.setattr(kem, "_import_oqs_quietly", _interrupted)
    with pytest.raises(KeyboardInterrupt):
        kem.backend_info()


def test_quiet_import_keeps_stdout_clean(monkeypatch, tmp_path, capsys):
    # A fake ``oqs`` that behaves like liboqs-python's logging on import.
    pkg = tmp_path / "oqs"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(
        "import logging, sys\n"
        "log = logging.getLogger('oqs.oqs')\n"
        "log.setLevel(logging.INFO)\n"
        "log.addHandler(logging.StreamHandler(sys.stdout))\n"
        "log.info('liboqs-python faulthandler is disabled')\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    logger = kem.logging.getLogger("oqs.oqs")
    saved = (list(logger.handlers), logger.level, logger.disabled)
    try:
        module = kem._import_oqs_quietly()
        assert module.__file__.startswith(str(tmp_path))
        logger.info("later record")  # handler to stdout was detached
        assert capsys.readouterr().out == ""
        assert not logger.disabled
        assert not any(getattr(h, "stream", None) is sys.stdout for h in logger.handlers)
    finally:
        sys.modules.pop("oqs", None)
        logger.handlers[:] = saved[0]
        logger.setLevel(saved[1])
        logger.disabled = saved[2]
