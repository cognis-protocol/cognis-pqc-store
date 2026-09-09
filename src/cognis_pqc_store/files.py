# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""File encryption on top of the v2 stream format.

Files are processed chunk by chunk, so memory use is bounded by the chunk size
regardless of how large the file is, and the output is written to a temporary
file in the destination directory and then moved into place with
:func:`os.replace`. A reader therefore never observes a half-written result,
and a failure part-way through leaves no partial output behind.
"""

from __future__ import annotations

import os
import tempfile
from contextlib import contextmanager
from typing import Dict, Iterator, Optional

from .errors import FormatError, PolicyError
from .hybrid import (
    DEFAULT_CHUNK_SIZE,
    MODE_STREAM,
    TAG_LEN,
    read_header,
    stream_decryptor,
    stream_encryptor,
)
from .keys import KeyPair, PublicKey

__all__ = ["encrypt_file", "decrypt_file", "file_info", "SUGGESTED_SUFFIX"]

SUGGESTED_SUFFIX = ".pqc"


@contextmanager
def _atomic_output(path: str, overwrite: bool) -> Iterator:
    path = os.path.abspath(path)
    if os.path.exists(path) and not overwrite:
        raise PolicyError(f"refusing to overwrite an existing file: {path}")
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cognis-pqc-", suffix=".tmp", dir=directory)
    handle = os.fdopen(fd, "wb")
    try:
        yield handle
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            if not handle.closed:
                handle.close()
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise


def encrypt_file(
    source: str,
    destination: str,
    recipient: PublicKey,
    *,
    aad: bytes = b"",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overwrite: bool = False,
    allow_classical_fallback: bool = False,
    require_constant_time_kem: bool = False,
) -> Dict[str, object]:
    """Encrypt ``source`` into ``destination``. Returns a small report dict.

    ``aad`` is not stored in the file; the same value must be given to
    :func:`decrypt_file`. Binding the file's own path or an application id into
    it is a cheap way to stop a container being swapped for another one.
    """
    source = os.path.abspath(source)
    destination = os.path.abspath(destination)
    if source == destination:
        raise PolicyError("source and destination must differ")

    header_bytes, cipher = stream_encryptor(
        recipient,
        aad=aad,
        chunk_size=chunk_size,
        allow_classical_fallback=allow_classical_fallback,
        require_constant_time_kem=require_constant_time_kem,
    )
    plaintext_bytes = 0
    frames = 0
    with open(source, "rb") as fin, _atomic_output(destination, overwrite) as fout:
        fout.write(header_bytes)
        current = fin.read(cipher.chunk_size)
        if not current:
            fout.write(cipher.seal(0, b"", True))
            frames = 1
        else:
            counter = 0
            while True:
                nxt = fin.read(cipher.chunk_size)
                last = len(nxt) == 0
                fout.write(cipher.seal(counter, current, last))
                plaintext_bytes += len(current)
                frames += 1
                if last:
                    break
                current = nxt
                counter += 1

    return {
        "source": source,
        "destination": destination,
        "plaintext_bytes": plaintext_bytes,
        "container_bytes": os.path.getsize(destination),
        "frames": frames,
        "chunk_size": cipher.chunk_size,
    }


def decrypt_file(
    source: str,
    destination: str,
    keypair: KeyPair,
    *,
    aad: bytes = b"",
    overwrite: bool = False,
    require_pq: bool = False,
) -> Dict[str, object]:
    """Decrypt ``source`` into ``destination``.

    Any modification of the container -- a flipped byte, a reordered,
    duplicated or removed frame, a truncated file, a changed header -- makes
    this raise :class:`~cognis_pqc_store.errors.DecryptionError`, and no
    output file is left behind.
    """
    source = os.path.abspath(source)
    destination = os.path.abspath(destination)
    if source == destination:
        raise PolicyError("source and destination must differ")

    plaintext_bytes = 0
    frames = 0
    with open(source, "rb") as fin:
        header, header_bytes = read_header(fin)
        if header.mode != MODE_STREAM:
            raise FormatError(
                "this file is a single-shot container; use hybrid.decrypt() on its bytes"
            )
        cipher = stream_decryptor(keypair, header, header_bytes, aad=aad, require_pq=require_pq)
        frame_size = cipher.frame_size
        current = fin.read(frame_size)
        if not current:
            raise FormatError("container has no frames")
        with _atomic_output(destination, overwrite) as fout:
            counter = 0
            while True:
                nxt = fin.read(frame_size)
                last = len(nxt) == 0
                if not last and len(current) != frame_size:
                    raise FormatError("short frame in the middle of the stream")
                chunk = cipher.open(counter, current, last)
                fout.write(chunk)
                plaintext_bytes += len(chunk)
                frames += 1
                if last:
                    break
                current = nxt
                counter += 1

    return {
        "source": source,
        "destination": destination,
        "plaintext_bytes": plaintext_bytes,
        "frames": frames,
        "suite": header.suite_name,
        "hybrid": header.hybrid,
    }


def file_info(path: str) -> Dict[str, object]:
    """Read a container's header. No key needed, nothing is decrypted.

    ``plaintext_bytes_estimate`` is derived from the file length alone and is
    therefore *not* authenticated: treat it as a hint, never as a fact.
    """
    path = os.path.abspath(path)
    size = os.path.getsize(path)
    with open(path, "rb") as fin:
        header, header_bytes = read_header(fin)
    info: Dict[str, object] = {
        "path": path,
        "format": "cognis-pqc-store/v2",
        "suite": header.suite_name,
        "hybrid": header.hybrid,
        "mode": "stream" if header.mode == MODE_STREAM else "sealed",
        "container_bytes": size,
        "header_bytes": len(header_bytes),
    }
    if header.mode == MODE_STREAM:
        info["chunk_size"] = header.chunk_size
        body = size - len(header_bytes)
        frame_size = header.chunk_size + TAG_LEN
        full, rest = divmod(max(0, body), frame_size)
        estimate: Optional[int]
        if rest == 0:
            estimate = full * header.chunk_size
        elif rest >= TAG_LEN:
            estimate = full * header.chunk_size + (rest - TAG_LEN)
        else:
            estimate = None
        info["plaintext_bytes_estimate"] = estimate
    return info
