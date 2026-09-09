# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cognis Protocol
"""Command line interface: ``cognis-pqc keygen | encrypt | decrypt | info | status``.

A passphrase is never accepted as a command line argument -- argv is visible
to every other process on the machine. Supply it in an environment variable
(``COGNIS_PQC_PASSPHRASE`` by default) or let the tool prompt for it.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from typing import Optional

from . import __version__, status
from .errors import CognisPqcError
from .files import decrypt_file, encrypt_file, file_info
from .keys import (
    generate_keypair,
    keyfile_info,
    load_keypair,
    load_public_key,
    save_keypair,
    save_public_key,
)

# The *name* of an environment variable, never a value. Bandit's B105
# (hardcoded_password_string) fires on the identifier ending in a
# password-shaped word; the whole point of this constant is that the
# passphrase itself is not in the source, in argv, or anywhere else this
# process writes.
DEFAULT_PASSPHRASE_ENV = "COGNIS_PQC_PASSPHRASE"  # nosec B105

__all__ = ["main", "build_parser"]


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _passphrase_from_env(name: str) -> Optional[str]:
    value = os.environ.get(name)
    return value if value else None


def _ask_passphrase(prompt: str, confirm: bool) -> str:
    if not sys.stdin.isatty():
        raise CognisPqcError(
            "no passphrase available: set the environment variable "
            f"(default {DEFAULT_PASSPHRASE_ENV}) or pass --no-passphrase"
        )
    first = getpass.getpass(prompt)
    if not first:
        raise CognisPqcError("empty passphrase")
    if confirm and getpass.getpass("Repeat passphrase: ") != first:
        raise CognisPqcError("passphrases do not match")
    return first


def _cmd_keygen(args: argparse.Namespace) -> int:
    if os.path.exists(args.out) and not args.force:
        raise CognisPqcError(f"refusing to overwrite an existing key file: {args.out}")
    if args.no_passphrase:
        passphrase = None
    else:
        passphrase = _passphrase_from_env(args.passphrase_env) or _ask_passphrase(
            "New passphrase for the key file: ", confirm=True
        )
    keypair = generate_keypair(
        allow_classical_fallback=args.allow_classical,
        require_constant_time_kem=args.require_constant_time_kem,
    )
    save_keypair(keypair, args.out, passphrase=passphrase)
    result = keyfile_info(args.out)
    if args.public_out:
        save_public_key(keypair.public_key, args.public_out)
        result["public_key_file"] = os.path.abspath(args.public_out)
    if passphrase is None:
        result["warning"] = (
            "the private key is stored unprotected; keep this file on an "
            "encrypted volume with restrictive permissions"
        )
    _emit(result)
    return 0


def _load_key_for_read(path: str, passphrase_env: str) -> "object":
    info = keyfile_info(path)
    if info.get("protection") == "passphrase":
        passphrase = _passphrase_from_env(passphrase_env) or _ask_passphrase(
            "Passphrase for the key file: ", confirm=False
        )
        return load_keypair(path, passphrase=passphrase)
    return load_keypair(path)


def _cmd_encrypt(args: argparse.Namespace) -> int:
    recipient = load_public_key(args.recipient)
    report = encrypt_file(
        args.input,
        args.output,
        recipient,
        aad=args.aad.encode("utf-8"),
        chunk_size=args.chunk_size,
        overwrite=args.force,
        allow_classical_fallback=args.allow_classical,
        require_constant_time_kem=args.require_constant_time_kem,
    )
    report["recipient_fingerprint"] = recipient.fingerprint()
    _emit(report)
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    keypair = _load_key_for_read(args.key, args.passphrase_env)
    report = decrypt_file(
        args.input,
        args.output,
        keypair,
        aad=args.aad.encode("utf-8"),
        overwrite=args.force,
        require_pq=args.require_pq,
    )
    _emit(report)
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    if not args.input and not args.key:
        raise CognisPqcError("pass --in (a container) or --key (a key file)")
    payload = {}
    if args.input:
        payload["container"] = file_info(args.input)
    if args.key:
        payload["key"] = keyfile_info(args.key)
    _emit(payload)
    return 0


def _cmd_status(_args: argparse.Namespace) -> int:
    _emit(status())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cognis-pqc",
        description="Hybrid X25519 + ML-KEM-768 encryption for data at rest.",
    )
    parser.add_argument("--version", action="version", version=f"cognis-pqc-store {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_passphrase_env(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--passphrase-env",
            default=DEFAULT_PASSPHRASE_ENV,
            metavar="NAME",
            help="environment variable holding the passphrase "
            f"(default: {DEFAULT_PASSPHRASE_ENV})",
        )

    def add_require_constant_time_kem(sub: argparse.ArgumentParser) -> None:
        # Maps straight onto require_constant_time_kem=True in the library.
        # Only the operations that call the KEM from this side take it:
        # decapsulation has no such switch in the library, so the CLI does not
        # pretend to offer one on `decrypt`.
        sub.add_argument(
            "--require-constant-time-kem",
            action="store_true",
            help="refuse to run on a pure-Python (kyber-py) ML-KEM provider; "
            "requires the liboqs extra",
        )

    keygen = subparsers.add_parser("keygen", help="generate a key pair and write a key file")
    keygen.add_argument("--out", required=True, help="path of the key file to write")
    keygen.add_argument("--public-out", help="also write a public-only key file here")
    keygen.add_argument(
        "--no-passphrase",
        action="store_true",
        help="store the private key unprotected (only on an already encrypted volume)",
    )
    keygen.add_argument("--force", action="store_true", help="overwrite an existing key file")
    keygen.add_argument(
        "--allow-classical",
        action="store_true",
        help="proceed with X25519 only if no ML-KEM provider is installed",
    )
    add_require_constant_time_kem(keygen)
    add_passphrase_env(keygen)
    keygen.set_defaults(func=_cmd_keygen)

    encrypt = subparsers.add_parser("encrypt", help="encrypt a file")
    encrypt.add_argument("--recipient", required=True, help="key file or public-only key file")
    encrypt.add_argument("--in", dest="input", required=True)
    encrypt.add_argument("--out", dest="output", required=True)
    encrypt.add_argument("--aad", default="", help="context string; required again to decrypt")
    encrypt.add_argument("--chunk-size", type=int, default=64 * 1024)
    encrypt.add_argument("--force", action="store_true", help="overwrite the output file")
    encrypt.add_argument("--allow-classical", action="store_true")
    add_require_constant_time_kem(encrypt)
    encrypt.set_defaults(func=_cmd_encrypt)

    decrypt = subparsers.add_parser("decrypt", help="decrypt a file")
    decrypt.add_argument("--key", required=True, help="key file holding the private half")
    decrypt.add_argument("--in", dest="input", required=True)
    decrypt.add_argument("--out", dest="output", required=True)
    decrypt.add_argument("--aad", default="", help="the same context string used to encrypt")
    decrypt.add_argument("--force", action="store_true", help="overwrite the output file")
    decrypt.add_argument(
        "--require-pq",
        action="store_true",
        help="fail unless the container was written with the hybrid suite",
    )
    add_passphrase_env(decrypt)
    decrypt.set_defaults(func=_cmd_decrypt)

    info = subparsers.add_parser("info", help="describe a container or a key file")
    info.add_argument("--in", dest="input", help="container to describe")
    info.add_argument("--key", help="key file to describe")
    info.set_defaults(func=_cmd_info)

    status_cmd = subparsers.add_parser("status", help="report the active crypto provider")
    status_cmd.set_defaults(func=_cmd_status)
    return parser


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except CognisPqcError as exc:
        # One line, no traceback: a traceback can carry locals into a log.
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except MemoryError:
        # A key file names its own scrypt cost, and scrypt's memory is
        # 128 * n * r bytes. keys.py refuses the parameters that cannot fit
        # long before it allocates anything, so reaching here means the
        # machine is short of memory, not that the file is hostile. Either
        # way the user gets one line rather than a traceback.
        print(
            "error: not enough memory to complete this operation. Key files carry "
            "their own scrypt cost (128 * n * r bytes); free memory, or re-wrap the "
            "key file at a lower cost.",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:  # pragma: no cover
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
