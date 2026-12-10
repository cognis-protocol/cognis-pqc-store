# cognis-pqc-store

Hybrid post-quantum encryption for data at rest: **X25519 + ML-KEM-768 -> HKDF-SHA256 ->
AES-256-GCM**, in a small Python package with an explicit, versioned container format.

It was built for a specific problem: a local AI assistant accumulates the most personal
data a person owns -- notes, transcripts, message history, embeddings -- and that data
sits on a disk that can be copied, backed up or stolen today and attacked in fifteen
years. Classical key exchange does not survive that timeline if a cryptographically
relevant quantum computer ever arrives. A hybrid does, as long as either half holds.

---

## What this is, and what it is not

**What it is.** Hybrid post-quantum protection following NIST FIPS 203 (implementation
not FIPS-validated). It reduces risk. Data encrypted with it stays confidential as long as
**at least one** of X25519 and ML-KEM-768 remains unbroken, so adopting it does not make
you worse off than classical crypto, which is the whole point of a hybrid.

**What it is not.** There are no absolute claims here, and any package that makes one
about post-quantum cryptography is selling something. Concretely:

| | |
|---|---|
| External audit | **None.** No third party has reviewed this code. |
| FIPS validation | None. It follows FIPS 203; it has not been validated against it. |
| Formal verification | None. |
| Constant-time KEM | **Only with the `liboqs` extra.** See below -- this matters. |
| Protection while the machine is running | None. This encrypts data at rest, not a live process. |
| Key rotation, re-encryption | Not implemented yet. |
| Signatures, transport security | Out of scope. |

If you need a cryptographic dependency that has been audited, this is not it yet.

---

## Which ML-KEM implementation is running

The package resolves an ML-KEM-768 provider on first use and then caches the result,
preferring the first that loads:

1. **`liboqs-python`** (`pip install cognis-pqc-store[liboqs]`) -- bindings to the liboqs
   C library. Written to be constant time. **Use this for anything real.**
2. **`kyber-py`** -- a pure-Python implementation, and the default dependency because it
   installs anywhere with no toolchain. Its own upstream documentation states plainly
   that it is an educational implementation, that it is **not constant time**, and that
   it should not be used for cryptographic applications. It is fine for development, for
   tests, and for a threat model where nobody can measure your timing. It is not fine
   for a machine an attacker can run code on.

**The fallback is never silent.** This is the failure mode that matters: you install the
`liboqs` extra, its C build fails on your machine, and you end up on the educational
implementation without noticing. So:

- the package emits an `InsecureKemWarning` **once per process** when the pure-Python
  provider is active;
- the reason `liboqs` could not be loaded -- the actual import error -- is kept in
  `kem_backend_info()["liboqs_error"]` and repeated in the human-readable `note`;
- `require_constant_time_kem=True` raises `PolicyError` with installation instructions
  instead of proceeding.

Ask the library which one you actually got, and refuse the weak one when you need to:

```python
from cognis_pqc_store import kem_backend_info, status

kem_backend_info()   # {'available': True, 'provider': 'kyber-py', 'constant_time': False,
                     #  'liboqs_error': "ModuleNotFoundError: No module named 'oqs'",
                     #  'note': '...'}
status()             # one dict for a status endpoint or a UI panel

encrypt(pub, data, require_constant_time_kem=True)   # raises unless liboqs is active
```

To make the warning fatal in your own process:

```python
import warnings
from cognis_pqc_store import InsecureKemWarning
warnings.simplefilter("error", InsecureKemWarning)
```

Nothing here ever claims post-quantum protection it does not have. With no provider at
all, `encrypt` raises rather than silently falling back to classical crypto; falling back
requires `allow_classical_fallback=True`, and the resulting container is labelled
classical in its own header.

---

## Install

```bash
pip install cognis-pqc-store            # cryptography + kyber-py
pip install cognis-pqc-store[liboqs]    # and the constant-time C implementation
```

Python 3.10, 3.11, 3.12 or 3.13.

**About the `liboqs` extra, honestly.** `liboqs-python` is a *binding*, not an
implementation: it needs the liboqs C library present on the machine. `pip install` gets
you the Python side, and on first import the binding will try to fetch and build liboqs
for you -- which needs **CMake and a working C compiler** (and, on Windows, a Visual
Studio build environment), or a prebuilt liboqs you point it at. That build is where it
usually goes wrong, and it goes wrong at *import* time, not at install time.

If it fails, this package keeps working -- on `kyber-py`, which is **not constant time**.
It will not do that quietly (see above), but check rather than assume:

```bash
cognis-pqc status
```

Read three fields of the `kem` block: `provider`, `constant_time`, and `liboqs_error`. If
`provider` is not `liboqs-python`, `liboqs_error` says what went wrong. Treat a production
deployment sitting on `kyber-py` as a finding, not a detail.

---

## Use

### Bytes

```python
from cognis_pqc_store import generate_keypair, encrypt, decrypt

keypair = generate_keypair()

blob = encrypt(keypair.public_key, b"a private note", aad=b"note:42")
assert decrypt(keypair, blob, aad=b"note:42") == b"a private note"
```

`aad` is *associated data*: it is authenticated but not stored, and the same value must
be supplied to decrypt. Bind each ciphertext to its context -- a row id, a file path, a
tenant -- and a container copied from one record into another stops decrypting instead of
succeeding quietly.

### Key files

```python
from cognis_pqc_store import save_keypair, load_keypair, save_public_key

save_keypair(keypair, "owner.key", passphrase="...")   # private half wrapped, scrypt + AES-GCM
save_public_key(keypair.public_key, "owner.pub")       # safe to share

keypair = load_keypair("owner.key", passphrase="...")
```

Without a passphrase the private half is written in the clear and the file itself becomes
the only secret: put it on an encrypted volume with restrictive permissions. Every
non-secret field of the key file (the public keys, the scrypt parameters) is authenticated
as associated data, so swapping a public key or weakening the parameters makes the file
fail to open instead of failing silently.

The wrap costs `scrypt(n=2**17, r=8, p=1)` -- 128 MiB and roughly a second per attempt,
charged to every guess an offline attacker makes against a stolen file. The parameters
used are stored *in* the file, so a file written at a lower cost keeps opening at that
cost; raising a file's protection means re-wrapping it (`load_keypair` then `save_keypair`).
Pass `scrypt_n=` explicitly where a second is too expensive.

Those parameters come out of the file, and none of their cost was paid by whoever wrote
it, so all three are bounded before scrypt is called: `n` a power of two in
`2**14 .. 2**22`, `r` in `1 .. 32`, `p` in `1 .. 16`, and `128 * n * r` (scrypt's memory)
at most 2 GiB. Anything outside that is a `KeyfileError` raised before a byte is
allocated, rather than a multi-gigabyte allocation or a derivation that never returns.
The same bounds apply to `save_keypair`, so this package cannot write a key file it would
afterwards refuse to open.

`load_keypair` also checks that the two halves of the file belong together: the X25519
public key is re-derived from the private key, and the ML-KEM encapsulation key is
compared against the copy FIPS 203 embeds in the decapsulation key. An unprotected key
file has nothing else binding its public block to its private block, and a mismatched
public key would otherwise be published by `save_public_key`, used to encrypt, and only
discovered when nothing would decrypt.

### Files

```python
from cognis_pqc_store import encrypt_file, decrypt_file, file_info

encrypt_file("journal.db", "journal.db.pqc", keypair.public_key)
decrypt_file("journal.db.pqc", "journal.db", keypair)
file_info("journal.db.pqc")     # header facts, no key required
```

Files are processed in chunks, so memory use is bounded no matter how large the file is,
and output is written to a temporary file in the destination directory and moved into
place with `os.replace`. A reader never sees a half-written result, and a failure part
way through leaves no partial output behind.

### Command line

```bash
cognis-pqc status
cognis-pqc keygen  --out owner.key --public-out owner.pub
cognis-pqc encrypt --recipient owner.pub --in notes.txt --out notes.txt.pqc
cognis-pqc decrypt --key owner.key --in notes.txt.pqc --out notes.txt
cognis-pqc info    --in notes.txt.pqc

# refuse the pure-Python provider outright (needs the liboqs extra)
cognis-pqc keygen  --out owner.key --require-constant-time-kem
cognis-pqc encrypt --recipient owner.pub --in notes.txt --out notes.txt.pqc \
                   --require-constant-time-kem
```

`--require-constant-time-kem` is the CLI spelling of `require_constant_time_kem=True`: if
the active ML-KEM provider is `kyber-py`, the command stops with one line explaining how
to install `liboqs` instead of quietly using a non-constant-time implementation. It is
offered on `keygen` and `encrypt`, which are the commands that call the KEM from this
side; the library has no equivalent switch on decapsulation, so `decrypt` does not
advertise one it could not enforce.

A passphrase is never taken as a command line argument -- `argv` is readable by every
other process on the machine. Use the `COGNIS_PQC_PASSPHRASE` environment variable, or let
the tool prompt.

---

## Container format v2

Everything needed to decrypt except the key is in the header, and the header is
authenticated twice: it is mixed into the HKDF `info` (a modified header derives a
different key) and it is covered by the AEAD associated data (a modified header fails the
tag check). There is no unauthenticated metadata anywhere.

All integers big-endian.

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0 | 7 | `magic` | `CGXPQC1` |
| 7 | 1 | `version` | `0x02` |
| 8 | 1 | `suite` | `0x01` hybrid (X25519 + ML-KEM-768), `0x02` classical (X25519 only) |
| 9 | 1 | `mode` | `0x01` single-shot, `0x02` chunked stream |
| 10 | 1 | `reserved` | `0x00`, rejected if non-zero |
| 11 | 4 | `chunk_size` | plaintext bytes per frame; `0` in single-shot mode |
| 15 | 16 | `kdf_salt` | random HKDF salt |
| 31 | 2 | `len(eph_pk)` | always 32 |
| 33 | 32 | `eph_pk` | ephemeral X25519 public key |
| 65 | 2 | `len(kem_ct)` | 1088 in the hybrid suite, 0 in the classical one |
| 67 | N | `kem_ct` | ML-KEM-768 ciphertext |

Header length: 1155 bytes hybrid, 67 bytes classical.

**Key schedule**

```
ikm = x25519_shared_secret (32) || ml_kem_shared_secret (32, hybrid only)
key = HKDF-SHA256(ikm, salt = kdf_salt, info = "cognis-pqc-store/v2/..." || header, len = 32)
aad = SHA-256(header) || caller_aad
```

Both shared secrets are fixed length, so their concatenation is unambiguous. Mixing the
whole header into `info` binds the suite, the mode, the ephemeral key and the KEM
ciphertext to the derived key, which is what makes a downgrade or a transplanted header
fail instead of decrypting.

**Body, single-shot mode**

```
header || nonce (12 random bytes) || AES-256-GCM(plaintext) || tag (16)
```

A fresh ephemeral key and a fresh KEM encapsulation per message mean a fresh AES key per
message, so a random 96-bit nonce carries no birthday risk.

**Body, stream mode** -- the STREAM construction:

```
header || frame_0 || frame_1 || ... || frame_last
frame_i  = AES-256-GCM(chunk i) || tag (16)
nonce_i  = counter i as 11 bytes big-endian || 0x00, or 0x01 on the final frame
```

One key covers many frames here, so the nonce is a counter rather than random. The
counter rules out reordering and duplication; the final-frame flag rules out truncation,
because cutting the file short makes the new last frame fail its tag check.

**Failure behaviour.** Any modification -- a flipped bit, a reordered, duplicated or
removed frame, a truncated file, a changed header, a wrong `aad`, a wrong key -- raises
`DecryptionError`. The cause is deliberately not distinguished: telling an attacker *why*
a decryption failed is a side channel.

---

## Threat model

**Defended against**

- A stolen disk, a stolen backup, a copied database file, a discarded drive.
- An attacker who records ciphertext today to decrypt after a quantum computer exists
  ("harvest now, decrypt later") -- the reason the ML-KEM half is there at all.
- Tampering with stored data: every container is authenticated, so silent modification is
  not possible, only detected destruction.
- Moving a ciphertext from one record to another, **if** you use `aad`.
- Theft of a key file alone, **if** it is passphrase-protected.

**Not defended against**

- A compromised running machine: malware, a debugger attached to the process, a memory
  dump, an evil maid. Once the key is loaded it is in memory, and Python cannot reliably
  wipe it.
- A keylogger or a shoulder-surfer taking the passphrase.
- Timing side channels, unless `liboqs` is the active provider.
- Traffic analysis of the container: sizes and counts are visible. This format does not
  pad.
- Deletion. An attacker who can write to your disk can destroy data; encryption stops
  them reading or forging it, not erasing it.
- Anything about how the key got onto the machine, or who else has a copy.

---

## Migrating from the v1 format

An earlier, internal version of this code stored values as `PQC1:` + base64 of a JSON
envelope. That format is **not** read by this package, deliberately: it authenticated
neither its own header nor any context, and its decoder fell back to returning
unrecognised input unchanged, which turns "replace a ciphertext with plaintext" into a
successful attack.

```python
from cognis_pqc_store import is_legacy, is_v2
is_legacy(value)   # True for a "PQC1:" record from the old format
is_v2(value)       # True for a v2 container
```

There is no in-place upgrade, and there will not be one: the old format's weaknesses are
in its design, not in its implementation. So the only correct migration is to decrypt with
the old code and re-encrypt with this package -- with an `aad` this time. Concretely, for
a deployment that still holds v1 records:

1. **Back up the store first.** Steps 3 and 4 destroy data if they go wrong.
2. **Teach the reader both formats.** Leave the old decrypt path exactly where it is and
   add a branch: `is_v2(value)` -> this package, `is_legacy(value)` -> the old code,
   anything else -> an error. Do not start writing v2 yet. This step is reversible and
   should ship on its own.
3. **Re-encrypt, offline, with a log.** For each record: decrypt with the old code,
   `encrypt(...)` with this package under an `aad` that names the record (`b"notes:42:body"`
   -- table, row, column), write it back. Make the pass idempotent, so an interruption is
   restartable, and finish by asserting that `is_legacy()` is false for every row.
4. **Switch the writer, then drop the old reader.** New writes go through this package.
   Keep the v1 read branch for one more release as a safety net, then delete it -- together
   with any "return the input unchanged if it is not recognised" fallback, which is the
   actual vulnerability and lives in the *reader*, not in the format.
5. **Keys carry over unchanged.** X25519 secret keys are 32 raw bytes and ML-KEM-768
   decapsulation keys are 2400 raw bytes in both worlds, so an existing key pair can be
   written into a key file with `save_keypair` without regenerating anything -- which is
   what keeps step 3 decryptable. Rotate only if you actually intend to rotate.

Steps 3 and 4 are irreversible for data. Treat them as such.

---

## Status and roadmap

Version 0.1.0. The format is documented and tested, but it has not been through an
external review, and until it has, **treat a format change as possible**.

Planned, roughly in order:

1. An external cryptographic review of the format and this implementation.
2. Key rotation and bulk re-encryption, including re-wrapping a key file under a new
   passphrase without touching the data.
3. Hardware-backed keys: TPM, Secure Enclave, YubiKey / PKCS#11, so the private half
   never sits in process memory in the clear.
4. Multi-recipient containers (one payload, several key holders).
5. Test vectors published as a KAT file, so other implementations can interoperate.
6. An optional Argon2id key wrap alongside scrypt.

## Rust

The Rust implementation in [`rust/`](rust/) is the primary implementation; this Python
package stays as the reference and remains supported. Both read and write the same
container v2 and key file v2 byte for byte, in both directions.

| | Rust |
|---|---|
| ML-KEM-768 (FIPS 203), X25519, AES-256-GCM, HKDF-SHA256, SHA-256, SHA3-256, CSPRNG | [`aws-lc-rs`](https://github.com/aws/aws-lc-rs) (ISC / Apache-2.0), constant-time ML-KEM, no pure-language fallback |
| scrypt key wrap (RFC 7914) | [`scrypt`](https://crates.io/crates/scrypt) (MIT / Apache-2.0), same parameter bounds as Python, checked before any work |
| secrets in memory | `zeroize`; no `unsafe` code in the crate (`#![forbid(unsafe_code)]`) |

Build (Rust 1.85+; aws-lc-sys needs a C compiler, and on Windows uses prebuilt NASM objects):

```bash
cd rust
cargo build --release          # binary: target/release/cognis-pqc-store
cargo test                     # unit + golden-vector tests
COGNIS_PQC_PYTHON=<python> cargo test -- --include-ignored  # plus the Python round trip
```

The compatibility tests run the Python package in a subprocess; point `COGNIS_PQC_PYTHON` at
the interpreter that has it installed. `liboqs` is located the same way the Python package
locates it.

The CLI has the same commands, flags, JSON reports (sorted keys, indent 2) and exit codes
as `cognis-pqc` (0 success, 1 error with `error: <message>` on stderr, 2 usage error):

```bash
cognis-pqc-store keygen --out me.key.json --public-out me.pub.json
cognis-pqc-store encrypt --recipient me.pub.json --in notes.txt --out notes.pqc --aad "notes/v1"
cognis-pqc-store decrypt --key me.key.json --in notes.pqc --out notes.txt --aad "notes/v1"
cognis-pqc-store info --in notes.pqc
cognis-pqc-store status
```

Passphrase: when the terminal is interactive, the passphrase is prompted for without echo
(`keygen` asks twice, to confirm). The environment variable named by `--passphrase-env`
(default `COGNIS_PQC_PASSPHRASE`) is read only when there is no terminal (scripts, CI).
Warning: an environment variable can end up in shell history, CI logs and, on Linux, in
`/proc/<pid>/environ`; use it only in isolated environments. With no terminal and no
variable the command fails with code 1.

Differences from the Python CLI: option abbreviations (`--rec`) are not accepted.
The library API (`cognis_pqc_store::{encrypt, decrypt, encrypt_file, decrypt_file,
load_keypair, save_keypair, ...}`) mirrors the Python functions; errors are an enum whose
variants match the Python classes (`FormatError`, `DecryptionError`, `KeyfileError`,
`PolicyError`, `KemUnavailableError`).

Test vectors live in [`rust/tests/vectors/`](rust/tests/vectors/): known-answer vectors from
the Python reference. The keys there are TEST-only and their passphrase is public.

Compatibility is tested against golden vectors written by the Python package (12 that must
decrypt, 38 that must fail with the exact error class and leave no output file), and by a
round trip through the Python CLI in a subprocess: Rust encrypts and Python decrypts, Python
encrypts and Rust decrypts, Rust-generated key files open in Python, and Python rejects a
tampered Rust container with `error: authentication failed`.

## Tests

```bash
python -m pytest tests -q
```

The suite runs directly from a checkout without installing the package. It covers round
trips for bytes and files, empty and multi-megabyte payloads, chunk-boundary cases,
tampering at every offset of the header and body, frame reordering and truncation, wrong
keys, wrong associated data, key-file wrapping and its metadata binding, key files written
at an older scrypt cost still opening, provider honesty (the warning fires exactly once,
the `liboqs` failure reason is reported, `require_constant_time_kem` refuses), the CLI end
to end, and the property that no rendering of a key object prints private material.

The slowest test derives the default key wrap twice at 128 MiB. That is deliberate: a
default nobody exercises is a default nobody notices is broken.

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md). Please do not open a public issue for a security bug.

## License

Apache License 2.0 -- see [LICENSE](LICENSE). Every source file carries an SPDX
identifier. `cryptography` (Apache-2.0 / BSD) and `kyber-py` (MIT or Apache-2.0) are
imported as dependencies under their own licenses.

"Cognis Protocol" is the name of the project.
