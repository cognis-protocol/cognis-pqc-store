# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html). While the version is below
1.0.0 the container format may still change; any change to it will be a minor version
bump with a migration note here.

## [Unreleased]

### Fixed

- **scrypt parameters from a key file are fully bounded.** Only `n` was range-checked, so
  a key file could ask for `r = 4096` (about 8 GiB, a `MemoryError` that the CLI turned
  into a traceback) or `p = 4096` (a derivation that effectively never returns). `n`, `r`,
  `p` and the memory product `128 * n * r` are now all checked before scrypt is called,
  and a violation is a `KeyfileError` raised before anything is allocated.
- **The same bounds now apply when writing.** `save_keypair(..., scrypt_n=2**13)` used to
  write a well-formed key file that `load_keypair` then refused to open; it is rejected at
  the point of writing instead, and no file is left behind.
- **`load_keypair` verifies that the two halves of a key file belong together.** An
  unprotected key file has nothing binding its public block to its private block, so it
  could carry a stranger's public key: the fingerprint would be that stranger's,
  `save_public_key` would hand it out, and containers encrypted for it would never open,
  with no error to explain why. The X25519 public key is now re-derived from the private
  key and the ML-KEM encapsulation key is compared against the copy FIPS 203 embeds in the
  decapsulation key; a mismatch is a `KeyfileError`. `save_keypair` checks the same thing.
- **The ML-KEM decapsulation key is now also checked against itself.** Comparing dk's
  embedded encapsulation key with the file's public block catches a swapped public block,
  but not a dk and a public block edited to agree: both sides of that comparison come
  from the same file, and whoever can write one can write the other. FIPS 203 stores
  `H(ek)` inside dk as well, and that digest is now verified first, so a corrupt or
  doctored decapsulation key is a `KeyfileError` instead of being loaded and handed to
  the KEM.
- **The CLI no longer prints a traceback on `MemoryError`**, which was reachable through
  the key-file parameters above. One line, like every other error it reports.

### Added

- `cognis-pqc keygen --require-constant-time-kem` and `cognis-pqc encrypt
  --require-constant-time-kem`: the command-line spelling of
  `require_constant_time_kem=True`, refusing the pure-Python `kyber-py` provider instead
  of using it silently. Not offered on `decrypt`, where the library has no equivalent
  switch.
- `kem.ek_from_dk()`: recovers the encapsulation key that FIPS 203 embeds in a
  decapsulation key. Pure byte handling, no provider needed; it is what makes the key-file
  consistency check above possible.
- A *Known limitations* section in `SECURITY.md`: no external audit, the `kyber-py`
  provider is not constant time, and the scrypt parameter window is bounded on purpose.
- `kem.check_dk_consistency()`: verifies the SHA3-256 digest that FIPS 203 embeds in a
  decapsulation key and returns the encapsulation key it carries. Pure byte handling, no
  provider needed, and nothing secret takes part in the decision.
- `keys.SCRYPT_MIN_N`, `SCRYPT_MIN_R` and `SCRYPT_MIN_P` are exported alongside the
  maxima, so the window this package will open can be read instead of inferred.
- Tests: `r` / `p` out of range refused before any work, the memory product bounded,
  writing at unopenable parameters refused, mismatched X25519 and ML-KEM halves refused,
  a bit flipped inside `H(ek)` refused, a decapsulation key edited together with the
  public block to agree refused, and `ek_from_dk` / `check_dk_consistency` checked
  against a freshly generated pair.

### Changed

- **`cryptography` floor raised from `>=42` to `>=48.0.1`.** 48.0.0 ships a statically
  linked OpenSSL affected by GHSA-537c-gmf6-5ccf, fixed in 48.0.1; every release below 48
  is further behind on the same bundled library. None of the four advisories found on
  48.0.0 reach the primitives this package uses - X25519, HKDF-SHA256, AES-256-GCM and
  scrypt; the other three are X.509 / PKCS7 parsing, which is never called here - but a
  floor that admits a wheel with a known-vulnerable OpenSSL compiled into it
  misrepresents what a clean install gets. A new *Dependencies* section in `SECURITY.md`
  records exactly what is used from each dependency, the `pip-audit` result of
  2026-09-09 (`kyber-py` 1.2.0 clean), and how to keep it current.

- The CLI tests that generate a key are skipped when no ML-KEM provider is installed,
  rather than failing. `keygen` declining to write a key with no post-quantum half is
  correct behaviour and is covered elsewhere; a fresh clone is now green on a machine
  without `liboqs` or `kyber-py`.
- Verify repository URLs before publishing: `pyproject.toml` now points `Repository`,
  `Issues`, `Changelog` and `Security policy` at `github.com/cognis-protocol/...`; confirm
  the organisation name resolves (create it, or update these four URLs) before the
  package is published.

## [0.1.0] - 2026-09-08

First public release. Extracted from the Cognis Protocol local runtime and rewritten
around an explicit, authenticated container format.

### Added

- Container format **v2**: hybrid X25519 + ML-KEM-768 (FIPS 203) key agreement,
  HKDF-SHA256 key derivation, AES-256-GCM authenticated encryption. The full header is
  bound into both the key derivation and the AEAD associated data.
- `encrypt` / `decrypt` for byte payloads, with caller-supplied associated data.
- `encrypt_file` / `decrypt_file`: chunked streaming with the STREAM nonce construction
  (frame counter plus a final-frame flag), bounded memory use, and an atomic
  temp-file-then-`os.replace` write.
- Key files with an optional passphrase wrap (scrypt + AES-256-GCM). The public keys and
  the scrypt parameters are authenticated as associated data, so tampering with them is
  detected rather than silently accepted.
- Key files wrap the private half at `scrypt(n=2**17, r=8, p=1)` -- 128 MiB per attempt.
  The parameters live in the file and are authenticated, so files written at a lower cost
  keep opening at that cost, and raising a file's protection is a re-wrap.
- Pluggable ML-KEM-768 provider: `liboqs-python` when installed, otherwise `kyber-py`.
  `kem_backend_info()` and `status()` report which one is active and whether it is
  constant time; `require_constant_time_kem=True` refuses the pure-Python one.
- The fallback to the pure-Python provider is never silent: `InsecureKemWarning` is
  emitted once per process, the reason `liboqs` could not be loaded is preserved in
  `kem_backend_info()["liboqs_error"]` and repeated in the note, and both the
  `KemUnavailableError` and the `PolicyError` carry installation instructions.
- `cognis-pqc` CLI: `keygen`, `encrypt`, `decrypt`, `info`, `status`. Passphrases are
  never accepted through `argv`.
- `inspect_container()` and `file_info()`: read a container's header without a key.
- `is_legacy()` to recognise records from the pre-package `PQC1:` format.
- Test suite covering round trips, tampering, key separation, chunk boundaries,
  multi-megabyte files, the CLI, and the absence of key material in any rendering of a
  key object.

### Security notes for this release

- No external audit. No formal verification. Follows NIST FIPS 203; not FIPS-validated.
- The default provider `kyber-py` is not constant time; install the `liboqs` extra where
  timing is observable. That extra needs the liboqs C library, which it builds on first
  import (CMake plus a C compiler) -- when that build fails the package says so rather
  than degrading quietly.
- The v1 `PQC1:` format is deliberately **not** readable by this package. It authenticated
  neither its header nor any context, and its decoder returned unrecognised input
  unchanged, which made replacing a ciphertext with plaintext a successful attack.
  Migration is decrypt-with-old, re-encrypt-with-new.
