# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately, by email:

**info@cognis.website**

Please do not open a public issue, pull request or discussion for a security bug, and
please do not disclose it publicly before a fix is available.

Useful things to include, as far as you have them:

- the module and function affected, with the commit hash you looked at
- what an attacker gains, and what they need in order to do it (a stolen file? write
  access to the store? the ability to time an operation?)
- a proof of concept: a pytest case is ideal, a container that misbehaves is fine
- the output of `cognis-pqc status`, which names the active ML-KEM provider
- your assessment of severity, and any suggested fix

If you want an encrypted channel, say so in a first message without details and one will
be arranged.

## What to expect

This project is maintained by a single maintainer, so the honest commitment is modest and
kept:

| | |
|---|---|
| First reply | within 5 working days |
| Assessment and plan | within 15 working days of the first reply |
| Fix and disclosure | agreed with you, coordinated |

There is no paid bug bounty at the moment. Credit in the release notes and in the
repository is offered to anyone who wants it; if a bounty programme starts later, earlier
reports will be considered for it.

## Scope

**In scope** - everything in `src/cognis_pqc_store/`:

- `hybrid.py` - the container format, the key schedule, the AEAD framing
- `keys.py` - key generation, the key file, the passphrase wrap
- `files.py` - chunked file encryption and the atomic write
- `kem.py` - provider selection and the honesty of what it reports
- `cli.py` - anything that leaks a passphrase or a key through argv, output or a log
- the tests, where a wrong assertion hides a real defect
- the format documentation in `README.md`, where a wrong claim is itself the bug

**Out of scope:**

- `cryptography`, `kyber-py` and `liboqs` themselves - report those upstream. That
  `kyber-py` is not constant time is documented, not a finding.
- Attacks that assume code execution on the machine while a key is loaded. Python cannot
  wipe memory reliably; this is stated in the README rather than defended against.
- Anything that requires the attacker to already hold the private key or the passphrase.
- Denial of service by deleting or corrupting a container. Detection is the guarantee;
  availability is not.
- Metadata exposure that the format documents: container size, chunk count, suite and
  mode are all readable without a key, by design.
- Automated scanner output with no explanation of the actual impact.

## Current security posture

**Status in one line: no external audit yet; the `kyber-py` fallback is not
constant-time — use `liboqs` for production.**

- **No external audit has been performed.** There is internal review and a test suite.
  That is not the same as an audit.
- No formal verification. The implementation follows NIST FIPS 203 but is **not
  FIPS-validated**.
- The default ML-KEM-768 provider, `kyber-py`, is a pure-Python implementation that is
  **not constant time**, and it is the fallback, not the recommendation. Install the
  `liboqs` extra for production. The package does not go quiet about this: it emits an
  `InsecureKemWarning` once per process when the pure-Python provider is active, records
  why `liboqs` was not used in `kem_backend_info()["liboqs_error"]`, refuses to run under
  `require_constant_time_kem=True`, and `cognis-pqc status` reports which provider is
  live.
- Maintained by a single maintainer. Response times are the ones promised above and
  nothing more.
- Version 0.1.0 is pre-1.0. The container format may still change if a review finds a
  reason to change it.

## Known limitations

Documented rather than hidden. None of these is a secret, and a report that restates one
is welcome but will be answered with this list.

- **No external audit, no formal verification, no FIPS validation.** The implementation
  follows NIST FIPS 203 and has a test suite and internal review behind it. That is the
  whole of it.
- **`kyber-py` is not constant time.** It is the fallback provider, chosen only when
  `liboqs-python` cannot be loaded, and its own upstream documentation calls it an
  educational implementation. Timing side channels against ML-KEM are not defended
  against while it is active. The package says so at runtime (`InsecureKemWarning` once
  per process, `cognis-pqc status`, `kem_backend_info()`) and
  `require_constant_time_kem=True` / `--require-constant-time-kem` refuses it outright.
  Install the `liboqs` extra where timing is observable.
- **scrypt parameters are bounded, not unlimited.** A key file names its own KDF cost,
  and that cost is paid by the reader. `n` must be a power of two in `2**14 .. 2**22`,
  `r` in `1 .. 32`, `p` in `1 .. 16`, and `128 * n * r` at most 2 GiB; anything else is
  refused before any allocation, on reading *and* on writing. The consequence to be aware
  of: a key file wrapped by other software at parameters outside that window will not
  open here, and this package will not produce one either. Within the window a hostile
  file can still make a derivation cost up to 2 GiB and a few seconds, which is a local
  resource cost, not a compromise.
- **A key file's private half is only as protected as its passphrase**, or, with
  `--no-passphrase`, as the filesystem under it. Python cannot reliably wipe key material
  from memory; an attacker who can run code on the machine while a key is loaded is
  outside what this package defends against.
- **Availability is not a guarantee.** Deleting or corrupting a container is detected,
  never repaired.
- **Metadata is public by design.** Container size, chunk count, suite and mode are
  readable from the header without a key.

This file will be updated when any of those change.

## Dependencies

Two runtime dependencies, and this package uses a small, named part of each.

From `cryptography`: **X25519** (the classical half of the key agreement), **HKDF-SHA256**
(the key schedule), **AES-256-GCM** (the AEAD), and **scrypt** (the key-file passphrase
wrap). Nothing else - no X.509, no PKCS7, no TLS, no certificate parsing. From `kyber-py`:
**ML-KEM-768** only, and only when `liboqs-python` is not available.

**Audit, 2026-09-09, `pip-audit`.** `kyber-py` 1.2.0: clean. `cryptography` 48.0.0: four
advisories. One, **GHSA-537c-gmf6-5ccf**, is the statically linked OpenSSL inside the
wheel and is fixed in **48.0.1**; the other three are X.509 / PKCS7 parsing, which this
package never calls, and are fixed in 49 and 50. The dependency floor is therefore
`cryptography>=48.0.1`: the unaffected-primitives argument is true but it is not a reason
to let a fresh install pull a wheel with a known-vulnerable OpenSSL compiled into it.

Keeping this current is the operator's job, not something the package can do at runtime:

```bash
pip install -U cryptography
pip-audit
```

A vulnerability in `cryptography`, `kyber-py` or `liboqs` itself belongs upstream - see
*Scope* above. What belongs here is this package continuing to use them correctly, and a
floor that does not point at a known-bad release.
