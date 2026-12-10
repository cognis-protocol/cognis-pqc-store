#!/usr/bin/env python
# TEST-ONLY golden-vector generator for cognis-pqc-store (format v2).
# Keys produced here are throw-away TEST keys. Never use them for real data.
#
# Run (from the package root, the directory that holds src/ and rust/):
#   python rust/tests/vectors/make_vectors.py
# The Python package is imported from ../../../src relative to this file. liboqs
# is located exactly as the package itself locates it (OQS_INSTALL_PATH if set,
# else the liboqs-python defaults) -- `import oqs` is never called here directly.
#
# Every run draws fresh randomness (keys, salts, nonces): the committed vectors are
# a snapshot; regenerating produces equivalent but different bytes.
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG_SRC = HERE.parents[2] / "src"  # vectors -> tests -> rust -> package root

sys.path.insert(0, str(PKG_SRC))

from cognis_pqc_store import hybrid, kem  # noqa: E402
from cognis_pqc_store.errors import CognisPqcError  # noqa: E402
from cognis_pqc_store.files import decrypt_file, encrypt_file  # noqa: E402
from cognis_pqc_store.keys import (  # noqa: E402
    generate_keypair, load_keypair, save_keypair, save_public_key,
)

PASS = "TEST-passphrase-not-a-secret"
backend = kem.get_backend()
print("KEM provider:", backend.provider, "constant_time:", backend.constant_time)
assert backend.provider == "liboqs-python", "need liboqs for the reference vectors"

for d in ("keys", "plain", "good", "bad"):
    shutil.rmtree(HERE / d, ignore_errors=True)
    (HERE / d).mkdir()

sha = lambda b: hashlib.sha256(b).hexdigest()


def det(n, tag):  # deterministic pseudo-random bytes
    out, i = bytearray(), 0
    while len(out) < n:
        out += hashlib.sha256(tag + i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:n])


# ---- keys (TEST) ----
kp = generate_keypair()
kp2 = generate_keypair()  # "foreign" key
kpc = generate_keypair(allow_classical_fallback=True)  # still hybrid when liboqs present
from cognis_pqc_store.keys import KeyPair  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
_x = X25519PrivateKey.generate()
kpc = KeyPair(_x.private_bytes_raw(), _x.public_key().public_bytes_raw())  # classical-only

K = HERE / "keys"
save_keypair(kp, str(K / "test_hybrid.key.json"))
save_keypair(kp, str(K / "test_hybrid_pass.key.json"), passphrase=PASS, scrypt_n=2 ** 14)
save_public_key(kp.public_key, str(K / "test_hybrid.pub.json"))
save_keypair(kp2, str(K / "test_foreign.key.json"))
save_keypair(kpc, str(K / "test_classical.key.json"))
save_public_key(kpc.public_key, str(K / "test_classical.pub.json"))
key_meta = {
    "test_hybrid.key.json": {"protection": "none", "fingerprint": kp.fingerprint()},
    "test_hybrid_pass.key.json": {"protection": "passphrase", "passphrase": PASS,
                                  "scrypt": {"n": 2 ** 14, "r": 8, "p": 1},
                                  "fingerprint": kp.fingerprint(), "same_keypair_as": "test_hybrid.key.json"},
    "test_hybrid.pub.json": {"protection": "public-only", "fingerprint": kp.fingerprint()},
    "test_foreign.key.json": {"protection": "none", "fingerprint": kp2.fingerprint(), "role": "wrong key"},
    "test_classical.key.json": {"protection": "none", "fingerprint": kpc.fingerprint(), "role": "X25519 only"},
    "test_classical.pub.json": {"protection": "public-only", "fingerprint": kpc.fingerprint()},
}

# ---- positive cases ----
AAD = "cognis/record/42"
cases = [
    # name, plaintext, key, aad, chunk, mode
    ("empty", b"", "test_hybrid", "", 65536, "stream"),
    ("one_byte", b"\x5a", "test_hybrid", "", 65536, "stream"),
    ("one_mib", det(1 << 20, b"1mib"), "test_hybrid", "", 65536, "stream"),
    ("binary_4k", bytes(range(256)) * 16, "test_hybrid", "", 65536, "stream"),
    ("utf8", "Hello, Cognis! 你好 Ελληνικά 🔐 — test\n".encode("utf-8"), "test_hybrid", "", 65536, "stream"),
    ("with_aad", b"payload bound to a record id", "test_hybrid", AAD, 65536, "stream"),
    ("multiframe_1k", det(5000, b"mf"), "test_hybrid", "", 1024, "stream"),  # 5 frames, last short
    ("exact_chunk_multiple", det(2048, b"ex"), "test_hybrid", "", 1024, "stream"),  # 2 full frames, no empty tail
    ("classical_suite", b"x25519 only suite", "test_classical", "", 65536, "stream"),
    ("sealed_utf8", "sealed 你好 Ελληνικά".encode("utf-8"), "test_hybrid", "", 0, "sealed"),
    ("sealed_with_aad", b"sealed + aad", "test_hybrid", AAD, 0, "sealed"),
    ("sealed_empty", b"", "test_hybrid", "", 0, "sealed"),
]
manifest = {
    "note": "TEST vectors for cognis-pqc-store container format v2. All keys are throw-away TEST keys.",
    "kem_provider": backend.provider,
    "passphrase_env": "COGNIS_PQC_PASSPHRASE",
    "keys": key_meta,
    "positive": [],
    "negative": [],
    "keyfile_negative": [],
}
pubfile = {"test_hybrid": kp.public_key, "test_classical": kpc.public_key}
keypair_of = {"test_hybrid": kp, "test_classical": kpc, "test_foreign": kp2}

for name, pt, key, aad, chunk, mode in cases:
    (HERE / "plain" / f"{name}.bin").write_bytes(pt)
    out = HERE / "good" / f"{name}.pqc"
    if mode == "stream":
        src = HERE / "plain" / f"{name}.bin"
        encrypt_file(str(src), str(out), pubfile[key], aad=aad.encode(), chunk_size=chunk,
                     allow_classical_fallback=(key == "test_classical"))
        cmd = (f"cognis-pqc decrypt --key keys/{key}.key.json --in good/{name}.pqc "
               f"--out OUT --aad {json.dumps(aad)}")
    else:
        out.write_bytes(hybrid.encrypt(pubfile[key], pt, aad=aad.encode()))
        cmd = f"(library only) hybrid.decrypt(keypair, bytes, aad={aad!r}) -- sealed has no CLI"
    # self-check with the reference implementation
    if mode == "stream":
        tmp = HERE / "_tmp.out"
        decrypt_file(str(out), str(tmp), keypair_of[key], aad=aad.encode(), overwrite=True)
        assert tmp.read_bytes() == pt
        tmp.unlink()
    else:
        assert hybrid.decrypt(keypair_of[key], out.read_bytes(), aad=aad.encode()) == pt
    manifest["positive"].append({
        "name": name, "file": f"good/{name}.pqc", "mode": mode, "key": f"keys/{key}.key.json",
        "recipient_pub": f"keys/{key}.pub.json", "aad_utf8": aad, "aad_hex": aad.encode().hex(),
        "chunk_size": chunk, "plaintext_file": f"plain/{name}.bin", "plaintext_len": len(pt),
        "plaintext_sha256": sha(pt), "container_len": out.stat().st_size,
        "suite": "classical" if key == "test_classical" else "hybrid",
        "command": cmd,
    })


# ---- negative cases ----
def put(name, data):
    (HERE / "bad" / f"{name}.pqc").write_bytes(data)
    return f"bad/{name}.pqc"


def flip(b, i):
    b = bytearray(b)
    b[i] ^= 0x01
    return bytes(b)


def hdr_len(b):  # stream/sealed header length
    return len(hybrid.Header.parse(b)[0].to_bytes())


def neg(name, base, data, key, aad, expect, why, mode="stream", require_pq=False):
    f = put(name, data)
    kpx = keypair_of[key]
    got = None
    try:
        if mode == "stream":
            tmp = HERE / "_tmp.out"
            try:
                decrypt_file(str(HERE / f), str(tmp), kpx, aad=aad.encode(), overwrite=True,
                             require_pq=require_pq)
            finally:
                tmp.unlink(missing_ok=True)
                # the reference must leave no output behind
        else:
            hybrid.decrypt(kpx, data, aad=aad.encode(), require_pq=require_pq)
    except CognisPqcError as e:
        got = type(e).__name__
    assert got == expect, (name, got, expect)
    manifest["negative"].append({
        "name": name, "file": f, "derived_from": base, "mode": mode, "key": f"keys/{key}.key.json",
        "aad_utf8": aad, "require_pq": require_pq, "expected_error": expect, "why": why,
        "expect_no_output_file": True,
    })


mf = (HERE / "good" / "multiframe_1k.pqc").read_bytes()
mfh = hdr_len(mf)
one = (HERE / "good" / "one_byte.pqc").read_bytes()
oh = hdr_len(one)
sl = (HERE / "good" / "sealed_utf8.pqc").read_bytes()
slh = hdr_len(sl)
aadf = (HERE / "good" / "with_aad.pqc").read_bytes()
cls_ = (HERE / "good" / "classical_suite.pqc").read_bytes()

neg("tag_flip_stream", "one_byte", flip(one, len(one) - 1), "test_hybrid", "", "DecryptionError", "last byte (GCM tag) flipped")
neg("ct_flip_stream", "one_byte", flip(one, oh), "test_hybrid", "", "DecryptionError", "ciphertext byte flipped")
neg("tag_flip_sealed", "sealed_utf8", flip(sl, len(sl) - 1), "test_hybrid", "", "DecryptionError", "tag flipped", "sealed")
neg("version_3", "one_byte", one[:7] + b"\x03" + one[8:], "test_hybrid", "", "FormatError", "version byte 0x02 -> 0x03")
neg("version_1", "one_byte", one[:7] + b"\x01" + one[8:], "test_hybrid", "", "FormatError", "version byte 0x02 -> 0x01")
neg("bad_magic", "one_byte", b"CGXPQC2" + one[7:], "test_hybrid", "", "FormatError", "magic changed")
neg("reserved_nonzero", "one_byte", one[:10] + b"\x01" + one[11:], "test_hybrid", "", "FormatError", "reserved byte != 0")
neg("unknown_suite", "one_byte", one[:8] + b"\x09" + one[9:], "test_hybrid", "", "FormatError", "suite 0x09")
neg("suite_downgrade_to_classical", "one_byte", one[:8] + b"\x02" + one[9:], "test_hybrid", "", "FormatError",
    "suite 0x01 -> 0x02 while kem_ct still present")
neg("salt_flip", "one_byte", flip(one, 15), "test_hybrid", "", "DecryptionError", "kdf_salt byte flipped (different key + AAD)")
neg("eph_pk_flip", "one_byte", flip(one, 33), "test_hybrid", "", "DecryptionError", "ephemeral X25519 pk flipped")
neg("kem_ct_flip", "one_byte", flip(one, 67 + 10), "test_hybrid", "", "DecryptionError", "ML-KEM ct flipped (implicit rejection -> wrong key -> tag fail)")
neg("chunk_size_header_flip", "multiframe_1k", mf[:11] + (2048).to_bytes(4, "big") + mf[15:], "test_hybrid", "", "DecryptionError",
    "chunk_size 1024 -> 2048: header authenticated twice, frames no longer line up")
neg("truncated_last_frame_dropped", "multiframe_1k", mf[:-(1024 + 16) if False else len(mf) - (5000 - 4 * 1024 + 16)], "test_hybrid", "",
    "DecryptionError", "final short frame removed: new last frame fails its tag (nonce last-flag)")
neg("truncated_mid_header", "one_byte", one[:20], "test_hybrid", "", "FormatError", "cut inside the fixed header")
neg("truncated_mid_kem_ct", "one_byte", one[:200], "test_hybrid", "", "FormatError", "cut inside ML-KEM ciphertext")
neg("truncated_frame_below_tag_len", "one_byte", one[:-3], "test_hybrid", "", "FormatError", "last frame is 14 bytes < 16-byte tag")
neg("truncated_inside_tag", "multiframe_1k", mf[:-3], "test_hybrid", "", "DecryptionError", "last frame shortened by 3 bytes (still >= 16)")
neg("header_only_no_frames", "one_byte", one[:oh], "test_hybrid", "", "FormatError", "no frames after header")
neg("frames_swapped", "multiframe_1k", mf[:mfh] + mf[mfh + 1040: mfh + 2080] + mf[mfh: mfh + 1040] + mf[mfh + 2080:],
    "test_hybrid", "", "DecryptionError", "frames 0 and 1 swapped (counter in nonce)")
neg("trailing_garbage", "one_byte", one + b"\x00" * 7, "test_hybrid", "", "DecryptionError", "extra bytes after last frame")
neg("wrong_key", "one_byte", one, "test_foreign", "", "DecryptionError", "valid container, foreign key pair")
neg("wrong_aad", "with_aad", aadf, "test_hybrid", "cognis/record/43", "DecryptionError", "AAD differs")
neg("missing_aad", "with_aad", aadf, "test_hybrid", "", "DecryptionError", "AAD required but empty supplied")
neg("require_pq_on_classical", "classical_suite", cls_, "test_classical", "", "PolicyError",
    "require_pq=True on classical-suite container", require_pq=True)
neg("sealed_wrong_key", "sealed_utf8", sl, "test_foreign", "", "DecryptionError", "sealed, foreign key", "sealed")
neg("sealed_truncated_body", "sealed_utf8", sl[:slh + 20], "test_hybrid", "", "FormatError", "body shorter than nonce+tag", "sealed")
neg("sealed_given_to_stream_reader", "sealed_utf8", sl, "test_hybrid", "", "FormatError", "mode 0x01 file passed to the file/stream decryptor")

# ---- key file negatives ----
def kneg(name, data, passphrase, expect, why, base="test_hybrid_pass.key.json"):
    p = HERE / "bad" / f"{name}.key.json"
    p.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    got = None
    try:
        load_keypair(str(p), passphrase=passphrase)
    except CognisPqcError as e:
        got = type(e).__name__
    assert got == expect, (name, got, expect)
    manifest["keyfile_negative"].append({"name": name, "file": f"bad/{name}.key.json", "derived_from": f"keys/{base}",
                                         "passphrase": passphrase, "expected_error": expect, "why": why})


kf = json.loads((K / "test_hybrid_pass.key.json").read_text(encoding="utf-8"))
kneg("key_wrong_passphrase", kf, "WRONG", "DecryptionError", "wrong passphrase")
import copy  # noqa: E402
d = copy.deepcopy(kf); d["created_utc"] = "2000-01-01T00:00:00Z"
kneg("key_meta_tampered", d, PASS, "DecryptionError", "authenticated metadata (created_utc) changed")
d = copy.deepcopy(kf); d["kdf"]["n"] = 2 ** 15
kneg("key_scrypt_n_changed", d, PASS, "DecryptionError", "n changed to a valid value: derived key differs")
d = copy.deepcopy(kf); d["kdf"]["n"] = 2 ** 10
kneg("key_scrypt_n_too_small", d, PASS, "KeyfileError", "n below SCRYPT_MIN_N, refused before scrypt runs")
d = copy.deepcopy(kf); d["kdf"]["r"] = 33
kneg("key_scrypt_r_too_big", d, PASS, "KeyfileError", "r above 32")
d = copy.deepcopy(kf); d["version"] = 3
kneg("key_version_3", d, PASS, "KeyfileError", "unsupported key file version")
d = copy.deepcopy(kf); d["format"] = "other"
kneg("key_bad_format", d, PASS, "KeyfileError", "wrong format string")
kneg("key_passphrase_missing", kf, None, "KeyfileError", "passphrase-protected, none supplied")
ku = json.loads((K / "test_hybrid.key.json").read_text(encoding="utf-8"))
d = copy.deepcopy(ku); d["public"]["x25519_pk"] = kp2.public_key.to_dict()["x25519_pk"]
kneg("key_unprotected_pub_swapped", d, None, "KeyfileError", "public half does not match private half", base="test_hybrid.key.json")
kneg("key_unprotected_with_passphrase", ku, PASS, "KeyfileError", "passphrase given for unprotected file", base="test_hybrid.key.json")

(HERE / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
print("OK:", len(manifest["positive"]), "positive,", len(manifest["negative"]), "negative,",
      len(manifest["keyfile_negative"]), "keyfile-negative")
