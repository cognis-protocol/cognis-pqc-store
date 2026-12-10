// SPDX-License-Identifier: Apache-2.0
//! Compatibility with the Python reference.
//!
//! * `compat_*` / `neg_*` read the golden vectors written by the Python
//!   package (`MANIFEST.json`; nothing hashed into this file). Vector dir:
//!   `tests/vectors` next to `Cargo.toml`; `$COGNIS_PQC_VECTORS` overrides it.
//! * `compat_python_*` drive the Python CLI/library in a subprocess (Rust ->
//!   Python and Python -> Rust). They are `#[ignore]`d by default because they
//!   need a Python with the package dependencies; run with
//!   `cargo test -- --include-ignored`. Interpreter: `$COGNIS_PQC_PYTHON`, else
//!   `python3`, else `python`; the package is taken from `../src`; liboqs is
//!   found by the Python package itself (`OQS_INSTALL_PATH` passes through).
//!   If `$COGNIS_PQC_PYTHON` is set or `COGNIS_PQC_REQUIRE_PYTHON=1`, a Python
//!   that cannot import the package is a failure. Otherwise the test prints
//!   `SKIPPED: <reason>` to stderr and returns.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cognis_pqc_store::{
    decrypt, decrypt_file, encrypt, encrypt_file, file_info, keyfile_info, load_keypair, load_public_key, EncryptOptions,
    KeyPair,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn vectors_dir() -> PathBuf {
    if let Ok(p) = std::env::var("COGNIS_PQC_VECTORS") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("vectors")
}

fn manifest() -> (PathBuf, Value) {
    let d = vectors_dir();
    let text = std::fs::read_to_string(d.join("MANIFEST.json"))
        .unwrap_or_else(|e| panic!("MANIFEST.json not found in {} ({e}); set COGNIS_PQC_VECTORS", d.display()));
    (d, serde_json::from_str(&text).expect("MANIFEST.json is JSON"))
}

fn sha256_hex(b: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref().iter().map(|x| format!("{x:02x}")).collect()
}

fn scratch(tag: &str) -> PathBuf {
    let mut r = [0u8; 6];
    aws_lc_rs::rand::fill(&mut r).unwrap();
    let hex: String = r.iter().map(|x| format!("{x:02x}")).collect();
    let d = std::env::temp_dir().join(format!("cpqc-it-{tag}-{hex}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn no_leftovers(dir: &Path) -> bool {
    std::fs::read_dir(dir).unwrap().all(|e| {
        let n = e.unwrap().file_name().to_string_lossy().into_owned();
        !(n.starts_with(".cognis-pqc-") || n.ends_with(".out"))
    })
}

fn passphrase_for(m: &Value, key_rel: &str) -> Option<String> {
    let name = Path::new(key_rel).file_name()?.to_str()?;
    m["keys"][name]["passphrase"].as_str().map(str::to_string)
}

fn load_key(d: &Path, m: &Value, key_rel: &str) -> KeyPair {
    load_keypair(d.join(key_rel), passphrase_for(m, key_rel).as_deref()).expect("key loads")
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_cognis-pqc-store")
}

#[test]
fn compat_positive_vectors_decrypt() {
    let (d, m) = manifest();
    let pos = m["positive"].as_array().expect("positive");
    assert_eq!(pos.len(), 12, "expected the 12 reference vectors");
    let out_dir = scratch("pos");
    for e in pos {
        let name = e["name"].as_str().unwrap();
        let kp = load_key(&d, &m, e["key"].as_str().unwrap());
        let aad = e["aad_utf8"].as_str().unwrap().as_bytes();
        let file = d.join(e["file"].as_str().unwrap());
        let expected = std::fs::read(d.join(e["plaintext_file"].as_str().unwrap())).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().len(), e["container_len"].as_u64().unwrap(), "{name}");
        let got = if e["mode"] == "sealed" {
            decrypt(&kp, &std::fs::read(&file).unwrap(), aad, false).unwrap_or_else(|x| panic!("{name}: {x}")).to_vec()
        } else {
            let out = out_dir.join(format!("{name}.lib.bin"));
            decrypt_file(&file, &out, &kp, aad, false, false).unwrap_or_else(|x| panic!("{name}: {x}"));
            // and through the CLI
            let cli_out = out_dir.join(format!("{name}.cli.bin"));
            let mut c = Command::new(bin());
            c.args(["decrypt", "--key"]).arg(d.join(e["key"].as_str().unwrap()));
            c.arg("--in").arg(&file).arg("--out").arg(&cli_out).arg(format!("--aad={}", e["aad_utf8"].as_str().unwrap()));
            let o = c.output().unwrap();
            assert_eq!(o.status.code(), Some(0), "{name}: {}", String::from_utf8_lossy(&o.stderr));
            assert_eq!(std::fs::read(&cli_out).unwrap(), expected, "{name} via CLI");
            std::fs::read(&out).unwrap()
        };
        assert_eq!(got.len() as u64, e["plaintext_len"].as_u64().unwrap(), "{name}");
        assert_eq!(sha256_hex(&got), e["plaintext_sha256"].as_str().unwrap(), "{name}");
        assert_eq!(got, expected, "{name}");
    }
    std::fs::remove_dir_all(&out_dir).ok();
}

#[test]
fn compat_keys_load_fingerprint_and_info() {
    let (d, m) = manifest();
    for (name, meta) in m["keys"].as_object().unwrap() {
        let path = d.join("keys").join(name);
        let fpr = meta["fingerprint"].as_str().unwrap();
        assert_eq!(load_public_key(&path).unwrap().fingerprint(), fpr, "{name}");
        assert_eq!(keyfile_info(&path).unwrap()["fingerprint"], fpr, "{name}");
        if meta["protection"] != "public-only" {
            let kp = load_keypair(&path, meta["passphrase"].as_str()).unwrap_or_else(|x| panic!("{name}: {x}"));
            assert_eq!(kp.fingerprint(), fpr, "{name}");
        }
    }
    for e in m["positive"].as_array().unwrap() {
        let info = file_info(d.join(e["file"].as_str().unwrap())).unwrap();
        let hybrid = e["suite"] == "hybrid";
        assert_eq!(info["header_bytes"], if hybrid { 1155 } else { 67 });
        assert_eq!(info["hybrid"], hybrid);
        assert_eq!(info["mode"], e["mode"]);
        if e["mode"] == "stream" {
            assert_eq!(info["chunk_size"], e["chunk_size"]);
        }
    }
}

#[test]
fn neg_container_vectors_fail_closed() {
    let (d, m) = manifest();
    let neg = m["negative"].as_array().unwrap();
    let out_dir = scratch("neg");
    for e in neg {
        let name = e["name"].as_str().unwrap();
        let want = e["expected_error"].as_str().unwrap();
        let kp = load_key(&d, &m, e["key"].as_str().unwrap());
        let aad = e["aad_utf8"].as_str().unwrap().as_bytes();
        let rq = e["require_pq"].as_bool().unwrap_or(false);
        let file = d.join(e["file"].as_str().unwrap());
        let err = if e["mode"] == "sealed" {
            decrypt(&kp, &std::fs::read(&file).unwrap(), aad, rq).err()
        } else {
            let out = out_dir.join(format!("{name}.out"));
            let r = decrypt_file(&file, &out, &kp, aad, false, rq).err();
            assert!(!out.exists(), "{name}: output file left behind");
            // CLI: exit 1, `error:` on stderr, no output
            let mut c = Command::new(bin());
            c.args(["decrypt", "--key"]).arg(d.join(e["key"].as_str().unwrap())).arg("--in").arg(&file).arg("--out").arg(&out);
            c.arg(format!("--aad={}", e["aad_utf8"].as_str().unwrap()));
            if rq {
                c.arg("--require-pq");
            }
            let o = c.output().unwrap();
            assert_eq!(o.status.code(), Some(1), "{name} via CLI");
            assert!(String::from_utf8_lossy(&o.stderr).starts_with("error: "), "{name}");
            assert!(o.stdout.is_empty() && !out.exists(), "{name}: CLI output left behind");
            r
        };
        let got = err.unwrap_or_else(|| panic!("{name}: decrypted, expected {want}"));
        assert_eq!(got.kind(), want, "{name}: {}", got.message());
        assert!(no_leftovers(&out_dir), "{name}: temporary file left behind");
    }
    let total = neg.len() + m["keyfile_negative"].as_array().unwrap().len();
    assert_eq!(total, 38, "expected the 38 reference negatives");
    std::fs::remove_dir_all(&out_dir).ok();
}

#[test]
fn neg_keyfile_vectors() {
    let (d, m) = manifest();
    for e in m["keyfile_negative"].as_array().unwrap() {
        let name = e["name"].as_str().unwrap();
        let got = load_keypair(d.join(e["file"].as_str().unwrap()), e["passphrase"].as_str())
            .err()
            .unwrap_or_else(|| panic!("{name}: loaded, expected failure"));
        assert_eq!(got.kind(), e["expected_error"].as_str().unwrap(), "{name}: {}", got.message());
    }
}

// ---------------------------------------------------------------- Python ---

/// The Python package sources: `../src` next to this crate.
fn py_src() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("src")
}

const BOOT: &str = "import sys; sys.path.insert(0, sys.argv[1]); from cognis_pqc_store.cli import main; sys.exit(main(sys.argv[2:]))";
const PROBE: &str = "import sys; sys.path.insert(0, sys.argv[1]); import cognis_pqc_store.cli, cognis_pqc_store.hybrid, cognis_pqc_store.keys; print('ok')";

fn py_command(exe: &str, code: &str) -> Command {
    let mut c = Command::new(exe);
    c.arg("-c").arg(code).arg(py_src());
    c.env("PYTHONPATH", py_src()).env_remove("COGNIS_PQC_PASSPHRASE");
    c
}

/// `Ok(interpreter)` when it imports the package from `../src`, else `Err(reason)`.
fn py_interpreter() -> &'static Result<String, String> {
    static PY: OnceLock<Result<String, String>> = OnceLock::new();
    PY.get_or_init(|| {
        let candidates: Vec<String> = match std::env::var("COGNIS_PQC_PYTHON") {
            Ok(p) if !p.is_empty() => vec![p],
            _ => vec!["python3".into(), "python".into()],
        };
        let mut reasons = Vec::new();
        for exe in &candidates {
            match py_command(exe, PROBE).output() {
                Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "ok" => return Ok(exe.clone()),
                Ok(o) => reasons.push(format!(
                    "{exe}: cannot import cognis_pqc_store from {} (exit {:?}): {}",
                    py_src().display(),
                    o.status.code(),
                    String::from_utf8_lossy(&o.stderr).lines().last().unwrap_or("")
                )),
                Err(e) => reasons.push(format!("{exe}: not runnable ({e})")),
            }
        }
        Err(reasons.join("; "))
    })
}

/// `Some(interpreter)` to run the test; `None` = skipped with the reason on
/// stderr. Panics instead of skipping when Python was requested explicitly.
fn python_or_skip(test: &str) -> Option<String> {
    match py_interpreter() {
        Ok(exe) => Some(exe.clone()),
        Err(reason) => {
            let explicit = std::env::var("COGNIS_PQC_PYTHON").is_ok_and(|v| !v.is_empty())
                || std::env::var("COGNIS_PQC_REQUIRE_PYTHON").is_ok_and(|v| v == "1");
            assert!(!explicit, "{test}: Python requested but unusable: {reason}");
            eprintln!(
                "SKIPPED {test}: {reason}. Set COGNIS_PQC_PYTHON to a Python with the package dependencies \
(and COGNIS_PQC_REQUIRE_PYTHON=1 to make this a failure)."
            );
            None
        }
    }
}

/// `<python> -c BOOT <../src> <args...>`; liboqs is located by the package.
fn python(args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    python_code(BOOT, args, env)
}

fn python_code(code: &str, args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let exe = py_interpreter().as_ref().expect("python_or_skip checked the interpreter");
    let mut c = py_command(exe, code);
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
#[ignore = "needs Python with the cognis-pqc-store dependencies (COGNIS_PQC_PYTHON); run with --include-ignored"]
fn compat_python_decrypts_rust_containers() {
    if python_or_skip("compat_python_decrypts_rust_containers").is_none() {
        return;
    }
    let (d, _) = manifest();
    let w = scratch("py-dec");
    let hyb_pub = load_public_key(d.join("keys/test_hybrid.pub.json")).unwrap();
    let cls_pub = load_public_key(d.join("keys/test_classical.pub.json")).unwrap();
    let mut mib = vec![0u8; 1 << 20];
    aws_lc_rs::rand::fill(&mut mib).unwrap();
    let cases: Vec<(&str, Vec<u8>, &str, usize, bool)> = vec![
        ("empty", vec![], "", 65536, true),
        ("one_byte", vec![0x42], "", 65536, true),
        ("one_mib", mib, "", 65536, true),
        ("binary", (0..4096u32).map(|i| (i % 256) as u8).collect(), "", 65536, true),
        ("utf8", "Hello, Cognis! 你好 Ελληνικά 🔐 — test\n".as_bytes().to_vec(), "", 65536, true),
        ("with_aad", b"bound to context".to_vec(), "cognis/record/42", 65536, true),
        ("multiframe", (0..5000u32).map(|i| (i * 7 % 251) as u8).collect(), "", 1024, true),
        ("exact_multiple", vec![9u8; 3072], "", 1024, true),
        ("classical", b"x25519 only".to_vec(), "", 65536, false),
    ];
    for (name, data, aad, cs, hybrid) in &cases {
        let (src, enc, out) = (w.join(format!("{name}.bin")), w.join(format!("{name}.pqc")), w.join(format!("{name}.py.bin")));
        std::fs::write(&src, data).unwrap();
        let (pk, key) = if *hybrid { (&hyb_pub, "keys/test_hybrid.key.json") } else { (&cls_pub, "keys/test_classical.key.json") };
        let opts = EncryptOptions { allow_classical_fallback: !hybrid, ..Default::default() };
        encrypt_file(&src, &enc, pk, aad.as_bytes(), *cs, false, opts).unwrap();
        let o = python(&["decrypt", "--key", &s(&d.join(key)), "--in", &s(&enc), "--out", &s(&out), &format!("--aad={aad}")], &[]);
        assert_eq!(o.status.code(), Some(0), "{name}: {}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(sha256_hex(&std::fs::read(&out).unwrap()), sha256_hex(data), "{name}");
    }
    // sealed through the Python library
    let code = "import sys; sys.path.insert(0, sys.argv[1]); from cognis_pqc_store import hybrid, keys; \
kp = keys.load_keypair(sys.argv[2]); pt = hybrid.decrypt(kp, open(sys.argv[3], 'rb').read(), aad=sys.argv[4].encode()); \
open(sys.argv[5], 'wb').write(pt)";
    for (name, data, aad) in [("sealed_empty", vec![], ""), ("sealed_utf8", "sealed 你好 Ελληνικά".as_bytes().to_vec(), ""), ("sealed_aad", b"x".repeat(5000), "ctx/7")] {
        let (enc, out) = (w.join(format!("{name}.pqc")), w.join(format!("{name}.py.bin")));
        std::fs::write(&enc, encrypt(&hyb_pub, &data, aad.as_bytes(), EncryptOptions::default()).unwrap()).unwrap();
        let o = python_code(code, &[&s(&d.join("keys/test_hybrid.key.json")), &s(&enc), aad, &s(&out)], &[]);
        assert_eq!(o.status.code(), Some(0), "{name}: {}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(std::fs::read(&out).unwrap(), data, "{name}");
    }
    // R3.5: Python refuses a tampered Rust container
    let enc = w.join("one_byte.pqc");
    let mut bytes = std::fs::read(&enc).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let bad = w.join("tampered.pqc");
    std::fs::write(&bad, &bytes).unwrap();
    let out = w.join("tampered.py.bin");
    let o = python(&["decrypt", "--key", &s(&d.join("keys/test_hybrid.key.json")), "--in", &s(&bad), "--out", &s(&out)], &[]);
    assert_eq!(o.status.code(), Some(1));
    // Python may print warnings (e.g. InsecureKemWarning without liboqs) before the error line.
    assert!(
        String::from_utf8_lossy(&o.stderr).lines().any(|l| l.starts_with("error: authentication failed")),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.exists());
    std::fs::remove_dir_all(&w).ok();
}

#[test]
#[ignore = "needs Python with the cognis-pqc-store dependencies (COGNIS_PQC_PYTHON); run with --include-ignored"]
fn compat_python_encrypts_rust_decrypts_and_rust_keygen() {
    if python_or_skip("compat_python_encrypts_rust_decrypts_and_rust_keygen").is_none() {
        return;
    }
    let (d, m) = manifest();
    let w = scratch("py-enc");
    // fresh Python ciphertext -> Rust
    let src = w.join("fresh.bin");
    let data: Vec<u8> = (0..7000u32).map(|i| (i * 13 % 256) as u8).collect();
    std::fs::write(&src, &data).unwrap();
    let enc = w.join("fresh.pqc");
    let o = python(&["encrypt", "--recipient", &s(&d.join("keys/test_hybrid.pub.json")), "--in", &s(&src), "--out", &s(&enc), "--aad", "py->rs", "--chunk-size", "1024"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let kp = load_key(&d, &m, "keys/test_hybrid_pass.key.json");
    let out = w.join("fresh.rs.bin");
    decrypt_file(&enc, &out, &kp, b"py->rs", false, true).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), data);

    // Rust keygen (with and without passphrase) -> Python reads, encrypts -> Rust decrypts
    let pw = "TEST-rust-keygen-passphrase";
    for (label, protected) in [("plain", false), ("pass", true)] {
        let key = w.join(format!("rk_{label}.key.json"));
        let pubk = w.join(format!("rk_{label}.pub.json"));
        let mut c = Command::new(bin());
        c.args(["keygen", "--out"]).arg(&key).arg("--public-out").arg(&pubk);
        c.env_remove("COGNIS_PQC_PASSPHRASE");
        if protected {
            c.env("COGNIS_PQC_PASSPHRASE", pw);
        } else {
            c.arg("--no-passphrase");
        }
        let o = c.output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{label}: {}", String::from_utf8_lossy(&o.stderr));
        let rep: Value = serde_json::from_slice(&o.stdout).unwrap();
        let fpr = rep["fingerprint"].as_str().unwrap().to_string();
        let o = python(&["info", "--key", &s(&key)], &[]);
        assert_eq!(o.status.code(), Some(0), "{label}: {}", String::from_utf8_lossy(&o.stderr));
        let info: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(info["key"]["fingerprint"], fpr.as_str());
        let code = "import sys; sys.path.insert(0, sys.argv[1]); from cognis_pqc_store import keys; \
p = sys.argv[3] or None; kp = keys.load_keypair(sys.argv[2], passphrase=p); print(kp.public_key.fingerprint())";
        let o = python_code(code, &[&s(&key), if protected { pw } else { "" }], &[]);
        assert_eq!(o.status.code(), Some(0), "{label}: {}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), fpr);
        let enc = w.join(format!("to_{label}.pqc"));
        let o = python(&["encrypt", "--recipient", &s(&pubk), "--in", &s(&src), "--out", &s(&enc)], &[]);
        assert_eq!(o.status.code(), Some(0), "{label}: {}", String::from_utf8_lossy(&o.stderr));
        let out = w.join(format!("to_{label}.bin"));
        let mut c = Command::new(bin());
        c.args(["decrypt", "--require-pq", "--key"]).arg(&key).arg("--in").arg(&enc).arg("--out").arg(&out);
        c.env("COGNIS_PQC_PASSPHRASE", if protected { pw } else { "" });
        let o = c.output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{label}: {}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(std::fs::read(&out).unwrap(), data);
    }
    std::fs::remove_dir_all(&w).ok();
}

#[test]
fn compat_cli_exit_codes() {
    let run = |args: &[&str]| Command::new(bin()).args(args).env_remove("COGNIS_PQC_PASSPHRASE").output().unwrap();
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(run(&["bogus"]).status.code(), Some(2));
    assert_eq!(run(&["decrypt", "--key", "k"]).status.code(), Some(2));
    assert_eq!(run(&["encrypt", "--recipient", "a", "--in", "b", "--out", "c", "--chunk-size", "x"]).status.code(), Some(2));
    let o = run(&["info"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("error: "));
    let o = run(&["status"]);
    assert_eq!(o.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["post_quantum"], true);
    // passphrase-protected key, no env, no tty -> code 1
    let (d, _) = manifest();
    let w = scratch("cli");
    let o = Command::new(bin())
        .args(["decrypt", "--key"])
        .arg(d.join("keys/test_hybrid_pass.key.json"))
        .arg("--in")
        .arg(d.join("good/one_byte.pqc"))
        .arg("--out")
        .arg(w.join("x.out"))
        .env_remove("COGNIS_PQC_PASSPHRASE")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(!w.join("x.out").exists());
    std::fs::remove_dir_all(&w).ok();
}
