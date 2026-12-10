// SPDX-License-Identifier: Apache-2.0
//! Key pairs and key files (keyfile v2), compatible with Python keys.py.

use crate::error::{Error, Result};
use crate::fsutil::{abspath, AtomicOut};
use crate::pyjson;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{digest, SHA256, SHA3_256};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Map, Value};
use std::fmt;
use std::path::Path;
use zeroize::Zeroizing;

pub const X25519_LEN: usize = 32;
pub const ML_KEM_768_EK_LEN: usize = 1184;
pub const ML_KEM_768_DK_LEN: usize = 2400;
pub const ML_KEM_768_CT_LEN: usize = 1088;
pub const ML_KEM_768_SS_LEN: usize = 32;

pub const KEYFILE_FORMAT: &str = "cognis-pqc-store/keyfile";
pub const KEYFILE_VERSION: i64 = 2;
pub const SUITE_NAME: &str = "x25519+ml-kem-768";

pub const SCRYPT_N: u64 = 1 << 17;
pub const SCRYPT_R: u64 = 8;
pub const SCRYPT_P: u64 = 1;
pub const SCRYPT_SALT_LEN: usize = 16;
pub const SCRYPT_MIN_N: u64 = 1 << 14;
pub const SCRYPT_MAX_N: u64 = 1 << 22;
pub const SCRYPT_MIN_R: u64 = 1;
pub const SCRYPT_MAX_R: u64 = 32;
pub const SCRYPT_MIN_P: u64 = 1;
pub const SCRYPT_MAX_P: u64 = 16;
pub const SCRYPT_MAX_MEMORY: u64 = 2 * 1024 * 1024 * 1024;

const WRAP_INFO: &[u8] = b"cognis-pqc-store/v2/keyfile-wrap";
const FPR_INFO: &[u8] = b"cognis-pqc-store/v2/fpr";

pub(crate) fn b64e(raw: &[u8]) -> String {
    STANDARD.encode(raw)
}

fn b64d_str(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    STANDARD
        .decode(s.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| Error::keyfile("key file field is not valid base64"))
}

fn b64d(v: &Value) -> Result<Zeroizing<Vec<u8>>> {
    match v {
        Value::String(s) => b64d_str(s),
        _ => Err(Error::keyfile("key file field is not a base64 string")),
    }
}

/// Python truthiness of an optional JSON field (`if data.get(k)`).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::Bool(true)) => true,
    }
}

pub(crate) fn random(out: &mut [u8]) -> Result<()> {
    aws_lc_rs::rand::fill(out).map_err(|_| Error::policy("the system random generator failed"))
}

pub(crate) fn x25519_public(sk: &[u8]) -> Result<[u8; 32]> {
    let key = PrivateKey::from_private_key(&X25519, sk)
        .map_err(|_| Error::keyfile("x25519 private key is not a valid X25519 scalar"))?;
    let pk = key
        .compute_public_key()
        .map_err(|_| Error::keyfile("x25519 private key is not a valid X25519 scalar"))?;
    pk.as_ref()
        .try_into()
        .map_err(|_| Error::keyfile("x25519 public key has the wrong length"))
}

/// X25519(sk, peer) -> 32-byte shared secret.
pub(crate) fn x25519_shared(sk: &PrivateKey, peer: &[u8]) -> std::result::Result<Zeroizing<Vec<u8>>, ()> {
    agreement::agree(sk, UnparsedPublicKey::new(&X25519, peer), (), |s| {
        // Room for the ML-KEM secret too: extending must not reallocate and
        // leave an unwiped copy of the X25519 secret behind.
        let mut v = Zeroizing::new(Vec::with_capacity(s.len() + ML_KEM_768_SS_LEN));
        v.extend_from_slice(s);
        Ok(v)
    })
}

/// The public half. Safe to copy, publish and log.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    x25519_pk: [u8; 32],
    mlkem_ek: Option<Vec<u8>>,
}

impl PublicKey {
    pub fn new(x25519_pk: &[u8], mlkem_ek: Option<&[u8]>) -> Result<Self> {
        let x: [u8; 32] = x25519_pk.try_into().map_err(|_| {
            Error::keyfile(format!("x25519_pk: expected {X25519_LEN} bytes, got {}", x25519_pk.len()))
        })?;
        if let Some(ek) = mlkem_ek {
            if ek.len() != ML_KEM_768_EK_LEN {
                return Err(Error::keyfile(format!(
                    "mlkem_ek: expected {ML_KEM_768_EK_LEN} bytes, got {}",
                    ek.len()
                )));
            }
        }
        Ok(PublicKey { x25519_pk: x, mlkem_ek: mlkem_ek.map(<[u8]>::to_vec) })
    }
    pub fn x25519_pk(&self) -> &[u8; 32] {
        &self.x25519_pk
    }
    pub fn mlkem_ek(&self) -> Option<&[u8]> {
        self.mlkem_ek.as_deref()
    }
    pub fn has_pq(&self) -> bool {
        self.mlkem_ek.is_some()
    }
    /// First 16 bytes of SHA-256 over both public keys, hex (keys.py:157-160).
    pub fn fingerprint(&self) -> String {
        let mut data = FPR_INFO.to_vec();
        data.extend_from_slice(&self.x25519_pk);
        data.extend_from_slice(self.mlkem_ek.as_deref().unwrap_or(&[]));
        digest(&SHA256, &data).as_ref()[..16].iter().map(|b| format!("{b:02x}")).collect()
    }
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("x25519_pk".into(), Value::String(b64e(&self.x25519_pk)));
        if let Some(ek) = &self.mlkem_ek {
            m.insert("mlkem_ek".into(), Value::String(b64e(ek)));
        }
        Value::Object(m)
    }
    pub fn from_value(v: Option<&Value>) -> Result<Self> {
        let m = match v {
            Some(Value::Object(m)) if m.contains_key("x25519_pk") => m,
            _ => return Err(Error::keyfile("public key block is missing x25519_pk")),
        };
        let x = b64d(m.get("x25519_pk").unwrap_or(&Value::Null))?;
        let ek_field = m.get("mlkem_ek");
        let ek = if truthy(ek_field) { Some(b64d(ek_field.unwrap_or(&Value::Null))?) } else { None };
        PublicKey::new(&x, ek.as_deref().map(|e| e.as_slice()))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(fingerprint={}, pq={})", self.fingerprint(), self.has_pq())
    }
}

/// Public and private halves. `Debug` never renders private material; the
/// private bytes are wiped on drop.
pub struct KeyPair {
    x25519_sk: Zeroizing<[u8; 32]>,
    public: PublicKey,
    mlkem_dk: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPair(fingerprint={}, pq={}, private=<redacted>)", self.public.fingerprint(), self.public.has_pq())
    }
}

impl KeyPair {
    /// Fresh hybrid key pair: X25519 from the CSPRNG, ML-KEM-768 from aws-lc-rs.
    pub fn generate() -> Result<Self> {
        let mut sk = Zeroizing::new([0u8; 32]);
        random(&mut sk[..])?;
        let pk = x25519_public(&sk[..])?;
        let fail = |_| Error::KemUnavailable("ML-KEM-768 key generation failed".into());
        let dk = DecapsulationKey::generate(&ML_KEM_768).map_err(fail)?;
        let ek = dk.encapsulation_key().map_err(fail)?.key_bytes().map_err(fail)?.as_ref().to_vec();
        let dk_bytes = Zeroizing::new(dk.key_bytes().map_err(fail)?.as_ref().to_vec());
        let kp = KeyPair { x25519_sk: sk, public: PublicKey::new(&pk, Some(&ek))?, mlkem_dk: Some(dk_bytes) };
        kp.check_binding()?;
        Ok(kp)
    }

    /// Build from raw parts; the halves are checked against each other.
    pub fn from_parts(x25519_sk: &[u8], public: PublicKey, mlkem_dk: Option<&[u8]>) -> Result<Self> {
        let sk: [u8; 32] = x25519_sk.try_into().map_err(|_| {
            Error::keyfile(format!("x25519_sk: expected {X25519_LEN} bytes, got {}", x25519_sk.len()))
        })?;
        if let Some(dk) = mlkem_dk {
            if dk.len() != ML_KEM_768_DK_LEN {
                return Err(Error::keyfile(format!(
                    "mlkem_dk: expected {ML_KEM_768_DK_LEN} bytes, got {}",
                    dk.len()
                )));
            }
        }
        if mlkem_dk.is_some() != public.has_pq() {
            return Err(Error::keyfile(
                "key file mixes an ML-KEM public key with no private key, or vice versa",
            ));
        }
        let kp = KeyPair {
            x25519_sk: Zeroizing::new(sk),
            public,
            mlkem_dk: mlkem_dk.map(|d| Zeroizing::new(d.to_vec())),
        };
        kp.check_binding()?;
        Ok(kp)
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }
    pub fn fingerprint(&self) -> String {
        self.public.fingerprint()
    }
    pub(crate) fn x25519_sk(&self) -> &[u8] {
        &self.x25519_sk[..]
    }
    pub(crate) fn mlkem_dk(&self) -> Option<&[u8]> {
        self.mlkem_dk.as_deref().map(|v| v.as_slice())
    }

    /// keys.py `_check_keypair_binding`: re-derive X25519 pk; check the
    /// ML-KEM dk against its embedded H(ek), then embedded ek == public ek.
    fn check_binding(&self) -> Result<()> {
        if x25519_public(&self.x25519_sk[..])? != self.public.x25519_pk {
            return Err(Error::keyfile(
                "key file is inconsistent: the X25519 public key is not the one this private key produces",
            ));
        }
        let (Some(dk), Some(ek)) = (self.mlkem_dk.as_deref(), self.public.mlkem_ek.as_deref()) else {
            return Ok(());
        };
        if dk.len() != ML_KEM_768_DK_LEN {
            return Err(Error::keyfile("key file is inconsistent: ML-KEM-768 dk has the wrong length"));
        }
        let embedded = &dk[1152..2336];
        if digest(&SHA3_256, embedded).as_ref() != &dk[2336..2368] {
            return Err(Error::keyfile(
                "key file is inconsistent: ML-KEM-768 dk does not match its embedded H(ek)",
            ));
        }
        if embedded != ek {
            return Err(Error::keyfile(
                "key file is inconsistent: the ML-KEM-768 encapsulation key is not the one embedded in this decapsulation key",
            ));
        }
        // Pairwise check (FIPS 203 style): encapsulate to ek, decapsulate with
        // dk, shared secrets must match. Catches damage to dk_PKE, which the
        // H(ek) check above does not cover (implicit rejection would otherwise
        // surface only later as "authentication failed").
        fn fail<E>(_: E) -> Error {
            Error::keyfile("key file is inconsistent: ML-KEM-768 pairwise check failed")
        }
        let (ct, ss_enc) = EncapsulationKey::new(&ML_KEM_768, ek).map_err(fail)?.encapsulate().map_err(fail)?;
        let ss_dec = DecapsulationKey::new(&ML_KEM_768, dk)
            .map_err(fail)?
            .decapsulate(Ciphertext::from(ct.as_ref()))
            .map_err(fail)?;
        if ss_enc.as_ref() != ss_dec.as_ref() {
            return Err(Error::keyfile(
                "key file is inconsistent: ML-KEM-768 decapsulation key does not decapsulate for its encapsulation key",
            ));
        }
        Ok(())
    }
}

/// scrypt cost for the passphrase wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScryptParams {
    pub n: u64,
    pub r: u64,
    pub p: u64,
}

impl Default for ScryptParams {
    fn default() -> Self {
        ScryptParams { n: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P }
    }
}

/// keys.py `_check_scrypt_params`; runs before any scrypt work.
pub fn check_scrypt_params(n: u64, r: u64, p: u64) -> Result<()> {
    if !(SCRYPT_MIN_N..=SCRYPT_MAX_N).contains(&n) || !n.is_power_of_two() {
        return Err(Error::keyfile(format!(
            "scrypt n out of the accepted range: expected a power of two between {SCRYPT_MIN_N} and {SCRYPT_MAX_N}, got {n}"
        )));
    }
    if !(SCRYPT_MIN_R..=SCRYPT_MAX_R).contains(&r) {
        return Err(Error::keyfile(format!(
            "scrypt r out of the accepted range: expected {SCRYPT_MIN_R}..{SCRYPT_MAX_R}, got {r}"
        )));
    }
    if !(SCRYPT_MIN_P..=SCRYPT_MAX_P).contains(&p) {
        return Err(Error::keyfile(format!(
            "scrypt p out of the accepted range: expected {SCRYPT_MIN_P}..{SCRYPT_MAX_P}, got {p}"
        )));
    }
    if 128 * n * r > SCRYPT_MAX_MEMORY {
        return Err(Error::keyfile(format!(
            "scrypt parameters ask for more memory than this package will allocate: 128 * n * r is {} bytes, the limit is {SCRYPT_MAX_MEMORY}",
            128 * n * r
        )));
    }
    Ok(())
}

fn derive_wrap_key(passphrase: &str, salt: &[u8], n: u64, r: u64, p: u64) -> Result<Zeroizing<[u8; 32]>> {
    if passphrase.is_empty() {
        return Err(Error::policy("passphrase must be a non-empty string"));
    }
    check_scrypt_params(n, r, p)?;
    let log_n = n.trailing_zeros() as u8;
    let r32 = u32::try_from(r).map_err(|_| Error::keyfile("malformed scrypt parameters"))?;
    let p32 = u32::try_from(p).map_err(|_| Error::keyfile("malformed scrypt parameters"))?;
    let params = scrypt::Params::new(log_n, r32, p32, 32)
        .map_err(|_| Error::keyfile("scrypt parameters are not usable"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut out[..])
        .map_err(|_| Error::keyfile("scrypt parameters are not usable"))?;
    Ok(out)
}

fn canonical_aad(meta: &Map<String, Value>) -> Result<Vec<u8>> {
    let text = pyjson::canonical(&Value::Object(meta.clone()))
        .ok_or_else(|| Error::keyfile("key file metadata holds a non-integer number"))?;
    let mut aad = WRAP_INFO.to_vec();
    aad.extend_from_slice(text.as_bytes());
    Ok(aad)
}

fn read_document(path: &Path) -> Result<Map<String, Value>> {
    // The file may hold base64 private keys (protection "none"): wipe the raw bytes.
    let bytes = match std::fs::read(path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::keyfile(format!("key file not found: {}", path.display())))
        }
        Err(_) => return Err(Error::keyfile("key file is not readable JSON")),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::keyfile("key file is not readable JSON"))?;
    let doc: Value = serde_json::from_str(text).map_err(|_| Error::keyfile("key file is not readable JSON"))?;
    let Value::Object(doc) = doc else {
        return Err(Error::keyfile("key file is not a JSON object"));
    };
    if doc.get("format").and_then(Value::as_str) != Some(KEYFILE_FORMAT) {
        return Err(Error::keyfile("not a cognis-pqc-store key file"));
    }
    if doc.get("version").and_then(Value::as_i64) != Some(KEYFILE_VERSION) {
        let shown = doc.get("version").map(|v| v.to_string()).unwrap_or_else(|| "None".into());
        return Err(Error::keyfile(format!("unsupported key file version: {shown}")));
    }
    Ok(doc)
}

/// Read only the public half (full, protected or public-only file).
pub fn load_public_key(path: impl AsRef<Path>) -> Result<PublicKey> {
    let doc = read_document(path.as_ref())?;
    PublicKey::from_value(doc.get("public"))
}

/// Metadata about a key file. Contains no secret material.
pub fn keyfile_info(path: impl AsRef<Path>) -> Result<Value> {
    let path = path.as_ref();
    let doc = read_document(path)?;
    let public = PublicKey::from_value(doc.get("public"))?;
    let get = |k: &str| doc.get(k).cloned().unwrap_or(Value::Null);
    let mut info = json!({
        "path": abspath(path)?.to_string_lossy(),
        "version": get("version"),
        "suite": get("suite"),
        "protection": get("protection"),
        "created_utc": get("created_utc"),
        "fingerprint": public.fingerprint(),
        "has_pq": public.has_pq(),
    });
    if let (Some(Value::Object(kdf)), Value::Object(m)) = (doc.get("kdf"), &mut info) {
        let mut k = Map::new();
        for name in ["name", "n", "r", "p"] {
            k.insert(name.into(), kdf.get(name).cloned().unwrap_or(Value::Null));
        }
        m.insert("kdf".into(), Value::Object(k));
    }
    Ok(info)
}

fn scrypt_int(v: &Value) -> Result<u64> {
    v.as_u64().ok_or_else(|| Error::keyfile("malformed scrypt parameters"))
}

/// JSON fields holding base64 private keys; the strings are wiped on drop.
struct SecretFields(Map<String, Value>);

impl Drop for SecretFields {
    fn drop(&mut self) {
        for k in ["x25519_sk", "mlkem_dk"] {
            let _ = take_secret_string(&mut self.0, k);
        }
    }
}

fn take_secret_string(m: &mut Map<String, Value>, k: &str) -> Option<Zeroizing<String>> {
    match m.remove(k) {
        Some(Value::String(s)) => Some(Zeroizing::new(s)),
        _ => None,
    }
}

/// Remove a base64 secret field from `m` and decode it; the base64 text is wiped.
fn take_secret_b64(m: &mut Map<String, Value>, k: &str) -> Result<Zeroizing<Vec<u8>>> {
    match m.get(k) {
        Some(Value::String(_)) => b64d_str(&take_secret_string(m, k).unwrap_or_default()),
        _ => Err(Error::keyfile("key file field is not a base64 string")),
    }
}

/// Read a key file and return the full pair (keys.py `load_keypair`).
pub fn load_keypair(path: impl AsRef<Path>, passphrase: Option<&str>) -> Result<KeyPair> {
    let mut doc = read_document(path.as_ref())?;
    let public = PublicKey::from_value(doc.get("public"))?;
    // Moved out of the document (no copy); wiped on drop on every path.
    let private = match doc.remove("private") {
        Some(Value::Object(p)) => SecretFields(p),
        _ => return Err(Error::keyfile("key file has no private block")),
    };
    let protection = doc.get("protection");
    let mut inner: SecretFields = match protection.and_then(Value::as_str) {
        Some("none") => {
            if passphrase.is_some() {
                return Err(Error::keyfile("this key file is not passphrase-protected"));
            }
            private
        }
        Some("passphrase") => {
            let Some(passphrase) = passphrase else {
                return Err(Error::keyfile("this key file is passphrase-protected; supply a passphrase"));
            };
            let kdf = match doc.get("kdf") {
                Some(Value::Object(k)) if k.get("name").and_then(Value::as_str) == Some("scrypt") => k,
                _ => return Err(Error::keyfile("unsupported or missing key derivation parameters")),
            };
            let field = |k: &str| kdf.get(k).ok_or_else(|| Error::keyfile("malformed scrypt parameters"));
            let (raw_n, raw_r, raw_p, raw_salt) = (field("n")?, field("r")?, field("p")?, field("salt")?);
            let (n, r, p) = (scrypt_int(raw_n)?, scrypt_int(raw_r)?, scrypt_int(raw_p)?);
            check_scrypt_params(n, r, p)?;
            let wrap_key = derive_wrap_key(passphrase, &b64d(raw_salt)?, n, r, p)?;
            let meta = &doc; // everything but "private", as keys.py
            let nonce = b64d(private.0.get("nonce").ok_or_else(|| Error::keyfile("private block is missing nonce or ciphertext"))?)?;
            let mut blob = b64d(private.0.get("ciphertext").ok_or_else(|| Error::keyfile("private block is missing nonce or ciphertext"))?)?;
            let aad = canonical_aad(meta)?;
            let nonce: [u8; 12] = nonce.as_slice().try_into().map_err(|_| Error::keyfile("key file nonce must be 12 bytes"))?;
            let key = LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, &wrap_key[..]).map_err(|_| Error::keyfile("wrap key setup failed"))?,
            );
            let plain = key
                .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&aad[..]), &mut blob[..])
                .map_err(|_| Error::decryption("could not open the key file: wrong passphrase, or the file was modified"))?;
            let text = std::str::from_utf8(plain).map_err(|_| Error::keyfile("wrapped private block is not valid JSON"))?;
            match serde_json::from_str::<Value>(text) {
                Ok(Value::Object(m)) => SecretFields(m),
                Ok(_) => return Err(Error::keyfile("wrapped private block is not a JSON object")),
                Err(_) => return Err(Error::keyfile("wrapped private block is not valid JSON")),
            }
        }
        _ => {
            let shown = protection.map(|v| v.to_string()).unwrap_or_else(|| "None".into());
            return Err(Error::keyfile(format!("unknown protection mode: {shown}")));
        }
    };
    if !inner.0.contains_key("x25519_sk") {
        return Err(Error::keyfile("private block is missing x25519_sk"));
    }
    let dk = if truthy(inner.0.get("mlkem_dk")) {
        Some(take_secret_b64(&mut inner.0, "mlkem_dk")?)
    } else {
        None
    };
    if dk.is_none() != !public.has_pq() {
        return Err(Error::keyfile("key file mixes an ML-KEM public key with no private key, or vice versa"));
    }
    let sk = take_secret_b64(&mut inner.0, "x25519_sk")?;
    KeyPair::from_parts(&sk, public, dk.as_deref().map(|d| d.as_slice()))
}

fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn meta(public: &PublicKey, protection: &str, kdf: Option<Value>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("format".into(), json!(KEYFILE_FORMAT));
    m.insert("version".into(), json!(KEYFILE_VERSION));
    m.insert("created_utc".into(), json!(utc_now()));
    m.insert("suite".into(), json!(if public.has_pq() { SUITE_NAME } else { "x25519" }));
    m.insert("protection".into(), json!(protection));
    m.insert("public".into(), public.to_value());
    if let Some(k) = kdf {
        m.insert("kdf".into(), k);
    }
    m
}

fn write_json(path: &Path, doc: &mut Map<String, Value>) -> Result<()> {
    let dest = abspath(path)?;
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Render without copying the document (it may hold private key text).
    let value = Value::Object(std::mem::take(doc));
    let text = Zeroizing::new(pyjson::pretty(&value));
    if let Value::Object(m) = value {
        *doc = m;
    }
    let mut out = AtomicOut::create(&dest, ".keyfile-", true)?;
    out.write_all(text.as_bytes())?;
    out.commit()
}

/// Write a key file atomically (keys.py `save_keypair`). With a passphrase
/// the private half is wrapped with AES-256-GCM under an scrypt key.
pub fn save_keypair(kp: &KeyPair, path: impl AsRef<Path>, passphrase: Option<&str>, params: ScryptParams) -> Result<()> {
    kp.check_binding()?;
    let mut inner = Map::new();
    inner.insert("x25519_sk".into(), Value::String(b64e(kp.x25519_sk())));
    if let Some(dk) = kp.mlkem_dk() {
        inner.insert("mlkem_dk".into(), Value::String(b64e(dk)));
    }
    let (mut doc, private) = match passphrase {
        None => (meta(&kp.public, "none", None), Value::Object(std::mem::take(&mut inner))),
        Some(pw) => {
            check_scrypt_params(params.n, params.r, params.p)?;
            let mut salt = [0u8; SCRYPT_SALT_LEN];
            random(&mut salt)?;
            let kdf = json!({"name": "scrypt", "n": params.n, "r": params.r, "p": params.p, "salt": b64e(&salt)});
            let m = meta(&kp.public, "passphrase", Some(kdf));
            let wrap_key = derive_wrap_key(pw, &salt, params.n, params.r, params.p)?;
            let value = Value::Object(std::mem::take(&mut inner));
            let plain = pyjson::spaced(&value).map(Zeroizing::new);
            if let Value::Object(m) = value {
                inner = m;
            }
            let plain = plain.ok_or_else(|| Error::keyfile("internal encoding error"))?;
            let mut nonce = [0u8; 12];
            random(&mut nonce)?;
            let aad = canonical_aad(&m)?;
            let key = LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, &wrap_key[..]).map_err(|_| Error::keyfile("wrap key setup failed"))?,
            );
            let mut blob = Zeroizing::new(plain.as_bytes().to_vec());
            key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&aad[..]), &mut *blob)
                .map_err(|_| Error::keyfile("wrap failed"))?;
            (m, json!({"nonce": b64e(&nonce), "ciphertext": b64e(&blob)}))
        }
    };
    doc.insert("private".into(), private);
    let res = write_json(path.as_ref(), &mut doc);
    // Wipe base64 copies of the private key held in the document.
    if let Some(Value::Object(p)) = doc.get_mut("private") {
        for k in ["x25519_sk", "mlkem_dk"] {
            let _ = take_secret_string(p, k);
        }
    }
    for k in ["x25519_sk", "mlkem_dk"] {
        let _ = take_secret_string(&mut inner, k);
    }
    res
}

/// Write a public-only key file.
pub fn save_public_key(public: &PublicKey, path: impl AsRef<Path>) -> Result<()> {
    write_json(path.as_ref(), &mut meta(public, "public-only", None))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let mut r = [0u8; 6];
        random(&mut r).ok();
        let d = std::env::temp_dir().join(format!("cpqc-unit-{tag}-{}", b64e(&r).replace(['/', '+', '='], "_")));
        std::fs::create_dir_all(&d).ok();
        d
    }

    #[test]
    fn prop_scrypt_bounds_checked_before_derivation() {
        for (n, r, p) in [(1 << 13, 8, 1), (1 << 23, 8, 1), (3 << 14, 8, 1), (1 << 17, 33, 1), (1 << 17, 8, 17), (1 << 22, 32, 1), (1 << 17, 0, 1)] {
            let e = check_scrypt_params(n, r, p).err().map(|e| e.kind());
            assert_eq!(e, Some("KeyfileError"), "n={n} r={r} p={p}");
        }
        // Huge cost is refused instantly, never computed.
        let t = std::time::Instant::now();
        assert_eq!(derive_wrap_key("x", &[0; 16], 1 << 22, 32, 1).err().map(|e| e.kind()), Some("KeyfileError"));
        assert!(t.elapsed().as_secs() < 1);
        assert_eq!(derive_wrap_key("", &[0; 16], 1 << 14, 8, 1).err().map(|e| e.kind()), Some("PolicyError"));
    }

    #[test]
    fn prop_pairwise_check_rejects_damaged_dk_pke() {
        // dk_PKE (bytes 0..1152) is not covered by the embedded H(ek) check;
        // the encaps/decaps pairwise check must catch damage there.
        let kp = KeyPair::generate().unwrap();
        let sk = kp.x25519_sk().to_vec();
        let good = kp.mlkem_dk().unwrap().to_vec();
        assert!(KeyPair::from_parts(&sk, kp.public_key().clone(), Some(&good)).is_ok());
        for pos in [0usize, 500, 1151] {
            let mut bad = good.clone();
            bad[pos] ^= 0x01;
            let err = KeyPair::from_parts(&sk, kp.public_key().clone(), Some(&bad)).err();
            assert_eq!(err.map(|e| e.kind()), Some("KeyfileError"), "byte {pos}");
        }
    }

    #[test]
    fn prop_keygen_roundtrip_and_debug_redacts() {
        let kp = KeyPair::generate().expect("keygen");
        let dbg = format!("{kp:?}");
        assert!(!dbg.contains(&b64e(kp.x25519_sk())) && dbg.contains("redacted"));
        let d = tmpdir("keys");
        let (f1, f2) = (d.join("a.key.json"), d.join("b.key.json"));
        save_keypair(&kp, &f1, None, ScryptParams::default()).expect("save none");
        let params = ScryptParams { n: 1 << 14, r: 8, p: 1 };
        save_keypair(&kp, &f2, Some("TEST-pw"), params).expect("save pass");
        assert_eq!(load_keypair(&f1, None).expect("load none").fingerprint(), kp.fingerprint());
        assert_eq!(load_keypair(&f2, Some("TEST-pw")).expect("load pass").fingerprint(), kp.fingerprint());
        assert_eq!(load_keypair(&f2, Some("wrong")).err().map(|e| e.kind()), Some("DecryptionError"));
        assert_eq!(load_keypair(&f2, None).err().map(|e| e.kind()), Some("KeyfileError"));
        assert_eq!(load_keypair(&f1, Some("TEST-pw")).err().map(|e| e.kind()), Some("KeyfileError"));
        let text = std::fs::read_to_string(&f2).expect("read");
        assert!(!text.contains(&b64e(kp.x25519_sk())));
        // salts and nonces of two wraps differ
        save_keypair(&kp, &f1, Some("TEST-pw"), params).expect("save pass 2");
        let a: Value = serde_json::from_str(&text).expect("json");
        let b: Value = serde_json::from_str(&std::fs::read_to_string(&f1).expect("read")).expect("json");
        assert_ne!(a["kdf"]["salt"], b["kdf"]["salt"]);
        assert_ne!(a["private"]["nonce"], b["private"]["nonce"]);
        std::fs::remove_dir_all(&d).ok();
    }
}
