// SPDX-License-Identifier: Apache-2.0
//! Container format v2 (hybrid.py, files.py): header, key schedule, sealed
//! (single-shot) and chunked stream modes, file API with atomic output.

use crate::error::{Error, Result};
use crate::fsutil::{abspath, AtomicOut};
use crate::keys::{random, x25519_shared, KeyPair, PublicKey, ML_KEM_768_CT_LEN, ML_KEM_768_SS_LEN, SUITE_NAME};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::agreement::{PrivateKey, X25519};
use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::hkdf;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 7] = b"CGXPQC1";
pub const FORMAT_VERSION: u8 = 2;
pub const SUITE_HYBRID: u8 = 0x01;
pub const SUITE_CLASSICAL: u8 = 0x02;
pub const MODE_SEALED: u8 = 0x01;
pub const MODE_STREAM: u8 = 0x02;
pub const FIXED_HEADER_LEN: usize = 31;
pub const MAX_HEADER_LEN: usize = 31 + 2 + 32 + 2 + ML_KEM_768_CT_LEN;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const MIN_CHUNK_SIZE: usize = 1024;
pub const MAX_CHUNK_SIZE: usize = 4 * 1024 * 1024;
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_SEALED_PLAINTEXT: usize = 1 << 30;
pub const MAX_FRAMES: u64 = 1 << 32;
const HKDF_INFO: &[u8] = b"cognis-pqc-store/v2/hkdf-sha256/aead-key";

/// Parsed container header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub suite: u8,
    pub mode: u8,
    pub chunk_size: u32,
    pub kdf_salt: [u8; SALT_LEN],
    pub eph_pk: [u8; 32],
    pub kem_ct: Vec<u8>,
}

fn take_field<'a>(data: &'a [u8], off: usize, what: &str) -> Result<(&'a [u8], usize)> {
    let Some(len_raw) = data.get(off..off + 2) else {
        return Err(Error::format(format!("truncated container: no length for the {what}")));
    };
    let n = usize::from(u16::from_be_bytes([len_raw[0], len_raw[1]]));
    match data.get(off + 2..off + 2 + n) {
        Some(f) => Ok((f, off + 2 + n)),
        None => Err(Error::format(format!("truncated container: {what} is shorter than declared"))),
    }
}

impl Header {
    pub fn hybrid(&self) -> bool {
        self.suite == SUITE_HYBRID
    }
    pub fn suite_name(&self) -> &'static str {
        if self.hybrid() {
            SUITE_NAME
        } else {
            "x25519"
        }
    }
    pub fn mode_name(&self) -> &'static str {
        if self.mode == MODE_STREAM {
            "stream"
        } else {
            "sealed"
        }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_HEADER_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[self.version, self.suite, self.mode, 0]);
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        out.extend_from_slice(&self.kdf_salt);
        out.extend_from_slice(&(self.eph_pk.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.eph_pk);
        out.extend_from_slice(&(self.kem_ct.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.kem_ct);
        out
    }

    /// Parse a header at offset 0; returns it and its length (hybrid.py:161-195).
    pub fn parse(data: &[u8]) -> Result<(Header, usize)> {
        if data.len() < FIXED_HEADER_LEN {
            return Err(Error::format("truncated container: header is shorter than 31 bytes"));
        }
        if &data[..7] != MAGIC {
            return Err(Error::format("not a cognis-pqc-store container (bad magic)"));
        }
        let (version, suite, mode, reserved) = (data[7], data[8], data[9], data[10]);
        if version != FORMAT_VERSION {
            return Err(Error::format(format!("unsupported container version: {version}")));
        }
        if suite != SUITE_HYBRID && suite != SUITE_CLASSICAL {
            return Err(Error::format(format!("unknown suite: {suite}")));
        }
        if mode != MODE_SEALED && mode != MODE_STREAM {
            return Err(Error::format(format!("unknown mode: {mode}")));
        }
        if reserved != 0 {
            return Err(Error::format("reserved header byte is not zero"));
        }
        let chunk_size = u32::from_be_bytes([data[11], data[12], data[13], data[14]]);
        let mut kdf_salt = [0u8; SALT_LEN];
        kdf_salt.copy_from_slice(&data[15..31]);
        let (eph, off) = take_field(data, FIXED_HEADER_LEN, "ephemeral public key")?;
        let eph_pk: [u8; 32] =
            eph.try_into().map_err(|_| Error::format("ephemeral public key must be 32 bytes"))?;
        let (kem_ct, off) = take_field(data, off, "ML-KEM ciphertext")?;
        if suite == SUITE_HYBRID && kem_ct.len() != ML_KEM_768_CT_LEN {
            return Err(Error::format(format!(
                "hybrid suite needs a {ML_KEM_768_CT_LEN}-byte ML-KEM ciphertext, got {}",
                kem_ct.len()
            )));
        }
        if suite == SUITE_CLASSICAL && !kem_ct.is_empty() {
            return Err(Error::format("classical suite must not carry an ML-KEM ciphertext"));
        }
        if mode == MODE_SEALED && chunk_size != 0 {
            return Err(Error::format("single-shot mode must declare chunk_size 0"));
        }
        if mode == MODE_STREAM && !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&(chunk_size as usize)) {
            return Err(Error::format(format!("chunk_size out of range: {chunk_size}")));
        }
        Ok((Header { version, suite, mode, chunk_size, kdf_salt, eph_pk, kem_ct: kem_ct.to_vec() }, off))
    }
}

/// Read until `buf` is full or EOF; returns the number of bytes read.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(got)
}

/// Read and validate a header from a stream (hybrid.py:446-469).
pub fn read_header<R: Read>(r: &mut R) -> Result<(Header, Vec<u8>)> {
    let mut buf = vec![0u8; FIXED_HEADER_LEN];
    if read_full(r, &mut buf)? < FIXED_HEADER_LEN {
        return Err(Error::format("truncated container: header is shorter than 31 bytes"));
    }
    if &buf[..7] != MAGIC {
        return Err(Error::format("not a cognis-pqc-store container (bad magic)"));
    }
    for _ in 0..2 {
        let mut len_raw = [0u8; 2];
        if read_full(r, &mut len_raw)? < 2 {
            return Err(Error::format("truncated container: missing a header field length"));
        }
        let size = usize::from(u16::from_be_bytes(len_raw));
        if buf.len() + 2 + size > MAX_HEADER_LEN {
            return Err(Error::format("header field length is out of range"));
        }
        let mut field = vec![0u8; size];
        if read_full(r, &mut field)? < size {
            return Err(Error::format("truncated container: header field is shorter than declared"));
        }
        buf.extend_from_slice(&len_raw);
        buf.extend_from_slice(&field);
    }
    let (header, consumed) = Header::parse(&buf)?;
    if consumed != buf.len() {
        return Err(Error::format("header contains trailing bytes"));
    }
    Ok((header, buf))
}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// HKDF-SHA256(ikm, salt=kdf_salt, info=HKDF_INFO || header_bytes, L=32).
fn derive_key(ikm: &[u8], header_bytes: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm);
    let info = [HKDF_INFO, header_bytes];
    let okm = prk.expand(&info, Len32).map_err(|_| Error::policy("HKDF failed"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(&mut out[..]).map_err(|_| Error::policy("HKDF failed"))?;
    Ok(out)
}

/// SHA-256(header_bytes) || caller_aad.
fn full_aad(header_bytes: &[u8], caller_aad: &[u8]) -> Vec<u8> {
    let mut a = digest(&SHA256, header_bytes).as_ref().to_vec();
    a.extend_from_slice(caller_aad);
    a
}

fn aead_key(key: &[u8; 32]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| Error::policy("AEAD key setup failed"))
}

/// Options for encryption (Python keyword arguments of the same names).
#[derive(Debug, Clone, Copy, Default)]
pub struct EncryptOptions {
    pub allow_classical_fallback: bool,
    /// aws-lc-rs ML-KEM is constant-time; accepted for API parity.
    pub require_constant_time_kem: bool,
}

/// Sender side: build the header and derive the content key.
fn encapsulate(recipient: &PublicKey, mode: u8, chunk_size: u32, opts: EncryptOptions) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let eph = PrivateKey::generate(&X25519).map_err(|_| Error::policy("X25519 key generation failed"))?;
    let eph_pub = eph.compute_public_key().map_err(|_| Error::policy("X25519 key generation failed"))?;
    let eph_pk: [u8; 32] = eph_pub.as_ref().try_into().map_err(|_| Error::policy("X25519 public key length"))?;
    let mut ikm = x25519_shared(&eph, recipient.x25519_pk())
        .map_err(|_| Error::policy("could not complete the X25519 exchange"))?;
    let (suite, kem_ct) = match recipient.mlkem_ek() {
        Some(ek) => {
            let fail = |_| Error::KemUnavailable("ML-KEM-768 encapsulation failed".into());
            let ek = EncapsulationKey::new(&ML_KEM_768, ek).map_err(|_| Error::policy("recipient ML-KEM-768 key is invalid"))?;
            let (ct, ss) = ek.encapsulate().map_err(fail)?;
            if ct.as_ref().len() != ML_KEM_768_CT_LEN || ss.as_ref().len() != ML_KEM_768_SS_LEN {
                return Err(Error::policy("ML-KEM provider returned unexpected lengths"));
            }
            ikm.extend_from_slice(ss.as_ref());
            (SUITE_HYBRID, ct.as_ref().to_vec())
        }
        None if opts.allow_classical_fallback => (SUITE_CLASSICAL, Vec::new()),
        None => {
            return Err(Error::policy(
                "recipient has no ML-KEM-768 key; refusing to encrypt without post-quantum protection (allow_classical_fallback=True to override)",
            ))
        }
    };
    let mut kdf_salt = [0u8; SALT_LEN];
    random(&mut kdf_salt)?;
    let header = Header { version: FORMAT_VERSION, suite, mode, chunk_size, kdf_salt, eph_pk, kem_ct };
    let header_bytes = header.to_bytes();
    let key = derive_key(&ikm, &header_bytes, &kdf_salt)?;
    Ok((header_bytes, key))
}

/// Receiver side (hybrid.py:272-303).
fn decapsulate(kp: &KeyPair, header: &Header, header_bytes: &[u8], require_pq: bool) -> Result<Zeroizing<[u8; 32]>> {
    if require_pq && !header.hybrid() {
        return Err(Error::policy(
            "require_pq is set but the container uses the classical X25519-only suite",
        ));
    }
    let sk = PrivateKey::from_private_key(&X25519, kp.x25519_sk())
        .map_err(|_| Error::decryption("could not complete the X25519 exchange"))?;
    let mut ikm = x25519_shared(&sk, &header.eph_pk)
        .map_err(|_| Error::decryption("could not complete the X25519 exchange"))?;
    if header.hybrid() {
        let Some(dk) = kp.mlkem_dk() else {
            return Err(Error::decryption("container is hybrid but this key pair has no ML-KEM half"));
        };
        let dk = DecapsulationKey::new(&ML_KEM_768, dk)
            .map_err(|_| Error::decryption("ML-KEM decapsulation rejected the ciphertext"))?;
        let ss = dk
            .decapsulate(Ciphertext::from(header.kem_ct.as_slice()))
            .map_err(|_| Error::decryption("ML-KEM decapsulation rejected the ciphertext"))?;
        ikm.extend_from_slice(ss.as_ref());
    }
    derive_key(&ikm, header_bytes, &header.kdf_salt)
}

/// Single-shot (sealed) encryption: header || nonce || ct || tag.
pub fn encrypt(recipient: &PublicKey, plaintext: &[u8], aad: &[u8], opts: EncryptOptions) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_SEALED_PLAINTEXT {
        return Err(Error::policy(
            "plaintext larger than 1 GiB; use the stream API (encrypt_file) instead",
        ));
    }
    let (header_bytes, key) = encapsulate(recipient, MODE_SEALED, 0, opts)?;
    let mut nonce = [0u8; NONCE_LEN];
    random(&mut nonce)?;
    let mut body = plaintext.to_vec();
    aead_key(&key)?
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&full_aad(&header_bytes, aad)[..]), &mut body)
        .map_err(|_| Error::policy("AEAD seal failed"))?;
    let mut out = header_bytes;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Single-shot (sealed) decryption.
pub fn decrypt(kp: &KeyPair, container: &[u8], aad: &[u8], require_pq: bool) -> Result<Zeroizing<Vec<u8>>> {
    let (header, hlen) = Header::parse(container)?;
    if header.mode != MODE_SEALED {
        return Err(Error::format("this container is a stream; use decrypt_file / stream_decryptor"));
    }
    let header_bytes = &container[..hlen];
    let rest = &container[hlen..];
    if rest.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::format("truncated container: body is shorter than nonce + tag"));
    }
    let key = decapsulate(kp, &header, header_bytes, require_pq)?;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&rest[..NONCE_LEN]);
    let mut buf = Zeroizing::new(rest[NONCE_LEN..].to_vec());
    let n = aead_key(&key)?
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&full_aad(header_bytes, aad)[..]), &mut buf[..])
        .map_err(|_| Error::decryption("authentication failed: wrong key, wrong aad, or the container was modified"))?
        .len();
    buf.truncate(n);
    Ok(buf)
}

/// Per-container stream cipher. Nonce = 11-byte BE counter || last flag.
pub struct StreamCipher {
    key: LessSafeKey,
    aad: Vec<u8>,
    chunk_size: usize,
}

impl std::fmt::Debug for StreamCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StreamCipher(chunk_size={}, key=<redacted>)", self.chunk_size)
    }
}

impl StreamCipher {
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }
    pub fn frame_size(&self) -> usize {
        self.chunk_size + TAG_LEN
    }
    fn nonce(counter: u64, last: bool) -> Result<[u8; NONCE_LEN]> {
        if counter >= MAX_FRAMES {
            return Err(Error::policy("stream frame counter exhausted"));
        }
        let mut n = [0u8; NONCE_LEN];
        n[3..11].copy_from_slice(&counter.to_be_bytes());
        n[11] = u8::from(last);
        Ok(n)
    }
    pub fn seal(&self, counter: u64, chunk: &[u8], last: bool) -> Result<Vec<u8>> {
        if chunk.len() > self.chunk_size {
            return Err(Error::policy("chunk larger than the declared chunk size"));
        }
        let nonce = Self::nonce(counter, last)?;
        let mut buf = chunk.to_vec();
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&self.aad[..]), &mut buf)
            .map_err(|_| Error::policy("AEAD seal failed"))?;
        Ok(buf)
    }
    pub fn open(&self, counter: u64, frame: &[u8], last: bool) -> Result<Zeroizing<Vec<u8>>> {
        if frame.len() < TAG_LEN {
            return Err(Error::format("truncated frame"));
        }
        let nonce = Self::nonce(counter, last)?;
        let mut buf = Zeroizing::new(frame.to_vec());
        let n = self
            .key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&self.aad[..]), &mut buf[..])
            .map_err(|_| {
                Error::decryption("authentication failed: wrong key, wrong aad, or the stream was modified, reordered or truncated")
            })?
            .len();
        buf.truncate(n);
        Ok(buf)
    }
}

/// New stream for `recipient`: returns header bytes and the cipher.
pub fn stream_encryptor(recipient: &PublicKey, aad: &[u8], chunk_size: usize, opts: EncryptOptions) -> Result<(Vec<u8>, StreamCipher)> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(Error::policy(format!("chunk_size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}")));
    }
    let (header_bytes, key) = encapsulate(recipient, MODE_STREAM, chunk_size as u32, opts)?;
    let cipher = StreamCipher { key: aead_key(&key)?, aad: full_aad(&header_bytes, aad), chunk_size };
    Ok((header_bytes, cipher))
}

/// Cipher for reading a stream container whose header was already read.
pub fn stream_decryptor(kp: &KeyPair, header: &Header, header_bytes: &[u8], aad: &[u8], require_pq: bool) -> Result<StreamCipher> {
    if header.mode != MODE_STREAM {
        return Err(Error::format("this container is single-shot; use decrypt()"));
    }
    let key = decapsulate(kp, header, header_bytes, require_pq)?;
    Ok(StreamCipher { key: aead_key(&key)?, aad: full_aad(header_bytes, aad), chunk_size: header.chunk_size as usize })
}

fn same_path(a: &Path, b: &Path) -> Result<(String, String)> {
    let (a, b) = (abspath(a)?, abspath(b)?);
    if a == b {
        return Err(Error::policy("source and destination must differ"));
    }
    Ok((a.to_string_lossy().into_owned(), b.to_string_lossy().into_owned()))
}

const TMP_PREFIX: &str = ".cognis-pqc-";

/// Encrypt `source` into `destination` (stream mode). Returns a report.
pub fn encrypt_file(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    recipient: &PublicKey,
    aad: &[u8],
    chunk_size: usize,
    overwrite: bool,
    opts: EncryptOptions,
) -> Result<Value> {
    let (src, dst) = same_path(source.as_ref(), destination.as_ref())?;
    let (header_bytes, cipher) = stream_encryptor(recipient, aad, chunk_size, opts)?;
    let mut fin = BufReader::new(File::open(&src)?);
    let mut out = AtomicOut::create(Path::new(&dst), TMP_PREFIX, overwrite)?;
    out.write_all(&header_bytes)?;
    let cs = cipher.chunk_size();
    let mut current = Zeroizing::new(vec![0u8; cs]);
    let mut next = Zeroizing::new(vec![0u8; cs]);
    let mut cur_len = read_full(&mut fin, &mut current)?;
    let (mut plaintext_bytes, mut frames) = (0u64, 0u64);
    if cur_len == 0 {
        out.write_all(&cipher.seal(0, &[], true)?)?;
        frames = 1;
    } else {
        let mut counter = 0u64;
        loop {
            let next_len = read_full(&mut fin, &mut next)?;
            let last = next_len == 0;
            out.write_all(&cipher.seal(counter, &current[..cur_len], last)?)?;
            plaintext_bytes += cur_len as u64;
            frames += 1;
            if last {
                break;
            }
            std::mem::swap(&mut current, &mut next);
            cur_len = next_len;
            counter += 1;
        }
    }
    out.commit()?;
    let container_bytes = std::fs::metadata(&dst)?.len();
    Ok(json!({
        "source": src, "destination": dst, "plaintext_bytes": plaintext_bytes,
        "container_bytes": container_bytes, "frames": frames, "chunk_size": cs,
    }))
}

/// Decrypt stream container `source` into `destination`. Fail-closed: on any
/// error no destination file and no temporary file remain.
pub fn decrypt_file(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    kp: &KeyPair,
    aad: &[u8],
    overwrite: bool,
    require_pq: bool,
) -> Result<Value> {
    let (src, dst) = same_path(source.as_ref(), destination.as_ref())?;
    let mut fin = BufReader::new(File::open(&src)?);
    let (header, header_bytes) = read_header(&mut fin)?;
    if header.mode != MODE_STREAM {
        return Err(Error::format("this file is a single-shot container; use hybrid.decrypt() on its bytes"));
    }
    let cipher = stream_decryptor(kp, &header, &header_bytes, aad, require_pq)?;
    let fs = cipher.frame_size();
    let mut current = vec![0u8; fs];
    let mut next = vec![0u8; fs];
    let mut cur_len = read_full(&mut fin, &mut current)?;
    if cur_len == 0 {
        return Err(Error::format("container has no frames"));
    }
    let mut out = AtomicOut::create(Path::new(&dst), TMP_PREFIX, overwrite)?;
    let (mut plaintext_bytes, mut frames, mut counter) = (0u64, 0u64, 0u64);
    loop {
        let next_len = read_full(&mut fin, &mut next)?;
        let last = next_len == 0;
        if !last && cur_len != fs {
            return Err(Error::format("short frame in the middle of the stream"));
        }
        let chunk = cipher.open(counter, &current[..cur_len], last)?;
        out.write_all(&chunk)?;
        plaintext_bytes += chunk.len() as u64;
        frames += 1;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        cur_len = next_len;
        counter += 1;
    }
    out.commit()?;
    Ok(json!({
        "source": src, "destination": dst, "plaintext_bytes": plaintext_bytes,
        "frames": frames, "suite": header.suite_name(), "hybrid": header.hybrid(),
    }))
}

/// Describe a container file from its header alone (files.py `file_info`).
pub fn file_info(path: impl AsRef<Path>) -> Result<Value> {
    let p = abspath(path.as_ref())?;
    let size = std::fs::metadata(&p)?.len();
    let (header, header_bytes) = read_header(&mut BufReader::new(File::open(&p)?))?;
    let hl = header_bytes.len() as u64;
    let mut info = json!({
        "path": p.to_string_lossy(), "format": "cognis-pqc-store/v2", "suite": header.suite_name(),
        "hybrid": header.hybrid(), "mode": header.mode_name(), "container_bytes": size, "header_bytes": hl,
    });
    let body = size.saturating_sub(hl);
    let estimate = if header.mode == MODE_STREAM {
        let cs = u64::from(header.chunk_size);
        let (full, rest) = (body / (cs + TAG_LEN as u64), body % (cs + TAG_LEN as u64));
        if let Value::Object(m) = &mut info {
            m.insert("chunk_size".into(), json!(header.chunk_size));
        }
        if rest == 0 {
            json!(full * cs)
        } else if rest >= TAG_LEN as u64 {
            json!(full * cs + rest - TAG_LEN as u64)
        } else {
            Value::Null
        }
    } else {
        json!(body.saturating_sub((NONCE_LEN + TAG_LEN) as u64))
    };
    if let Value::Object(m) = &mut info {
        m.insert("plaintext_bytes_estimate".into(), estimate);
    }
    Ok(info)
}

/// Describe container bytes without any key (hybrid.py `inspect`).
pub fn inspect(container: &[u8]) -> Result<Value> {
    let (header, hl) = Header::parse(container)?;
    let mut info = json!({
        "format": "cognis-pqc-store/v2", "version": header.version, "suite": header.suite_name(),
        "hybrid": header.hybrid(), "mode": header.mode_name(), "header_bytes": hl, "container_bytes": container.len(),
    });
    if let Value::Object(m) = &mut info {
        if header.mode == MODE_STREAM {
            m.insert("chunk_size".into(), json!(header.chunk_size));
        } else {
            m.insert("plaintext_bytes".into(), json!(container.len().saturating_sub(hl + NONCE_LEN + TAG_LEN)));
        }
    }
    Ok(info)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn kind<T>(r: Result<T>) -> Option<&'static str> {
        r.err().map(|e| e.kind())
    }

    #[test]
    fn prop_hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0u8..=0x0c).collect();
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt).extract(&ikm);
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let mut out = [0u8; 32];
        prk.expand(&[&info], Len32).expect("expand").fill(&mut out).expect("fill");
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
    }

    #[test]
    fn prop_random_salt_eph_nonce_never_repeat() {
        let kp = KeyPair::generate().expect("keygen");
        let (mut salts, mut ephs, mut nonces) = (HashSet::new(), HashSet::new(), HashSet::new());
        for _ in 0..64 {
            let c = encrypt(kp.public_key(), b"same plaintext", b"", EncryptOptions::default()).expect("enc");
            let (h, hl) = Header::parse(&c).expect("parse");
            assert!(salts.insert(h.kdf_salt));
            assert!(ephs.insert(h.eph_pk));
            assert!(nonces.insert(c[hl..hl + NONCE_LEN].to_vec()));
        }
    }

    #[test]
    fn prop_aad_binding_and_require_pq() {
        let kp = KeyPair::generate().expect("keygen");
        let c = encrypt(kp.public_key(), b"data", b"ctx-1", EncryptOptions::default()).expect("enc");
        assert_eq!(decrypt(&kp, &c, b"ctx-1", true).expect("dec").as_slice(), b"data");
        assert_eq!(kind(decrypt(&kp, &c, b"ctx-2", false)), Some("DecryptionError"));
        assert_eq!(kind(decrypt(&kp, &c, b"", false)), Some("DecryptionError"));
        let classical = PublicKey::new(kp.public_key().x25519_pk(), None).expect("pk");
        assert_eq!(kind(encrypt(&classical, b"x", b"", EncryptOptions::default())), Some("PolicyError"));
        let opts = EncryptOptions { allow_classical_fallback: true, ..Default::default() };
        let c2 = encrypt(&classical, b"x", b"", opts).expect("classical enc");
        assert_eq!(Header::parse(&c2).expect("parse").1, 67);
        assert_eq!(kind(decrypt(&kp, &c2, b"", true)), Some("PolicyError"));
        assert_eq!(decrypt(&kp, &c2, b"", false).expect("dec").as_slice(), b"x");
    }

    #[test]
    fn prop_stream_exact_multiple_has_no_empty_tail_and_short_frame_is_format() {
        let kp = KeyPair::generate().expect("keygen");
        let d = std::env::temp_dir().join(format!("cpqc-unit-stream-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("mkdir");
        let (src, enc, dec) = (d.join("p.bin"), d.join("p.pqc"), d.join("p.out"));
        std::fs::write(&src, vec![7u8; 3 * 1024]).expect("write");
        let r = encrypt_file(&src, &enc, kp.public_key(), b"", 1024, true, EncryptOptions::default()).expect("enc");
        assert_eq!(r["frames"], json!(3));
        assert_eq!(std::fs::metadata(&enc).expect("meta").len(), 1155 + 3 * (1024 + 16));
        decrypt_file(&enc, &dec, &kp, b"", true, false).expect("dec");
        assert_eq!(std::fs::read(&dec).expect("read"), vec![7u8; 3 * 1024]);
        let mut bytes = std::fs::read(&enc).expect("read");
        bytes.truncate(1155 + 2 * 1040 + 10);
        std::fs::write(&enc, &bytes).expect("write");
        std::fs::remove_file(&dec).ok();
        assert_eq!(kind(decrypt_file(&enc, &dec, &kp, b"", true, false)), Some("FormatError"));
        assert!(!dec.exists());
        std::fs::remove_dir_all(&d).ok();
    }
}
