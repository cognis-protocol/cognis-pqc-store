// SPDX-License-Identifier: Apache-2.0
//! `cognis-pqc-store keygen | encrypt | decrypt | info | status` -- same
//! commands, flags, JSON reports and exit codes as the Python CLI (cli.py):
//! 0 success (JSON, sorted keys, indent 2), 1 any library/OS error
//! (`error: <msg>` on stderr), 2 usage error. A passphrase is never taken
//! from argv: on a terminal it is prompted for without echo (as getpass);
//! without a terminal it is read from an environment variable.
#![forbid(unsafe_code)]

use cognis_pqc_store::container::DEFAULT_CHUNK_SIZE;
use cognis_pqc_store::{
    decrypt_file, encrypt_file, file_info, keyfile_info, load_keypair, load_public_key, pyjson, save_keypair,
    save_public_key, status, EncryptOptions, Error, KeyPair, Result, ScryptParams,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::Path;
use zeroize::Zeroizing;

const PROG: &str = "cognis-pqc-store";
const DEFAULT_PASSPHRASE_ENV: &str = "COGNIS_PQC_PASSPHRASE";

struct Spec {
    name: &'static str,
    flags: &'static [&'static str],
    opts: &'static [&'static str],
    required: &'static [&'static str],
}

const SPECS: &[Spec] = &[
    Spec {
        name: "keygen",
        flags: &["--no-passphrase", "--force", "--allow-classical", "--require-constant-time-kem"],
        opts: &["--out", "--public-out", "--passphrase-env"],
        required: &["--out"],
    },
    Spec {
        name: "encrypt",
        flags: &["--force", "--allow-classical", "--require-constant-time-kem"],
        opts: &["--recipient", "--in", "--out", "--aad", "--chunk-size"],
        required: &["--recipient", "--in", "--out"],
    },
    Spec {
        name: "decrypt",
        flags: &["--force", "--require-pq"],
        opts: &["--key", "--in", "--out", "--aad", "--passphrase-env"],
        required: &["--key", "--in", "--out"],
    },
    Spec { name: "info", flags: &[], opts: &["--in", "--key"], required: &[] },
    Spec { name: "status", flags: &[], opts: &[], required: &[] },
];

const USAGE: &str = "usage: cognis-pqc-store [-h] [--version] {keygen,encrypt,decrypt,info,status} ...\n\n\
Hybrid X25519 + ML-KEM-768 encryption for data at rest.\n\n\
  keygen  --out F [--public-out F] [--no-passphrase] [--force] [--allow-classical]\n\
          [--require-constant-time-kem] [--passphrase-env NAME]\n\
  encrypt --recipient F --in F --out F [--aad S] [--chunk-size N] [--force]\n\
          [--allow-classical] [--require-constant-time-kem]\n\
  decrypt --key F --in F --out F [--aad S] [--force] [--require-pq] [--passphrase-env NAME]\n\
  info    [--in F] [--key F]\n\
  status\n\n\
On a terminal the passphrase is prompted for without echo. Without a terminal\n\
(scripts) it is read from the environment variable named by --passphrase-env\n\
(default COGNIS_PQC_PASSPHRASE). It is never taken from the command line.";

struct Args {
    flags: Vec<&'static str>,
    opts: HashMap<&'static str, String>,
}

impl Args {
    fn flag(&self, f: &str) -> bool {
        self.flags.contains(&f)
    }
    fn opt(&self, o: &str) -> Option<&str> {
        self.opts.get(o).map(String::as_str)
    }
    fn req(&self, o: &str) -> Result<&str> {
        self.opt(o).ok_or_else(|| Error::Generic(format!("missing {o}")))
    }
}

enum Parsed {
    Run(&'static Spec, Args),
    Exit(i32),
}

fn usage_error(msg: &str) -> Parsed {
    eprintln!("{USAGE}\n{PROG}: error: {msg}");
    Parsed::Exit(2)
}

fn parse(argv: &[String]) -> Parsed {
    let Some(cmd) = argv.first() else {
        return usage_error("the following arguments are required: command");
    };
    match cmd.as_str() {
        "-h" | "--help" => {
            println!("{USAGE}");
            return Parsed::Exit(0);
        }
        "--version" => {
            println!("cognis-pqc-store {}", cognis_pqc_store::VERSION);
            return Parsed::Exit(0);
        }
        _ => {}
    }
    let Some(spec) = SPECS.iter().find(|s| s.name == cmd) else {
        return usage_error(&format!("argument command: invalid choice: '{cmd}'"));
    };
    let mut args = Args { flags: Vec::new(), opts: HashMap::new() };
    let mut i = 1;
    while i < argv.len() {
        let a = &argv[i];
        if a == "-h" || a == "--help" {
            println!("{USAGE}");
            return Parsed::Exit(0);
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        if let Some(f) = spec.flags.iter().find(|f| **f == name) {
            if inline.is_some() {
                return usage_error(&format!("argument {f}: ignored explicit argument"));
            }
            args.flags.push(f);
        } else if let Some(o) = spec.opts.iter().find(|o| **o == name) {
            let value = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match argv.get(i) {
                        Some(v) => v.clone(),
                        None => return usage_error(&format!("argument {o}: expected one argument")),
                    }
                }
            };
            args.opts.insert(o, value);
        } else {
            return usage_error(&format!("unrecognized arguments: {a}"));
        }
        i += 1;
    }
    let missing: Vec<&str> = spec.required.iter().copied().filter(|r| !args.opts.contains_key(r)).collect();
    if !missing.is_empty() {
        return usage_error(&format!("the following arguments are required: {}", missing.join(", ")));
    }
    if let Some(cs) = args.opt("--chunk-size") {
        if cs.trim().parse::<i64>().is_err() {
            return usage_error(&format!("argument --chunk-size: invalid int value: '{cs}'"));
        }
    }
    Parsed::Run(spec, args)
}

fn passphrase_from_env(name: &str) -> Result<Option<Zeroizing<String>>> {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => Ok(Some(Zeroizing::new(v))),
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(Error::Generic(format!("environment variable {name} is not valid UTF-8"))),
    }
}

/// Echo-free prompt on the controlling terminal (cli.py `_ask_passphrase`).
fn ask_passphrase(prompt: &str, confirm: bool) -> Result<Zeroizing<String>> {
    let read = |p: &str| -> Result<Zeroizing<String>> {
        rpassword::prompt_password(p).map(Zeroizing::new).map_err(|e| Error::Generic(format!("cannot read the passphrase: {e}")))
    };
    let first = read(prompt)?;
    if first.is_empty() {
        return Err(Error::Generic("empty passphrase".into()));
    }
    if confirm && *read("Repeat passphrase: ")? != *first {
        return Err(Error::Generic("passphrases do not match".into()));
    }
    Ok(first)
}

/// Terminal first: an interactive user is always prompted without echo, so
/// the passphrase never has to sit in the environment or shell history. The
/// environment variable is the channel for non-interactive runs only.
fn passphrase(args: &Args, prompt: &str, confirm: bool) -> Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        return ask_passphrase(prompt, confirm);
    }
    let env = args.opt("--passphrase-env").unwrap_or(DEFAULT_PASSPHRASE_ENV);
    match passphrase_from_env(env)? {
        Some(p) => Ok(p),
        None => Err(Error::Generic(format!(
            "no passphrase available: run on a terminal, set the environment variable (default {DEFAULT_PASSPHRASE_ENV}) or pass --no-passphrase"
        ))),
    }
}

fn abs(p: &str) -> String {
    std::path::absolute(p).map(|a| a.to_string_lossy().into_owned()).unwrap_or_else(|_| p.to_string())
}

fn insert(v: &mut Value, k: &str, x: Value) {
    if let Value::Object(m) = v {
        m.insert(k.into(), x);
    }
}

fn cmd_keygen(a: &Args) -> Result<Value> {
    let out = a.req("--out")?;
    if Path::new(out).exists() && !a.flag("--force") {
        return Err(Error::Generic(format!("refusing to overwrite an existing key file: {out}")));
    }
    let pw = if a.flag("--no-passphrase") { None } else { Some(passphrase(a, "Passphrase for the new key: ", true)?) };
    let kp = KeyPair::generate()?;
    save_keypair(&kp, out, pw.as_deref().map(String::as_str), ScryptParams::default())?;
    let mut result = keyfile_info(out)?;
    if let Some(p) = a.opt("--public-out") {
        save_public_key(kp.public_key(), p)?;
        insert(&mut result, "public_key_file", json!(abs(p)));
    }
    if pw.is_none() {
        insert(
            &mut result,
            "warning",
            json!("the private key is stored unprotected; keep this file on an encrypted volume with restrictive permissions"),
        );
    }
    Ok(result)
}

fn cmd_encrypt(a: &Args) -> Result<Value> {
    let recipient = load_public_key(a.req("--recipient")?)?;
    let cs = match a.opt("--chunk-size") {
        Some(s) => s.trim().parse::<i64>().map_err(|_| Error::Generic("invalid --chunk-size".into()))?,
        None => DEFAULT_CHUNK_SIZE as i64,
    };
    let cs = usize::try_from(cs).unwrap_or(0);
    let opts = EncryptOptions {
        allow_classical_fallback: a.flag("--allow-classical"),
        require_constant_time_kem: a.flag("--require-constant-time-kem"),
    };
    let aad = a.opt("--aad").unwrap_or("");
    let mut report = encrypt_file(a.req("--in")?, a.req("--out")?, &recipient, aad.as_bytes(), cs, a.flag("--force"), opts)?;
    insert(&mut report, "recipient_fingerprint", json!(recipient.fingerprint()));
    Ok(report)
}

fn cmd_decrypt(a: &Args) -> Result<Value> {
    let key = a.req("--key")?;
    let info = keyfile_info(key)?;
    let kp = if info.get("protection").and_then(Value::as_str) == Some("passphrase") {
        let pw = passphrase(a, "Passphrase: ", false)?;
        load_keypair(key, Some(pw.as_str()))?
    } else {
        load_keypair(key, None)?
    };
    let aad = a.opt("--aad").unwrap_or("");
    let input = a.req("--in")?;
    let require_pq = a.flag("--require-pq");
    let report = decrypt_file(input, a.req("--out")?, &kp, aad.as_bytes(), a.flag("--force"), require_pq)?;
    // stdout stays byte-identical to the Python CLI; the downgrade notice goes to stderr.
    let classical = file_info(input).ok().and_then(|i| i.get("hybrid").and_then(Value::as_bool)) == Some(false);
    if classical && !require_pq {
        eprintln!(
            "warning: {input} is a classical-only (X25519) container without post-quantum protection; pass --require-pq to refuse such containers"
        );
    }
    Ok(report)
}

fn cmd_info(a: &Args) -> Result<Value> {
    if a.opt("--in").is_none() && a.opt("--key").is_none() {
        return Err(Error::Generic("pass --in (a container) or --key (a key file)".into()));
    }
    let mut payload = Map::new();
    if let Some(p) = a.opt("--in") {
        payload.insert("container".into(), file_info(p)?);
    }
    if let Some(k) = a.opt("--key") {
        payload.insert("key".into(), keyfile_info(k)?);
    }
    Ok(Value::Object(payload))
}

fn run(argv: &[String]) -> i32 {
    let (spec, args) = match parse(argv) {
        Parsed::Run(s, a) => (s, a),
        Parsed::Exit(code) => return code,
    };
    let result = match spec.name {
        "keygen" => cmd_keygen(&args),
        "encrypt" => cmd_encrypt(&args),
        "decrypt" => cmd_decrypt(&args),
        "info" => cmd_info(&args),
        _ => Ok(status()),
    };
    match result {
        Ok(v) => {
            println!("{}", pyjson::pretty(&v));
            0
        }
        Err(e) => {
            eprintln!("error: {}", e.message());
            1
        }
    }
}

fn main() {
    let mut argv = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => argv.push(s),
            Err(_) => {
                eprintln!("{PROG}: error: arguments must be valid UTF-8");
                std::process::exit(2);
            }
        }
    }
    std::process::exit(run(&argv));
}
