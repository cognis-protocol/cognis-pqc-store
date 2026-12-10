// SPDX-License-Identifier: Apache-2.0
//! Error classes, one per Python exception class (errors.py).
//! Messages never carry keys, passphrases or plaintext.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Python `FormatError`: the bytes are not a well-formed container.
    Format(String),
    /// Python `DecryptionError`: authentication failed (cause not revealed).
    Decryption(String),
    /// Python `KeyfileError`: malformed / inconsistent key file.
    Keyfile(String),
    /// Python `KemUnavailableError`.
    KemUnavailable(String),
    /// Python `PolicyError`: refused by policy.
    Policy(String),
    /// Python base `CognisPqcError` (CLI-level refusals).
    Generic(String),
    /// Python `OSError`.
    Io(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Python class name of this error.
    pub fn kind(&self) -> &'static str {
        match self {
            Error::Format(_) => "FormatError",
            Error::Decryption(_) => "DecryptionError",
            Error::Keyfile(_) => "KeyfileError",
            Error::KemUnavailable(_) => "KemUnavailableError",
            Error::Policy(_) => "PolicyError",
            Error::Generic(_) => "CognisPqcError",
            Error::Io(_) => "OSError",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Error::Format(m)
            | Error::Decryption(m)
            | Error::Keyfile(m)
            | Error::KemUnavailable(m)
            | Error::Policy(m)
            | Error::Generic(m)
            | Error::Io(m) => m,
        }
    }

    pub(crate) fn format(m: impl Into<String>) -> Self {
        Error::Format(m.into())
    }
    pub(crate) fn decryption(m: impl Into<String>) -> Self {
        Error::Decryption(m.into())
    }
    pub(crate) fn keyfile(m: impl Into<String>) -> Self {
        Error::Keyfile(m.into())
    }
    pub(crate) fn policy(m: impl Into<String>) -> Self {
        Error::Policy(m.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}
