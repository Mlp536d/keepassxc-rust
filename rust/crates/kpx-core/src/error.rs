//! Error type for the whole engine.
//!
//! Errors never carry secret material (passwords, keys, decrypted data).

use thiserror::Error;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Every failure the engine can report.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Underlying I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The file is not a KeePass 2 database.
    #[error("not a KeePass database (bad signature)")]
    BadSignature,

    /// The database version is not supported.
    #[error("unsupported database version {major}.{minor}")]
    UnsupportedVersion {
        /// Major version found.
        major: u16,
        /// Minor version found.
        minor: u16,
    },

    /// The header is malformed.
    #[error("malformed header: {0}")]
    BadHeader(&'static str),

    /// Unknown or unsupported algorithm identifier.
    #[error("unsupported {0}")]
    Unsupported(&'static str),

    /// KDF parameters outside of the accepted safety bounds.
    #[error("KDF parameters out of accepted bounds: {0}")]
    KdfBounds(&'static str),

    /// The data was modified or corrupted (integrity check failed before
    /// the key could be checked).
    #[error("database is corrupted or was tampered with: {0}")]
    Corrupted(&'static str),

    /// Wrong password, key file or both.
    #[error("invalid credentials (wrong password or key file)")]
    InvalidCredentials,

    /// Key file could not be parsed.
    #[error("invalid key file: {0}")]
    BadKeyFile(&'static str),

    /// The decrypted XML document is invalid.
    #[error("invalid database content: {0}")]
    BadXml(String),

    /// Cryptographic primitive failure (should not happen with valid input).
    #[error("cryptographic failure: {0}")]
    Crypto(&'static str),

    /// An entry or group path could not be resolved.
    #[error("not found: {0}")]
    NotFound(String),

    /// Invalid argument supplied by the caller.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

impl From<quick_xml::Error> for Error {
    fn from(e: quick_xml::Error) -> Self {
        Error::BadXml(e.to_string())
    }
}
