//! # kpx-core
//!
//! Secure-by-design engine for KeePass (KDBX) password databases, written as
//! part of a Rust rewrite of KeePassXC.
//!
//! Design rules:
//! * no `unsafe` code (enforced by `#![forbid(unsafe_code)]`);
//! * every secret lives in a type that wipes memory on drop and hides itself
//!   from `Debug`;
//! * integrity is verified (header SHA-256, header HMAC, per-block HMAC)
//!   before any decrypted data is interpreted;
//! * all lengths, KDF parameters and XML sizes read from a file are bounded;
//! * the XML parser refuses DTDs and never resolves external entities;
//! * saves are atomic (temporary file, fsync, rename) and created with
//!   owner-only permissions;
//! * no network access, no telemetry.
//!
//! ```no_run
//! use kpx_core::{kdbx, keys::CompositeKey, secret::SecretString};
//! let key = CompositeKey::new().with_password(SecretString::from("secret"));
//! let db = kdbx::open(std::path::Path::new("vault.kdbx"), &key)?;
//! for e in db.search("mail") {
//!     println!("{}", e.title());
//! }
//! # Ok::<(), kpx_core::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod crypto;
pub mod csv;
pub mod error;
pub mod generator;
pub mod kdbx;
mod kdbx_xml;
pub mod keys;
pub mod model;
pub mod secret;
pub mod totp;
pub mod variant;
pub mod xml;

pub use error::{Error, Result};
pub use model::{Database, Entry, Group};
pub use uuid;

/// Generator string written into saved databases.
pub const GENERATOR: &str = "KeePassXC-Rust";
