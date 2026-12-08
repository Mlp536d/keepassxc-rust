//! Secret value wrappers.
//!
//! Every secret held by the engine lives in one of these types. They:
//! * wipe their memory on drop (`zeroize`),
//! * never print their content through `Debug`,
//! * compare in constant time.

use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A UTF-8 secret string that is wiped from memory when dropped.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a string. The caller's buffer is moved, not copied.
    pub fn new(s: String) -> Self {
        Self(s)
    }

    /// Exposes the secret. Keep the borrow as short as possible.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}
impl Eq for SecretString {}

/// Secret binary data wiped on drop.
pub type SecretBytes = Zeroizing<Vec<u8>>;

/// 32-byte key material wiped on drop.
pub type Key32 = Zeroizing<[u8; 32]>;

/// 64-byte key material wiped on drop.
pub type Key64 = Zeroizing<[u8; 64]>;

/// Constant-time equality for byte slices.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
