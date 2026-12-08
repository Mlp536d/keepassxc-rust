//! Cryptographic primitives used by the KDBX format.
//!
//! Only well-reviewed RustCrypto implementations are used; nothing here is
//! hand-rolled except the KDBX-specific glue.

use crate::error::{Error, Result};
use crate::secret::{Key32, Key64, SecretBytes};
use crate::variant::VariantDict;
use aes::cipher::{
    generic_array::GenericArray, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher,
};
use cbc::cipher::block_padding::Pkcs7;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use uuid::Uuid;
use zeroize::Zeroizing;

// ---------------------------------------------------------------- identifiers

/// AES-256 in CBC mode.
pub const CIPHER_AES256: Uuid = Uuid::from_u128(0x31c1f2e6_bf71_4350_be58_05216afc5aff);
/// ChaCha20 (RFC 7539).
pub const CIPHER_CHACHA20: Uuid = Uuid::from_u128(0xd6038a2b_8b6f_4cb5_a524_339a31dbb59a);
/// Twofish in CBC mode.
pub const CIPHER_TWOFISH: Uuid = Uuid::from_u128(0xad68f29f_576f_4bb9_a36a_d47af965346c);

/// AES-KDF (KDBX 4 identifier).
pub const KDF_AES_KDBX4: Uuid = Uuid::from_u128(0x7c02bb82_79a7_4ac0_927d_114a00648238);
/// AES-KDF (KDBX 3 identifier, also accepted in KDBX 4).
pub const KDF_AES_KDBX3: Uuid = Uuid::from_u128(0xc9d9f39a_628a_4460_bf74_0d08c18a4fea);
/// Argon2d.
pub const KDF_ARGON2D: Uuid = Uuid::from_u128(0xef636ddf_8c29_444b_91f7_a9a403e30a0c);
/// Argon2id.
pub const KDF_ARGON2ID: Uuid = Uuid::from_u128(0x9e298b19_56db_4773_b23d_fc3ec6f0a1e6);

// ---------------------------------------------------------------- hashing

/// SHA-256 of the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> Key32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Zeroizing::new(h.finalize().into())
}

/// SHA-512 of the concatenation of `parts`.
pub fn sha512(parts: &[&[u8]]) -> Key64 {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    Zeroizing::new(h.finalize().into())
}

/// HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32]> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| Error::Crypto("hmac key"))?;
    for p in parts {
        m.update(p);
    }
    Ok(m.finalize().into_bytes().into())
}

/// Cryptographically secure random bytes from the OS.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

// ---------------------------------------------------------------- outer cipher

/// Outer (payload) cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// AES-256-CBC with PKCS#7 padding.
    Aes256,
    /// ChaCha20.
    ChaCha20,
    /// Twofish-CBC with PKCS#7 padding.
    Twofish,
}

impl Cipher {
    /// Maps a header UUID to a cipher.
    pub fn from_uuid(u: &Uuid) -> Result<Self> {
        match *u {
            CIPHER_AES256 => Ok(Cipher::Aes256),
            CIPHER_CHACHA20 => Ok(Cipher::ChaCha20),
            CIPHER_TWOFISH => Ok(Cipher::Twofish),
            _ => Err(Error::Unsupported("cipher")),
        }
    }

    /// Header UUID.
    pub fn uuid(self) -> Uuid {
        match self {
            Cipher::Aes256 => CIPHER_AES256,
            Cipher::ChaCha20 => CIPHER_CHACHA20,
            Cipher::Twofish => CIPHER_TWOFISH,
        }
    }

    /// IV length in bytes.
    pub fn iv_len(self) -> usize {
        match self {
            Cipher::ChaCha20 => 12,
            Cipher::Aes256 | Cipher::Twofish => 16,
        }
    }

    /// Human readable name.
    pub fn name(self) -> &'static str {
        match self {
            Cipher::Aes256 => "AES-256",
            Cipher::ChaCha20 => "ChaCha20",
            Cipher::Twofish => "Twofish",
        }
    }

    /// Fresh random IV of the right size.
    pub fn random_iv(self) -> Vec<u8> {
        let iv: [u8; 16] = random_bytes();
        iv.get(..self.iv_len()).unwrap_or(&iv).to_vec()
    }

    /// Decrypts a payload.
    pub fn decrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<SecretBytes> {
        if iv.len() != self.iv_len() {
            return Err(Error::BadHeader("IV length"));
        }
        let bad = |_| Error::InvalidCredentials;
        match self {
            Cipher::Aes256 => {
                let d =
                    cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).map_err(|_| Error::Crypto("aes init"))?;
                Ok(Zeroizing::new(d.decrypt_padded_vec_mut::<Pkcs7>(data).map_err(bad)?))
            }
            Cipher::Twofish => {
                let d = cbc::Decryptor::<twofish::Twofish>::new_from_slices(key, iv)
                    .map_err(|_| Error::Crypto("twofish init"))?;
                Ok(Zeroizing::new(d.decrypt_padded_vec_mut::<Pkcs7>(data).map_err(bad)?))
            }
            Cipher::ChaCha20 => {
                let mut out = Zeroizing::new(data.to_vec());
                let mut c = chacha20::ChaCha20::new_from_slices(key, iv).map_err(|_| Error::Crypto("chacha init"))?;
                c.apply_keystream(&mut out);
                Ok(out)
            }
        }
    }

    /// Encrypts a payload.
    pub fn encrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if iv.len() != self.iv_len() {
            return Err(Error::InvalidArgument("IV length".into()));
        }
        match self {
            Cipher::Aes256 => Ok(cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|_| Error::Crypto("aes init"))?
                .encrypt_padded_vec_mut::<Pkcs7>(data)),
            Cipher::Twofish => Ok(cbc::Encryptor::<twofish::Twofish>::new_from_slices(key, iv)
                .map_err(|_| Error::Crypto("twofish init"))?
                .encrypt_padded_vec_mut::<Pkcs7>(data)),
            Cipher::ChaCha20 => {
                let mut out = data.to_vec();
                chacha20::ChaCha20::new_from_slices(key, iv)
                    .map_err(|_| Error::Crypto("chacha init"))?
                    .apply_keystream(&mut out);
                Ok(out)
            }
        }
    }
}

// ---------------------------------------------------------------- KDF

/// Upper bounds applied to KDF parameters read from a file, so that a hostile
/// file cannot make the application allocate unbounded memory or loop forever.
pub mod limits {
    /// Max Argon2 memory: 4 GiB.
    pub const ARGON2_MAX_MEMORY: u64 = 4 * 1024 * 1024 * 1024;
    /// Max Argon2 iterations.
    pub const ARGON2_MAX_ITERATIONS: u64 = 1_000_000;
    /// Max Argon2 parallelism.
    pub const ARGON2_MAX_PARALLELISM: u32 = 256;
    /// Max AES-KDF rounds (roughly a few minutes on a modern CPU).
    pub const AES_MAX_ROUNDS: u64 = 1_000_000_000;
}

/// Key derivation function and parameters.
#[derive(Clone, PartialEq, Eq)]
pub enum Kdf {
    /// AES-KDF.
    Aes {
        /// Number of transformation rounds.
        rounds: u64,
        /// 32-byte seed.
        seed: Vec<u8>,
    },
    /// Argon2 (d or id).
    Argon2 {
        /// True for Argon2id, false for Argon2d.
        id: bool,
        /// Salt (32 bytes when generated here).
        salt: Vec<u8>,
        /// Memory in bytes.
        memory: u64,
        /// Iterations.
        iterations: u64,
        /// Lanes.
        parallelism: u32,
        /// Algorithm version (0x10 or 0x13).
        version: u32,
    },
}

impl std::fmt::Debug for Kdf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Kdf::Aes { rounds, .. } => write!(f, "AES-KDF(rounds={rounds})"),
            Kdf::Argon2 {
                id,
                memory,
                iterations,
                parallelism,
                ..
            } => write!(
                f,
                "{}(m={} MiB, t={iterations}, p={parallelism})",
                if *id { "Argon2id" } else { "Argon2d" },
                memory / (1024 * 1024)
            ),
        }
    }
}

impl Kdf {
    /// Safe default for new databases: Argon2id, 64 MiB, 10 passes, 2 lanes.
    pub fn default_argon2id() -> Self {
        Kdf::Argon2 {
            id: true,
            salt: random_bytes::<32>().to_vec(),
            memory: 64 * 1024 * 1024,
            iterations: 10,
            parallelism: 2,
            version: 0x13,
        }
    }

    /// Returns the same KDF with a fresh random seed/salt.
    pub fn reseeded(&self) -> Self {
        let mut k = self.clone();
        match &mut k {
            Kdf::Aes { seed, .. } => *seed = random_bytes::<32>().to_vec(),
            Kdf::Argon2 { salt, .. } => *salt = random_bytes::<32>().to_vec(),
        }
        k
    }

    /// Short name.
    pub fn name(&self) -> &'static str {
        match self {
            Kdf::Aes { .. } => "AES-KDF",
            Kdf::Argon2 { id: true, .. } => "Argon2id",
            Kdf::Argon2 { id: false, .. } => "Argon2d",
        }
    }

    /// Parses KDBX 4 KDF parameters.
    pub fn from_variant(d: &VariantDict) -> Result<Self> {
        let uuid = Uuid::from_slice(d.get_bytes("$UUID").ok_or(Error::BadHeader("KDF uuid"))?)
            .map_err(|_| Error::BadHeader("KDF uuid"))?;
        let kdf = match uuid {
            KDF_AES_KDBX4 | KDF_AES_KDBX3 => Kdf::Aes {
                rounds: d.get_u64("R").ok_or(Error::BadHeader("AES-KDF rounds"))?,
                seed: d.get_bytes("S").ok_or(Error::BadHeader("AES-KDF seed"))?.to_vec(),
            },
            KDF_ARGON2D | KDF_ARGON2ID => {
                if d.get_bytes("K").is_some_and(|k| !k.is_empty()) || d.get_bytes("A").is_some_and(|a| !a.is_empty()) {
                    return Err(Error::Unsupported("Argon2 secret/associated data"));
                }
                Kdf::Argon2 {
                    id: uuid == KDF_ARGON2ID,
                    salt: d.get_bytes("S").ok_or(Error::BadHeader("Argon2 salt"))?.to_vec(),
                    memory: d.get_u64("M").ok_or(Error::BadHeader("Argon2 memory"))?,
                    iterations: d.get_u64("I").ok_or(Error::BadHeader("Argon2 iterations"))?,
                    parallelism: d.get_u32("P").ok_or(Error::BadHeader("Argon2 parallelism"))?,
                    version: d.get_u32("V").ok_or(Error::BadHeader("Argon2 version"))?,
                }
            }
            _ => return Err(Error::Unsupported("key derivation function")),
        };
        kdf.check_bounds()?;
        Ok(kdf)
    }

    /// Serialises KDBX 4 KDF parameters.
    pub fn to_variant(&self) -> VariantDict {
        let mut d = VariantDict::default();
        match self {
            Kdf::Aes { rounds, seed } => {
                d.set_bytes("$UUID", KDF_AES_KDBX3.as_bytes().to_vec());
                d.set_u64("R", *rounds);
                d.set_bytes("S", seed.clone());
            }
            Kdf::Argon2 {
                id,
                salt,
                memory,
                iterations,
                parallelism,
                version,
            } => {
                let u = if *id { KDF_ARGON2ID } else { KDF_ARGON2D };
                d.set_bytes("$UUID", u.as_bytes().to_vec());
                d.set_bytes("S", salt.clone());
                d.set_u32("P", *parallelism);
                d.set_u64("M", *memory);
                d.set_u64("I", *iterations);
                d.set_u32("V", *version);
            }
        }
        d
    }

    /// Rejects parameters that are invalid or dangerously large.
    pub fn check_bounds(&self) -> Result<()> {
        match self {
            Kdf::Aes { rounds, seed } => {
                if seed.len() != 32 {
                    return Err(Error::KdfBounds("AES-KDF seed must be 32 bytes"));
                }
                if *rounds == 0 || *rounds > limits::AES_MAX_ROUNDS {
                    return Err(Error::KdfBounds("AES-KDF rounds"));
                }
            }
            Kdf::Argon2 {
                salt,
                memory,
                iterations,
                parallelism,
                version,
                ..
            } => {
                if salt.len() < 8 || salt.len() > 64 {
                    return Err(Error::KdfBounds("Argon2 salt length"));
                }
                if *memory < 8 * 1024 || *memory > limits::ARGON2_MAX_MEMORY {
                    return Err(Error::KdfBounds("Argon2 memory"));
                }
                if *iterations == 0 || *iterations > limits::ARGON2_MAX_ITERATIONS {
                    return Err(Error::KdfBounds("Argon2 iterations"));
                }
                if *parallelism == 0 || *parallelism > limits::ARGON2_MAX_PARALLELISM {
                    return Err(Error::KdfBounds("Argon2 parallelism"));
                }
                if *version != 0x10 && *version != 0x13 {
                    return Err(Error::KdfBounds("Argon2 version"));
                }
            }
        }
        Ok(())
    }

    /// Derives the 32-byte transformed key from the composite key.
    pub fn transform(&self, composite: &[u8; 32]) -> Result<Key32> {
        self.check_bounds()?;
        match self {
            Kdf::Aes { rounds, seed } => {
                let cipher = aes::Aes256::new(GenericArray::from_slice(seed));
                let mut buf = Zeroizing::new(*composite);
                let (l, r) = buf.split_at_mut(16);
                let l = GenericArray::from_mut_slice(l);
                let r = GenericArray::from_mut_slice(r);
                for _ in 0..*rounds {
                    cipher.encrypt_block(l);
                    cipher.encrypt_block(r);
                }
                Ok(sha256(&[&buf[..]]))
            }
            Kdf::Argon2 {
                id,
                salt,
                memory,
                iterations,
                parallelism,
                version,
            } => {
                let algo = if *id {
                    argon2::Algorithm::Argon2id
                } else {
                    argon2::Algorithm::Argon2d
                };
                let ver = if *version == 0x10 {
                    argon2::Version::V0x10
                } else {
                    argon2::Version::V0x13
                };
                let m_kib = u32::try_from(memory / 1024).map_err(|_| Error::KdfBounds("Argon2 memory"))?;
                let t = u32::try_from(*iterations).map_err(|_| Error::KdfBounds("Argon2 iterations"))?;
                let params = argon2::Params::new(m_kib, t, *parallelism, Some(32))
                    .map_err(|_| Error::KdfBounds("Argon2 parameters"))?;
                let a = argon2::Argon2::new(algo, ver, params);
                let mut out = Zeroizing::new([0u8; 32]);
                a.hash_password_into(composite, salt, &mut out[..])
                    .map_err(|_| Error::Crypto("argon2"))?;
                Ok(out)
            }
        }
    }
}

// ---------------------------------------------------------------- inner stream

/// Cipher protecting individual fields inside the decrypted XML.
pub enum InnerStream {
    /// Salsa20 (KDBX 3).
    Salsa20(Box<salsa20::Salsa20>),
    /// ChaCha20 (KDBX 4).
    ChaCha20(Box<chacha20::ChaCha20>),
}

impl std::fmt::Debug for InnerStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            InnerStream::Salsa20(_) => "InnerStream::Salsa20",
            InnerStream::ChaCha20(_) => "InnerStream::ChaCha20",
        })
    }
}

/// Inner stream identifier: Salsa20.
pub const INNER_SALSA20: u32 = 2;
/// Inner stream identifier: ChaCha20.
pub const INNER_CHACHA20: u32 = 3;

impl InnerStream {
    /// Builds the inner stream from its identifier and key.
    pub fn new(id: u32, key: &[u8]) -> Result<Self> {
        match id {
            INNER_SALSA20 => {
                let k = sha256(&[key]);
                const IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];
                let c = salsa20::Salsa20::new_from_slices(&k[..], &IV).map_err(|_| Error::Crypto("salsa init"))?;
                Ok(InnerStream::Salsa20(Box::new(c)))
            }
            INNER_CHACHA20 => {
                let h = sha512(&[key]);
                let c = chacha20::ChaCha20::new_from_slices(
                    h.get(..32).ok_or(Error::Crypto("len"))?,
                    h.get(32..44).ok_or(Error::Crypto("len"))?,
                )
                .map_err(|_| Error::Crypto("chacha init"))?;
                Ok(InnerStream::ChaCha20(Box::new(c)))
            }
            0 => Err(Error::Unsupported("unprotected inner stream (none)")),
            1 => Err(Error::Unsupported("ArcFour inner stream (insecure)")),
            _ => Err(Error::Unsupported("inner stream cipher")),
        }
    }

    /// XORs the keystream into `buf` (encrypts or decrypts).
    pub fn apply(&mut self, buf: &mut [u8]) {
        match self {
            InnerStream::Salsa20(c) => c.apply_keystream(buf),
            InnerStream::ChaCha20(c) => c.apply_keystream(buf),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn cipher_roundtrip() {
        let key = [7u8; 32];
        for c in [Cipher::Aes256, Cipher::ChaCha20, Cipher::Twofish] {
            let iv = c.random_iv();
            let ct = c
                .encrypt(&key, &iv, b"hello world, this is longer than a block")
                .unwrap();
            let pt = c.decrypt(&key, &iv, &ct).unwrap();
            assert_eq!(&pt[..], b"hello world, this is longer than a block");
        }
    }

    #[test]
    fn kdf_bounds_rejected() {
        let k = Kdf::Argon2 {
            id: true,
            salt: vec![0; 32],
            memory: u64::MAX,
            iterations: 1,
            parallelism: 1,
            version: 0x13,
        };
        assert!(k.transform(&[0; 32]).is_err());
    }
}
