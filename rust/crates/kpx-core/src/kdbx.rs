//! KDBX container: reading KDBX 2/3.1/4.x, writing KDBX 4.1.

use crate::crypto::{self, hmac_sha256, sha256, sha512, Cipher, InnerStream, Kdf};
use crate::error::{Error, Result};
use crate::kdbx_xml::{XmlReader, XmlWriter};
use crate::keys::CompositeKey;
use crate::model::{Binary, Database, Settings};
use crate::secret::{ct_eq, Key32, Key64, SecretBytes};
use crate::variant::VariantDict;
use crate::xml;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

const SIG1: u32 = 0x9AA2_D903;
const SIG2: u32 = 0xB54B_FB67;
/// KeePass 1 signature (`.kdb`), recognised only to give a clear error.
const SIG2_KDB: u32 = 0xB54B_FB65;

/// Version written by this implementation.
pub const WRITE_VERSION: (u16, u16) = (4, 1);

/// Bound on any single header field.
const MAX_HEADER_FIELD: usize = 16 * 1024 * 1024;
/// Bound on the decrypted / decompressed payload.
const MAX_PAYLOAD: u64 = 1024 * 1024 * 1024;
/// Size of HMAC blocks when writing.
const BLOCK_SIZE: usize = 1024 * 1024;

mod field {
    pub const END: u8 = 0;
    pub const CIPHER_ID: u8 = 2;
    pub const COMPRESSION: u8 = 3;
    pub const MASTER_SEED: u8 = 4;
    pub const TRANSFORM_SEED: u8 = 5;
    pub const TRANSFORM_ROUNDS: u8 = 6;
    pub const ENCRYPTION_IV: u8 = 7;
    pub const PROTECTED_STREAM_KEY: u8 = 8;
    pub const STREAM_START_BYTES: u8 = 9;
    pub const INNER_RANDOM_STREAM_ID: u8 = 10;
    pub const KDF_PARAMETERS: u8 = 11;
    pub const PUBLIC_CUSTOM_DATA: u8 = 12;
}

mod inner {
    pub const END: u8 = 0;
    pub const STREAM_ID: u8 = 1;
    pub const STREAM_KEY: u8 = 2;
    pub const BINARY: u8 = 3;
}

// ---------------------------------------------------------------- byte cursor

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Corrupted("length overflow"))?;
        let s = self
            .data
            .get(self.pos..end)
            .ok_or(Error::Corrupted("unexpected end of file"))?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(*self.take(1)?.first().ok_or(Error::Corrupted("eof"))?)
    }
    fn u16(&mut self) -> Result<u16> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| Error::Corrupted("eof"))?;
        Ok(u16::from_le_bytes(b))
    }
    fn u32(&mut self) -> Result<u32> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| Error::Corrupted("eof"))?;
        Ok(u32::from_le_bytes(b))
    }
    fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }
}

fn u64_le(b: &[u8]) -> Result<u64> {
    let a: [u8; 8] = b.try_into().map_err(|_| Error::BadHeader("expected 8-byte integer"))?;
    Ok(u64::from_le_bytes(a))
}

fn u32_le(b: &[u8]) -> Result<u32> {
    let a: [u8; 4] = b.try_into().map_err(|_| Error::BadHeader("expected 4-byte integer"))?;
    Ok(u32::from_le_bytes(a))
}

// ---------------------------------------------------------------- outer header

#[derive(Default)]
struct OuterHeader {
    cipher: Option<Uuid>,
    compression: u32,
    master_seed: Vec<u8>,
    iv: Vec<u8>,
    kdf: Option<Kdf>,
    public_custom_data: Option<Vec<u8>>,
    // KDBX 3 only
    transform_seed: Vec<u8>,
    transform_rounds: u64,
    protected_stream_key: SecretBytes,
    stream_start_bytes: Vec<u8>,
    inner_stream_id: u32,
}

fn read_header(c: &mut Cursor<'_>, major: u16) -> Result<OuterHeader> {
    let mut h = OuterHeader::default();
    loop {
        let id = c.u8()?;
        let len = if major >= 4 {
            c.u32()? as usize
        } else {
            c.u16()? as usize
        };
        if len > MAX_HEADER_FIELD {
            return Err(Error::BadHeader("header field too large"));
        }
        let v = c.take(len)?;
        match id {
            field::END => break,
            field::CIPHER_ID => {
                h.cipher = Some(Uuid::from_slice(v).map_err(|_| Error::BadHeader("cipher id"))?);
            }
            field::COMPRESSION => h.compression = u32_le(v)?,
            field::MASTER_SEED => h.master_seed = v.to_vec(),
            field::ENCRYPTION_IV => h.iv = v.to_vec(),
            field::KDF_PARAMETERS if major >= 4 => h.kdf = Some(Kdf::from_variant(&VariantDict::parse(v)?)?),
            field::PUBLIC_CUSTOM_DATA if major >= 4 => h.public_custom_data = Some(v.to_vec()),
            field::TRANSFORM_SEED if major < 4 => h.transform_seed = v.to_vec(),
            field::TRANSFORM_ROUNDS if major < 4 => h.transform_rounds = u64_le(v)?,
            field::PROTECTED_STREAM_KEY if major < 4 => h.protected_stream_key = Zeroizing::new(v.to_vec()),
            field::STREAM_START_BYTES if major < 4 => h.stream_start_bytes = v.to_vec(),
            field::INNER_RANDOM_STREAM_ID if major < 4 => h.inner_stream_id = u32_le(v)?,
            _ => return Err(Error::BadHeader("unknown header field")),
        }
    }
    if h.master_seed.len() != 32 {
        return Err(Error::BadHeader("master seed must be 32 bytes"));
    }
    if h.compression > 1 {
        return Err(Error::Unsupported("compression algorithm"));
    }
    Ok(h)
}

fn gunzip(data: &[u8]) -> Result<SecretBytes> {
    let mut out = Zeroizing::new(Vec::new());
    flate2::read::GzDecoder::new(data)
        .take(MAX_PAYLOAD + 1)
        .read_to_end(&mut out)?;
    if out.len() as u64 > MAX_PAYLOAD {
        return Err(Error::Corrupted("payload too large"));
    }
    Ok(out)
}

fn gzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data)?;
    Ok(e.finish()?)
}

fn block_hmac_key(index: u64, base: &Key64) -> Key64 {
    sha512(&[&index.to_le_bytes(), &base[..]])
}

// ---------------------------------------------------------------- public API

/// Reads the format version of a file without decrypting it.
pub fn probe_version(data: &[u8]) -> Result<(u16, u16)> {
    let mut c = Cursor::new(data);
    let s1 = c.u32().map_err(|_| Error::BadSignature)?;
    let s2 = c.u32().map_err(|_| Error::BadSignature)?;
    if s1 != SIG1 {
        return Err(Error::BadSignature);
    }
    if s2 == SIG2_KDB {
        return Err(Error::Unsupported(
            "KeePass 1 (.kdb) format, import it with KeePassXC first",
        ));
    }
    if s2 != SIG2 {
        return Err(Error::BadSignature);
    }
    let minor = c.u16()?;
    let major = c.u16()?;
    Ok((major, minor))
}

/// Decrypts and parses a database from memory.
pub fn read(data: &[u8], key: &CompositeKey) -> Result<Database> {
    let (major, minor) = probe_version(data)?;
    let mut db = match major {
        2 | 3 => read_v3(data, key, major)?,
        4 => read_v4(data, key)?,
        _ => return Err(Error::UnsupportedVersion { major, minor }),
    };
    db.source_version = Some((major, minor));
    Ok(db)
}

/// Opens a database file.
pub fn open(path: &Path, key: &CompositeKey) -> Result<Database> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_PAYLOAD {
        return Err(Error::Corrupted("file too large"));
    }
    let data = std::fs::read(path)?;
    read(&data, key)
}

/// Saves atomically: writes a sibling temporary file (mode 0600 on Unix),
/// flushes it to disk, then renames it over the destination.
pub fn save(db: &Database, path: &Path, key: &CompositeKey) -> Result<()> {
    let bytes = write(db, key)?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut tmp = tempfile::Builder::new()
        .prefix(".kpx-save-")
        .suffix(".tmp")
        .tempfile_in(dir)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

// ---------------------------------------------------------------- KDBX 4

fn read_v4(data: &[u8], key: &CompositeKey) -> Result<Database> {
    let mut c = Cursor::new(data);
    c.take(12)?;
    let h = read_header(&mut c, 4)?;
    let header_bytes = data.get(..c.pos).ok_or(Error::Corrupted("header"))?;
    let stored_sha = c.take(32)?;
    let stored_hmac = c.take(32)?;
    if !ct_eq(&sha256(&[header_bytes])[..], stored_sha) {
        return Err(Error::Corrupted("header checksum mismatch"));
    }

    let cipher = Cipher::from_uuid(&h.cipher.ok_or(Error::BadHeader("missing cipher"))?)?;
    let kdf = h.kdf.ok_or(Error::BadHeader("missing KDF parameters"))?;

    let composite = key.raw()?;
    let transformed = kdf.transform(&composite)?;
    let hmac_base = sha512(&[&h.master_seed, &transformed[..], &[1u8]]);
    let header_hmac = hmac_sha256(&block_hmac_key(u64::MAX, &hmac_base)[..], &[header_bytes])?;
    if !ct_eq(&header_hmac, stored_hmac) {
        return Err(Error::InvalidCredentials);
    }
    let enc_key: Key32 = sha256(&[&h.master_seed, &transformed[..]]);

    // HMAC block stream
    let mut ciphertext = Vec::new();
    for index in 0u64.. {
        let mac = c.take(32)?;
        let len_bytes = c.take(4)?;
        let len = i32::from_le_bytes(len_bytes.try_into().map_err(|_| Error::Corrupted("block"))?);
        let len = usize::try_from(len).map_err(|_| Error::Corrupted("negative block length"))?;
        let block = c.take(len)?;
        let expected = hmac_sha256(
            &block_hmac_key(index, &hmac_base)[..],
            &[&index.to_le_bytes(), len_bytes, block],
        )?;
        if !ct_eq(&expected, mac) {
            return Err(Error::Corrupted("block authentication failed"));
        }
        if len == 0 {
            break;
        }
        if (ciphertext.len() + len) as u64 > MAX_PAYLOAD {
            return Err(Error::Corrupted("payload too large"));
        }
        ciphertext.extend_from_slice(block);
    }

    let mut payload = cipher.decrypt(&enc_key, &h.iv, &ciphertext)?;
    if h.compression == 1 {
        payload = gunzip(&payload)?;
    }

    // inner header
    let mut ic = Cursor::new(&payload);
    let mut stream_id = None;
    let mut stream_key = Zeroizing::new(Vec::new());
    let mut pool = Vec::new();
    loop {
        let id = ic.u8()?;
        let len = ic.u32()? as usize;
        let v = ic.take(len)?;
        match id {
            inner::END => break,
            inner::STREAM_ID => stream_id = Some(u32_le(v)?),
            inner::STREAM_KEY => stream_key = Zeroizing::new(v.to_vec()),
            inner::BINARY => {
                let (flags, content) = v.split_first().ok_or(Error::Corrupted("empty binary"))?;
                pool.push(Arc::new(Binary {
                    data: Zeroizing::new(content.to_vec()),
                    protected: flags & 1 == 1,
                }));
            }
            _ => return Err(Error::Corrupted("unknown inner header field")),
        }
    }
    let mut stream = InnerStream::new(stream_id.ok_or(Error::Corrupted("missing inner stream"))?, &stream_key)?;
    let dom = xml::parse(ic.rest())?;
    let (meta, root, deleted) = XmlReader::new(&mut stream, pool).database(&dom)?;

    Ok(Database {
        settings: Settings {
            cipher,
            kdf,
            compression: h.compression == 1,
            public_custom_data: h.public_custom_data,
        },
        meta,
        root,
        deleted,
        source_version: None,
    })
}

fn push_field(out: &mut Vec<u8>, id: u8, v: &[u8]) {
    out.push(id);
    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    out.extend_from_slice(v);
}

/// Encrypts and serialises a database as KDBX 4.1.
pub fn write(db: &Database, key: &CompositeKey) -> Result<Vec<u8>> {
    let s = &db.settings;
    let kdf = s.kdf.reseeded();
    kdf.check_bounds()?;
    let master_seed: [u8; 32] = crypto::random_bytes();
    let iv = s.cipher.random_iv();

    let mut out = Vec::new();
    out.extend_from_slice(&SIG1.to_le_bytes());
    out.extend_from_slice(&SIG2.to_le_bytes());
    out.extend_from_slice(&WRITE_VERSION.1.to_le_bytes());
    out.extend_from_slice(&WRITE_VERSION.0.to_le_bytes());
    push_field(&mut out, field::CIPHER_ID, s.cipher.uuid().as_bytes());
    push_field(&mut out, field::COMPRESSION, &u32::from(s.compression).to_le_bytes());
    push_field(&mut out, field::MASTER_SEED, &master_seed);
    push_field(&mut out, field::ENCRYPTION_IV, &iv);
    push_field(&mut out, field::KDF_PARAMETERS, &kdf.to_variant().serialize());
    if let Some(p) = &s.public_custom_data {
        push_field(&mut out, field::PUBLIC_CUSTOM_DATA, p);
    }
    push_field(&mut out, field::END, b"\r\n\r\n");

    let composite = key.raw()?;
    let transformed = kdf.transform(&composite)?;
    let hmac_base = sha512(&[&master_seed, &transformed[..], &[1u8]]);
    let enc_key: Key32 = sha256(&[&master_seed, &transformed[..]]);
    let header_sha = sha256(&[&out]);
    let header_hmac = hmac_sha256(&block_hmac_key(u64::MAX, &hmac_base)[..], &[&out])?;
    out.extend_from_slice(&header_sha[..]);
    out.extend_from_slice(&header_hmac);

    // Inner stream: always ChaCha20 with a fresh 64-byte key.
    let stream_key: Zeroizing<[u8; 64]> = Zeroizing::new(crypto::random_bytes());
    let mut stream = InnerStream::new(crypto::INNER_CHACHA20, &stream_key[..])?;
    let mut w = XmlWriter::new(&mut stream, db.meta.memory_protection.clone());
    let dom = w.database(db)?;
    let pool = std::mem::take(&mut w.pool);
    let xml_bytes = xml::write(&dom)?;

    let mut payload = Zeroizing::new(Vec::with_capacity(xml_bytes.len() + 1024));
    let mut tmp = Vec::new();
    push_field(&mut tmp, inner::STREAM_ID, &crypto::INNER_CHACHA20.to_le_bytes());
    push_field(&mut tmp, inner::STREAM_KEY, &stream_key[..]);
    payload.extend_from_slice(&tmp);
    tmp.zeroize_vec();
    for b in &pool {
        payload.push(inner::BINARY);
        payload.extend_from_slice(&((b.data.len() + 1) as u32).to_le_bytes());
        payload.push(u8::from(b.protected));
        payload.extend_from_slice(&b.data);
    }
    push_field(&mut payload, inner::END, &[]);
    payload.extend_from_slice(&xml_bytes);

    let plain: SecretBytes = if s.compression {
        Zeroizing::new(gzip(&payload)?)
    } else {
        payload
    };
    let ciphertext = s.cipher.encrypt(&enc_key, &iv, &plain)?;

    let chunks = ciphertext.chunks(BLOCK_SIZE).chain(std::iter::once(&[][..]));
    for (index, block) in (0u64..).zip(chunks) {
        let len = (block.len() as i32).to_le_bytes();
        let mac = hmac_sha256(
            &block_hmac_key(index, &hmac_base)[..],
            &[&index.to_le_bytes(), &len, block],
        )?;
        out.extend_from_slice(&mac);
        out.extend_from_slice(&len);
        out.extend_from_slice(block);
    }
    Ok(out)
}

trait ZeroizeVec {
    fn zeroize_vec(&mut self);
}
impl ZeroizeVec for Vec<u8> {
    fn zeroize_vec(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

// ---------------------------------------------------------------- KDBX 3.1 (read only)

fn read_v3(data: &[u8], key: &CompositeKey, major: u16) -> Result<Database> {
    let mut c = Cursor::new(data);
    c.take(12)?;
    let h = read_header(&mut c, major)?;
    let header_bytes = data.get(..c.pos).ok_or(Error::Corrupted("header"))?;
    let cipher = Cipher::from_uuid(&h.cipher.ok_or(Error::BadHeader("missing cipher"))?)?;
    let kdf = Kdf::Aes {
        rounds: h.transform_rounds,
        seed: h.transform_seed.clone(),
    };
    if h.stream_start_bytes.len() != 32 {
        return Err(Error::BadHeader("stream start bytes"));
    }

    let composite = key.raw()?;
    let transformed = kdf.transform(&composite)?;
    let enc_key: Key32 = sha256(&[&h.master_seed, &transformed[..]]);
    let plain = cipher.decrypt(&enc_key, &h.iv, c.rest())?;
    let start = plain.get(..32).ok_or(Error::InvalidCredentials)?;
    if !ct_eq(start, &h.stream_start_bytes) {
        return Err(Error::InvalidCredentials);
    }

    // Hashed block stream.
    let mut bc = Cursor::new(plain.get(32..).unwrap_or_default());
    let mut body = Zeroizing::new(Vec::new());
    for expected_index in 0u32.. {
        let index = bc.u32()?;
        if index != expected_index {
            return Err(Error::Corrupted("block index"));
        }
        let hash = bc.take(32)?;
        let len = bc.u32()? as usize;
        if len == 0 {
            if hash.iter().any(|b| *b != 0) {
                return Err(Error::Corrupted("final block hash"));
            }
            break;
        }
        let block = bc.take(len)?;
        if !ct_eq(&sha256(&[block])[..], hash) {
            return Err(Error::Corrupted("block hash mismatch"));
        }
        body.extend_from_slice(block);
    }
    if h.compression == 1 {
        body = gunzip(&body)?;
    }

    let dom = xml::parse(&body)?;
    if let Some(hh) = dom.find("Meta").and_then(|m| m.find("HeaderHash")) {
        use base64::Engine as _;
        let stored = base64::engine::general_purpose::STANDARD
            .decode(hh.text.trim())
            .map_err(|_| Error::Corrupted("header hash"))?;
        if !ct_eq(&sha256(&[header_bytes])[..], &stored) {
            return Err(Error::Corrupted("header hash mismatch"));
        }
    }
    let mut stream = InnerStream::new(h.inner_stream_id, &h.protected_stream_key)?;
    let (meta, root, deleted) = XmlReader::new(&mut stream, vec![]).database(&dom)?;

    Ok(Database {
        settings: Settings {
            cipher,
            // Upgraded on save: KDBX 3 files are re-saved as KDBX 4 with Argon2id.
            kdf: Kdf::default_argon2id(),
            compression: h.compression == 1,
            public_custom_data: None,
        },
        meta,
        root,
        deleted,
        source_version: None,
    })
}
