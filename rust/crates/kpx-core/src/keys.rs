//! Master key handling: password + optional key file.

use crate::crypto::{random_bytes, sha256};
use crate::error::{Error, Result};
use crate::secret::{Key32, SecretString};
use base64::Engine as _;
use std::path::Path;
use zeroize::Zeroizing;

/// Maximum size of a key file we are willing to read (hashed key files can be
/// arbitrary files, but a password manager should not slurp gigabytes).
const MAX_KEYFILE_SIZE: u64 = 64 * 1024 * 1024;

/// Kind of key file that was recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFileKind {
    /// KeePass 2 XML key file, version 1.0.
    XmlV1,
    /// KeePass 2 XML key file, version 2.0 (with checksum).
    XmlV2,
    /// Exactly 32 raw bytes.
    Binary32,
    /// Exactly 64 hexadecimal characters.
    Hex64,
    /// Any other file, hashed with SHA-256.
    Hashed,
}

/// A loaded key file (its 32-byte derived key only).
pub struct KeyFile {
    key: Key32,
    kind: KeyFileKind,
}

impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyFile({:?}, ***)", self.kind)
    }
}

impl KeyFile {
    /// Loads a key file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path)?;
        if meta.len() > MAX_KEYFILE_SIZE {
            return Err(Error::BadKeyFile("file too large"));
        }
        let data = Zeroizing::new(std::fs::read(path)?);
        Self::from_bytes(&data)
    }

    /// Interprets raw key file content, following KeePass 2 rules.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if let Some(r) = parse_xml_keyfile(data) {
            let (key, kind) = r?;
            return Ok(Self { key, kind });
        }
        if data.len() == 32 {
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(data);
            return Ok(Self {
                key: k,
                kind: KeyFileKind::Binary32,
            });
        }
        if data.len() == 64 {
            let mut k = Zeroizing::new([0u8; 32]);
            if hex::decode_to_slice(data, &mut k[..]).is_ok() {
                return Ok(Self {
                    key: k,
                    kind: KeyFileKind::Hex64,
                });
            }
        }
        Ok(Self {
            key: sha256(&[data]),
            kind: KeyFileKind::Hashed,
        })
    }

    /// Kind of key file.
    pub fn kind(&self) -> KeyFileKind {
        self.kind
    }

    /// Generates a new random XML v2 key file and returns its content.
    pub fn generate_xml_v2() -> Zeroizing<String> {
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(random_bytes());
        let check = sha256(&[&key[..]]);
        let hex_up = Zeroizing::new(hex::encode_upper(&key[..]));
        let mut grouped = String::new();
        for (i, chunk) in hex_up.as_bytes().chunks(8).enumerate() {
            if i > 0 {
                grouped.push(if i % 4 == 0 { '\n' } else { ' ' });
                if i % 4 == 0 {
                    grouped.push_str("            ");
                }
            }
            grouped.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        }
        let hash = hex::encode_upper(check.get(..4).unwrap_or_default());
        Zeroizing::new(format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile>\n    <Meta>\n        <Version>2.0</Version>\n    </Meta>\n    <Key>\n        <Data Hash=\"{hash}\">\n            {grouped}\n        </Data>\n    </Key>\n</KeyFile>\n"
        ))
    }
}

/// Returns `None` if the content is not an XML key file at all,
/// `Some(Err)` if it is one but invalid.
fn parse_xml_keyfile(data: &[u8]) -> Option<Result<(Key32, KeyFileKind)>> {
    use quick_xml::events::Event;
    let text = std::str::from_utf8(data).ok()?;
    if !text.trim_start().starts_with("<?xml") && !text.trim_start().starts_with("<KeyFile") {
        return None;
    }
    let mut r = quick_xml::Reader::from_str(text);
    let mut path: Vec<String> = Vec::new();
    let mut version = String::new();
    let mut data_text = Zeroizing::new(String::new());
    let mut hash_attr: Option<String> = None;
    let mut saw_root = false;
    loop {
        match r.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.name().as_ref().to_owned();
                if path.is_empty() {
                    if name != "KeyFile" {
                        return None;
                    }
                    saw_root = true;
                }
                if name == "Data" {
                    for a in e.attributes().flatten() {
                        if a.key.as_ref() == "Hash" {
                            hash_attr = Some(a.value.to_string());
                        }
                    }
                }
                path.push(name);
            }
            Ok(Event::End(_)) => {
                path.pop();
            }
            Ok(ev @ (Event::Text(_) | Event::GeneralRef(_))) => {
                let s = match ev {
                    Event::Text(t) => t.xml10_content().into_owned(),
                    Event::GeneralRef(r) => match crate::xml::resolve_ref(&r) {
                        Ok(c) => c.to_string(),
                        Err(_) => return Some(Err(Error::BadKeyFile("XML"))),
                    },
                    _ => String::new(),
                };
                let p: Vec<&str> = path.iter().map(String::as_str).collect();
                match p.as_slice() {
                    ["KeyFile", "Meta", "Version"] => version.push_str(&s),
                    ["KeyFile", "Key", "Data"] => data_text.push_str(&s),
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => {
                return if saw_root {
                    Some(Err(Error::BadKeyFile("XML")))
                } else {
                    None
                };
            }
        }
    }
    if !saw_root {
        return None;
    }
    let version = version.trim();
    if version.starts_with("1.") {
        let raw = match base64::engine::general_purpose::STANDARD.decode(data_text.trim()) {
            Ok(r) => Zeroizing::new(r),
            Err(_) => return Some(Err(Error::BadKeyFile("invalid base64 key data"))),
        };
        let key = if raw.len() == 32 {
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&raw);
            k
        } else {
            sha256(&[&raw])
        };
        Some(Ok((key, KeyFileKind::XmlV1)))
    } else if version.starts_with("2.") {
        let cleaned: Zeroizing<String> = Zeroizing::new(data_text.chars().filter(|c| !c.is_whitespace()).collect());
        let mut k = Zeroizing::new([0u8; 32]);
        if cleaned.len() != 64 || hex::decode_to_slice(cleaned.as_bytes(), &mut k[..]).is_err() {
            return Some(Err(Error::BadKeyFile("invalid hex key data")));
        }
        if let Some(h) = hash_attr {
            let check = sha256(&[&k[..]]);
            let expected = hex::encode(check.get(..4).unwrap_or_default());
            if !h.trim().eq_ignore_ascii_case(&expected) {
                return Some(Err(Error::BadKeyFile("checksum mismatch")));
            }
        }
        Some(Ok((k, KeyFileKind::XmlV2)))
    } else {
        Some(Err(Error::BadKeyFile("unsupported XML key file version")))
    }
}

/// Composite master key (password and/or key file).
#[derive(Debug, Default)]
pub struct CompositeKey {
    password: Option<SecretString>,
    keyfile: Option<KeyFile>,
}

impl CompositeKey {
    /// Empty key; add components with the builder methods.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a password.
    pub fn with_password(mut self, password: SecretString) -> Self {
        self.password = Some(password);
        self
    }

    /// Adds a key file.
    pub fn with_keyfile(mut self, keyfile: KeyFile) -> Self {
        self.keyfile = Some(keyfile);
        self
    }

    /// True if no component was provided.
    pub fn is_empty(&self) -> bool {
        self.password.is_none() && self.keyfile.is_none()
    }

    /// SHA-256 over the concatenated component hashes (KeePass 2 scheme).
    pub fn raw(&self) -> Result<Key32> {
        if self.is_empty() {
            return Err(Error::InvalidArgument("empty master key".into()));
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(64));
        if let Some(p) = &self.password {
            buf.extend_from_slice(&sha256(&[p.expose().as_bytes()])[..]);
        }
        if let Some(k) = &self.keyfile {
            buf.extend_from_slice(&k.key[..]);
        }
        Ok(sha256(&[&buf]))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn generated_v2_roundtrip() {
        let content = KeyFile::generate_xml_v2();
        let k = KeyFile::from_bytes(content.as_bytes()).unwrap();
        assert_eq!(k.kind(), KeyFileKind::XmlV2);
    }

    #[test]
    fn hashed_fallback() {
        let k = KeyFile::from_bytes(b"just some file").unwrap();
        assert_eq!(k.kind(), KeyFileKind::Hashed);
    }
}
