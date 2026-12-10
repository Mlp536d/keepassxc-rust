//! Time-based one-time passwords (RFC 6238), compatible with KeePassXC and
//! KeePass 2 storage formats.
//!
//! Recognised storage, in priority order (same as KeePassXC):
//! 1. `otp` field: `otpauth://totp/...` URI, or KeeOTP `key=...&step=...`;
//! 2. legacy KeePassXC `TOTP Seed` + `TOTP Settings` (`30;6`, `30;S` for Steam);
//! 3. KeePass 2.47+ `TimeOtp-Secret-Base32` / `-Hex` / `-Base64` / `TimeOtp-Secret`
//!    with `TimeOtp-Algorithm`, `TimeOtp-Length`, `TimeOtp-Period`.

use crate::error::{Error, Result};
use crate::model::Entry;
use crate::secret::{SecretBytes, SecretString};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

/// KeePassXC field holding an `otpauth://` URI.
pub const FIELD_OTP: &str = "otp";
/// Legacy KeePassXC seed field.
pub const FIELD_SEED: &str = "TOTP Seed";
/// Legacy KeePassXC settings field.
pub const FIELD_SETTINGS: &str = "TOTP Settings";
const KP2_PREFIX: &str = "TimeOtp-";
const KP2_BASE32: &str = "TimeOtp-Secret-Base32";
const KP2_HEX: &str = "TimeOtp-Secret-Hex";
const KP2_BASE64: &str = "TimeOtp-Secret-Base64";
const KP2_UTF8: &str = "TimeOtp-Secret";
const KP2_ALGORITHM: &str = "TimeOtp-Algorithm";
const KP2_LENGTH: &str = "TimeOtp-Length";
const KP2_PERIOD: &str = "TimeOtp-Period";

/// Longest accepted period (24 h, as KeePassXC).
pub const MAX_PERIOD: u32 = 86_400;
/// Steam Guard code length.
pub const STEAM_DIGITS: u32 = 5;
const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

/// HMAC hash function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1 (default).
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().replace(['-', '_'], "").as_str() {
            "SHA1" | "HMACSHA1" => Some(Algorithm::Sha1),
            "SHA256" | "HMACSHA256" => Some(Algorithm::Sha256),
            "SHA512" | "HMACSHA512" => Some(Algorithm::Sha512),
            _ => None,
        }
    }

    /// Name used in `otpauth://` URIs.
    pub fn uri_name(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }

    fn kp2_name(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "HMAC-SHA-1",
            Algorithm::Sha256 => "HMAC-SHA-256",
            Algorithm::Sha512 => "HMAC-SHA-512",
        }
    }
}

/// How the code is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoder {
    /// Decimal digits.
    Digits,
    /// Steam Guard alphanumeric code.
    Steam,
}

/// Where the settings were read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageFormat {
    /// `otpauth://` URI in the `otp` field.
    OtpUrl,
    /// KeeOTP plug-in string in the `otp` field.
    KeeOtp,
    /// Legacy KeePassXC `TOTP Seed` / `TOTP Settings`.
    Legacy,
    /// KeePass 2 `TimeOtp-*` fields.
    KeePass2,
}

/// TOTP parameters, with the secret key wiped on drop.
#[derive(Clone)]
pub struct Totp {
    key: SecretBytes,
    /// Hash function.
    pub algorithm: Algorithm,
    /// Number of digits (5 for Steam).
    pub digits: u32,
    /// Time step in seconds.
    pub period: u32,
    /// Code alphabet.
    pub encoder: Encoder,
    /// Issuer from the URI, if any.
    pub issuer: Option<String>,
    /// Account from the URI label, if any.
    pub account: Option<String>,
    /// Where the settings came from.
    pub format: StorageFormat,
}

impl std::fmt::Debug for Totp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Totp")
            .field("key", &"***")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("encoder", &self.encoder)
            .field("format", &self.format)
            .finish()
    }
}

// ---------------------------------------------------------------- encodings

/// Decodes RFC 4648 base32 (case-insensitive; spaces, dashes and padding ignored).
pub fn base32_decode(s: &str) -> Option<SecretBytes> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8));
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            b'=' | b' ' | b'-' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Encodes bytes as unpadded upper-case base32.
pub fn base32_encode(data: &[u8]) -> Zeroizing<String> {
    const ALPHA: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::with_capacity(data.len().div_ceil(5) * 8));
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                *ALPHA.get(((buffer >> bits) & 31) as usize).unwrap_or(&b'A'),
            ));
        }
    }
    if bits > 0 {
        out.push(char::from(
            *ALPHA.get(((buffer << (5 - bits)) & 31) as usize).unwrap_or(&b'A'),
        ));
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            if let Some(h) = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()) {
                if let Ok(v) = u8::from_str_radix(h, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if b == b'+' { b' ' } else { b });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (percent_decode(k).to_ascii_lowercase(), percent_decode(v)),
            None => (percent_decode(p).to_ascii_lowercase(), String::new()),
        })
        .collect()
}

// ---------------------------------------------------------------- parsing

impl Totp {
    /// New settings from raw key bytes.
    pub fn new(key: &[u8], algorithm: Algorithm, digits: u32, period: u32, encoder: Encoder) -> Result<Self> {
        let t = Self {
            key: Zeroizing::new(key.to_vec()),
            algorithm,
            digits,
            period,
            encoder,
            issuer: None,
            account: None,
            format: StorageFormat::OtpUrl,
        };
        t.validate()?;
        Ok(t)
    }

    /// Default settings (SHA-1, 6 digits, 30 s) from a base32 secret.
    pub fn from_base32(secret: &str) -> Result<Self> {
        let key = base32_decode(secret).ok_or_else(|| Error::InvalidArgument("invalid base32 TOTP secret".into()))?;
        Self::new(&key, Algorithm::Sha1, 6, 30, Encoder::Digits)
    }

    fn validate(&self) -> Result<()> {
        if self.key.is_empty() {
            return Err(Error::InvalidArgument("empty TOTP secret".into()));
        }
        if self.key.len() > 1024 {
            return Err(Error::InvalidArgument("TOTP secret too long".into()));
        }
        if self.period == 0 || self.period > MAX_PERIOD {
            return Err(Error::InvalidArgument(
                "TOTP period must be between 1 and 86400 s".into(),
            ));
        }
        let ok = match self.encoder {
            Encoder::Steam => self.digits == STEAM_DIGITS,
            Encoder::Digits => (1..=10).contains(&self.digits),
        };
        if !ok {
            return Err(Error::InvalidArgument("invalid TOTP length".into()));
        }
        Ok(())
    }

    /// Parses what a user typically pastes: an `otpauth://totp/` URI, a KeeOTP
    /// string or a bare base32 secret.
    pub fn parse(text: &str) -> Result<Self> {
        let t = text.trim();
        let lower = t.get(..15).map(str::to_ascii_lowercase).unwrap_or_default();
        if lower.starts_with("otpauth://") {
            Self::parse_uri(t)
        } else if t.contains("key=") {
            Self::parse_keeotp(t)
        } else {
            Self::from_base32(t).map(|mut s| {
                s.format = StorageFormat::Legacy;
                s
            })
        }
    }

    fn parse_uri(uri: &str) -> Result<Self> {
        let bad = |m: &str| Error::InvalidArgument(format!("invalid otpauth URI: {m}"));
        let rest = uri.get(10..).ok_or_else(|| bad("too short"))?;
        let (kind, rest) = rest.split_once('/').ok_or_else(|| bad("missing type"))?;
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(Error::Unsupported("HOTP (counter based) codes"));
        }
        let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
        let label = percent_decode(label);
        let (mut issuer, account) = match label.split_once(':') {
            Some((i, a)) => (Some(i.trim().to_owned()), Some(a.trim().to_owned())),
            None if label.is_empty() => (None, None),
            None => (None, Some(label.trim().to_owned())),
        };
        let mut secret = Zeroizing::new(String::new());
        let mut algorithm = Algorithm::Sha1;
        let mut digits = 6u32;
        let mut period = 30u32;
        let mut encoder = Encoder::Digits;
        for (k, mut v) in query_pairs(query) {
            match k.as_str() {
                "secret" => secret.push_str(&v),
                "algorithm" => algorithm = Algorithm::parse(&v).ok_or_else(|| bad("algorithm"))?,
                "digits" => digits = v.trim().parse().map_err(|_| bad("digits"))?,
                "period" => period = v.trim().parse::<u32>().map_err(|_| bad("period"))?.min(MAX_PERIOD),
                "issuer" => issuer = Some(v.clone()),
                "encoder" if v.eq_ignore_ascii_case("steam") => encoder = Encoder::Steam,
                _ => {}
            }
            zeroize::Zeroize::zeroize(&mut v);
        }
        if encoder == Encoder::Steam {
            digits = STEAM_DIGITS;
        }
        let key = base32_decode(&secret).ok_or_else(|| bad("secret is not base32"))?;
        let mut t = Self::new(&key, algorithm, digits, period, encoder)?;
        t.issuer = issuer.filter(|s| !s.is_empty());
        t.account = account.filter(|s| !s.is_empty());
        t.format = StorageFormat::OtpUrl;
        Ok(t)
    }

    fn parse_keeotp(s: &str) -> Result<Self> {
        let bad = |m: &str| Error::InvalidArgument(format!("invalid KeeOTP settings: {m}"));
        let mut secret = Zeroizing::new(String::new());
        let mut algorithm = Algorithm::Sha1;
        let mut digits = 6;
        let mut period = 30;
        for (k, mut v) in query_pairs(s) {
            match k.as_str() {
                "key" => secret.push_str(&v),
                "step" => period = v.trim().parse::<u32>().map_err(|_| bad("step"))?.min(MAX_PERIOD),
                "size" => digits = v.trim().parse().map_err(|_| bad("size"))?,
                "otphashmode" => algorithm = Algorithm::parse(&v).ok_or_else(|| bad("hash"))?,
                _ => {}
            }
            zeroize::Zeroize::zeroize(&mut v);
        }
        let key = base32_decode(&secret).ok_or_else(|| bad("key is not base32"))?;
        let mut t = Self::new(&key, algorithm, digits, period, Encoder::Digits)?;
        t.format = StorageFormat::KeeOtp;
        Ok(t)
    }

    /// Legacy KeePassXC: seed + `"period;digits"` (`S` = Steam).
    fn parse_legacy(settings: &str, seed: &str) -> Result<Self> {
        let bad = || Error::InvalidArgument("invalid TOTP Settings".into());
        let mut period = 30;
        let mut digits = 6;
        let mut encoder = Encoder::Digits;
        if !settings.trim().is_empty() {
            let mut parts = settings.split(';');
            period = parts
                .next()
                .unwrap_or("30")
                .trim()
                .parse::<u32>()
                .map_err(|_| bad())?
                .min(MAX_PERIOD);
            match parts.next().map(str::trim) {
                Some("S") | Some("s") => {
                    encoder = Encoder::Steam;
                    digits = STEAM_DIGITS;
                }
                Some(d) if !d.is_empty() => digits = d.parse().map_err(|_| bad())?,
                _ => {}
            }
        }
        let mut t = Self::parse(seed)?;
        if t.format == StorageFormat::Legacy {
            t.period = period;
            t.digits = digits;
            t.encoder = encoder;
            t.validate()?;
        }
        t.format = StorageFormat::Legacy;
        Ok(t)
    }

    fn parse_kp2(e: &Entry) -> Option<Result<Self>> {
        let key: SecretBytes = if let Some(f) = e.field(KP2_BASE32) {
            match base32_decode(f.value.expose()) {
                Some(k) => k,
                None => return Some(Err(Error::InvalidArgument("invalid TimeOtp-Secret-Base32".into()))),
            }
        } else if let Some(f) = e.field(KP2_HEX) {
            let clean: Zeroizing<String> =
                Zeroizing::new(f.value.expose().chars().filter(|c| !c.is_whitespace()).collect());
            match hex::decode(clean.as_bytes()) {
                Ok(k) => Zeroizing::new(k),
                Err(_) => return Some(Err(Error::InvalidArgument("invalid TimeOtp-Secret-Hex".into()))),
            }
        } else if let Some(f) = e.field(KP2_BASE64) {
            match base64::engine::general_purpose::STANDARD.decode(f.value.expose().trim()) {
                Ok(k) => Zeroizing::new(k),
                Err(_) => return Some(Err(Error::InvalidArgument("invalid TimeOtp-Secret-Base64".into()))),
            }
        } else {
            Zeroizing::new(e.field(KP2_UTF8)?.value.expose().as_bytes().to_vec())
        };
        let algorithm = e
            .field(KP2_ALGORITHM)
            .and_then(|f| Algorithm::parse(f.value.expose()))
            .unwrap_or(Algorithm::Sha1);
        let digits = e
            .field(KP2_LENGTH)
            .and_then(|f| f.value.expose().trim().parse().ok())
            .unwrap_or(6);
        let period = e
            .field(KP2_PERIOD)
            .and_then(|f| f.value.expose().trim().parse::<u32>().ok())
            .unwrap_or(30)
            .min(MAX_PERIOD);
        Some(
            Self::new(&key, algorithm, digits, period, Encoder::Digits).map(|mut t| {
                t.format = StorageFormat::KeePass2;
                t
            }),
        )
    }

    /// Reads the TOTP settings of an entry. `None` if it has no TOTP;
    /// `Some(Err)` if it has one that cannot be parsed.
    pub fn from_entry(e: &Entry) -> Option<Result<Self>> {
        if let Some(f) = e.field(FIELD_OTP).filter(|f| !f.value.is_empty()) {
            return Some(Self::parse(f.value.expose()));
        }
        if let Some(seed) = e.field(FIELD_SEED).filter(|f| !f.value.is_empty()) {
            let settings = e.field(FIELD_SETTINGS).map(|f| f.value.expose()).unwrap_or("");
            return Some(Self::parse_legacy(settings, seed.value.expose()));
        }
        Self::parse_kp2(e)
    }

    /// True if the entry has any TOTP field.
    pub fn entry_has_totp(e: &Entry) -> bool {
        e.fields.iter().any(|f| {
            !f.value.is_empty()
                && (f.key == FIELD_OTP
                    || f.key == FIELD_SEED
                    || (f.key.starts_with(KP2_PREFIX) && f.key.contains("Secret")))
        })
    }

    // ------------------------------------------------------------ output

    /// Code for a Unix time.
    pub fn generate_at(&self, unix_time: u64) -> Result<SecretString> {
        let counter = unix_time / u64::from(self.period);
        let msg = counter.to_be_bytes();
        let hash: Zeroizing<Vec<u8>> = Zeroizing::new(match self.algorithm {
            Algorithm::Sha1 => {
                let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&self.key).map_err(|_| Error::Crypto("hmac"))?;
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha256 => {
                let mut m =
                    <Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.key).map_err(|_| Error::Crypto("hmac"))?;
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha512 => {
                let mut m =
                    <Hmac<sha2::Sha512> as Mac>::new_from_slice(&self.key).map_err(|_| Error::Crypto("hmac"))?;
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
        });
        let last = *hash.last().ok_or(Error::Crypto("hmac"))?;
        let offset = usize::from(last & 0x0F);
        let b: [u8; 4] = hash
            .get(offset..offset + 4)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Crypto("hmac"))?;
        let mut code = u64::from(u32::from_be_bytes(b) & 0x7FFF_FFFF);
        let out = match self.encoder {
            Encoder::Digits => {
                let modulo = 10u64.pow(self.digits);
                format!("{:0width$}", code % modulo, width = self.digits as usize)
            }
            Encoder::Steam => {
                let mut s = String::with_capacity(STEAM_DIGITS as usize);
                for _ in 0..STEAM_DIGITS {
                    s.push(char::from(*STEAM_ALPHABET.get((code % 26) as usize).unwrap_or(&b'2')));
                    code /= 26;
                }
                s
            }
        };
        Ok(SecretString::new(out))
    }

    /// Current code.
    pub fn generate(&self) -> Result<SecretString> {
        self.generate_at(unix_now())
    }

    /// Seconds before the code changes.
    pub fn remaining_at(&self, unix_time: u64) -> u32 {
        let p = u64::from(self.period);
        (p - unix_time % p) as u32
    }

    /// Seconds before the current code changes.
    pub fn remaining(&self) -> u32 {
        self.remaining_at(unix_now())
    }

    /// Base32 secret (for display in a QR code or export).
    pub fn secret_base32(&self) -> Zeroizing<String> {
        base32_encode(&self.key)
    }

    /// `otpauth://` URI; `title`/`username` fill the label like KeePassXC.
    pub fn to_uri(&self, title: &str, username: &str) -> Zeroizing<String> {
        let issuer = self.issuer.clone().unwrap_or_else(|| title.to_owned());
        let account = self.account.clone().unwrap_or_else(|| username.to_owned());
        let issuer = if issuer.is_empty() {
            "KeePassXC-Rust".to_owned()
        } else {
            issuer
        };
        let account = if account.is_empty() { "none".to_owned() } else { account };
        let mut uri = Zeroizing::new(format!(
            "otpauth://totp/{}:{}?secret={}&period={}&digits={}&issuer={}",
            percent_encode(&issuer),
            percent_encode(&account),
            self.secret_base32().as_str(),
            self.period,
            self.digits,
            percent_encode(&issuer),
        ));
        if self.algorithm != Algorithm::Sha1 {
            uri.push_str("&algorithm=");
            uri.push_str(self.algorithm.uri_name());
        }
        if self.encoder == Encoder::Steam {
            uri.push_str("&encoder=steam");
        }
        uri
    }

    /// Stores these settings in an entry (as KeePassXC does: `otp` URI).
    /// Existing KeePass 2 `TimeOtp-*` fields are kept in sync so KeePass 2
    /// keeps working; legacy KeePassXC fields are replaced.
    pub fn store_in(&self, e: &mut Entry) {
        let uses_kp2 = e.fields.iter().any(|f| f.key.starts_with(KP2_PREFIX));
        Self::clear_from(e);
        let uri = self.to_uri(e.title(), e.get(crate::model::fields::USERNAME));
        e.set(FIELD_OTP, &uri, true);
        if uses_kp2 && self.encoder == Encoder::Digits {
            e.set(KP2_BASE32, &self.secret_base32(), true);
            e.set(KP2_ALGORITHM, self.algorithm.kp2_name(), false);
            e.set(KP2_LENGTH, &self.digits.to_string(), false);
            e.set(KP2_PERIOD, &self.period.to_string(), false);
        }
    }

    /// Removes every TOTP field from an entry.
    pub fn clear_from(e: &mut Entry) {
        e.fields.retain(|f| {
            f.key != FIELD_OTP && f.key != FIELD_SEED && f.key != FIELD_SETTINGS && !f.key.starts_with(KP2_PREFIX)
        });
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    const RFC_KEY_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_sha1_vectors() {
        let mut t = Totp::from_base32(RFC_KEY_B32).unwrap();
        assert_eq!(t.generate_at(1_234_567_890).unwrap().expose(), "005924");
        assert_eq!(t.generate_at(1_111_111_109).unwrap().expose(), "081804");
        t.digits = 8;
        assert_eq!(t.generate_at(59).unwrap().expose(), "94287082");
        assert_eq!(t.generate_at(1_111_111_111).unwrap().expose(), "14050471");
        assert_eq!(t.generate_at(2_000_000_000).unwrap().expose(), "69279037");
        assert_eq!(t.generate_at(20_000_000_000).unwrap().expose(), "65353130");
    }

    #[test]
    fn rfc6238_sha256_sha512_vectors() {
        let t = Totp::new(
            b"12345678901234567890123456789012",
            Algorithm::Sha256,
            8,
            30,
            Encoder::Digits,
        )
        .unwrap();
        assert_eq!(t.generate_at(59).unwrap().expose(), "46119246");
        assert_eq!(t.generate_at(1_234_567_890).unwrap().expose(), "91819424");
        let key = b"1234567890123456789012345678901234567890123456789012345678901234";
        let t = Totp::new(key, Algorithm::Sha512, 8, 30, Encoder::Digits).unwrap();
        assert_eq!(t.generate_at(59).unwrap().expose(), "90693936");
        assert_eq!(t.generate_at(2_000_000_000).unwrap().expose(), "38618901");
    }

    #[test]
    fn keepassxc_uri_parsing() {
        let uri = "otpauth://totp/ACME%20Co:john@example.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA512&digits=6&period=90000";
        let t = Totp::parse(uri).unwrap();
        assert_eq!(t.format, StorageFormat::OtpUrl);
        assert_eq!(t.algorithm, Algorithm::Sha512);
        assert_eq!(t.period, 86_400);
        assert_eq!(t.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(t.account.as_deref(), Some("john@example.com"));
        assert_eq!(t.secret_base32().as_str(), "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ");
        assert!(Totp::parse("otpauth://hotp/x?secret=AAAA&counter=1").is_err());
    }

    #[test]
    fn keeotp_and_legacy() {
        let t = Totp::parse("key=HXDMVJECJJWSRBY%3d&step=25&size=8&otpHashMode=Sha256").unwrap();
        assert_eq!(
            (t.format, t.digits, t.period, t.algorithm),
            (StorageFormat::KeeOtp, 8, 25, Algorithm::Sha256)
        );

        let mut e = Entry::new();
        e.set(FIELD_SEED, "gezdgnbvgy3tqojqgezdgnbvgy3tqojq", true);
        e.set(FIELD_SETTINGS, "30;8", false);
        let t = Totp::from_entry(&e).unwrap().unwrap();
        assert_eq!((t.format, t.digits, t.period), (StorageFormat::Legacy, 8, 30));
        assert_eq!(t.generate_at(1_111_111_111).unwrap().expose(), "14050471");

        let mut e = Entry::new();
        e.set(FIELD_SEED, "", true);
        e.set(FIELD_SETTINGS, "30;8", false);
        assert!(Totp::from_entry(&e).is_none());
    }

    #[test]
    fn steam_codes_match_keepassxc() {
        let t = Totp::parse("otpauth://totp/test:test@example.com?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Valve&algorithm=SHA1&digits=5&period=30&encoder=steam").unwrap();
        assert_eq!(t.generate_at(1_511_200_518).unwrap().expose(), "FR8RV");
        assert_eq!(t.generate_at(1_511_200_714).unwrap().expose(), "9P3VP");
        let mut e = Entry::new();
        e.set(FIELD_SEED, "63BEDWCQZKTQWPESARIERL5DTTQFCJTK", true);
        e.set(FIELD_SETTINGS, "30;S", false);
        assert_eq!(
            Totp::from_entry(&e)
                .unwrap()
                .unwrap()
                .generate_at(1_511_200_518)
                .unwrap()
                .expose(),
            "FR8RV"
        );
    }

    #[test]
    fn keepass2_fields() {
        let mut e = Entry::new();
        e.set(KP2_BASE32, RFC_KEY_B32, true);
        let t = Totp::from_entry(&e).unwrap().unwrap();
        assert_eq!(
            (t.format, t.algorithm, t.digits, t.period),
            (StorageFormat::KeePass2, Algorithm::Sha1, 6, 30)
        );
        e.set(KP2_ALGORITHM, "HMAC-SHA-256", false);
        e.set(KP2_LENGTH, "8", false);
        let t = Totp::from_entry(&e).unwrap().unwrap();
        assert_eq!((t.algorithm, t.digits), (Algorithm::Sha256, 8));
        // Hex secret (KeePass 2 supports it too).
        let mut e = Entry::new();
        e.set(KP2_HEX, "3132333435363738393031323334353637383930", true);
        assert_eq!(
            Totp::from_entry(&e)
                .unwrap()
                .unwrap()
                .generate_at(1_234_567_890)
                .unwrap()
                .expose(),
            "005924"
        );
    }

    #[test]
    fn store_roundtrip_and_clear() {
        let mut e = Entry::new();
        e.set(crate::model::fields::TITLE, "GitHub", false);
        e.set(crate::model::fields::USERNAME, "me@example.com", false);
        let t = Totp::from_base32(RFC_KEY_B32).unwrap();
        t.store_in(&mut e);
        assert!(e.field(FIELD_OTP).unwrap().protected);
        assert!(e
            .get(FIELD_OTP)
            .starts_with("otpauth://totp/GitHub:me@example.com?secret=GEZDGNBVGY3TQOJQ"));
        let back = Totp::from_entry(&e).unwrap().unwrap();
        assert_eq!(back.generate_at(59).unwrap(), t.generate_at(59).unwrap());
        Totp::clear_from(&mut e);
        assert!(!Totp::entry_has_totp(&e));
    }

    #[test]
    fn rejects_garbage() {
        assert!(Totp::parse("not base32 !!").is_err());
        assert!(Totp::parse("").is_err());
        assert!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV&period=0").is_err());
        assert!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV&digits=99").is_err());
    }

    #[test]
    fn base32_roundtrip() {
        let data = b"hello world, base32!";
        assert_eq!(&base32_decode(&base32_encode(data)).unwrap()[..], data);
        assert_eq!(&base32_decode(RFC_KEY_B32).unwrap()[..], b"12345678901234567890");
    }
}
