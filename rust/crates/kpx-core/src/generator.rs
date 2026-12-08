//! Password and passphrase generation using the OS CSPRNG.

use crate::error::{Error, Result};
use crate::secret::SecretString;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const LOOKALIKE: &str = "0O1lI|8B6G";

/// EFF large word list (7776 words), shipped with KeePassXC.
const EFF_WORDLIST: &str = include_str!("../../../../share/wordlists/eff_large.wordlist");

/// Password generator options.
#[derive(Debug, Clone)]
pub struct PasswordOptions {
    /// Length in characters.
    pub length: usize,
    /// a-z.
    pub lower: bool,
    /// A-Z.
    pub upper: bool,
    /// 0-9.
    pub digits: bool,
    /// Punctuation.
    pub symbols: bool,
    /// Remove look-alike characters (0/O, 1/l/I...).
    pub exclude_lookalike: bool,
    /// Extra characters to exclude.
    pub exclude: String,
    /// Require at least one character from every enabled class.
    pub every_class: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            exclude_lookalike: false,
            exclude: String::new(),
            every_class: true,
        }
    }
}

impl PasswordOptions {
    fn classes(&self) -> Vec<Vec<char>> {
        let mut out = vec![];
        for (on, set) in [
            (self.lower, LOWER),
            (self.upper, UPPER),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ] {
            if on {
                let chars: Vec<char> = set
                    .chars()
                    .filter(|c| !(self.exclude_lookalike && LOOKALIKE.contains(*c)) && !self.exclude.contains(*c))
                    .collect();
                if !chars.is_empty() {
                    out.push(chars);
                }
            }
        }
        out
    }

    /// Entropy of a generated password in bits.
    pub fn entropy_bits(&self) -> f64 {
        let n: usize = self.classes().iter().map(Vec::len).sum();
        if n == 0 {
            return 0.0;
        }
        self.length as f64 * (n as f64).log2()
    }
}

/// Generates a random password.
pub fn password(o: &PasswordOptions) -> Result<SecretString> {
    let classes = o.classes();
    if classes.is_empty() {
        return Err(Error::InvalidArgument("no character class selected".into()));
    }
    if o.length == 0 || o.length > 4096 {
        return Err(Error::InvalidArgument("length must be between 1 and 4096".into()));
    }
    if o.every_class && o.length < classes.len() {
        return Err(Error::InvalidArgument(
            "length too short for the selected classes".into(),
        ));
    }
    let all: Vec<char> = classes.iter().flatten().copied().collect();
    let mut rng = OsRng;
    let mut chars: Vec<char> = Vec::with_capacity(o.length);
    if o.every_class {
        for c in &classes {
            if let Some(ch) = c.choose(&mut rng) {
                chars.push(*ch);
            }
        }
    }
    while chars.len() < o.length {
        if let Some(ch) = all.choose(&mut rng) {
            chars.push(*ch);
        }
    }
    chars.shuffle(&mut rng);
    let s: String = chars.iter().collect();
    zeroize::Zeroize::zeroize(&mut chars);
    Ok(SecretString::new(s))
}

/// Generates a diceware passphrase from the EFF large word list.
pub fn passphrase(words: usize, separator: &str) -> Result<SecretString> {
    if words == 0 || words > 64 {
        return Err(Error::InvalidArgument("word count must be between 1 and 64".into()));
    }
    let list: Vec<&str> = EFF_WORDLIST
        .lines()
        .filter_map(|l| l.split_whitespace().last())
        .filter(|w| !w.is_empty())
        .collect();
    let mut rng = OsRng;
    let mut out = String::new();
    for i in 0..words {
        if i > 0 {
            out.push_str(separator);
        }
        let idx = rng.gen_range(0..list.len());
        out.push_str(list.get(idx).copied().unwrap_or_default());
    }
    Ok(SecretString::new(out))
}

/// Entropy of a passphrase in bits.
pub fn passphrase_entropy_bits(words: usize) -> f64 {
    words as f64 * 7776f64.log2()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn password_respects_classes() {
        let o = PasswordOptions {
            length: 32,
            symbols: false,
            ..Default::default()
        };
        for _ in 0..50 {
            let p = password(&o).unwrap();
            assert_eq!(p.expose().chars().count(), 32);
            assert!(p.expose().chars().all(|c| c.is_ascii_alphanumeric()));
            assert!(p.expose().chars().any(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn passphrase_word_count() {
        let p = passphrase(6, "-").unwrap();
        assert_eq!(p.expose().split('-').count(), 6);
    }
}
