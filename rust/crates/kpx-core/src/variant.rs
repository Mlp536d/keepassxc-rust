//! KDBX 4 "VariantDictionary" (typed key/value map used in the header).

use crate::error::{Error, Result};

const VERSION: u16 = 0x0100;
const VERSION_MASK: u16 = 0xFF00;

/// Hard cap on the number of items, to bound parsing work on hostile input.
const MAX_ITEMS: usize = 1024;

/// A typed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Variant {
    /// UInt32.
    U32(u32),
    /// UInt64.
    U64(u64),
    /// Bool.
    Bool(bool),
    /// Int32.
    I32(i32),
    /// Int64.
    I64(i64),
    /// UTF-8 string.
    Str(String),
    /// Byte array.
    Bytes(Vec<u8>),
}

/// Ordered dictionary of variants.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VariantDict {
    items: Vec<(String, Variant)>,
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if data.len() < n {
        return Err(Error::BadHeader("truncated variant dictionary"));
    }
    let (a, b) = data.split_at(n);
    *data = b;
    Ok(a)
}

fn take_len(data: &mut &[u8]) -> Result<usize> {
    let b: [u8; 4] = take(data, 4)?.try_into().map_err(|_| Error::BadHeader("truncated"))?;
    let v = i32::from_le_bytes(b);
    usize::try_from(v).map_err(|_| Error::BadHeader("negative length in variant dictionary"))
}

impl VariantDict {
    /// Parses a serialised dictionary.
    #[allow(clippy::indexing_slicing)] // every slice comes from `take` with an exact size
    pub fn parse(mut data: &[u8]) -> Result<Self> {
        let v = take(&mut data, 2)?;
        let version = u16::from_le_bytes([v[0], v[1]]);
        if version & VERSION_MASK > VERSION & VERSION_MASK {
            return Err(Error::Unsupported("variant dictionary version"));
        }
        let mut items = Vec::new();
        loop {
            let t = take(&mut data, 1)?[0];
            if t == 0 {
                break;
            }
            if items.len() >= MAX_ITEMS {
                return Err(Error::BadHeader("too many variant items"));
            }
            let nlen = take_len(&mut data)?;
            let name = String::from_utf8(take(&mut data, nlen)?.to_vec())
                .map_err(|_| Error::BadHeader("variant name not UTF-8"))?;
            let vlen = take_len(&mut data)?;
            let val = take(&mut data, vlen)?;
            let need = |n: usize| {
                if vlen == n {
                    Ok(())
                } else {
                    Err(Error::BadHeader("variant value size"))
                }
            };
            let value = match t {
                0x04 => {
                    need(4)?;
                    Variant::U32(u32::from_le_bytes([val[0], val[1], val[2], val[3]]))
                }
                0x05 => {
                    need(8)?;
                    let mut b = [0u8; 8];
                    b.copy_from_slice(val);
                    Variant::U64(u64::from_le_bytes(b))
                }
                0x08 => {
                    need(1)?;
                    Variant::Bool(val[0] != 0)
                }
                0x0C => {
                    need(4)?;
                    Variant::I32(i32::from_le_bytes([val[0], val[1], val[2], val[3]]))
                }
                0x0D => {
                    need(8)?;
                    let mut b = [0u8; 8];
                    b.copy_from_slice(val);
                    Variant::I64(i64::from_le_bytes(b))
                }
                0x18 => Variant::Str(
                    String::from_utf8(val.to_vec()).map_err(|_| Error::BadHeader("variant string"))?,
                ),
                0x42 => Variant::Bytes(val.to_vec()),
                _ => return Err(Error::BadHeader("unknown variant type")),
            };
            items.push((name, value));
        }
        Ok(Self { items })
    }

    /// Serialises the dictionary.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = VERSION.to_le_bytes().to_vec();
        for (name, v) in &self.items {
            let (t, val): (u8, Vec<u8>) = match v {
                Variant::U32(x) => (0x04, x.to_le_bytes().to_vec()),
                Variant::U64(x) => (0x05, x.to_le_bytes().to_vec()),
                Variant::Bool(x) => (0x08, vec![u8::from(*x)]),
                Variant::I32(x) => (0x0C, x.to_le_bytes().to_vec()),
                Variant::I64(x) => (0x0D, x.to_le_bytes().to_vec()),
                Variant::Str(s) => (0x18, s.as_bytes().to_vec()),
                Variant::Bytes(b) => (0x42, b.clone()),
            };
            out.push(t);
            out.extend_from_slice(&(name.len() as i32).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(val.len() as i32).to_le_bytes());
            out.extend_from_slice(&val);
        }
        out.push(0);
        out
    }

    fn get(&self, k: &str) -> Option<&Variant> {
        self.items.iter().find(|(n, _)| n == k).map(|(_, v)| v)
    }

    fn set(&mut self, k: &str, v: Variant) {
        if let Some(slot) = self.items.iter_mut().find(|(n, _)| n == k) {
            slot.1 = v;
        } else {
            self.items.push((k.to_owned(), v));
        }
    }

    /// Byte array value.
    pub fn get_bytes(&self, k: &str) -> Option<&[u8]> {
        match self.get(k) {
            Some(Variant::Bytes(b)) => Some(b),
            _ => None,
        }
    }

    /// UInt64 value (UInt32 is widened).
    pub fn get_u64(&self, k: &str) -> Option<u64> {
        match self.get(k) {
            Some(Variant::U64(v)) => Some(*v),
            Some(Variant::U32(v)) => Some(u64::from(*v)),
            _ => None,
        }
    }

    /// UInt32 value.
    pub fn get_u32(&self, k: &str) -> Option<u32> {
        match self.get(k) {
            Some(Variant::U32(v)) => Some(*v),
            _ => None,
        }
    }

    /// Sets a byte array.
    pub fn set_bytes(&mut self, k: &str, v: Vec<u8>) {
        self.set(k, Variant::Bytes(v));
    }
    /// Sets a UInt64.
    pub fn set_u64(&mut self, k: &str, v: u64) {
        self.set(k, Variant::U64(v));
    }
    /// Sets a UInt32.
    pub fn set_u32(&mut self, k: &str, v: u32) {
        self.set(k, Variant::U32(v));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn roundtrip() {
        let mut d = VariantDict::default();
        d.set_u64("M", 42);
        d.set_bytes("S", vec![1, 2, 3]);
        d.set_u32("P", 2);
        let p = VariantDict::parse(&d.serialize()).unwrap();
        assert_eq!(p, d);
    }

    #[test]
    fn truncated_rejected() {
        assert!(VariantDict::parse(&[0, 1, 0x05, 1, 0, 0]).is_err());
    }
}
