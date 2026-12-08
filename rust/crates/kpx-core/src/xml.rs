//! Minimal, hardened XML DOM used for the decrypted database payload.
//!
//! * No DTD processing, no external entities (quick-xml never resolves them).
//! * Nesting depth and element count are bounded to stop resource exhaustion.
//! * Text buffers are wiped on drop because they may contain secrets.

use crate::error::{Error, Result};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use zeroize::Zeroizing;

/// Maximum nesting depth (groups can nest, but not thousands deep).
pub const MAX_DEPTH: usize = 512;
/// Maximum number of elements in one document.
pub const MAX_ELEMENTS: usize = 20_000_000;

/// One XML element.
#[derive(Default, Clone)]
pub struct Node {
    /// Tag name.
    pub name: String,
    /// Attributes in document order.
    pub attrs: Vec<(String, String)>,
    /// Concatenated text content (wiped on drop).
    pub text: Zeroizing<String>,
    /// Child elements in document order.
    pub children: Vec<Node>,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("name", &self.name)
            .field("children", &self.children.len())
            .finish_non_exhaustive()
    }
}

impl Node {
    /// New element with a name.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            ..Default::default()
        }
    }

    /// New element with text content.
    pub fn text(name: &str, text: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            text: Zeroizing::new(text.into()),
            ..Default::default()
        }
    }

    /// Appends a child, builder style.
    pub fn child(mut self, c: Node) -> Self {
        self.children.push(c);
        self
    }

    /// Sets an attribute, builder style.
    pub fn attr(mut self, k: &str, v: &str) -> Self {
        self.attrs.push((k.to_owned(), v.to_owned()));
        self
    }

    /// Attribute value.
    pub fn get_attr(&self, k: &str) -> Option<&str> {
        self.attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    /// First child with this name.
    pub fn find(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
}

/// Parses a document and returns its root element.
pub fn parse(data: &[u8]) -> Result<Node> {
    let mut reader = quick_xml::Reader::from_reader(data);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut count = 0usize;
    let mut buf = Zeroizing::new(Vec::new());

    let start = |e: &BytesStart<'_>| -> Result<Node> {
        let name = std::str::from_utf8(e.name().as_ref())
            .map_err(|_| Error::BadXml("tag not UTF-8".into()))?
            .to_owned();
        let mut n = Node::new(&name);
        for a in e.attributes() {
            let a = a.map_err(|e| Error::BadXml(e.to_string()))?;
            let k = std::str::from_utf8(a.key.as_ref())
                .map_err(|_| Error::BadXml("attribute not UTF-8".into()))?
                .to_owned();
            let v = a
                .unescape_value()
                .map_err(|e| Error::BadXml(e.to_string()))?
                .into_owned();
            n.attrs.push((k, v));
        }
        Ok(n)
    };

    loop {
        buf.clear();
        let ev = reader.read_event_into(&mut buf)?;
        match ev {
            Event::Start(e) => {
                count += 1;
                if stack.len() >= MAX_DEPTH || count > MAX_ELEMENTS {
                    return Err(Error::BadXml("document too deep or too large".into()));
                }
                if root.is_some() && stack.is_empty() {
                    return Err(Error::BadXml("multiple root elements".into()));
                }
                stack.push(start(&e)?);
            }
            Event::Empty(e) => {
                count += 1;
                if count > MAX_ELEMENTS {
                    return Err(Error::BadXml("document too large".into()));
                }
                let n = start(&e)?;
                match stack.last_mut() {
                    Some(p) => p.children.push(n),
                    None if root.is_none() => root = Some(n),
                    None => return Err(Error::BadXml("multiple root elements".into())),
                }
            }
            Event::End(_) => {
                let n = stack.pop().ok_or_else(|| Error::BadXml("unbalanced tags".into()))?;
                match stack.last_mut() {
                    Some(p) => p.children.push(n),
                    None => root = Some(n),
                }
            }
            Event::Text(t) => {
                if let Some(cur) = stack.last_mut() {
                    let s = t.unescape().map_err(|e| Error::BadXml(e.to_string()))?;
                    cur.text.push_str(&s);
                    if let std::borrow::Cow::Owned(mut o) = s {
                        zeroize::Zeroize::zeroize(&mut o);
                    }
                }
            }
            Event::CData(t) => {
                if let Some(cur) = stack.last_mut() {
                    cur.text
                        .push_str(std::str::from_utf8(&t).map_err(|_| Error::BadXml("CDATA not UTF-8".into()))?);
                }
            }
            Event::DocType(_) => return Err(Error::BadXml("DTD not allowed".into())),
            Event::Eof => break,
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(Error::BadXml("unexpected end of document".into()));
    }
    root.ok_or_else(|| Error::BadXml("empty document".into()))
}

/// Serialises a document (with XML declaration) into a wiped buffer.
pub fn write(root: &Node) -> Result<Zeroizing<Vec<u8>>> {
    let mut w = quick_xml::Writer::new_with_indent(Vec::new(), b'\t', 1);
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), Some("yes"))))
        .map_err(|e| Error::BadXml(e.to_string()))?;
    write_node(&mut w, root, 0)?;
    Ok(Zeroizing::new(w.into_inner()))
}

fn write_node(w: &mut quick_xml::Writer<Vec<u8>>, n: &Node, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::BadXml("document too deep".into()));
    }
    let io = |e: std::io::Error| Error::BadXml(e.to_string());
    let mut start = BytesStart::new(n.name.as_str());
    for (k, v) in &n.attrs {
        start.push_attribute((k.as_str(), v.as_str()));
    }
    if n.children.is_empty() && n.text.is_empty() {
        w.write_event(Event::Empty(start)).map_err(io)?;
        return Ok(());
    }
    w.write_event(Event::Start(start)).map_err(io)?;
    if !n.text.is_empty() {
        w.write_event(Event::Text(BytesText::new(&n.text))).map_err(io)?;
    }
    for c in &n.children {
        write_node(w, c, depth + 1)?;
    }
    w.write_event(Event::End(BytesEnd::new(n.name.as_str()))).map_err(io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn roundtrip() {
        let n = Node::new("A")
            .child(Node::text("B", "x < y & z"))
            .child(Node::new("C").attr("k", "v\""));
        let out = write(&n).unwrap();
        let p = parse(&out).unwrap();
        assert_eq!(p.find("B").unwrap().text.as_str(), "x < y & z");
        assert_eq!(p.find("C").unwrap().get_attr("k"), Some("v\""));
    }

    #[test]
    fn rejects_doctype() {
        let x = br#"<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>"#;
        assert!(parse(x).is_err());
    }

    #[test]
    fn rejects_deep_nesting() {
        let mut s = String::new();
        for _ in 0..(MAX_DEPTH + 5) {
            s.push_str("<a>");
        }
        assert!(parse(s.as_bytes()).is_err());
    }
}
