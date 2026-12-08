//! Conversion between the XML DOM and the database model.
//!
//! Protected values are decrypted / encrypted with the inner stream strictly in
//! document order, as the format requires.

use crate::crypto::InnerStream;
use crate::error::{Error, Result};
use crate::model::*;
use crate::secret::SecretString;
use crate::xml::Node;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::{DateTime, NaiveDateTime, Utc};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Seconds between 0001-01-01 and 1970-01-01.
const EPOCH_OFFSET: i64 = 62_135_596_800;
/// Max decompressed size of a single KDBX 3 binary (256 MiB).
const MAX_BINARY: u64 = 256 * 1024 * 1024;

fn bad(msg: &str) -> Error {
    Error::BadXml(msg.to_owned())
}

// ---------------------------------------------------------------- scalars

fn parse_bool(n: &Node) -> Option<bool> {
    match n.text.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn fmt_bool(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

fn fmt_opt_bool(b: Option<bool>) -> &'static str {
    match b {
        Some(b) => fmt_bool(b),
        None => "null",
    }
}

fn parse_uuid(n: &Node) -> Result<Uuid> {
    let t = n.text.trim();
    if t.is_empty() {
        return Ok(Uuid::nil());
    }
    let b = B64.decode(t).map_err(|_| bad("invalid UUID"))?;
    Uuid::from_slice(&b).map_err(|_| bad("invalid UUID length"))
}

fn fmt_uuid(u: &Uuid) -> String {
    B64.encode(u.as_bytes())
}

fn parse_num<T: std::str::FromStr>(n: &Node) -> Result<T> {
    n.text
        .trim()
        .parse()
        .map_err(|_| bad(&format!("invalid number in <{}>", n.name)))
}

/// Accepts both KDBX 4 binary times and ISO 8601 strings.
fn parse_time(n: &Node) -> Result<DateTime<Utc>> {
    let t = n.text.trim();
    if t.is_empty() {
        return Ok(now());
    }
    if !t.contains('-') {
        if let Ok(b) = B64.decode(t) {
            if let Ok(arr) = <[u8; 8]>::try_from(b.as_slice()) {
                let secs = i64::from_le_bytes(arr).saturating_sub(EPOCH_OFFSET);
                return DateTime::from_timestamp(secs, 0).ok_or_else(|| bad("time out of range"));
            }
        }
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(t) {
        return Ok(d.with_timezone(&Utc));
    }
    NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S")
        .map(|d| d.and_utc())
        .map_err(|_| bad("invalid time"))
}

fn fmt_time(t: &DateTime<Utc>) -> String {
    B64.encode((t.timestamp() + EPOCH_OFFSET).to_le_bytes())
}

// ---------------------------------------------------------------- reading

/// Reader state.
pub(crate) struct XmlReader<'a> {
    stream: &'a mut InnerStream,
    /// KDBX 4 inner-header pool, or KDBX 3 Meta/Binaries pool.
    pool: HashMap<String, Arc<Binary>>,
}

impl<'a> XmlReader<'a> {
    pub(crate) fn new(stream: &'a mut InnerStream, pool: Vec<Arc<Binary>>) -> Self {
        let pool = pool.into_iter().enumerate().map(|(i, b)| (i.to_string(), b)).collect();
        Self { stream, pool }
    }

    fn unprotect(&mut self, n: &Node) -> Result<SecretString> {
        let mut raw = Zeroizing::new(B64.decode(n.text.trim()).map_err(|_| bad("protected value base64"))?);
        self.stream.apply(&mut raw);
        let s = String::from_utf8(raw.to_vec()).map_err(|_| Error::InvalidCredentials)?;
        Ok(SecretString::new(s))
    }

    fn is_protected(n: &Node) -> bool {
        n.get_attr("Protected").is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }

    pub(crate) fn database(&mut self, root: &Node) -> Result<(Meta, Group, Vec<DeletedObject>)> {
        if root.name != "KeePassFile" {
            return Err(bad("root element is not KeePassFile"));
        }
        let mut meta = None;
        let mut group = None;
        let mut deleted = vec![];
        for c in &root.children {
            match c.name.as_str() {
                "Meta" => meta = Some(self.meta(c)?),
                "Root" => {
                    for r in &c.children {
                        match r.name.as_str() {
                            "Group" => {
                                if group.is_some() {
                                    return Err(bad("multiple root groups"));
                                }
                                group = Some(self.group(r)?);
                            }
                            "DeletedObjects" => {
                                for d in r.children.iter().filter(|d| d.name == "DeletedObject") {
                                    deleted.push(DeletedObject {
                                        uuid: d.find("UUID").map(parse_uuid).transpose()?.unwrap_or_default(),
                                        deletion_time: d
                                            .find("DeletionTime")
                                            .map(parse_time)
                                            .transpose()?
                                            .unwrap_or_else(now),
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        Ok((
            meta.unwrap_or_default(),
            group.ok_or_else(|| bad("missing root group"))?,
            deleted,
        ))
    }

    fn custom_data(n: &Node) -> Result<Vec<CustomDataItem>> {
        n.children
            .iter()
            .filter(|i| i.name == "Item")
            .map(|i| {
                Ok(CustomDataItem {
                    key: i.find("Key").map(|k| k.text.to_string()).unwrap_or_default(),
                    value: i.find("Value").map(|k| k.text.to_string()).unwrap_or_default(),
                    last_modified: i.find("LastModificationTime").map(parse_time).transpose()?,
                })
            })
            .collect()
    }

    fn meta(&mut self, n: &Node) -> Result<Meta> {
        let mut m = Meta {
            settings_changed: None,
            ..Meta::default()
        };
        for c in &n.children {
            let t = || c.text.to_string();
            match c.name.as_str() {
                "Generator" => m.generator = t(),
                "DatabaseName" => m.name = t(),
                "DatabaseNameChanged" => m.name_changed = parse_time(c)?,
                "DatabaseDescription" => m.description = t(),
                "DatabaseDescriptionChanged" => m.description_changed = parse_time(c)?,
                "DefaultUserName" => m.default_username = t(),
                "DefaultUserNameChanged" => m.default_username_changed = parse_time(c)?,
                "MaintenanceHistoryDays" => m.maintenance_history_days = parse_num(c)?,
                "Color" => m.color = t(),
                "MasterKeyChanged" => m.master_key_changed = parse_time(c)?,
                "MasterKeyChangeRec" => m.master_key_change_rec = parse_num(c)?,
                "MasterKeyChangeForce" => m.master_key_change_force = parse_num(c)?,
                "MemoryProtection" => {
                    for p in &c.children {
                        let v = parse_bool(p).unwrap_or(false);
                        match p.name.as_str() {
                            "ProtectTitle" => m.memory_protection.title = v,
                            "ProtectUserName" => m.memory_protection.username = v,
                            "ProtectPassword" => m.memory_protection.password = v,
                            "ProtectURL" => m.memory_protection.url = v,
                            "ProtectNotes" => m.memory_protection.notes = v,
                            _ => {}
                        }
                    }
                }
                "CustomIcons" => {
                    for i in c.children.iter().filter(|i| i.name == "Icon") {
                        m.custom_icons.push(CustomIcon {
                            uuid: i.find("UUID").map(parse_uuid).transpose()?.unwrap_or_default(),
                            data: i
                                .find("Data")
                                .map(|d| B64.decode(d.text.trim()))
                                .transpose()
                                .map_err(|_| bad("icon data"))?
                                .unwrap_or_default(),
                            name: i.find("Name").map(|x| x.text.to_string()),
                            last_modified: i.find("LastModificationTime").map(parse_time).transpose()?,
                        });
                    }
                }
                "RecycleBinEnabled" => m.recycle_bin_enabled = parse_bool(c).unwrap_or(true),
                "RecycleBinUUID" => m.recycle_bin = parse_uuid(c)?,
                "RecycleBinChanged" => m.recycle_bin_changed = parse_time(c)?,
                "EntryTemplatesGroup" => m.entry_templates_group = parse_uuid(c)?,
                "EntryTemplatesGroupChanged" => m.entry_templates_group_changed = parse_time(c)?,
                "HistoryMaxItems" => m.history_max_items = parse_num(c)?,
                "HistoryMaxSize" => m.history_max_size = parse_num(c)?,
                "LastSelectedGroup" => m.last_selected_group = parse_uuid(c)?,
                "LastTopVisibleGroup" => m.last_top_visible_group = parse_uuid(c)?,
                "SettingsChanged" => m.settings_changed = Some(parse_time(c)?),
                "CustomData" => m.custom_data = Self::custom_data(c)?,
                "Binaries" => self.meta_binaries(c)?,
                // KDBX 3 integrity hint, superseded by the KDBX 4 header HMAC.
                "HeaderHash" => {}
                _ => m.extra.push(c.clone()),
            }
        }
        Ok(m)
    }

    /// KDBX 3 binaries stored in Meta.
    fn meta_binaries(&mut self, n: &Node) -> Result<()> {
        for b in n.children.iter().filter(|b| b.name == "Binary") {
            let id = b.get_attr("ID").ok_or_else(|| bad("binary without ID"))?.to_owned();
            let protected = Self::is_protected(b);
            let mut data = Zeroizing::new(B64.decode(b.text.trim()).map_err(|_| bad("binary base64"))?);
            if protected {
                self.stream.apply(&mut data);
            }
            if b.get_attr("Compressed").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
                let mut out = Zeroizing::new(Vec::new());
                flate2::read::GzDecoder::new(&data[..])
                    .take(MAX_BINARY + 1)
                    .read_to_end(&mut out)?;
                if out.len() as u64 > MAX_BINARY {
                    return Err(bad("attachment too large"));
                }
                data = out;
            }
            self.pool.insert(id, Arc::new(Binary { data, protected }));
        }
        Ok(())
    }

    fn times(n: &Node) -> Result<Times> {
        let mut t = Times::default();
        for c in &n.children {
            match c.name.as_str() {
                "CreationTime" => t.creation = parse_time(c)?,
                "LastModificationTime" => t.last_modification = parse_time(c)?,
                "LastAccessTime" => t.last_access = parse_time(c)?,
                "ExpiryTime" => t.expiry = parse_time(c)?,
                "Expires" => t.expires = parse_bool(c).unwrap_or(false),
                "UsageCount" => t.usage_count = parse_num(c).unwrap_or(0),
                "LocationChanged" => t.location_changed = parse_time(c)?,
                _ => {}
            }
        }
        Ok(t)
    }

    fn group(&mut self, n: &Node) -> Result<Group> {
        let mut g = Group::new("");
        g.icon_id = 0;
        for c in &n.children {
            match c.name.as_str() {
                "UUID" => g.uuid = parse_uuid(c)?,
                "Name" => g.name = c.text.to_string(),
                "Notes" => g.notes = c.text.to_string(),
                "IconID" => g.icon_id = parse_num(c)?,
                "CustomIconUUID" => g.custom_icon = Some(parse_uuid(c)?).filter(|u| !u.is_nil()),
                "Times" => g.times = Self::times(c)?,
                "IsExpanded" => g.is_expanded = parse_bool(c).unwrap_or(true),
                "DefaultAutoTypeSequence" => g.default_autotype_sequence = c.text.to_string(),
                "EnableAutoType" => g.enable_autotype = parse_bool(c),
                "EnableSearching" => g.enable_searching = parse_bool(c),
                "LastTopVisibleEntry" => g.last_top_visible_entry = parse_uuid(c)?,
                "Tags" => g.tags = c.text.to_string(),
                "PreviousParentGroup" => g.previous_parent = Some(parse_uuid(c)?).filter(|u| !u.is_nil()),
                "CustomData" => g.custom_data = Self::custom_data(c)?,
                "Entry" => g.entries.push(self.entry(c, true)?),
                "Group" => g.groups.push(self.group(c)?),
                _ => g.extra.push(c.clone()),
            }
        }
        if g.uuid.is_nil() {
            g.uuid = Uuid::new_v4();
        }
        Ok(g)
    }

    fn entry(&mut self, n: &Node, allow_history: bool) -> Result<Entry> {
        let mut e = Entry::new();
        e.fields.clear();
        for c in &n.children {
            match c.name.as_str() {
                "UUID" => e.uuid = parse_uuid(c)?,
                "IconID" => e.icon_id = parse_num(c)?,
                "CustomIconUUID" => e.custom_icon = Some(parse_uuid(c)?).filter(|u| !u.is_nil()),
                "ForegroundColor" => e.foreground = c.text.to_string(),
                "BackgroundColor" => e.background = c.text.to_string(),
                "OverrideURL" => e.override_url = c.text.to_string(),
                "Tags" => e.tags = c.text.to_string(),
                "Times" => e.times = Self::times(c)?,
                "String" => {
                    let key = c.find("Key").map(|k| k.text.to_string()).unwrap_or_default();
                    let (value, protected) = match c.find("Value") {
                        Some(v) if Self::is_protected(v) => (self.unprotect(v)?, true),
                        Some(v) => (
                            SecretString::new(v.text.to_string()),
                            v.get_attr("ProtectInMemory")
                                .is_some_and(|x| x.eq_ignore_ascii_case("true")),
                        ),
                        None => (SecretString::default(), false),
                    };
                    e.fields.retain(|f| f.key != key);
                    e.fields.push(Field { key, value, protected });
                }
                "Binary" => {
                    let name = c.find("Key").map(|k| k.text.to_string()).unwrap_or_default();
                    if let Some(v) = c.find("Value") {
                        let binary = match v.get_attr("Ref") {
                            Some(r) => self
                                .pool
                                .get(r)
                                .cloned()
                                .ok_or_else(|| bad("dangling attachment reference"))?,
                            None => {
                                let mut data = Zeroizing::new(B64.decode(v.text.trim()).map_err(|_| bad("binary"))?);
                                let protected = Self::is_protected(v);
                                if protected {
                                    self.stream.apply(&mut data);
                                }
                                Arc::new(Binary { data, protected })
                            }
                        };
                        e.attachments.push(Attachment { name, binary });
                    }
                }
                "AutoType" => {
                    let mut a = AutoType::default();
                    for x in &c.children {
                        match x.name.as_str() {
                            "Enabled" => a.enabled = parse_bool(x).unwrap_or(true),
                            "DataTransferObfuscation" => a.obfuscation = parse_num(x).unwrap_or(0),
                            "DefaultSequence" => a.default_sequence = Some(x.text.to_string()),
                            "Association" => a.associations.push(Association {
                                window: x.find("Window").map(|w| w.text.to_string()).unwrap_or_default(),
                                sequence: x
                                    .find("KeystrokeSequence")
                                    .map(|w| w.text.to_string())
                                    .unwrap_or_default(),
                            }),
                            _ => {}
                        }
                    }
                    e.auto_type = a;
                }
                "History" if allow_history => {
                    for h in c.children.iter().filter(|h| h.name == "Entry") {
                        e.history.push(self.entry(h, false)?);
                    }
                }
                "History" => return Err(bad("nested history")),
                "CustomData" => e.custom_data = Self::custom_data(c)?,
                "QualityCheck" => e.quality_check = parse_bool(c),
                "PreviousParentGroup" => e.previous_parent = Some(parse_uuid(c)?).filter(|u| !u.is_nil()),
                _ => e.extra.push(c.clone()),
            }
        }
        for f in fields::STANDARD {
            if e.field(f).is_none() {
                e.set(f, "", f == fields::PASSWORD);
            }
        }
        if e.uuid.is_nil() {
            e.uuid = Uuid::new_v4();
        }
        Ok(e)
    }
}

// ---------------------------------------------------------------- writing

/// Writer state.
pub(crate) struct XmlWriter<'a> {
    stream: &'a mut InnerStream,
    /// Pool deduplicated by content hash.
    pub(crate) pool: Vec<Arc<Binary>>,
    index: HashMap<[u8; 32], usize>,
    protection: MemoryProtection,
}

impl<'a> XmlWriter<'a> {
    pub(crate) fn new(stream: &'a mut InnerStream, protection: MemoryProtection) -> Self {
        Self {
            stream,
            pool: vec![],
            index: HashMap::new(),
            protection,
        }
    }

    fn protect(&mut self, s: &str) -> String {
        let mut b = Zeroizing::new(s.as_bytes().to_vec());
        self.stream.apply(&mut b);
        B64.encode(&b[..])
    }

    fn binary_ref(&mut self, b: &Arc<Binary>) -> usize {
        let h = crate::crypto::sha256(&[&b.data[..]]);
        let key: [u8; 32] = *h;
        if let Some(i) = self.index.get(&key) {
            return *i;
        }
        let i = self.pool.len();
        self.pool.push(b.clone());
        self.index.insert(key, i);
        i
    }

    pub(crate) fn database(&mut self, db: &Database) -> Result<Node> {
        let meta = self.meta(&db.meta);
        let group = self.group(&db.root)?;
        let mut deleted = Node::new("DeletedObjects");
        for d in &db.deleted {
            deleted.children.push(
                Node::new("DeletedObject")
                    .child(Node::text("UUID", fmt_uuid(&d.uuid)))
                    .child(Node::text("DeletionTime", fmt_time(&d.deletion_time))),
            );
        }
        Ok(Node::new("KeePassFile")
            .child(meta)
            .child(Node::new("Root").child(group).child(deleted)))
    }

    fn custom_data(items: &[CustomDataItem]) -> Node {
        let mut n = Node::new("CustomData");
        for i in items {
            let mut item = Node::new("Item")
                .child(Node::text("Key", &i.key))
                .child(Node::text("Value", &i.value));
            if let Some(t) = &i.last_modified {
                item.children.push(Node::text("LastModificationTime", fmt_time(t)));
            }
            n.children.push(item);
        }
        n
    }

    fn meta(&mut self, m: &Meta) -> Node {
        let mp = &m.memory_protection;
        let mut icons = Node::new("CustomIcons");
        for i in &m.custom_icons {
            let mut n = Node::new("Icon")
                .child(Node::text("UUID", fmt_uuid(&i.uuid)))
                .child(Node::text("Data", B64.encode(&i.data)));
            if let Some(name) = &i.name {
                n.children.push(Node::text("Name", name));
            }
            if let Some(t) = &i.last_modified {
                n.children.push(Node::text("LastModificationTime", fmt_time(t)));
            }
            icons.children.push(n);
        }
        let mut n = Node::new("Meta")
            .child(Node::text("Generator", crate::GENERATOR))
            .child(Node::text("DatabaseName", &m.name))
            .child(Node::text("DatabaseNameChanged", fmt_time(&m.name_changed)))
            .child(Node::text("DatabaseDescription", &m.description))
            .child(Node::text(
                "DatabaseDescriptionChanged",
                fmt_time(&m.description_changed),
            ))
            .child(Node::text("DefaultUserName", &m.default_username))
            .child(Node::text(
                "DefaultUserNameChanged",
                fmt_time(&m.default_username_changed),
            ))
            .child(Node::text(
                "MaintenanceHistoryDays",
                m.maintenance_history_days.to_string(),
            ))
            .child(Node::text("Color", &m.color))
            .child(Node::text("MasterKeyChanged", fmt_time(&m.master_key_changed)))
            .child(Node::text("MasterKeyChangeRec", m.master_key_change_rec.to_string()))
            .child(Node::text(
                "MasterKeyChangeForce",
                m.master_key_change_force.to_string(),
            ))
            .child(
                Node::new("MemoryProtection")
                    .child(Node::text("ProtectTitle", fmt_bool(mp.title)))
                    .child(Node::text("ProtectUserName", fmt_bool(mp.username)))
                    .child(Node::text("ProtectPassword", fmt_bool(mp.password)))
                    .child(Node::text("ProtectURL", fmt_bool(mp.url)))
                    .child(Node::text("ProtectNotes", fmt_bool(mp.notes))),
            )
            .child(icons)
            .child(Node::text("RecycleBinEnabled", fmt_bool(m.recycle_bin_enabled)))
            .child(Node::text("RecycleBinUUID", fmt_uuid(&m.recycle_bin)))
            .child(Node::text("RecycleBinChanged", fmt_time(&m.recycle_bin_changed)))
            .child(Node::text("EntryTemplatesGroup", fmt_uuid(&m.entry_templates_group)))
            .child(Node::text(
                "EntryTemplatesGroupChanged",
                fmt_time(&m.entry_templates_group_changed),
            ))
            .child(Node::text("HistoryMaxItems", m.history_max_items.to_string()))
            .child(Node::text("HistoryMaxSize", m.history_max_size.to_string()))
            .child(Node::text("LastSelectedGroup", fmt_uuid(&m.last_selected_group)))
            .child(Node::text("LastTopVisibleGroup", fmt_uuid(&m.last_top_visible_group)));
        if let Some(t) = &m.settings_changed {
            n.children.push(Node::text("SettingsChanged", fmt_time(t)));
        }
        n.children.push(Self::custom_data(&m.custom_data));
        n.children.extend(m.extra.iter().cloned());
        n
    }

    fn times(t: &Times) -> Node {
        Node::new("Times")
            .child(Node::text("CreationTime", fmt_time(&t.creation)))
            .child(Node::text("LastModificationTime", fmt_time(&t.last_modification)))
            .child(Node::text("LastAccessTime", fmt_time(&t.last_access)))
            .child(Node::text("ExpiryTime", fmt_time(&t.expiry)))
            .child(Node::text("Expires", fmt_bool(t.expires)))
            .child(Node::text("UsageCount", t.usage_count.to_string()))
            .child(Node::text("LocationChanged", fmt_time(&t.location_changed)))
    }

    fn group(&mut self, g: &Group) -> Result<Node> {
        let mut n = Node::new("Group")
            .child(Node::text("UUID", fmt_uuid(&g.uuid)))
            .child(Node::text("Name", &g.name))
            .child(Node::text("Notes", &g.notes))
            .child(Node::text("IconID", g.icon_id.to_string()));
        if let Some(u) = &g.custom_icon {
            n.children.push(Node::text("CustomIconUUID", fmt_uuid(u)));
        }
        n.children.push(Self::times(&g.times));
        n.children.push(Node::text("IsExpanded", fmt_bool(g.is_expanded)));
        n.children
            .push(Node::text("DefaultAutoTypeSequence", &g.default_autotype_sequence));
        n.children
            .push(Node::text("EnableAutoType", fmt_opt_bool(g.enable_autotype)));
        n.children
            .push(Node::text("EnableSearching", fmt_opt_bool(g.enable_searching)));
        n.children
            .push(Node::text("LastTopVisibleEntry", fmt_uuid(&g.last_top_visible_entry)));
        if !g.tags.is_empty() {
            n.children.push(Node::text("Tags", &g.tags));
        }
        if let Some(u) = &g.previous_parent {
            n.children.push(Node::text("PreviousParentGroup", fmt_uuid(u)));
        }
        if !g.custom_data.is_empty() {
            n.children.push(Self::custom_data(&g.custom_data));
        }
        n.children.extend(g.extra.iter().cloned());
        for e in &g.entries {
            n.children.push(self.entry(e, true)?);
        }
        for c in &g.groups {
            n.children.push(self.group(c)?);
        }
        Ok(n)
    }

    fn should_protect(&self, f: &Field) -> bool {
        f.protected
            || match f.key.as_str() {
                fields::TITLE => self.protection.title,
                fields::USERNAME => self.protection.username,
                fields::PASSWORD => self.protection.password,
                fields::URL => self.protection.url,
                fields::NOTES => self.protection.notes,
                _ => false,
            }
    }

    fn entry(&mut self, e: &Entry, with_history: bool) -> Result<Node> {
        let mut n = Node::new("Entry")
            .child(Node::text("UUID", fmt_uuid(&e.uuid)))
            .child(Node::text("IconID", e.icon_id.to_string()));
        if let Some(u) = &e.custom_icon {
            n.children.push(Node::text("CustomIconUUID", fmt_uuid(u)));
        }
        n.children.push(Node::text("ForegroundColor", &e.foreground));
        n.children.push(Node::text("BackgroundColor", &e.background));
        n.children.push(Node::text("OverrideURL", &e.override_url));
        n.children.push(Node::text("Tags", &e.tags));
        if let Some(q) = e.quality_check {
            n.children.push(Node::text("QualityCheck", fmt_bool(q)));
        }
        if let Some(u) = &e.previous_parent {
            n.children.push(Node::text("PreviousParentGroup", fmt_uuid(u)));
        }
        n.children.push(Self::times(&e.times));
        for f in &e.fields {
            let value = if self.should_protect(f) {
                Node::text("Value", self.protect(f.value.expose())).attr("Protected", "True")
            } else {
                Node::text("Value", f.value.expose())
            };
            n.children
                .push(Node::new("String").child(Node::text("Key", &f.key)).child(value));
        }
        for a in &e.attachments {
            let r = self.binary_ref(&a.binary);
            n.children.push(
                Node::new("Binary")
                    .child(Node::text("Key", &a.name))
                    .child(Node::new("Value").attr("Ref", &r.to_string())),
            );
        }
        let at = &e.auto_type;
        let mut a = Node::new("AutoType")
            .child(Node::text("Enabled", fmt_bool(at.enabled)))
            .child(Node::text("DataTransferObfuscation", at.obfuscation.to_string()));
        if let Some(s) = &at.default_sequence {
            a.children.push(Node::text("DefaultSequence", s));
        }
        for asso in &at.associations {
            a.children.push(
                Node::new("Association")
                    .child(Node::text("Window", &asso.window))
                    .child(Node::text("KeystrokeSequence", &asso.sequence)),
            );
        }
        n.children.push(a);
        if !e.custom_data.is_empty() {
            n.children.push(Self::custom_data(&e.custom_data));
        }
        n.children.extend(e.extra.iter().cloned());
        if with_history {
            let mut h = Node::new("History");
            for old in &e.history {
                h.children.push(self.entry(old, false)?);
            }
            n.children.push(h);
        }
        Ok(n)
    }
}
