//! In-memory database model and editing operations.

use crate::crypto::{Cipher, Kdf};
use crate::secret::{SecretBytes, SecretString};
use crate::xml::Node;
use chrono::{DateTime, Utc};
use std::sync::Arc;
use uuid::Uuid;

/// Standard field names.
pub mod fields {
    /// Title.
    pub const TITLE: &str = "Title";
    /// User name.
    pub const USERNAME: &str = "UserName";
    /// Password.
    pub const PASSWORD: &str = "Password";
    /// URL.
    pub const URL: &str = "URL";
    /// Notes.
    pub const NOTES: &str = "Notes";
    /// All standard fields.
    pub const STANDARD: [&str; 5] = [TITLE, USERNAME, PASSWORD, URL, NOTES];
}

/// Current time truncated to whole seconds (KDBX resolution).
pub fn now() -> DateTime<Utc> {
    let t = Utc::now();
    DateTime::from_timestamp(t.timestamp(), 0).unwrap_or(t)
}

/// Timestamps shared by groups and entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Times {
    /// Creation time.
    pub creation: DateTime<Utc>,
    /// Last modification.
    pub last_modification: DateTime<Utc>,
    /// Last access.
    pub last_access: DateTime<Utc>,
    /// Expiry time (meaningful when `expires`).
    pub expiry: DateTime<Utc>,
    /// Whether the item expires.
    pub expires: bool,
    /// Usage counter.
    pub usage_count: u32,
    /// Last time the item moved.
    pub location_changed: DateTime<Utc>,
}

impl Default for Times {
    fn default() -> Self {
        let n = now();
        Self {
            creation: n,
            last_modification: n,
            last_access: n,
            expiry: n,
            expires: false,
            usage_count: 0,
            location_changed: n,
        }
    }
}

impl Times {
    /// True if expired now.
    pub fn is_expired(&self) -> bool {
        self.expires && self.expiry <= Utc::now()
    }
}

/// A string field of an entry.
#[derive(Debug, Clone)]
pub struct Field {
    /// Field name.
    pub key: String,
    /// Value (wiped on drop).
    pub value: SecretString,
    /// Whether the value is stored protected (inner stream encrypted).
    pub protected: bool,
}

/// Binary blob shared between entries / history items.
#[derive(Debug, Clone)]
pub struct Binary {
    /// Content (wiped on drop).
    pub data: SecretBytes,
    /// Protected in the inner header.
    pub protected: bool,
}

/// A named attachment.
#[derive(Debug, Clone)]
pub struct Attachment {
    /// File name.
    pub name: String,
    /// Shared content.
    pub binary: Arc<Binary>,
}

/// Auto-type association.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Association {
    /// Window title pattern.
    pub window: String,
    /// Keystroke sequence.
    pub sequence: String,
}

/// Auto-type settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoType {
    /// Enabled.
    pub enabled: bool,
    /// Obfuscation method.
    pub obfuscation: i32,
    /// Default sequence.
    pub default_sequence: Option<String>,
    /// Window associations.
    pub associations: Vec<Association>,
}

impl Default for AutoType {
    fn default() -> Self {
        Self {
            enabled: true,
            obfuscation: 0,
            default_sequence: None,
            associations: vec![],
        }
    }
}

/// Custom key/value data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomDataItem {
    /// Key.
    pub key: String,
    /// Value.
    pub value: String,
    /// Last modification (KDBX 4.1).
    pub last_modified: Option<DateTime<Utc>>,
}

/// A password entry.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Unique id.
    pub uuid: Uuid,
    /// Built-in icon number.
    pub icon_id: u32,
    /// Custom icon.
    pub custom_icon: Option<Uuid>,
    /// Foreground colour.
    pub foreground: String,
    /// Background colour.
    pub background: String,
    /// URL override command.
    pub override_url: String,
    /// Tags (`;` or `,` separated).
    pub tags: String,
    /// Timestamps.
    pub times: Times,
    /// String fields, standard ones first.
    pub fields: Vec<Field>,
    /// Attachments.
    pub attachments: Vec<Attachment>,
    /// Auto-type.
    pub auto_type: AutoType,
    /// Previous versions (oldest first).
    pub history: Vec<Entry>,
    /// Custom data.
    pub custom_data: Vec<CustomDataItem>,
    /// Include in password quality checks (KDBX 4.1).
    pub quality_check: Option<bool>,
    /// Group the entry was in before moving to the recycle bin (KDBX 4.1).
    pub previous_parent: Option<Uuid>,
    /// Unknown XML children preserved verbatim.
    pub extra: Vec<Node>,
}

impl Default for Entry {
    fn default() -> Self {
        Self::new()
    }
}

impl Entry {
    /// New empty entry with a random UUID and the standard fields.
    pub fn new() -> Self {
        let mut e = Self {
            uuid: Uuid::new_v4(),
            icon_id: 0,
            custom_icon: None,
            foreground: String::new(),
            background: String::new(),
            override_url: String::new(),
            tags: String::new(),
            times: Times::default(),
            fields: vec![],
            attachments: vec![],
            auto_type: AutoType::default(),
            history: vec![],
            custom_data: vec![],
            quality_check: None,
            previous_parent: None,
            extra: vec![],
        };
        for f in fields::STANDARD {
            e.set(f, "", f == fields::PASSWORD);
        }
        e
    }

    /// Field value or empty string.
    pub fn get(&self, key: &str) -> &str {
        self.fields
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.expose())
            .unwrap_or("")
    }

    /// Field, if present.
    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.key == key)
    }

    /// Sets a field (creates it if missing). Does not record history.
    pub fn set(&mut self, key: &str, value: &str, protected: bool) {
        if let Some(f) = self.fields.iter_mut().find(|f| f.key == key) {
            f.value = SecretString::from(value);
            f.protected = protected;
        } else {
            self.fields.push(Field {
                key: key.to_owned(),
                value: SecretString::from(value),
                protected,
            });
        }
    }

    /// Removes a custom field. Standard fields cannot be removed.
    pub fn remove_field(&mut self, key: &str) -> bool {
        if fields::STANDARD.contains(&key) {
            return false;
        }
        let before = self.fields.len();
        self.fields.retain(|f| f.key != key);
        before != self.fields.len()
    }

    /// Title shortcut.
    pub fn title(&self) -> &str {
        self.get(fields::TITLE)
    }

    /// Saves the current state into history, then bumps the modification time.
    /// Call before editing.
    pub fn begin_edit(&mut self, max_items: i32) {
        let mut snap = self.clone();
        snap.history.clear();
        self.history.push(snap);
        if max_items >= 0 {
            let max = usize::try_from(max_items).unwrap_or(0);
            while self.history.len() > max {
                self.history.remove(0);
            }
        }
        self.times.last_modification = now();
    }

    /// Case-insensitive search over the visible fields.
    pub fn matches(&self, needle_lower: &str) -> bool {
        [fields::TITLE, fields::USERNAME, fields::URL, fields::NOTES]
            .iter()
            .any(|k| self.get(k).to_lowercase().contains(needle_lower))
            || self.tags.to_lowercase().contains(needle_lower)
    }
}

/// A group of entries and sub-groups.
#[derive(Debug, Clone)]
pub struct Group {
    /// Unique id.
    pub uuid: Uuid,
    /// Name.
    pub name: String,
    /// Notes.
    pub notes: String,
    /// Built-in icon.
    pub icon_id: u32,
    /// Custom icon.
    pub custom_icon: Option<Uuid>,
    /// Timestamps.
    pub times: Times,
    /// Expanded in the UI.
    pub is_expanded: bool,
    /// Default auto-type sequence.
    pub default_autotype_sequence: String,
    /// Auto-type enabled (None = inherit).
    pub enable_autotype: Option<bool>,
    /// Searching enabled (None = inherit).
    pub enable_searching: Option<bool>,
    /// Last top visible entry.
    pub last_top_visible_entry: Uuid,
    /// Tags (KDBX 4.1).
    pub tags: String,
    /// Previous parent (KDBX 4.1).
    pub previous_parent: Option<Uuid>,
    /// Custom data.
    pub custom_data: Vec<CustomDataItem>,
    /// Entries.
    pub entries: Vec<Entry>,
    /// Sub-groups.
    pub groups: Vec<Group>,
    /// Unknown XML children preserved verbatim.
    pub extra: Vec<Node>,
}

impl Group {
    /// New empty group.
    pub fn new(name: &str) -> Self {
        Self {
            uuid: Uuid::new_v4(),
            name: name.to_owned(),
            notes: String::new(),
            icon_id: 48,
            custom_icon: None,
            times: Times::default(),
            is_expanded: true,
            default_autotype_sequence: String::new(),
            enable_autotype: None,
            enable_searching: None,
            last_top_visible_entry: Uuid::nil(),
            tags: String::new(),
            previous_parent: None,
            custom_data: vec![],
            entries: vec![],
            groups: vec![],
            extra: vec![],
        }
    }

    /// Depth-first visit of all groups (including self).
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a Group, &[&'a Group])) {
        fn rec<'a>(g: &'a Group, path: &mut Vec<&'a Group>, f: &mut dyn FnMut(&'a Group, &[&'a Group])) {
            f(g, path);
            path.push(g);
            for c in &g.groups {
                rec(c, path, f);
            }
            path.pop();
        }
        rec(self, &mut vec![], f);
    }

    /// Finds a group by UUID.
    pub fn group(&self, id: Uuid) -> Option<&Group> {
        if self.uuid == id {
            return Some(self);
        }
        self.groups.iter().find_map(|g| g.group(id))
    }

    /// Finds a group by UUID (mutable).
    pub fn group_mut(&mut self, id: Uuid) -> Option<&mut Group> {
        if self.uuid == id {
            return Some(self);
        }
        self.groups.iter_mut().find_map(|g| g.group_mut(id))
    }

    /// Finds an entry by UUID.
    pub fn entry(&self, id: Uuid) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.uuid == id)
            .or_else(|| self.groups.iter().find_map(|g| g.entry(id)))
    }

    /// Finds an entry by UUID (mutable).
    pub fn entry_mut(&mut self, id: Uuid) -> Option<&mut Entry> {
        if let Some(i) = self.entries.iter().position(|e| e.uuid == id) {
            return self.entries.get_mut(i);
        }
        self.groups.iter_mut().find_map(|g| g.entry_mut(id))
    }

    /// UUID of the group containing an entry.
    pub fn parent_of_entry(&self, id: Uuid) -> Option<Uuid> {
        if self.entries.iter().any(|e| e.uuid == id) {
            return Some(self.uuid);
        }
        self.groups.iter().find_map(|g| g.parent_of_entry(id))
    }

    /// UUID of the group containing a sub-group.
    pub fn parent_of_group(&self, id: Uuid) -> Option<Uuid> {
        if self.groups.iter().any(|g| g.uuid == id) {
            return Some(self.uuid);
        }
        self.groups.iter().find_map(|g| g.parent_of_group(id))
    }

    fn take_entry(&mut self, id: Uuid) -> Option<Entry> {
        if let Some(i) = self.entries.iter().position(|e| e.uuid == id) {
            return Some(self.entries.remove(i));
        }
        self.groups.iter_mut().find_map(|g| g.take_entry(id))
    }

    fn take_group(&mut self, id: Uuid) -> Option<Group> {
        if let Some(i) = self.groups.iter().position(|g| g.uuid == id) {
            return Some(self.groups.remove(i));
        }
        self.groups.iter_mut().find_map(|g| g.take_group(id))
    }

    fn collect_uuids(&self, out: &mut Vec<Uuid>) {
        out.push(self.uuid);
        out.extend(self.entries.iter().map(|e| e.uuid));
        for g in &self.groups {
            g.collect_uuids(out);
        }
    }
}

/// Memory protection flags (which standard fields are stored protected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryProtection {
    /// Title.
    pub title: bool,
    /// User name.
    pub username: bool,
    /// Password.
    pub password: bool,
    /// URL.
    pub url: bool,
    /// Notes.
    pub notes: bool,
}

impl Default for MemoryProtection {
    fn default() -> Self {
        Self {
            title: false,
            username: false,
            password: true,
            url: false,
            notes: false,
        }
    }
}

/// Custom icon.
#[derive(Debug, Clone)]
pub struct CustomIcon {
    /// Id.
    pub uuid: Uuid,
    /// PNG data.
    pub data: Vec<u8>,
    /// Name (4.1).
    pub name: Option<String>,
    /// Last modification (4.1).
    pub last_modified: Option<DateTime<Utc>>,
}

/// Database metadata.
#[derive(Debug, Clone)]
pub struct Meta {
    /// Generator name.
    pub generator: String,
    /// Database name.
    pub name: String,
    /// Name changed.
    pub name_changed: DateTime<Utc>,
    /// Description.
    pub description: String,
    /// Description changed.
    pub description_changed: DateTime<Utc>,
    /// Default user name.
    pub default_username: String,
    /// Default user name changed.
    pub default_username_changed: DateTime<Utc>,
    /// Maintenance history days.
    pub maintenance_history_days: u32,
    /// Colour.
    pub color: String,
    /// Master key changed.
    pub master_key_changed: DateTime<Utc>,
    /// Recommend key change after N days (-1 = never).
    pub master_key_change_rec: i64,
    /// Force key change after N days (-1 = never).
    pub master_key_change_force: i64,
    /// Memory protection.
    pub memory_protection: MemoryProtection,
    /// Custom icons.
    pub custom_icons: Vec<CustomIcon>,
    /// Recycle bin enabled.
    pub recycle_bin_enabled: bool,
    /// Recycle bin group.
    pub recycle_bin: Uuid,
    /// Recycle bin changed.
    pub recycle_bin_changed: DateTime<Utc>,
    /// Templates group.
    pub entry_templates_group: Uuid,
    /// Templates group changed.
    pub entry_templates_group_changed: DateTime<Utc>,
    /// Max history items per entry (-1 = unlimited).
    pub history_max_items: i32,
    /// Max history size in bytes (-1 = unlimited).
    pub history_max_size: i64,
    /// Last selected group.
    pub last_selected_group: Uuid,
    /// Last top visible group.
    pub last_top_visible_group: Uuid,
    /// Settings changed (4.1).
    pub settings_changed: Option<DateTime<Utc>>,
    /// Custom data.
    pub custom_data: Vec<CustomDataItem>,
    /// Unknown XML children preserved verbatim.
    pub extra: Vec<Node>,
}

impl Default for Meta {
    fn default() -> Self {
        let n = now();
        Self {
            generator: crate::GENERATOR.to_owned(),
            name: String::new(),
            name_changed: n,
            description: String::new(),
            description_changed: n,
            default_username: String::new(),
            default_username_changed: n,
            maintenance_history_days: 365,
            color: String::new(),
            master_key_changed: n,
            master_key_change_rec: -1,
            master_key_change_force: -1,
            memory_protection: MemoryProtection::default(),
            custom_icons: vec![],
            recycle_bin_enabled: true,
            recycle_bin: Uuid::nil(),
            recycle_bin_changed: n,
            entry_templates_group: Uuid::nil(),
            entry_templates_group_changed: n,
            history_max_items: 10,
            history_max_size: 6 * 1024 * 1024,
            last_selected_group: Uuid::nil(),
            last_top_visible_group: Uuid::nil(),
            settings_changed: Some(n),
            custom_data: vec![],
            extra: vec![],
        }
    }
}

/// Record of a permanently deleted object (used for synchronisation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedObject {
    /// Id.
    pub uuid: Uuid,
    /// Deletion time.
    pub deletion_time: DateTime<Utc>,
}

/// Format settings stored in the outer header.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Payload cipher.
    pub cipher: Cipher,
    /// Key derivation.
    pub kdf: Kdf,
    /// GZip compression.
    pub compression: bool,
    /// Public custom data (raw VariantDictionary bytes, preserved).
    pub public_custom_data: Option<Vec<u8>>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            cipher: Cipher::Aes256,
            kdf: Kdf::default_argon2id(),
            compression: true,
            public_custom_data: None,
        }
    }
}

/// A complete database.
#[derive(Debug, Clone)]
pub struct Database {
    /// Header settings.
    pub settings: Settings,
    /// Metadata.
    pub meta: Meta,
    /// Root group.
    pub root: Group,
    /// Deleted objects.
    pub deleted: Vec<DeletedObject>,
    /// Version the file was read from (major, minor), for information.
    pub source_version: Option<(u16, u16)>,
}

impl Database {
    /// New empty database.
    pub fn new(name: &str) -> Self {
        let meta = Meta {
            name: name.to_owned(),
            ..Meta::default()
        };
        Self {
            settings: Settings::default(),
            meta,
            root: Group::new(if name.is_empty() { "Root" } else { name }),
            deleted: vec![],
            source_version: None,
        }
    }

    /// True if a group is the recycle bin or inside it.
    pub fn is_in_recycle_bin(&self, group: Uuid) -> bool {
        if self.meta.recycle_bin.is_nil() {
            return false;
        }
        let mut cur = Some(group);
        while let Some(g) = cur {
            if g == self.meta.recycle_bin {
                return true;
            }
            cur = self.root.parent_of_group(g);
        }
        false
    }

    /// All groups with their slash-separated path, depth-first.
    pub fn group_paths(&self) -> Vec<(String, &Group, usize)> {
        let mut out = vec![];
        self.root.walk(&mut |g, parents| {
            let path = if parents.is_empty() {
                "/".to_owned()
            } else {
                let mut p = String::new();
                for a in parents.iter().skip(1) {
                    p.push('/');
                    p.push_str(&a.name);
                }
                p.push('/');
                p.push_str(&g.name);
                p
            };
            out.push((path, g, parents.len()));
        });
        out
    }

    /// Resolves a group path such as `/Internet/Mail` (`/` = root).
    pub fn find_group_path(&self, path: &str) -> Option<&Group> {
        let mut g = &self.root;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            g = g.groups.iter().find(|c| c.name == part)?;
        }
        Some(g)
    }

    /// Resolves an entry path such as `/Internet/Mail/My account`.
    pub fn find_entry_path(&self, path: &str) -> Option<&Entry> {
        let trimmed = path.trim_end_matches('/');
        let (dir, title) = match trimmed.rfind('/') {
            Some(i) => (trimmed.get(..i).unwrap_or(""), trimmed.get(i + 1..).unwrap_or("")),
            None => ("", trimmed),
        };
        self.find_group_path(dir)?.entries.iter().find(|e| e.title() == title)
    }

    /// Full path of an entry.
    pub fn entry_path(&self, id: Uuid) -> Option<String> {
        let parent = self.root.parent_of_entry(id)?;
        let (gp, _, _) = self.group_paths().into_iter().find(|(_, g, _)| g.uuid == parent)?;
        let e = self.root.entry(id)?;
        Some(if gp == "/" {
            format!("/{}", e.title())
        } else {
            format!("{gp}/{}", e.title())
        })
    }

    /// Searches entries outside the recycle bin (and groups with searching disabled).
    pub fn search(&self, term: &str) -> Vec<&Entry> {
        let needle = term.to_lowercase();
        let mut out = vec![];
        fn rec<'a>(db: &Database, g: &'a Group, needle: &str, out: &mut Vec<&'a Entry>) {
            if g.uuid == db.meta.recycle_bin || g.enable_searching == Some(false) {
                return;
            }
            out.extend(g.entries.iter().filter(|e| e.matches(needle)));
            for c in &g.groups {
                rec(db, c, needle, out);
            }
        }
        rec(self, &self.root, &needle, &mut out);
        out
    }

    /// Adds an entry to a group. Returns false if the group does not exist.
    pub fn add_entry(&mut self, group: Uuid, entry: Entry) -> bool {
        match self.root.group_mut(group) {
            Some(g) => {
                g.entries.push(entry);
                true
            }
            None => false,
        }
    }

    /// Adds a sub-group. Returns its UUID.
    pub fn add_group(&mut self, parent: Uuid, name: &str) -> Option<Uuid> {
        let g = Group::new(name);
        let id = g.uuid;
        self.root.group_mut(parent)?.groups.push(g);
        Some(id)
    }

    /// Edits an entry, recording the previous version in its history.
    pub fn edit_entry(&mut self, id: Uuid, f: impl FnOnce(&mut Entry)) -> bool {
        let max = self.meta.history_max_items;
        match self.root.entry_mut(id) {
            Some(e) => {
                e.begin_edit(max);
                f(e);
                true
            }
            None => false,
        }
    }

    fn ensure_recycle_bin(&mut self) -> Uuid {
        if !self.meta.recycle_bin.is_nil() && self.root.group(self.meta.recycle_bin).is_some() {
            return self.meta.recycle_bin;
        }
        let mut g = Group::new("Recycle Bin");
        g.icon_id = 43;
        g.enable_autotype = Some(false);
        g.enable_searching = Some(false);
        let id = g.uuid;
        self.root.groups.push(g);
        self.meta.recycle_bin = id;
        self.meta.recycle_bin_changed = now();
        id
    }

    /// Deletes an entry: moves it to the recycle bin, or removes it for good
    /// if it already is there or the bin is disabled.
    pub fn delete_entry(&mut self, id: Uuid) -> bool {
        let Some(parent) = self.root.parent_of_entry(id) else {
            return false;
        };
        if self.meta.recycle_bin_enabled && !self.is_in_recycle_bin(parent) {
            let bin = self.ensure_recycle_bin();
            if let Some(mut e) = self.root.take_entry(id) {
                e.previous_parent = Some(parent);
                e.times.location_changed = now();
                if let Some(b) = self.root.group_mut(bin) {
                    b.entries.push(e);
                }
            }
        } else if self.root.take_entry(id).is_some() {
            self.deleted.push(DeletedObject {
                uuid: id,
                deletion_time: now(),
            });
        }
        true
    }

    /// Deletes a group (same recycle-bin rules). The root cannot be deleted.
    pub fn delete_group(&mut self, id: Uuid) -> bool {
        if id == self.root.uuid {
            return false;
        }
        let Some(parent) = self.root.parent_of_group(id) else {
            return false;
        };
        if id != self.meta.recycle_bin && self.meta.recycle_bin_enabled && !self.is_in_recycle_bin(parent) {
            let bin = self.ensure_recycle_bin();
            if let Some(mut g) = self.root.take_group(id) {
                g.previous_parent = Some(parent);
                g.times.location_changed = now();
                if let Some(b) = self.root.group_mut(bin) {
                    b.groups.push(g);
                }
            }
        } else if let Some(g) = self.root.take_group(id) {
            let mut ids = vec![];
            g.collect_uuids(&mut ids);
            let t = now();
            self.deleted
                .extend(ids.into_iter().map(|uuid| DeletedObject { uuid, deletion_time: t }));
            if id == self.meta.recycle_bin {
                self.meta.recycle_bin = Uuid::nil();
            }
        }
        true
    }

    /// Renames a group (the root included). Returns `false` if the group does
    /// not exist or the name is empty once trimmed.
    pub fn rename_group(&mut self, id: Uuid, name: &str) -> bool {
        let name = name.trim();
        if name.is_empty() {
            return false;
        }
        match self.root.group_mut(id) {
            Some(g) => {
                if g.name != name {
                    g.name = name.to_owned();
                    g.times.last_modification = now();
                }
                true
            }
            None => false,
        }
    }

    /// The recycle bin group, if the database has one.
    pub fn recycle_bin(&self) -> Option<&Group> {
        if self.meta.recycle_bin.is_nil() {
            return None;
        }
        self.root.group(self.meta.recycle_bin)
    }

    /// Where a recycled object goes back to: its previous parent if that group
    /// still exists outside the recycle bin, otherwise the root.
    fn restore_target(&self, previous_parent: Option<Uuid>) -> Uuid {
        previous_parent
            .filter(|p| self.root.group(*p).is_some() && !self.is_in_recycle_bin(*p))
            .unwrap_or(self.root.uuid)
    }

    /// Moves an entry out of the recycle bin, back to the group it was deleted
    /// from (or the root if that group is gone). Returns the destination, or
    /// `None` if the entry is not in the recycle bin.
    pub fn restore_entry(&mut self, id: Uuid) -> Option<Uuid> {
        let parent = self.root.parent_of_entry(id)?;
        if !self.is_in_recycle_bin(parent) {
            return None;
        }
        let to = self.restore_target(self.root.entry(id)?.previous_parent);
        self.move_entry(id, to).then_some(to)
    }

    /// Moves a group (with its content) out of the recycle bin, back to where
    /// it was deleted from (or the root). Returns the destination, or `None`
    /// if the group is not in the recycle bin or is the bin itself.
    pub fn restore_group(&mut self, id: Uuid) -> Option<Uuid> {
        if id == self.meta.recycle_bin {
            return None;
        }
        let parent = self.root.parent_of_group(id)?;
        if !self.is_in_recycle_bin(parent) {
            return None;
        }
        let to = self.restore_target(self.root.group(id)?.previous_parent);
        self.move_group(id, to).then_some(to)
    }

    /// Permanently deletes everything in the recycle bin (the bin itself is
    /// kept). Returns the number of entries and groups removed at its top level.
    pub fn empty_recycle_bin(&mut self) -> usize {
        let bin_id = self.meta.recycle_bin;
        let Some(bin) = (if bin_id.is_nil() {
            None
        } else {
            self.root.group_mut(bin_id)
        }) else {
            return 0;
        };
        let entries = std::mem::take(&mut bin.entries);
        let groups = std::mem::take(&mut bin.groups);
        let count = entries.len() + groups.len();
        let mut ids: Vec<Uuid> = entries.iter().map(|e| e.uuid).collect();
        for g in &groups {
            g.collect_uuids(&mut ids);
        }
        let t = now();
        self.deleted
            .extend(ids.into_iter().map(|uuid| DeletedObject { uuid, deletion_time: t }));
        count
    }

    /// Moves a group (with its content) under another group. The root cannot
    /// be moved, nor a group into itself or one of its descendants.
    pub fn move_group(&mut self, id: Uuid, to: Uuid) -> bool {
        if id == self.root.uuid || self.root.group(to).is_none() {
            return false;
        }
        match self.root.group(id) {
            Some(g) if g.group(to).is_none() => {}
            _ => return false,
        }
        match self.root.take_group(id) {
            Some(mut g) => {
                g.times.location_changed = now();
                match self.root.group_mut(to) {
                    Some(dest) => {
                        dest.groups.push(g);
                        true
                    }
                    None => false,
                }
            }
            None => false,
        }
    }

    /// Moves an entry to another group.
    pub fn move_entry(&mut self, id: Uuid, to: Uuid) -> bool {
        if self.root.group(to).is_none() {
            return false;
        }
        match self.root.take_entry(id) {
            Some(mut e) => {
                e.times.location_changed = now();
                self.add_entry(to, e)
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn rename_group() {
        let mut db = Database::new("Test");
        let root = db.root.uuid;
        let mail = db.add_group(root, "Mail").unwrap();
        assert!(db.rename_group(mail, "  Courriel "));
        assert_eq!(db.root.group(mail).unwrap().name, "Courriel");
        assert!(db.find_group_path("/Courriel").is_some());
        assert!(!db.rename_group(mail, "   "));
        assert_eq!(db.root.group(mail).unwrap().name, "Courriel");
        assert!(!db.rename_group(Uuid::new_v4(), "X"));
        assert!(db.rename_group(root, "Coffre"));
        assert_eq!(db.root.name, "Coffre");
    }

    #[test]
    fn paths_and_recycle_bin() {
        let mut db = Database::new("Test");
        let root = db.root.uuid;
        let mail = db.add_group(root, "Mail").unwrap();
        let mut e = Entry::new();
        e.set(fields::TITLE, "Gmail", false);
        let id = e.uuid;
        db.add_entry(mail, e);
        assert_eq!(db.entry_path(id).unwrap(), "/Mail/Gmail");
        assert!(db.find_entry_path("/Mail/Gmail").is_some());
        assert_eq!(db.search("gma").len(), 1);

        db.delete_entry(id);
        assert!(db.is_in_recycle_bin(db.root.parent_of_entry(id).unwrap()));
        assert!(db.search("gma").is_empty());
        db.delete_entry(id);
        assert!(db.root.entry(id).is_none());
        assert_eq!(db.deleted.len(), 1);
    }

    #[test]
    fn restore_and_empty_recycle_bin() {
        let mut db = Database::new("Test");
        let root = db.root.uuid;
        let mail = db.add_group(root, "Mail").unwrap();
        let work = db.add_group(root, "Work").unwrap();
        let e = Entry::new();
        let id = e.uuid;
        db.add_entry(mail, e);
        let inner = Entry::new();
        let inner_id = inner.uuid;
        db.add_entry(work, inner);

        // Entry goes back to its group.
        assert!(db.restore_entry(id).is_none());
        db.delete_entry(id);
        assert_eq!(db.recycle_bin().unwrap().entries.len(), 1);
        assert_eq!(db.restore_entry(id), Some(mail));
        assert_eq!(db.root.parent_of_entry(id), Some(mail));

        // Group goes back with its entries.
        db.delete_group(work);
        assert!(db.is_in_recycle_bin(db.root.parent_of_entry(inner_id).unwrap()));
        assert_eq!(db.restore_group(work), Some(root));
        assert_eq!(db.root.parent_of_entry(inner_id), Some(work));
        assert!(db.restore_group(db.meta.recycle_bin).is_none());

        // Previous group gone: back to the root.
        db.delete_entry(id);
        db.delete_group(mail);
        let mail_in_bin = db.recycle_bin().unwrap().groups.iter().any(|g| g.uuid == mail);
        assert!(mail_in_bin);
        assert_eq!(db.restore_entry(id), Some(root));

        // Emptying removes everything for good.
        db.delete_entry(id);
        db.delete_group(work);
        let before = db.deleted.len();
        assert_eq!(db.empty_recycle_bin(), 3);
        assert!(db.root.entry(id).is_none());
        assert!(db.root.entry(inner_id).is_none());
        assert!(db.root.group(mail).is_none());
        assert_eq!(db.deleted.len(), before + 4);
        assert!(db.recycle_bin().unwrap().entries.is_empty());
    }

    #[test]
    fn move_group_rules() {
        let mut db = Database::new("Test");
        let root = db.root.uuid;
        let a = db.add_group(root, "A").unwrap();
        let b = db.add_group(a, "B").unwrap();
        let c = db.add_group(root, "C").unwrap();
        assert!(!db.move_group(root, c));
        assert!(!db.move_group(a, a));
        assert!(!db.move_group(a, b));
        assert!(!db.move_group(a, Uuid::new_v4()));
        assert!(db.move_group(a, c));
        assert_eq!(db.root.parent_of_group(a), Some(c));
        assert_eq!(db.root.parent_of_group(b), Some(a));
    }

    #[test]
    fn history_recorded() {
        let mut db = Database::new("T");
        let e = Entry::new();
        let id = e.uuid;
        db.add_entry(db.root.uuid, e);
        db.edit_entry(id, |e| e.set(fields::PASSWORD, "new", true));
        let e = db.root.entry(id).unwrap();
        assert_eq!(e.history.len(), 1);
        assert_eq!(e.get(fields::PASSWORD), "new");
    }
}
