//! KeePassXC-Rust desktop application (Slint).
//!
//! Security choices:
//! * secrets stay in `kpx-core` types (wiped on drop); the UI only receives a
//!   password when the user reveals or edits it, and it is cleared afterwards;
//! * copy actions read the value on the Rust side and the clipboard is wiped
//!   after 10 s if it still holds that value;
//! * the database locks itself after 5 minutes of inactivity (unsaved changes
//!   are saved first so nothing is lost) and all secrets are dropped;
//! * key derivation runs on a worker thread so the UI never freezes.

// Hand-written code may not use `unsafe`; only the Slint-generated module below
// is allowed to (it is produced by the Slint compiler, not written by us).
#![deny(unsafe_code)]
// Release builds on Windows: no console window.
#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

use kpx_core::generator::{self, PasswordOptions};
use kpx_core::keys::{CompositeKey, KeyFile};
use kpx_core::model::{fields, Entry, Group};
use kpx_core::secret::SecretString;
use kpx_core::totp::Totp;
use kpx_core::uuid::Uuid;
use kpx_core::{kdbx, Database};
use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[allow(unsafe_code, missing_debug_implementations, clippy::all, clippy::restriction)]
mod ui {
    slint::include_modules!();
}
use ui::*;

const CLIPBOARD_CLEAR: Duration = Duration::from_secs(10);
const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
/// Name of the file, next to the executable, remembering the last database.
const RECENT_FILE: &str = "keepassxc-rust.recent";
/// Upper bound on the size of that file (it holds a single path).
const MAX_RECENT_SIZE: u64 = 8 * 1024;
/// Geometry of the tree guides drawn in the groups panel (see `Row` in app.slint).
const TREE_INDENT: i32 = 16;
const TREE_ROW_HEIGHT: i32 = 30;

#[derive(Default)]
struct State {
    db: Option<Database>,
    key: Option<Arc<CompositeKey>>,
    path: PathBuf,
    /// Groups of the tree, in display order (the recycle bin is not in it).
    group_ids: Vec<Uuid>,
    /// Rows of the middle list, in display order.
    rows: Vec<Item>,
    /// Selected entry.
    selected: Option<Uuid>,
    /// Selected deleted group (recycle bin view).
    bin_group: Option<Uuid>,
    /// `Some(None)` = editing a new entry, `Some(Some(id))` = editing `id`.
    editing: Option<Option<Uuid>>,
    /// TOTP value shown in the edit form when it opened (to detect changes).
    edit_totp_orig: SecretString,
    dirty: bool,
    last_activity: Option<Instant>,
    clipboard: Option<arboard::Clipboard>,
    clip_generation: u64,
}

/// A row of the middle list: an entry, or a deleted group in the recycle bin view.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Entry(Uuid),
    Group(Uuid),
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn s(v: &str) -> SharedString {
    SharedString::from(v)
}

/// User-facing French message for an engine error.
fn friendly(e: &kpx_core::Error) -> String {
    use kpx_core::Error as E;
    match e {
        E::InvalidCredentials => "Mot de passe ou fichier clé incorrect.".into(),
        E::BadSignature => "Ce fichier n'est pas une base KeePass.".into(),
        E::Corrupted(why) => format!("Base corrompue ou modifiée par un tiers ({why})."),
        E::UnsupportedVersion { major, minor } => format!("Version de base non prise en charge ({major}.{minor})."),
        E::Unsupported(what) => format!("Non pris en charge : {what}."),
        E::KdfBounds(_) => "Paramètres de dérivation de clé hors limites : fichier refusé par sécurité.".into(),
        E::BadKeyFile(why) => format!("Fichier clé invalide ({why})."),
        E::Io(io) if io.kind() == std::io::ErrorKind::NotFound => "Fichier introuvable.".into(),
        E::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied => "Accès au fichier refusé.".into(),
        other => other.to_string(),
    }
}

fn fmt_local(t: &chrono::DateTime<chrono::Utc>) -> String {
    t.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M").to_string()
}

// ---------------------------------------------------------------- refresh

/// Display path of a group, such as `Base/Mail/Pro` (as in the "Group" menu).
fn group_label(db: &Database, id: Uuid) -> String {
    db.group_paths()
        .into_iter()
        .find(|(_, g, _)| g.uuid == id)
        .map(|(path, _, depth)| {
            if depth == 0 {
                db.root.name.clone()
            } else {
                format!("{}{path}", db.root.name)
            }
        })
        .unwrap_or_default()
}

/// Where a recycled object would be restored (mirrors `Database::restore_entry`).
fn restore_label(db: &Database, previous_parent: Option<Uuid>) -> String {
    let to = previous_parent
        .filter(|p| db.root.group(*p).is_some() && !db.is_in_recycle_bin(*p))
        .unwrap_or(db.root.uuid);
    group_label(db, to)
}

/// One line of the group tree, with the SVG path of its guide lines.
struct TreeLine<'a> {
    group: &'a Group,
    depth: usize,
    label: String,
    guides: String,
}

/// Depth-first walk of the group tree (the recycle bin is left out), building
/// for every group the guide lines that link it to its parent and siblings:
/// a vertical line for each ancestor that still has siblings below, an elbow
/// (or a tee) towards the group itself and a stub towards its own children.
fn tree_lines<'a>(
    db: &'a Database,
    g: &'a Group,
    depth: usize,
    path: &str,
    // For each ancestor level from 1 to depth - 1: does it have siblings below?
    continues: &mut Vec<bool>,
    last: bool,
    out: &mut Vec<TreeLine<'a>>,
) {
    let children: Vec<&Group> = g.groups.iter().filter(|c| !db.is_in_recycle_bin(c.uuid)).collect();
    let column = |level: usize| 8 + (level as i32 - 1) * TREE_INDENT + 6;
    let (h, mid) = (TREE_ROW_HEIGHT, TREE_ROW_HEIGHT / 2);
    let mut d = String::new();
    for (i, cont) in continues.iter().enumerate() {
        if *cont {
            let x = column(i + 1);
            d.push_str(&format!("M {x} 0 L {x} {h} "));
        }
    }
    if depth >= 1 {
        let x = column(depth);
        let end = x + 9;
        if last {
            d.push_str(&format!(
                "M {x} 0 L {x} {} Q {x} {mid} {} {mid} L {end} {mid} ",
                mid - 4,
                x + 4
            ));
        } else {
            d.push_str(&format!("M {x} 0 L {x} {h} M {x} {mid} L {end} {mid} "));
        }
    }
    if !children.is_empty() {
        let x = column(depth + 1);
        d.push_str(&format!("M {x} {} L {x} {h}", mid + 7));
    }
    out.push(TreeLine {
        group: g,
        depth,
        label: path.to_owned(),
        guides: d.trim_end().to_owned(),
    });
    let n = children.len();
    for (i, c) in children.into_iter().enumerate() {
        if depth >= 1 {
            continues.push(!last);
        }
        let child_path = format!("{path}/{}", c.name);
        tree_lines(db, c, depth + 1, &child_path, continues, i + 1 == n, out);
        if depth >= 1 {
            continues.pop();
        }
    }
}

fn refresh_groups(ui: &AppWindow) {
    with(|st| {
        let Some(db) = &st.db else { return };
        let mut lines = vec![];
        // The recycle bin has its own place at the bottom of the panel.
        tree_lines(db, &db.root, 0, &db.root.name, &mut vec![], true, &mut lines);
        st.group_ids = lines.iter().map(|l| l.group.uuid).collect();
        let paths: Vec<SharedString> = lines.iter().map(|l| s(&l.label)).collect();
        let rows: Vec<GroupRow> = lines
            .iter()
            .map(|l| GroupRow {
                id: s(&l.group.uuid.to_string()),
                name: s(&l.group.name),
                depth: l.depth as i32,
                count: l.group.entries.len() as i32,
                guides: s(&l.guides),
            })
            .collect();
        let bin = db.recycle_bin();
        ui.set_has_bin(db.meta.recycle_bin_enabled || bin.is_some());
        ui.set_bin_count(bin.map(|b| b.entries.len() + b.groups.len()).unwrap_or(0) as i32);
        ui.set_groups(ModelRc::new(VecModel::from(rows)));
        ui.set_group_paths(ModelRc::new(VecModel::from(paths)));
        ui.set_db_name(s(&db.meta.name));
        ui.set_dirty(st.dirty);
    });
}

fn entry_row(e: &Entry, origin: String) -> EntryRow {
    EntryRow {
        id: s(&e.uuid.to_string()),
        title: s(e.title()),
        username: s(e.get(fields::USERNAME)),
        url: s(e.get(fields::URL)),
        expired: e.times.is_expired(),
        is_group: false,
        origin: s(&origin),
        initial: s(&initial(e.title())),
        hue: hue(e.title()),
        modified: s(&fmt_local(&e.times.last_modification)),
    }
}

/// Stable colour index (0..6) of the avatar of a row, derived from its title.
fn hue(title: &str) -> i32 {
    (title.chars().map(u32::from).fold(0u32, u32::wrapping_add) % 6) as i32
}

/// First letter of a title, upper-cased, for the avatar of a row.
fn initial(title: &str) -> String {
    title
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "?".to_owned())
}

fn refresh_entries(ui: &AppWindow) {
    let term = ui.get_search_text().to_string();
    let gi = ui.get_current_group();
    let bin_view = ui.get_bin_selected();
    with(|st| {
        let Some(db) = &st.db else { return };
        let mut items = vec![];
        let mut rows = vec![];
        if !term.trim().is_empty() {
            for e in db.search(term.trim()) {
                items.push(Item::Entry(e.uuid));
                rows.push(entry_row(e, String::new()));
            }
        } else if bin_view {
            if let Some(bin) = db.recycle_bin() {
                for g in &bin.groups {
                    let mut n = 0;
                    g.walk(&mut |c, _| n += c.entries.len());
                    items.push(Item::Group(g.uuid));
                    rows.push(EntryRow {
                        id: s(&g.uuid.to_string()),
                        title: s(&g.name),
                        username: SharedString::new(),
                        url: SharedString::new(),
                        expired: false,
                        is_group: true,
                        origin: s(&format!(
                            "{n} entrée(s)  -  origine : {}",
                            restore_label(db, g.previous_parent)
                        )),
                        initial: s(&initial(&g.name)),
                        hue: hue(&g.name),
                        modified: s(&fmt_local(&g.times.last_modification)),
                    });
                }
                for e in &bin.entries {
                    items.push(Item::Entry(e.uuid));
                    rows.push(entry_row(
                        e,
                        format!("origine : {}", restore_label(db, e.previous_parent)),
                    ));
                }
            }
        } else {
            let gid = st.group_ids.get(gi as usize).copied().unwrap_or(db.root.uuid);
            for e in db.root.group(gid).map(|g| g.entries.as_slice()).unwrap_or_default() {
                items.push(Item::Entry(e.uuid));
                rows.push(entry_row(e, String::new()));
            }
        }
        let pos = items.iter().position(|it| match it {
            Item::Entry(id) => st.selected == Some(*id),
            Item::Group(id) => st.bin_group == Some(*id),
        });
        if pos.is_none() {
            st.selected = None;
            st.bin_group = None;
        }
        st.rows = items;
        ui.set_entries(ModelRc::new(VecModel::from(rows)));
        ui.set_current_entry(pos.map(|p| p as i32).unwrap_or(-1));
    });
    refresh_detail(ui);
}

fn refresh_detail(ui: &AppWindow) {
    ui.set_reveal(false);
    ui.set_revealed_password(SharedString::new());
    with(|st| {
        let entry = st
            .selected
            .and_then(|id| st.db.as_ref().and_then(|db| db.root.entry(id)));
        match (entry, &st.db) {
            (Some(e), Some(db)) => {
                let extra: Vec<&str> = e
                    .fields
                    .iter()
                    .filter(|f| !fields::STANDARD.contains(&f.key.as_str()))
                    .filter(|f| {
                        f.key != kpx_core::totp::FIELD_OTP
                            && f.key != kpx_core::totp::FIELD_SEED
                            && f.key != kpx_core::totp::FIELD_SETTINGS
                            && !f.key.starts_with("TimeOtp-")
                    })
                    .map(|f| f.key.as_str())
                    .collect();
                ui.set_detail(EntryDetail {
                    title: s(e.title()),
                    username: s(e.get(fields::USERNAME)),
                    url: s(e.get(fields::URL)),
                    notes: s(e.get(fields::NOTES)),
                    path: s(&db.entry_path(e.uuid).unwrap_or_default()),
                    modified: s(&fmt_local(&e.times.last_modification)),
                    history: e.history.len() as i32,
                    attachments: e.attachments.len() as i32,
                    extra: if extra.is_empty() {
                        SharedString::new()
                    } else {
                        s(&format!("Champs supplémentaires : {}", extra.join(", ")))
                    },
                });
                let gpos = db
                    .root
                    .parent_of_entry(e.uuid)
                    .and_then(|g| st.group_ids.iter().position(|x| *x == g));
                ui.set_entry_group(gpos.map(|p| p as i32).unwrap_or(-1));
                let in_bin = db
                    .root
                    .parent_of_entry(e.uuid)
                    .map(|g| db.is_in_recycle_bin(g))
                    .unwrap_or(false);
                ui.set_entry_in_bin(in_bin);
                ui.set_has_bin_group(false);
                ui.set_has_entry(true);
                ui.set_has_totp(Totp::entry_has_totp(e));
            }
            _ => {
                ui.set_has_entry(false);
                ui.set_has_totp(false);
                ui.set_entry_in_bin(false);
                let group = st
                    .db
                    .as_ref()
                    .zip(st.bin_group)
                    .and_then(|(db, id)| db.root.group(id).map(|g| (db, g)));
                match group {
                    Some((db, g)) => {
                        let (mut entries, mut groups) = (0, 0);
                        g.walk(&mut |c, parents| {
                            entries += c.entries.len();
                            if !parents.is_empty() {
                                groups += 1;
                            }
                        });
                        ui.set_bin_group_name(s(&g.name));
                        ui.set_bin_group_info(s(&format!(
                            "{entries} entrée(s), {groups} sous-groupe(s).\nSupprimé le {}.\nRestauration vers : {}",
                            fmt_local(&g.times.location_changed),
                            restore_label(db, g.previous_parent)
                        )));
                        ui.set_has_bin_group(true);
                    }
                    None => ui.set_has_bin_group(false),
                }
            }
        }
    });
    refresh_totp(ui);
}

/// Current TOTP of the selected entry, if any.
fn selected_totp() -> Option<kpx_core::Result<Totp>> {
    with(|st| {
        let id = st.selected?;
        Totp::from_entry(st.db.as_ref()?.root.entry(id)?)
    })
}

/// Recomputes the TOTP code shown in the detail panel (called every second).
fn refresh_totp(ui: &AppWindow) {
    if !ui.get_has_totp() {
        ui.set_totp_code(SharedString::new());
        return;
    }
    match selected_totp() {
        Some(Ok(t)) => {
            let code = t.generate().map(|c| s(c.expose())).unwrap_or_default();
            ui.set_totp_code(code);
            ui.set_totp_remaining(t.remaining() as i32);
        }
        Some(Err(_)) => {
            ui.set_totp_code(s("configuration TOTP invalide"));
            ui.set_totp_remaining(0);
        }
        None => ui.set_has_totp(false),
    }
}

fn refresh_all(ui: &AppWindow) {
    refresh_groups(ui);
    refresh_entries(ui);
    with(|st| ui.set_dirty(st.dirty));
}

fn mark_dirty(ui: &AppWindow) {
    with(|st| st.dirty = true);
    ui.set_dirty(true);
}

// ---------------------------------------------------------------- lock / save

fn save_blocking(ui: &AppWindow) -> bool {
    let r = with(|st| match (&st.db, &st.key) {
        (Some(db), Some(key)) => Some(kdbx::save(db, &st.path, key)),
        _ => None,
    });
    match r {
        Some(Ok(())) => {
            with(|st| st.dirty = false);
            ui.set_dirty(false);
            ui.set_status(s("Base enregistrée."));
            true
        }
        Some(Err(e)) => {
            ui.set_status(s(&format!("Échec de l'enregistrement : {}", friendly(&e))));
            false
        }
        None => true,
    }
}

fn save_async(ui: &AppWindow) {
    let job = with(|st| match (&st.db, &st.key) {
        (Some(db), Some(key)) => Some((db.clone(), key.clone(), st.path.clone())),
        _ => None,
    });
    let Some((db, key, path)) = job else { return };
    ui.set_status(s("Enregistrement..."));
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let r = kdbx::save(&db, &path, &key).map_err(|e| friendly(&e));
        drop(db);
        let _ = weak.upgrade_in_event_loop(move |ui| match r {
            Ok(()) => {
                with(|st| st.dirty = false);
                ui.set_dirty(false);
                ui.set_status(s("Base enregistrée."));
            }
            Err(e) => ui.set_status(s(&format!("Échec de l'enregistrement : {e}"))),
        });
    });
}

/// Locks (dropping every secret) and closes the window, which ends the event loop.
fn quit(ui: &AppWindow) {
    lock(ui);
    let _ = ui.hide();
}

fn lock(ui: &AppWindow) {
    let dirty = with(|st| st.dirty);
    if dirty && !save_blocking(ui) {
        // Never drop unsaved data silently.
        return;
    }
    with(|st| {
        st.db = None; // zeroized on drop
        st.key = None;
        st.group_ids.clear();
        st.rows.clear();
        st.selected = None;
        st.bin_group = None;
        st.editing = None;
        st.dirty = false;
    });
    ui.set_groups(ModelRc::default());
    ui.set_group_paths(ModelRc::default());
    ui.set_entries(ModelRc::default());
    ui.set_has_entry(false);
    ui.set_editing(false);
    ui.set_renaming_group(false);
    ui.set_asking_group(false);
    ui.set_bin_selected(false);
    ui.set_asking_quit(false);
    ui.set_has_bin_group(false);
    ui.set_confirm_action(SharedString::new());
    ui.set_edit_password(SharedString::new());
    ui.set_revealed_password(SharedString::new());
    ui.set_edit_totp(SharedString::new());
    ui.set_has_totp(false);
    ui.set_totp_code(SharedString::new());
    ui.set_search_text(SharedString::new());
    ui.set_status(SharedString::new());
    ui.set_dirty(false);
    ui.set_locked(true);
}

// ---------------------------------------------------------------- unlock

fn build_key(password: &str, keyfile: &str) -> Result<CompositeKey, String> {
    let mut key = CompositeKey::new();
    if !password.is_empty() || keyfile.trim().is_empty() {
        key = key.with_password(SecretString::from(password));
    }
    if !keyfile.trim().is_empty() {
        let kf = KeyFile::load(std::path::Path::new(keyfile.trim())).map_err(|e| e.to_string())?;
        key = key.with_keyfile(kf);
    }
    Ok(key)
}

// ---------------------------------------------------------------- last database

/// Where the last opened database is remembered: a one-line text file next to
/// the executable (next to the `.app` bundle on macOS, whose content must stay
/// untouched), so the application stays portable. Only the path is stored:
/// never a key file, a password or anything read from the database.
fn recent_file() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mut dir = exe.parent()?.to_path_buf();
    if cfg!(target_os = "macos") {
        if let Some(app) = exe.ancestors().find(|p| p.extension().is_some_and(|e| e == "app")) {
            dir = app.parent()?.to_path_buf();
        }
    }
    Some(dir.join(RECENT_FILE))
}

/// The last opened database, if it is remembered and still exists.
fn load_recent() -> Option<PathBuf> {
    let file = recent_file()?;
    if std::fs::metadata(&file).ok()?.len() > MAX_RECENT_SIZE {
        return None;
    }
    let text = std::fs::read_to_string(file).ok()?;
    let path = PathBuf::from(text.lines().next()?.trim());
    path.is_file().then_some(path)
}

/// Remembers `path` as the last opened database (best effort: a read-only
/// installation directory simply disables the feature).
fn store_recent(path: &Path) {
    let Some(file) = recent_file() else { return };
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let _ = std::fs::write(file, format!("{}\n", path.display()));
}

fn on_opened(ui: &AppWindow, path: PathBuf, key: Arc<CompositeKey>, db: Database, dirty: bool) {
    store_recent(&path);
    with(|st| {
        st.db = Some(db);
        st.key = Some(key);
        st.path = path;
        st.dirty = dirty;
        st.selected = None;
        st.bin_group = None;
        st.last_activity = Some(Instant::now());
    });
    ui.set_current_group(0);
    ui.set_bin_selected(false);
    ui.set_error(SharedString::new());
    ui.set_busy(false);
    ui.set_locked(false);
    ui.set_create_mode(false);
    refresh_all(ui);
    let v = with(|st| st.db.as_ref().and_then(|d| d.source_version));
    if let Some((major, _)) = v {
        if major < 4 {
            ui.set_status(s(
                "Base KDBX 3 : elle sera convertie en KDBX 4.1 (Argon2id) au prochain enregistrement.",
            ));
        }
    }
}

fn unlock(ui: &AppWindow, password: SharedString) {
    let path = PathBuf::from(ui.get_db_path().trim());
    let keyfile = ui.get_keyfile_path().to_string();
    if path.as_os_str().is_empty() {
        ui.set_error(s("Choisissez un fichier de base."));
        return;
    }
    let key = match build_key(&password, &keyfile) {
        Ok(k) => Arc::new(k),
        Err(e) => {
            ui.set_error(s(&format!("Fichier clé invalide : {e}")));
            return;
        }
    };
    drop(password);
    ui.set_busy(true);
    ui.set_error(SharedString::new());
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let r = kdbx::open(&path, &key);
        let _ = weak.upgrade_in_event_loop(move |ui| match r {
            Ok(db) => on_opened(&ui, path, key, db, false),
            Err(e) => {
                ui.set_busy(false);
                ui.set_error(s(&friendly(&e)));
            }
        });
    });
}

fn create(ui: &AppWindow, p1: SharedString, p2: SharedString) {
    if p1 != p2 {
        ui.set_error(s("Les mots de passe ne correspondent pas."));
        return;
    }
    let mut path = PathBuf::from(ui.get_db_path().trim());
    if path.as_os_str().is_empty() {
        ui.set_error(s("Choisissez où enregistrer la nouvelle base."));
        return;
    }
    if path.extension().is_none() {
        path.set_extension("kdbx");
    }
    if path.exists() {
        ui.set_error(s("Ce fichier existe déjà."));
        return;
    }
    let keyfile = ui.get_keyfile_path().to_string();
    if p1.is_empty() && keyfile.trim().is_empty() {
        ui.set_error(s("Un mot de passe ou un fichier clé est obligatoire."));
        return;
    }
    if !p1.is_empty() && p1.chars().count() < 8 {
        ui.set_error(s(
            "Mot de passe trop court (8 caractères minimum, une phrase de passe est recommandée).",
        ));
        return;
    }
    let key = match build_key(&p1, &keyfile) {
        Ok(k) => Arc::new(k),
        Err(e) => {
            ui.set_error(s(&format!("Fichier clé invalide : {e}")));
            return;
        }
    };
    let name = path
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let db = Database::new(&name);
    ui.set_busy(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let r = kdbx::save(&db, &path, &key);
        let _ = weak.upgrade_in_event_loop(move |ui| match r {
            Ok(()) => on_opened(&ui, path, key, db, false),
            Err(e) => {
                ui.set_busy(false);
                ui.set_error(s(&friendly(&e)));
            }
        });
    });
}

// ---------------------------------------------------------------- move / recycle bin

/// Moves the item at row `row` of the list (an entry, or a deleted group in
/// the recycle bin view) into the group at row `group` of the tree (drag and
/// drop or the "Group" menu of the detail panel).
fn move_item(ui: &AppWindow, row: i32, group: i32) {
    if ui.get_editing() {
        return;
    }
    let moved = with(|st| {
        let item = *st.rows.get(usize::try_from(row).ok()?)?;
        let to = *st.group_ids.get(usize::try_from(group).ok()?)?;
        let db = st.db.as_mut()?;
        let name = db.root.group(to)?.name.clone();
        match item {
            Item::Entry(id) => {
                if db.root.parent_of_entry(id)? == to || !db.move_entry(id, to) {
                    return None;
                }
                st.selected = Some(id);
            }
            Item::Group(id) => {
                if db.root.parent_of_group(id)? == to || !db.move_group(id, to) {
                    return None;
                }
                st.bin_group = None;
            }
        }
        Some(name)
    });
    if let Some(name) = moved {
        mark_dirty(ui);
        refresh_all(ui);
        ui.set_status(s(&format!("Déplacé dans « {name} ».")));
    } else {
        // Puts the "Group" menu back on the entry's actual group.
        refresh_detail(ui);
    }
}

/// Sends the entry at row `row` to the recycle bin (dropped on the bin).
fn trash_item(ui: &AppWindow, row: i32) {
    if ui.get_editing() {
        return;
    }
    let done = with(|st| {
        let Item::Entry(id) = *st.rows.get(usize::try_from(row).ok()?)? else {
            return None;
        };
        let db = st.db.as_mut()?;
        let parent = db.root.parent_of_entry(id)?;
        if db.is_in_recycle_bin(parent) {
            return None;
        }
        db.delete_entry(id).then_some(())
    });
    if done.is_some() {
        mark_dirty(ui);
        refresh_all(ui);
        ui.set_status(s("Entrée placée dans la corbeille."));
    }
}

/// Restores the selected entry or deleted group to where it was deleted from.
fn restore_selected(ui: &AppWindow) {
    let to = with(|st| {
        let db = st.db.as_mut()?;
        let to = if let Some(id) = st.selected {
            db.restore_entry(id)?
        } else {
            let id = st.bin_group.take()?;
            db.restore_group(id)?
        };
        Some(group_label(db, to))
    });
    match to {
        Some(label) => {
            mark_dirty(ui);
            refresh_all(ui);
            ui.set_status(s(&format!("Restauré dans « {label} ».")));
        }
        None => ui.set_status(s("Rien à restaurer.")),
    }
}

/// Permanently deletes the selected entry or deleted group (recycle bin only).
fn purge_selected(ui: &AppWindow) {
    let done = with(|st| {
        let db = st.db.as_mut()?;
        if let Some(id) = st.selected {
            let parent = db.root.parent_of_entry(id)?;
            if !db.is_in_recycle_bin(parent) {
                return None;
            }
            st.selected = None;
            db.delete_entry(id).then_some(())
        } else {
            let id = st.bin_group.take()?;
            let parent = db.root.parent_of_group(id)?;
            if !db.is_in_recycle_bin(parent) {
                return None;
            }
            db.delete_group(id).then_some(())
        }
    });
    if done.is_some() {
        mark_dirty(ui);
        refresh_all(ui);
        ui.set_status(s("Supprimé définitivement."));
    }
}

fn empty_bin(ui: &AppWindow) {
    let n = with(|st| {
        st.selected = None;
        st.bin_group = None;
        st.db.as_mut().map(|db| db.empty_recycle_bin()).unwrap_or(0)
    });
    if n > 0 {
        mark_dirty(ui);
    }
    refresh_all(ui);
    ui.set_status(s(&format!(
        "Corbeille vidée : {n} élément(s) supprimé(s) définitivement."
    )));
}

// ---------------------------------------------------------------- clipboard

fn copy_to_clipboard(ui: &AppWindow, field: &str) {
    let value = with(|st| {
        let id = st.selected?;
        let e = st.db.as_ref()?.root.entry(id)?;
        Some(SecretString::from(e.get(field)))
    });
    if let Some(v) = value {
        copy_value(ui, v);
    }
}

fn copy_value(ui: &AppWindow, value: SecretString) {
    let ok = with(|st| {
        if st.clipboard.is_none() {
            st.clipboard = arboard::Clipboard::new().ok();
        }
        let Some(cb) = st.clipboard.as_mut() else { return false };
        st.clip_generation += 1;
        cb.set_text(value.expose().to_owned()).is_ok()
    });
    if !ok {
        ui.set_status(s("Presse-papiers indisponible."));
        return;
    }
    ui.set_status(s(&format!(
        "Copié. Le presse-papiers sera effacé dans {} s.",
        CLIPBOARD_CLEAR.as_secs()
    )));
    let generation = with(|st| st.clip_generation);
    let weak = ui.as_weak();
    Timer::single_shot(CLIPBOARD_CLEAR, move || {
        with(|st| {
            if st.clip_generation != generation {
                return;
            }
            if let Some(cb) = st.clipboard.as_mut() {
                if cb.get_text().map(|t| t == value.expose()).unwrap_or(true) {
                    let _ = cb.clear();
                }
            }
        });
        if let Some(ui) = weak.upgrade() {
            ui.set_status(s("Presse-papiers effacé."));
        }
    });
}

// ---------------------------------------------------------------- main

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;
    ui.set_version(s(env!("CARGO_PKG_VERSION")));
    if let Some(p) = std::env::args_os().nth(1).map(PathBuf::from).or_else(load_recent) {
        ui.set_db_path(s(&p.to_string_lossy()));
    }

    ui.on_activity(|| with(|st| st.last_activity = Some(Instant::now())));

    let w = ui.as_weak();
    ui.on_browse_db(move || {
        let Some(ui) = w.upgrade() else { return };
        if let Some(p) = rfd::FileDialog::new().add_filter("Base KeePass", &["kdbx"]).pick_file() {
            ui.set_db_path(s(&p.to_string_lossy()));
        }
    });
    let w = ui.as_weak();
    ui.on_browse_new_db(move || {
        let Some(ui) = w.upgrade() else { return };
        if let Some(p) = rfd::FileDialog::new()
            .add_filter("Base KeePass", &["kdbx"])
            .set_file_name("Coffre.kdbx")
            .save_file()
        {
            ui.set_db_path(s(&p.to_string_lossy()));
        }
    });
    let w = ui.as_weak();
    ui.on_browse_keyfile(move || {
        let Some(ui) = w.upgrade() else { return };
        if let Some(p) = rfd::FileDialog::new().pick_file() {
            ui.set_keyfile_path(s(&p.to_string_lossy()));
        }
    });

    let w = ui.as_weak();
    ui.on_unlock(move |pw| {
        if let Some(ui) = w.upgrade() {
            unlock(&ui, pw);
        }
    });
    let w = ui.as_weak();
    ui.on_create_db(move |a, b| {
        if let Some(ui) = w.upgrade() {
            create(&ui, a, b);
        }
    });

    let w = ui.as_weak();
    ui.on_select_group(move |i| {
        let Some(ui) = w.upgrade() else { return };
        ui.set_search_text(SharedString::new());
        ui.set_bin_selected(false);
        ui.set_current_group(i);
        with(|st| {
            st.selected = None;
            st.bin_group = None;
        });
        refresh_entries(&ui);
    });
    let w = ui.as_weak();
    ui.on_select_bin(move || {
        let Some(ui) = w.upgrade() else { return };
        if ui.get_editing() {
            return;
        }
        ui.set_search_text(SharedString::new());
        ui.set_bin_selected(true);
        ui.set_current_group(-1);
        with(|st| {
            st.selected = None;
            st.bin_group = None;
        });
        refresh_entries(&ui);
    });
    let w = ui.as_weak();
    ui.on_select_entry(move |i| {
        let Some(ui) = w.upgrade() else { return };
        if ui.get_editing() {
            return;
        }
        with(|st| {
            let item = usize::try_from(i).ok().and_then(|i| st.rows.get(i)).copied();
            st.selected = match item {
                Some(Item::Entry(id)) => Some(id),
                _ => None,
            };
            st.bin_group = match item {
                Some(Item::Group(id)) => Some(id),
                _ => None,
            };
        });
        ui.set_current_entry(i);
        refresh_detail(&ui);
    });
    let w = ui.as_weak();
    ui.on_search(move |_| {
        if let Some(ui) = w.upgrade() {
            refresh_entries(&ui);
        }
    });

    let w = ui.as_weak();
    ui.on_copy_field(move |f| {
        if let Some(ui) = w.upgrade() {
            copy_to_clipboard(&ui, &f);
        }
    });
    let w = ui.as_weak();
    ui.on_copy_totp(move || {
        let Some(ui) = w.upgrade() else { return };
        match selected_totp() {
            Some(Ok(t)) => match t.generate() {
                Ok(code) => copy_value(&ui, code),
                Err(e) => ui.set_status(s(&e.to_string())),
            },
            _ => ui.set_status(s("Aucun code TOTP valide pour cette entrée.")),
        }
    });
    let w = ui.as_weak();
    ui.on_toggle_reveal(move || {
        let Some(ui) = w.upgrade() else { return };
        if ui.get_reveal() {
            ui.set_reveal(false);
            ui.set_revealed_password(SharedString::new());
        } else {
            let pw = with(|st| {
                let id = st.selected?;
                Some(s(st.db.as_ref()?.root.entry(id)?.get(fields::PASSWORD)))
            });
            ui.set_revealed_password(pw.unwrap_or_default());
            ui.set_reveal(true);
        }
    });

    let w = ui.as_weak();
    ui.on_new_entry(move || {
        let Some(ui) = w.upgrade() else { return };
        with(|st| st.editing = Some(None));
        let default_user = with(|st| {
            st.db
                .as_ref()
                .map(|d| d.meta.default_username.clone())
                .unwrap_or_default()
        });
        ui.set_edit_title(SharedString::new());
        ui.set_edit_username(s(&default_user));
        ui.set_edit_password(SharedString::new());
        ui.set_edit_url(SharedString::new());
        ui.set_edit_notes(SharedString::new());
        ui.set_edit_totp(SharedString::new());
        with(|st| st.edit_totp_orig = SecretString::default());
        ui.set_reveal(false);
        ui.set_editing(true);
    });
    let w = ui.as_weak();
    ui.on_begin_edit(move || {
        let Some(ui) = w.upgrade() else { return };
        let data = with(|st| {
            let id = st.selected?;
            let e = st.db.as_ref()?.root.entry(id)?;
            let totp = match Totp::from_entry(e) {
                Some(Ok(t)) => SecretString::from(t.to_uri(e.title(), e.get(fields::USERNAME)).as_str()),
                Some(Err(_)) => SecretString::from(e.get(kpx_core::totp::FIELD_OTP)),
                None => SecretString::default(),
            };
            Some((
                id,
                totp,
                [
                    e.title(),
                    e.get(fields::USERNAME),
                    e.get(fields::PASSWORD),
                    e.get(fields::URL),
                    e.get(fields::NOTES),
                ]
                .map(s),
            ))
        });
        let Some((id, totp, [t, u, p, url, n])) = data else {
            return;
        };
        ui.set_edit_totp(s(totp.expose()));
        with(|st| {
            st.editing = Some(Some(id));
            st.edit_totp_orig = totp;
        });
        ui.set_edit_title(t);
        ui.set_edit_username(u);
        ui.set_edit_password(p);
        ui.set_edit_url(url);
        ui.set_edit_notes(n);
        ui.set_reveal(false);
        ui.set_editing(true);
    });
    let w = ui.as_weak();
    ui.on_cancel_edit(move || {
        let Some(ui) = w.upgrade() else { return };
        with(|st| st.editing = None);
        ui.set_edit_password(SharedString::new());
        ui.set_edit_totp(SharedString::new());
        ui.set_editing(false);
        refresh_detail(&ui);
    });
    let w = ui.as_weak();
    ui.on_commit_edit(move || {
        let Some(ui) = w.upgrade() else { return };
        let (t, u, p, url, n) = (
            ui.get_edit_title(),
            ui.get_edit_username(),
            ui.get_edit_password(),
            ui.get_edit_url(),
            ui.get_edit_notes(),
        );
        // TOTP: unchanged, removed (empty) or replaced (validated first).
        let totp_text = ui.get_edit_totp();
        let changed = with(|st| st.edit_totp_orig.expose() != totp_text.as_str());
        let totp_change: Option<Option<Totp>> = if !changed {
            None
        } else if totp_text.trim().is_empty() {
            Some(None)
        } else {
            match Totp::parse(&totp_text) {
                Ok(t) => Some(Some(t)),
                Err(e) => {
                    ui.set_status(s(&format!("Clé TOTP invalide : {e}")));
                    return;
                }
            }
        };
        let apply = |e: &mut Entry| {
            e.set(fields::TITLE, &t, false);
            e.set(fields::USERNAME, &u, false);
            e.set(fields::PASSWORD, &p, true);
            e.set(fields::URL, &url, false);
            e.set(fields::NOTES, &n, false);
            match &totp_change {
                Some(Some(t)) => t.store_in(e),
                Some(None) => Totp::clear_from(e),
                None => {}
            }
        };
        let gi = ui.get_current_group();
        with(|st| {
            let target = st.editing.take();
            let Some(db) = st.db.as_mut() else { return };
            match target {
                Some(Some(id)) => {
                    db.edit_entry(id, apply);
                }
                Some(None) => {
                    let mut e = Entry::new();
                    apply(&mut e);
                    let id = e.uuid;
                    let gid = st.group_ids.get(gi as usize).copied().unwrap_or(db.root.uuid);
                    let gid = if db.is_in_recycle_bin(gid) { db.root.uuid } else { gid };
                    db.add_entry(gid, e);
                    st.selected = Some(id);
                }
                None => {}
            }
        });
        ui.set_edit_password(SharedString::new());
        ui.set_edit_totp(SharedString::new());
        with(|st| st.edit_totp_orig = SecretString::default());
        ui.set_editing(false);
        mark_dirty(&ui);
        refresh_all(&ui);
    });
    let w = ui.as_weak();
    ui.on_delete_entry(move || {
        let Some(ui) = w.upgrade() else { return };
        with(|st| {
            if let (Some(id), Some(db)) = (st.selected.take(), st.db.as_mut()) {
                db.delete_entry(id);
            }
        });
        mark_dirty(&ui);
        refresh_all(&ui);
        ui.set_status(s("Entrée supprimée (déplacée dans la corbeille si elle était active)."));
    });
    let w = ui.as_weak();
    ui.on_move_item(move |row, group| {
        if let Some(ui) = w.upgrade() {
            move_item(&ui, row, group);
        }
    });
    let w = ui.as_weak();
    ui.on_trash_item(move |row| {
        if let Some(ui) = w.upgrade() {
            trash_item(&ui, row);
        }
    });
    let w = ui.as_weak();
    ui.on_restore_selected(move || {
        if let Some(ui) = w.upgrade() {
            restore_selected(&ui);
        }
    });
    let w = ui.as_weak();
    ui.on_purge_selected(move || {
        if let Some(ui) = w.upgrade() {
            purge_selected(&ui);
        }
    });
    let w = ui.as_weak();
    ui.on_empty_bin(move || {
        if let Some(ui) = w.upgrade() {
            empty_bin(&ui);
        }
    });
    let w = ui.as_weak();
    ui.on_add_group(move |name| {
        let Some(ui) = w.upgrade() else { return };
        let name = name.trim().to_owned();
        if name.is_empty() {
            return;
        }
        let gi = ui.get_current_group();
        with(|st| {
            if let Some(db) = st.db.as_mut() {
                let parent = st.group_ids.get(gi as usize).copied().unwrap_or(db.root.uuid);
                db.add_group(parent, &name);
            }
        });
        mark_dirty(&ui);
        refresh_all(&ui);
    });
    let w = ui.as_weak();
    ui.on_rename_group(move |name| {
        let Some(ui) = w.upgrade() else { return };
        if name.trim().is_empty() {
            ui.set_status(s("Le nom du groupe ne peut pas être vide."));
            return;
        }
        let gi = ui.get_current_group();
        let ok = with(|st| {
            let id = st.group_ids.get(usize::try_from(gi).ok()?).copied()?;
            let db = st.db.as_mut()?;
            let changed = db.root.group(id)?.name != name.trim();
            (changed && db.rename_group(id, &name)).then_some(())
        });
        if ok.is_some() {
            mark_dirty(&ui);
            refresh_all(&ui);
            ui.set_status(s(&format!("Groupe renommé en « {} ».", name.trim())));
        }
    });
    let w = ui.as_weak();
    ui.on_delete_group(move || {
        let Some(ui) = w.upgrade() else { return };
        let gi = ui.get_current_group();
        let ok = with(|st| {
            let id = st.group_ids.get(gi as usize).copied();
            match (id, st.db.as_mut()) {
                (Some(id), Some(db)) => db.delete_group(id),
                _ => false,
            }
        });
        if ok {
            ui.set_current_group(0);
            mark_dirty(&ui);
            refresh_all(&ui);
        }
    });
    let w = ui.as_weak();
    ui.on_import_csv(move || {
        let Some(ui) = w.upgrade() else { return };
        let Some(path) = rfd::FileDialog::new().add_filter("CSV", &["csv", "txt"]).pick_file() else {
            return;
        };
        let data = match std::fs::metadata(&path) {
            Ok(m) if m.len() > kpx_core::csv::MAX_CSV_SIZE as u64 => {
                ui.set_status(s("Fichier CSV trop volumineux."));
                return;
            }
            _ => match std::fs::read(&path) {
                Ok(d) => zeroize::Zeroizing::new(d),
                Err(e) => {
                    ui.set_status(s(&format!("Lecture impossible : {e}")));
                    return;
                }
            },
        };
        let gi = ui.get_current_group();
        let result = with(|st| {
            let db = st.db.as_mut()?;
            let gid = st.group_ids.get(gi as usize).copied().unwrap_or(db.root.uuid);
            let gid = if db.is_in_recycle_bin(gid) { db.root.uuid } else { gid };
            Some(kpx_core::csv::import(db, &data, gid))
        });
        match result {
            Some(Ok(r)) => {
                mark_dirty(&ui);
                refresh_all(&ui);
                let mut msg = format!(
                    "Import {} : {} entrée(s), {} groupe(s) créé(s).",
                    r.format, r.entries, r.groups
                );
                if !r.skipped.is_empty() {
                    msg.push_str(&format!(" {} ligne(s) ignorée(s).", r.skipped.len()));
                }
                if r.invalid_totp > 0 {
                    msg.push_str(&format!(" {} clé(s) TOTP non reconnue(s).", r.invalid_totp));
                }
                msg.push_str(" Pensez à enregistrer, puis à supprimer le fichier CSV.");
                ui.set_status(s(&msg));
            }
            Some(Err(e)) => ui.set_status(s(&format!("Import impossible : {}", friendly(&e)))),
            None => {}
        }
    });
    let w = ui.as_weak();
    ui.on_export_csv(move || {
        let Some(ui) = w.upgrade() else { return };
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CSV", &["csv"])
            .set_file_name("export.csv")
            .save_file()
        else {
            return;
        };
        let data = with(|st| {
            st.db
                .as_ref()
                .map(|db| kpx_core::csv::export(db, &kpx_core::csv::ExportOptions::default()))
        });
        let Some(data) = data else { return };
        match write_private(&path, data.as_bytes()) {
            Ok(()) => ui.set_status(s(&format!(
                "Exporté vers {} (EN CLAIR : supprimez ce fichier dès que possible).",
                path.display()
            ))),
            Err(e) => ui.set_status(s(&format!("Export impossible : {e}"))),
        }
    });
    let w = ui.as_weak();
    ui.on_generate(move || {
        let Some(ui) = w.upgrade() else {
            return SharedString::new();
        };
        let o = PasswordOptions {
            length: ui.get_gen_length().clamp(4, 128) as usize,
            symbols: ui.get_gen_symbols(),
            ..PasswordOptions::default()
        };
        match generator::password(&o) {
            Ok(p) => {
                ui.set_reveal(true);
                ui.set_status(s(&format!(
                    "Mot de passe généré ({:.0} bits d'entropie).",
                    o.entropy_bits()
                )));
                s(p.expose())
            }
            Err(e) => {
                ui.set_status(s(&e.to_string()));
                SharedString::new()
            }
        }
    });
    let w = ui.as_weak();
    ui.on_save(move || {
        if let Some(ui) = w.upgrade() {
            save_async(&ui);
        }
    });
    let w = ui.as_weak();
    ui.on_lock(move || {
        if let Some(ui) = w.upgrade() {
            lock(&ui);
        }
    });

    // TOTP countdown.
    let totp_timer = Timer::default();
    let w = ui.as_weak();
    totp_timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        if let Some(ui) = w.upgrade() {
            if !ui.get_locked() && ui.get_has_totp() {
                refresh_totp(&ui);
            }
        }
    });

    // Auto-lock after inactivity.
    let auto_lock = Timer::default();
    let w = ui.as_weak();
    auto_lock.start(TimerMode::Repeated, Duration::from_secs(5), move || {
        let Some(ui) = w.upgrade() else { return };
        if ui.get_locked() {
            return;
        }
        let idle = with(|st| st.last_activity.map(|t| t.elapsed() > AUTO_LOCK).unwrap_or(false));
        if idle {
            lock(&ui);
        }
    });

    // Unsaved changes on close: ask whether to save them first.
    let w = ui.as_weak();
    ui.window().on_close_requested(move || {
        if let Some(ui) = w.upgrade() {
            if with(|st| st.dirty) {
                ui.set_asking_quit(true);
                return slint::CloseRequestResponse::KeepWindowShown;
            }
            lock(&ui);
        }
        slint::CloseRequestResponse::HideWindow
    });
    // "File > Quit": same path as closing the window.
    let w = ui.as_weak();
    ui.on_request_quit(move || {
        let Some(ui) = w.upgrade() else { return };
        if !ui.get_locked() && with(|st| st.dirty) {
            ui.set_asking_quit(true);
        } else {
            quit(&ui);
        }
    });
    let w = ui.as_weak();
    ui.on_quit_save(move || {
        let Some(ui) = w.upgrade() else { return };
        ui.set_asking_quit(false);
        // On failure the error is in the status bar and the window stays open.
        if save_blocking(&ui) {
            quit(&ui);
        }
    });
    let w = ui.as_weak();
    ui.on_quit_discard(move || {
        let Some(ui) = w.upgrade() else { return };
        ui.set_asking_quit(false);
        with(|st| st.dirty = false);
        quit(&ui);
    });

    let r = ui.run();
    // Drop (and wipe) every secret before exiting; clear our clipboard content.
    with(|st| {
        st.db = None;
        st.key = None;
        if st.clip_generation > 0 {
            if let Some(cb) = st.clipboard.as_mut() {
                let _ = cb.clear();
            }
        }
    });
    r
}

/// Writes a file readable only by its owner on Unix, replacing any previous
/// file (the save dialog already asked for confirmation).
fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn tree_guides() {
        // Base
        // ├ A
        // │ └ A1
        // └ B
        let mut db = Database::new("Base");
        let root = db.root.uuid;
        let a = db.add_group(root, "A").unwrap();
        db.add_group(a, "A1").unwrap();
        let b = db.add_group(root, "B").unwrap();
        let e = Entry::new();
        let id = e.uuid;
        db.add_entry(b, e);
        db.delete_entry(id); // creates the recycle bin, which must not show up

        let mut lines = vec![];
        tree_lines(&db, &db.root, 0, "Base", &mut vec![], true, &mut lines);
        let labels: Vec<&str> = lines.iter().map(|l| l.label.as_str()).collect();
        assert_eq!(labels, ["Base", "Base/A", "Base/A/A1", "Base/B"]);
        // root: only a stub towards its children
        assert_eq!(lines[0].guides, "M 14 22 L 14 30");
        // A: tee (B follows) and a stub towards A1
        assert_eq!(lines[1].guides, "M 14 0 L 14 30 M 14 15 L 23 15 M 30 22 L 30 30");
        // A1: the root level line continues (B below), then an elbow
        assert_eq!(lines[2].guides, "M 14 0 L 14 30 M 30 0 L 30 11 Q 30 15 34 15 L 39 15");
        // B: last child, elbow only
        assert_eq!(lines[3].guides, "M 14 0 L 14 11 Q 14 15 18 15 L 23 15");
    }
}
