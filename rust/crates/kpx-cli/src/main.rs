//! `kpx`: portable command-line client for KDBX databases.
//!
//! Security choices:
//! * the master password is never accepted on the command line or in an
//!   environment variable (both leak through process listings and shells);
//!   it is read from the terminal without echo, or from stdin with
//!   `--password-stdin` for scripts;
//! * protected fields are hidden unless `--show-protected` is given;
//! * the clipboard is cleared after a timeout, only if it still holds the
//!   value we put there.

#![forbid(unsafe_code)]

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use kpx_core::crypto::Kdf;
use kpx_core::generator::{self, PasswordOptions};
use kpx_core::keys::{CompositeKey, KeyFile};
use kpx_core::model::{fields, Entry};
use kpx_core::secret::SecretString;
use kpx_core::totp::{Algorithm, Encoder, Totp};
use kpx_core::uuid::Uuid;
use kpx_core::{kdbx, Database};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "kpx",
    version,
    about = "Secure, portable KeePass (KDBX 4) command-line client"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct Unlock {
    /// Database file.
    database: PathBuf,
    /// Key file.
    #[arg(short = 'k', long)]
    key_file: Option<PathBuf>,
    /// Do not ask for a password (key file only).
    #[arg(long)]
    no_password: bool,
    /// Read the password from the first line of standard input.
    #[arg(long)]
    password_stdin: bool,
}

#[derive(Args)]
struct GenOpts {
    /// Length.
    #[arg(short = 'L', long, default_value_t = 20)]
    length: usize,
    /// Leave out lower case letters.
    #[arg(long)]
    no_lower: bool,
    /// Leave out upper case letters.
    #[arg(long)]
    no_upper: bool,
    /// Leave out digits.
    #[arg(long)]
    no_digits: bool,
    /// Leave out symbols.
    #[arg(long)]
    no_symbols: bool,
    /// Exclude look-alike characters (0 O 1 l I ...).
    #[arg(long)]
    exclude_similar: bool,
    /// Extra characters to exclude.
    #[arg(short = 'x', long, default_value = "")]
    exclude: String,
}

impl GenOpts {
    fn options(&self) -> PasswordOptions {
        PasswordOptions {
            length: self.length,
            lower: !self.no_lower,
            upper: !self.no_upper,
            digits: !self.no_digits,
            symbols: !self.no_symbols,
            exclude_lookalike: self.exclude_similar,
            exclude: self.exclude.clone(),
            every_class: true,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new database.
    Create {
        /// New database file.
        database: PathBuf,
        /// Database name.
        #[arg(long, default_value = "Passwords")]
        name: String,
        /// Use (or create, with --generate-key-file) this key file.
        #[arg(short = 'k', long)]
        key_file: Option<PathBuf>,
        /// Generate a new random key file at --key-file.
        #[arg(long, requires = "key_file")]
        generate_key_file: bool,
        /// Do not set a password (requires a key file).
        #[arg(long, requires = "key_file")]
        no_password: bool,
        /// Argon2id memory in MiB.
        #[arg(long, default_value_t = 64)]
        kdf_memory: u64,
        /// Argon2id iterations.
        #[arg(long, default_value_t = 10)]
        kdf_iterations: u64,
    },
    /// Show database information (no secrets).
    Info(Unlock),
    /// List groups and entries.
    Ls {
        #[command(flatten)]
        unlock: Unlock,
        /// Group path (default: root).
        #[arg(default_value = "/")]
        group: String,
        /// Recurse into sub-groups.
        #[arg(short = 'R', long)]
        recursive: bool,
    },
    /// Show an entry.
    Show {
        #[command(flatten)]
        unlock: Unlock,
        /// Entry path, e.g. /Internet/Mail.
        entry: String,
        /// Print protected fields in clear.
        #[arg(short = 's', long)]
        show_protected: bool,
        /// Print only these attributes (repeatable).
        #[arg(short = 'a', long = "attribute")]
        attributes: Vec<String>,
        /// Show attachments.
        #[arg(long)]
        show_attachments: bool,
    },
    /// Search entries (title, user name, URL, notes, tags).
    Search {
        #[command(flatten)]
        unlock: Unlock,
        /// Text to search for.
        term: String,
    },
    /// Add an entry.
    Add {
        #[command(flatten)]
        unlock: Unlock,
        /// Entry path, e.g. /Internet/Mail.
        entry: String,
        /// User name.
        #[arg(short = 'u', long)]
        username: Option<String>,
        /// URL.
        #[arg(long)]
        url: Option<String>,
        /// Notes.
        #[arg(long)]
        notes: Option<String>,
        /// Prompt for the entry password.
        #[arg(short = 'p', long)]
        password_prompt: bool,
        /// Generate the entry password.
        #[arg(short = 'g', long, conflicts_with = "password_prompt")]
        generate: bool,
        #[command(flatten)]
        gen: GenOpts,
    },
    /// Edit an entry (previous version is kept in history).
    Edit {
        #[command(flatten)]
        unlock: Unlock,
        /// Entry path.
        entry: String,
        /// New title.
        #[arg(short = 't', long)]
        title: Option<String>,
        /// New user name.
        #[arg(short = 'u', long)]
        username: Option<String>,
        /// New URL.
        #[arg(long)]
        url: Option<String>,
        /// New notes.
        #[arg(long)]
        notes: Option<String>,
        /// Prompt for a new password.
        #[arg(short = 'p', long)]
        password_prompt: bool,
        /// Generate a new password.
        #[arg(short = 'g', long, conflicts_with = "password_prompt")]
        generate: bool,
        #[command(flatten)]
        gen: GenOpts,
    },
    /// Delete an entry (to the recycle bin first).
    Rm {
        #[command(flatten)]
        unlock: Unlock,
        /// Entry path.
        entry: String,
    },
    /// Create a group.
    Mkdir {
        #[command(flatten)]
        unlock: Unlock,
        /// Group path, e.g. /Internet/Mail.
        group: String,
    },
    /// Delete a group (to the recycle bin first).
    Rmdir {
        #[command(flatten)]
        unlock: Unlock,
        /// Group path.
        group: String,
    },
    /// Move an entry to another group.
    Mv {
        #[command(flatten)]
        unlock: Unlock,
        /// Entry path.
        entry: String,
        /// Destination group path.
        group: String,
    },
    /// Copy an attribute to the clipboard, then clear it.
    Clip {
        #[command(flatten)]
        unlock: Unlock,
        /// Entry path.
        entry: String,
        /// Attribute (default: Password).
        #[arg(short = 'a', long, default_value = fields::PASSWORD)]
        attribute: String,
        /// Seconds before the clipboard is cleared (0 = never).
        #[arg(short = 't', long, default_value_t = 10)]
        timeout: u64,
    },
    /// Generate a random password.
    Generate {
        #[command(flatten)]
        gen: GenOpts,
    },
    /// Generate a diceware passphrase (EFF word list).
    Diceware {
        /// Number of words.
        #[arg(short = 'W', long, default_value_t = 7)]
        words: usize,
        /// Separator.
        #[arg(short = 's', long, default_value = " ")]
        separator: String,
    },
    /// Show the current TOTP code of an entry.
    Totp {
        #[command(flatten)]
        unlock: Unlock,
        /// Entry path.
        entry: String,
        /// Copy the code to the clipboard instead of printing it.
        #[arg(short = 'c', long)]
        clip: bool,
        /// Seconds before the clipboard is cleared (with --clip).
        #[arg(short = 't', long, default_value_t = 10)]
        timeout: u64,
    },
    /// Set up (or remove) TOTP on an entry. The secret is asked without echo:
    /// paste an otpauth:// URI or a base32 secret.
    TotpSet {
        #[command(flatten)]
        unlock: Unlock,
        /// Entry path.
        entry: String,
        /// Remove TOTP from the entry.
        #[arg(long)]
        remove: bool,
        /// Number of digits (ignored for an otpauth:// URI).
        #[arg(long, default_value_t = 6)]
        digits: u32,
        /// Period in seconds (ignored for an otpauth:// URI).
        #[arg(long, default_value_t = 30)]
        period: u32,
        /// sha1, sha256 or sha512 (ignored for an otpauth:// URI).
        #[arg(long, default_value = "sha1")]
        algorithm: String,
        /// Steam Guard codes.
        #[arg(long)]
        steam: bool,
    },
    /// Export to CSV (KeePassXC layout). The file is PLAIN TEXT.
    Export {
        #[command(flatten)]
        unlock: Unlock,
        /// Output file (`-` for standard output).
        output: PathBuf,
        /// Prefix cells starting with = + - @ with ' so spreadsheets do not run
        /// them as formulas (changes those values).
        #[arg(long)]
        spreadsheet_safe: bool,
        /// Also export the recycle bin.
        #[arg(long)]
        include_recycle_bin: bool,
        /// Overwrite the output file if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Import a CSV export (KeePassXC, Bitwarden, 1Password, Chrome, Firefox,
    /// LastPass...). Creates the database if it does not exist.
    Import {
        /// CSV file to import.
        csv: PathBuf,
        /// Database file (created if missing).
        database: PathBuf,
        /// Group to import into, created if missing (default: root).
        #[arg(short = 'g', long, default_value = "/")]
        group: String,
        /// Key file.
        #[arg(short = 'k', long)]
        key_file: Option<PathBuf>,
        /// Do not ask for a password (key file only).
        #[arg(long)]
        no_password: bool,
    },
    /// Change the master key.
    ChangeKey {
        #[command(flatten)]
        unlock: Unlock,
        /// New key file.
        #[arg(long)]
        new_key_file: Option<PathBuf>,
        /// Do not set a new password (requires --new-key-file).
        #[arg(long, requires = "new_key_file")]
        new_no_password: bool,
    },
}

// ---------------------------------------------------------------- helpers

/// Reads a secret without echo from the terminal, or one line from stdin
/// when stdin is not a terminal (scripts, pipes).
fn prompt_secret(prompt: &str) -> Result<SecretString> {
    if !std::io::stdin().is_terminal() {
        return read_stdin_line();
    }
    Ok(SecretString::new(
        rpassword::prompt_password(prompt).context("cannot read password from terminal")?,
    ))
}

fn new_password(prompt: &str) -> Result<SecretString> {
    let a = prompt_secret(prompt)?;
    let b = prompt_secret("Repeat: ")?;
    if a != b {
        bail!("passwords do not match");
    }
    Ok(a)
}

fn read_stdin_line() -> Result<SecretString> {
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
    zeroize::Zeroize::zeroize(&mut line);
    Ok(SecretString::new(trimmed))
}

fn key_for(u: &Unlock) -> Result<CompositeKey> {
    let mut key = CompositeKey::new();
    if !u.no_password {
        let p = if u.password_stdin {
            read_stdin_line()?
        } else {
            prompt_secret(&format!("Password for {}: ", u.database.display()))?
        };
        key = key.with_password(p);
    }
    if let Some(k) = &u.key_file {
        key = key.with_keyfile(KeyFile::load(k).with_context(|| format!("key file {}", k.display()))?);
    }
    if key.is_empty() {
        bail!("no password and no key file");
    }
    Ok(key)
}

fn open(u: &Unlock) -> Result<(Database, CompositeKey)> {
    let key = key_for(u)?;
    let db = kdbx::open(&u.database, &key).with_context(|| format!("cannot open {}", u.database.display()))?;
    Ok((db, key))
}

fn save(db: &Database, u: &Unlock, key: &CompositeKey) -> Result<()> {
    kdbx::save(db, &u.database, key).with_context(|| format!("cannot save {}", u.database.display()))
}

fn split_path(path: &str) -> (String, String) {
    let t = path.trim_end_matches('/');
    match t.rfind('/') {
        Some(i) => (
            t.get(..i).unwrap_or("").to_owned(),
            t.get(i + 1..).unwrap_or("").to_owned(),
        ),
        None => (String::new(), t.to_owned()),
    }
}

fn entry_id(db: &Database, path: &str) -> Result<Uuid> {
    db.find_entry_path(path)
        .map(|e| e.uuid)
        .ok_or_else(|| anyhow!("entry not found: {path}"))
}

fn group_id(db: &Database, path: &str) -> Result<Uuid> {
    db.find_group_path(path)
        .map(|g| g.uuid)
        .ok_or_else(|| anyhow!("group not found: {path}"))
}

fn entry_password(prompt: bool, generate: bool, gen: &GenOpts) -> Result<Option<SecretString>> {
    if prompt {
        Ok(Some(new_password("Entry password: ")?))
    } else if generate {
        Ok(Some(generator::password(&gen.options())?))
    } else {
        Ok(None)
    }
}

fn print_entry(e: &Entry, show_protected: bool, attrs: &[String], attachments: bool) {
    if !attrs.is_empty() {
        for a in attrs {
            // Explicitly requested attributes are printed, as in keepassxc-cli.
            match e.fields.iter().find(|f| f.key.eq_ignore_ascii_case(a)) {
                Some(f) => println!("{}", f.value.expose()),
                None => eprintln!("attribute not found: {a}"),
            }
        }
        return;
    }
    for f in &e.fields {
        let shown = if f.protected && !show_protected {
            "PROTECTED"
        } else {
            f.value.expose()
        };
        println!("{}: {}", f.key, shown);
    }
    if !e.tags.is_empty() {
        println!("Tags: {}", e.tags);
    }
    if !e.history.is_empty() {
        println!("History: {} previous version(s)", e.history.len());
    }
    if e.times.expires {
        println!("Expires: {}", e.times.expiry.format("%Y-%m-%d %H:%M UTC"));
    }
    if attachments && !e.attachments.is_empty() {
        println!("Attachments:");
        for a in &e.attachments {
            println!("  {} ({} bytes)", a.name, a.binary.data.len());
        }
    }
}

fn clip(value: &str, timeout: u64) -> Result<()> {
    let mut cb = arboard::Clipboard::new().context("clipboard unavailable")?;
    cb.set_text(value.to_owned()).context("cannot set clipboard")?;
    if timeout == 0 {
        println!("Copied to clipboard.");
        return Ok(());
    }
    eprintln!("Copied to clipboard, clearing in {timeout} s (Ctrl+C to clear now)...");
    std::thread::sleep(Duration::from_secs(timeout));
    if cb.get_text().map(|t| t == value).unwrap_or(true) {
        cb.clear().ok();
        cb.set_text(String::new()).ok();
    }
    eprintln!("Clipboard cleared.");
    Ok(())
}

// ---------------------------------------------------------------- main

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Create {
            database,
            name,
            key_file,
            generate_key_file,
            no_password,
            kdf_memory,
            kdf_iterations,
        } => {
            if database.exists() {
                bail!("{} already exists", database.display());
            }
            let mut key = CompositeKey::new();
            if !no_password {
                let p = new_password("New master password: ")?;
                if p.is_empty() && key_file.is_none() {
                    bail!("an empty password needs a key file");
                }
                key = key.with_password(p);
            }
            if let Some(k) = &key_file {
                if generate_key_file {
                    if k.exists() {
                        bail!("{} already exists", k.display());
                    }
                    write_private(k, KeyFile::generate_xml_v2().as_bytes())?;
                    eprintln!("Key file written to {} - keep a backup of it!", k.display());
                }
                key = key.with_keyfile(KeyFile::load(k)?);
            }
            let mut db = Database::new(&name);
            db.settings.kdf = Kdf::Argon2 {
                id: true,
                salt: vec![0; 32],
                memory: kdf_memory.saturating_mul(1024 * 1024),
                iterations: kdf_iterations,
                parallelism: 2,
                version: 0x13,
            };
            kdbx::save(&db, &database, &key)?;
            println!("Created {}", database.display());
        }
        Cmd::Info(u) => {
            let (db, _) = open(&u)?;
            let (major, minor) = db.source_version.unwrap_or((4, 1));
            println!("Name:        {}", db.meta.name);
            println!("Format:      KDBX {major}.{minor}");
            println!("Cipher:      {}", db.settings.cipher.name());
            println!("KDF:         {:?}", db.settings.kdf);
            println!("Compression: {}", if db.settings.compression { "GZip" } else { "none" });
            let mut groups = 0;
            let mut entries = 0;
            db.root.walk(&mut |g, _| {
                groups += 1;
                entries += g.entries.len();
            });
            println!("Groups:      {groups}");
            println!("Entries:     {entries}");
            println!(
                "Recycle bin: {}",
                if db.meta.recycle_bin_enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            if major < 4 {
                println!("Note: this file will be upgraded to KDBX 4.1 with Argon2id on the next save.");
            }
        }
        Cmd::Ls {
            unlock,
            group,
            recursive,
        } => {
            let (db, _) = open(&unlock)?;
            let g = db
                .find_group_path(&group)
                .ok_or_else(|| anyhow!("group not found: {group}"))?;
            fn list(g: &kpx_core::Group, indent: usize, recursive: bool) {
                let pad = "  ".repeat(indent);
                for c in &g.groups {
                    println!("{pad}{}/", c.name);
                    if recursive {
                        list(c, indent + 1, true);
                    }
                }
                for e in &g.entries {
                    println!("{pad}{}", e.title());
                }
            }
            list(g, 0, recursive);
        }
        Cmd::Show {
            unlock,
            entry,
            show_protected,
            attributes,
            show_attachments,
        } => {
            let (db, _) = open(&unlock)?;
            let e = db
                .find_entry_path(&entry)
                .ok_or_else(|| anyhow!("entry not found: {entry}"))?;
            print_entry(e, show_protected, &attributes, show_attachments);
        }
        Cmd::Search { unlock, term } => {
            let (db, _) = open(&unlock)?;
            let found = db.search(&term);
            if found.is_empty() {
                bail!("no results for {term:?}");
            }
            for e in found {
                println!("{}", db.entry_path(e.uuid).unwrap_or_default());
            }
        }
        Cmd::Add {
            unlock,
            entry,
            username,
            url,
            notes,
            password_prompt,
            generate,
            gen,
        } => {
            let (mut db, key) = open(&unlock)?;
            let (dir, title) = split_path(&entry);
            if title.is_empty() {
                bail!("missing entry title");
            }
            if db.find_entry_path(&entry).is_some() {
                bail!("entry already exists: {entry}");
            }
            let gid = group_id(&db, &dir)?;
            let mut e = Entry::new();
            e.set(fields::TITLE, &title, false);
            e.set(
                fields::USERNAME,
                username.as_deref().unwrap_or(&db.meta.default_username.clone()),
                false,
            );
            e.set(fields::URL, url.as_deref().unwrap_or(""), false);
            e.set(fields::NOTES, notes.as_deref().unwrap_or(""), false);
            let pw = entry_password(password_prompt, generate, &gen)?;
            if let Some(p) = &pw {
                e.set(fields::PASSWORD, p.expose(), true);
            }
            db.add_entry(gid, e);
            save(&db, &unlock, &key)?;
            println!("Added {entry}");
        }
        Cmd::Edit {
            unlock,
            entry,
            title,
            username,
            url,
            notes,
            password_prompt,
            generate,
            gen,
        } => {
            let (mut db, key) = open(&unlock)?;
            let id = entry_id(&db, &entry)?;
            let pw = entry_password(password_prompt, generate, &gen)?;
            if title.is_none() && username.is_none() && url.is_none() && notes.is_none() && pw.is_none() {
                bail!("nothing to change");
            }
            db.edit_entry(id, |e| {
                if let Some(v) = &title {
                    e.set(fields::TITLE, v, false);
                }
                if let Some(v) = &username {
                    e.set(fields::USERNAME, v, false);
                }
                if let Some(v) = &url {
                    e.set(fields::URL, v, false);
                }
                if let Some(v) = &notes {
                    e.set(fields::NOTES, v, false);
                }
                if let Some(p) = &pw {
                    e.set(fields::PASSWORD, p.expose(), true);
                }
            });
            save(&db, &unlock, &key)?;
            println!("Updated {entry}");
        }
        Cmd::Rm { unlock, entry } => {
            let (mut db, key) = open(&unlock)?;
            let id = entry_id(&db, &entry)?;
            db.delete_entry(id);
            save(&db, &unlock, &key)?;
            println!("Deleted {entry}");
        }
        Cmd::Mkdir { unlock, group } => {
            let (mut db, key) = open(&unlock)?;
            let (dir, name) = split_path(&group);
            if name.is_empty() {
                bail!("missing group name");
            }
            if db.find_group_path(&group).is_some() {
                bail!("group already exists: {group}");
            }
            let parent = group_id(&db, &dir)?;
            db.add_group(parent, &name);
            save(&db, &unlock, &key)?;
            println!("Created group {group}");
        }
        Cmd::Rmdir { unlock, group } => {
            let (mut db, key) = open(&unlock)?;
            let id = group_id(&db, &group)?;
            if !db.delete_group(id) {
                bail!("cannot delete {group}");
            }
            save(&db, &unlock, &key)?;
            println!("Deleted group {group}");
        }
        Cmd::Mv { unlock, entry, group } => {
            let (mut db, key) = open(&unlock)?;
            let id = entry_id(&db, &entry)?;
            let gid = group_id(&db, &group)?;
            db.move_entry(id, gid);
            save(&db, &unlock, &key)?;
            println!("Moved {entry} to {group}");
        }
        Cmd::Clip {
            unlock,
            entry,
            attribute,
            timeout,
        } => {
            let (db, _) = open(&unlock)?;
            let e = db
                .find_entry_path(&entry)
                .ok_or_else(|| anyhow!("entry not found: {entry}"))?;
            let f = e
                .fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case(&attribute))
                .ok_or_else(|| anyhow!("attribute not found: {attribute}"))?;
            clip(f.value.expose(), timeout)?;
        }
        Cmd::Generate { gen } => {
            let o = gen.options();
            let p = generator::password(&o)?;
            println!("{}", p.expose());
            if std::io::stderr().is_terminal() {
                eprintln!("({:.0} bits of entropy)", o.entropy_bits());
            }
        }
        Cmd::Diceware { words, separator } => {
            let p = generator::passphrase(words, &separator)?;
            println!("{}", p.expose());
            if std::io::stderr().is_terminal() {
                eprintln!("({:.0} bits of entropy)", generator::passphrase_entropy_bits(words));
            }
        }
        Cmd::Totp {
            unlock,
            entry,
            clip: to_clip,
            timeout,
        } => {
            let (db, _) = open(&unlock)?;
            let e = db
                .find_entry_path(&entry)
                .ok_or_else(|| anyhow!("entry not found: {entry}"))?;
            let totp = Totp::from_entry(e).ok_or_else(|| anyhow!("no TOTP configured for {entry}"))??;
            let code = totp.generate()?;
            if to_clip {
                eprintln!("Valid for {} more second(s).", totp.remaining());
                clip(code.expose(), timeout)?;
            } else {
                println!("{}", code.expose());
                if std::io::stderr().is_terminal() {
                    eprintln!("(valid for {} more second(s))", totp.remaining());
                }
            }
        }
        Cmd::TotpSet {
            unlock,
            entry,
            remove,
            digits,
            period,
            algorithm,
            steam,
        } => {
            let (mut db, key) = open(&unlock)?;
            let id = entry_id(&db, &entry)?;
            let new = if remove {
                None
            } else {
                let text = prompt_secret("TOTP secret or otpauth:// URI: ")?;
                let parsed = if text
                    .expose()
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("otpauth://")
                {
                    Totp::parse(text.expose())?
                } else {
                    let base = Totp::parse(text.expose())?;
                    let algo = match algorithm.to_ascii_lowercase().as_str() {
                        "sha1" => Algorithm::Sha1,
                        "sha256" => Algorithm::Sha256,
                        "sha512" => Algorithm::Sha512,
                        other => bail!("unknown algorithm {other}"),
                    };
                    let (encoder, digits) = if steam {
                        (Encoder::Steam, 5)
                    } else {
                        (Encoder::Digits, digits)
                    };
                    Totp::new(
                        &kpx_core::totp::base32_decode(&base.secret_base32()).unwrap_or_default(),
                        algo,
                        digits,
                        period,
                        encoder,
                    )?
                };
                Some(parsed)
            };
            db.edit_entry(id, |e| match &new {
                Some(t) => t.store_in(e),
                None => Totp::clear_from(e),
            });
            save(&db, &unlock, &key)?;
            match new {
                Some(t) => println!("TOTP set on {entry}. Current code: {}", t.generate()?.expose()),
                None => println!("TOTP removed from {entry}."),
            }
        }
        Cmd::Export {
            unlock,
            output,
            spreadsheet_safe,
            include_recycle_bin,
            force,
        } => {
            let (db, _) = open(&unlock)?;
            let opts = kpx_core::csv::ExportOptions {
                spreadsheet_safe,
                include_recycle_bin,
            };
            let data = kpx_core::csv::export(&db, &opts);
            if output.as_os_str() == "-" {
                std::io::stdout().write_all(data.as_bytes())?;
            } else {
                if output.exists() {
                    if !force {
                        bail!("{} already exists (use --force to overwrite)", output.display());
                    }
                    std::fs::remove_file(&output)?;
                }
                write_private(&output, data.as_bytes())?;
                let n = data.lines().count().saturating_sub(1);
                eprintln!("Exported {n} entries to {}.", output.display());
                eprintln!(
                    "WARNING: this file contains all your passwords in PLAIN TEXT. Delete it securely after use."
                );
            }
        }
        Cmd::Import {
            csv,
            database,
            group,
            key_file,
            no_password,
        } => {
            let meta = std::fs::metadata(&csv).with_context(|| format!("cannot read {}", csv.display()))?;
            if meta.len() > kpx_core::csv::MAX_CSV_SIZE as u64 {
                bail!("CSV file too large");
            }
            let data = zeroize::Zeroizing::new(std::fs::read(&csv)?);
            let unlock = Unlock {
                database: database.clone(),
                key_file,
                no_password,
                password_stdin: false,
            };
            let (mut db, key) = if database.exists() {
                let (db, key) = open(&unlock)?;
                (db, key)
            } else {
                let mut key = CompositeKey::new();
                if !no_password {
                    key = key.with_password(new_password("New master password: ")?);
                }
                if let Some(k) = &unlock.key_file {
                    key = key.with_keyfile(KeyFile::load(k)?);
                }
                if key.is_empty() {
                    bail!("no password and no key file");
                }
                let name = database
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                (Database::new(&name), key)
            };
            let mut target = db.root.uuid;
            for part in group.split('/').filter(|p| !p.is_empty()) {
                let existing = db
                    .root
                    .group(target)
                    .and_then(|g| g.groups.iter().find(|c| c.name == part))
                    .map(|g| g.uuid);
                target = match existing {
                    Some(id) => id,
                    None => db
                        .add_group(target, part)
                        .ok_or_else(|| anyhow!("cannot create group {part}"))?,
                };
            }
            let report = kpx_core::csv::import(&mut db, &data, target)?;
            kdbx::save(&db, &database, &key)?;
            println!(
                "Imported {} entries ({} new groups) from a {} export into {}.",
                report.entries,
                report.groups,
                report.format,
                database.display()
            );
            if report.invalid_totp > 0 {
                eprintln!(
                    "{} TOTP value(s) could not be parsed; they were kept as raw 'otp' fields.",
                    report.invalid_totp
                );
            }
            for (line, why) in &report.skipped {
                eprintln!("Skipped line {line}: {why}");
            }
            eprintln!("Remember to securely delete {} now that it is imported.", csv.display());
        }
        Cmd::ChangeKey {
            unlock,
            new_key_file,
            new_no_password,
        } => {
            let (mut db, _) = open(&unlock)?;
            let mut key = CompositeKey::new();
            if !new_no_password {
                key = key.with_password(new_password("New master password: ")?);
            }
            if let Some(k) = &new_key_file {
                key = key.with_keyfile(KeyFile::load(k)?);
            }
            db.meta.master_key_changed = kpx_core::model::now();
            save(&db, &unlock, &key)?;
            println!("Master key changed.");
        }
    }
    std::io::stdout().flush().ok();
    Ok(())
}

/// Writes a file readable only by the owner (Unix), refusing to overwrite.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}
