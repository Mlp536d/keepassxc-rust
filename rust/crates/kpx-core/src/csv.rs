//! CSV import and export.
//!
//! * Export uses exactly the KeePassXC layout (`Group`, `Title`, `Username`,
//!   `Password`, `URL`, `Notes`, `TOTP`, `Icon`, `Last Modified`, `Created`),
//!   so files round-trip with KeePassXC.
//! * Import recognises the column names of KeePassXC, KeePass 2, Bitwarden,
//!   1Password, Chrome/Edge/Brave, Firefox, LastPass, Proton Pass, Dashlane
//!   and NordPass exports; columns it does not know become custom fields.
//!
//! The parser is written here (no external CSV crate) so that every buffer
//! holding a decrypted value is wiped on drop. A CSV export is **plain text**:
//! callers must warn the user and write it with owner-only permissions.

use crate::error::{Error, Result};
use crate::model::{fields, now, Database, Entry, Group};
use crate::totp::{self, Totp};
use chrono::{DateTime, NaiveDateTime, Utc};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Largest CSV accepted for import.
pub const MAX_CSV_SIZE: usize = 256 * 1024 * 1024;
const MAX_FIELDS: usize = 1024;
const MAX_FIELD_LEN: usize = 16 * 1024 * 1024;

/// One parsed field, wiped on drop.
pub type Cell = Zeroizing<String>;

// ---------------------------------------------------------------- parser

fn detect_delimiter(text: &str) -> char {
    // Count candidates in the first line, outside quotes.
    let mut counts = [(',', 0usize), (';', 0), ('\t', 0)];
    let mut in_quotes = false;
    for c in text.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            '\n' | '\r' if !in_quotes => break,
            _ if !in_quotes => {
                for slot in counts.iter_mut() {
                    if slot.0 == c {
                        slot.1 += 1;
                    }
                }
            }
            _ => {}
        }
    }
    counts
        .iter()
        .max_by_key(|(_, n)| *n)
        .filter(|(_, n)| *n > 0)
        .map(|(c, _)| *c)
        .unwrap_or(',')
}

/// Parses RFC 4180 CSV (quoted fields, doubled quotes, embedded new lines,
/// CRLF or LF). The delimiter (`,` `;` or tab) is detected from the header.
pub fn parse(data: &[u8]) -> Result<Vec<Vec<Cell>>> {
    if data.len() > MAX_CSV_SIZE {
        return Err(Error::InvalidArgument("CSV file too large".into()));
    }
    let text = std::str::from_utf8(data).map_err(|_| Error::InvalidArgument("CSV file is not UTF-8".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let delim = detect_delimiter(text);

    let mut rows: Vec<Vec<Cell>> = Vec::new();
    let mut row: Vec<Cell> = Vec::new();
    let mut field: Cell = Zeroizing::new(String::new());
    let mut in_quotes = false;
    let mut field_started_quoted = false;
    let mut chars = text.chars().peekable();
    let push_field = |row: &mut Vec<Cell>, field: &mut Cell| -> Result<()> {
        if row.len() >= MAX_FIELDS {
            return Err(Error::InvalidArgument("too many CSV columns".into()));
        }
        row.push(std::mem::replace(field, Zeroizing::new(String::new())));
        Ok(())
    };

    while let Some(c) = chars.next() {
        if field.len() > MAX_FIELD_LEN {
            return Err(Error::InvalidArgument("CSV field too large".into()));
        }
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() && !field_started_quoted => {
                in_quotes = true;
                field_started_quoted = true;
            }
            '"' => field.push('"'),
            c if c == delim => {
                push_field(&mut row, &mut field)?;
                field_started_quoted = false;
            }
            '\r' => {}
            '\n' => {
                push_field(&mut row, &mut field)?;
                field_started_quoted = false;
                if !(row.len() == 1 && row.first().is_some_and(|f| f.is_empty())) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            _ => field.push(c),
        }
    }
    if in_quotes {
        return Err(Error::InvalidArgument("unterminated quoted CSV field".into()));
    }
    if !field.is_empty() || !row.is_empty() {
        push_field(&mut row, &mut field)?;
        rows.push(row);
    }
    Ok(rows)
}

// ---------------------------------------------------------------- column mapping

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Group,
    Title,
    Username,
    Password,
    Url,
    Notes,
    Totp,
    Tags,
    Modified,
    Created,
    Icon,
}

/// Synonyms, most specific first. Headers are compared lower-case with
/// spaces, dashes, underscores and dots removed.
const SYNONYMS: &[(Target, &[&str])] = &[
    (
        Target::Group,
        &["group", "folder", "grouping", "vault", "category", "path"],
    ),
    (
        Target::Title,
        &[
            "title",
            "name",
            "itemname",
            "account",
            "accountname",
            "site",
            "sitename",
        ],
    ),
    (
        Target::Username,
        &["username", "loginusername", "login", "user", "email", "emailaddress"],
    ),
    (Target::Password, &["password", "loginpassword", "pass"]),
    (
        Target::Url,
        &["url", "loginuri", "website", "uri", "weburl", "loginurl", "urls", "web"],
    ),
    (
        Target::Notes,
        &["notes", "note", "extra", "comments", "comment", "description"],
    ),
    (
        Target::Totp,
        &[
            "totp",
            "logintotp",
            "otpauth",
            "otp",
            "otpsecret",
            "onetimepassword",
            "2fa",
            "twofactorsecret",
        ],
    ),
    (Target::Tags, &["tags", "tag", "labels"]),
    (
        Target::Modified,
        &[
            "lastmodified",
            "modified",
            "modifytime",
            "timepasswordchanged",
            "lastmodificationtime",
            "updated",
            "updatetime",
        ],
    ),
    (
        Target::Created,
        &["created", "createtime", "creationtime", "timecreated"],
    ),
    (Target::Icon, &["icon"]),
];

/// Columns that carry no useful data for a KeePass entry.
const IGNORED: &[&str] = &[
    "type",
    "favorite",
    "fav",
    "reprompt",
    "guid",
    "httprealm",
    "formactionorigin",
    "timelastused",
    "archived",
    "lastused",
    "lastusedtime",
    "itemtype",
    "uuid",
    "id",
];

fn normalise(h: &str) -> String {
    h.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

struct Mapping {
    columns: Vec<(Target, usize)>,
    custom: Vec<(usize, String)>,
    keepassxc: bool,
    format: &'static str,
}

fn map_header(header: &[Cell]) -> Result<Mapping> {
    let norm: Vec<String> = header.iter().map(|h| normalise(h)).collect();
    let mut columns: Vec<(Target, usize)> = Vec::new();
    let mut used = vec![false; norm.len()];
    for (target, names) in SYNONYMS {
        'names: for name in names.iter() {
            for (i, h) in norm.iter().enumerate() {
                if h == name && !used.get(i).copied().unwrap_or(true) {
                    columns.push((*target, i));
                    if let Some(u) = used.get_mut(i) {
                        *u = true;
                    }
                    break 'names;
                }
            }
        }
    }
    let has = |t: Target| columns.iter().any(|(c, _)| *c == t);
    if !(has(Target::Password) || has(Target::Username) || has(Target::Title)) {
        return Err(Error::InvalidArgument(
            "unrecognised CSV header: a Title, Username or Password column is required".into(),
        ));
    }
    let custom = norm
        .iter()
        .enumerate()
        .filter(|(i, h)| !used.get(*i).copied().unwrap_or(true) && !h.is_empty() && !IGNORED.contains(&h.as_str()))
        .filter_map(|(i, _)| header.get(i).map(|h| (i, h.trim().to_owned())))
        .collect();
    let keepassxc = norm.len() >= 7
        && norm
            .get(..7)
            .is_some_and(|h| h == ["group", "title", "username", "password", "url", "notes", "totp"]);
    let format = if keepassxc {
        "KeePassXC"
    } else if norm.iter().any(|h| h == "loginuri") {
        "Bitwarden"
    } else if norm.iter().any(|h| h == "otpauth") {
        "1Password"
    } else if norm.iter().any(|h| h == "grouping") {
        "LastPass"
    } else if norm.iter().any(|h| h == "httprealm") {
        "Firefox"
    } else if norm.len() <= 5 && norm.iter().any(|h| h == "note") {
        "Chrome / Edge"
    } else {
        "CSV"
    };
    Ok(Mapping {
        columns,
        custom,
        keepassxc,
        format,
    })
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        // Firefox uses milliseconds, others seconds.
        let secs = if n > 100_000_000_000 { n / 1000 } else { n };
        return DateTime::from_timestamp(secs, 0);
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    for f in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
    ] {
        if let Ok(d) = NaiveDateTime::parse_from_str(s, f) {
            return Some(d.and_utc());
        }
    }
    None
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_start_matches("www.")
        .to_owned()
}

// ---------------------------------------------------------------- import

/// Summary of an import.
#[derive(Debug, Default, Clone)]
pub struct ImportReport {
    /// Detected source format.
    pub format: &'static str,
    /// Entries created.
    pub entries: usize,
    /// Groups created.
    pub groups: usize,
    /// Rows skipped (1-based line in the file, reason).
    pub skipped: Vec<(usize, String)>,
    /// TOTP values that could not be parsed (kept as raw `otp` field).
    pub invalid_totp: usize,
}

fn child_group(db: &mut Database, parent: Uuid, name: &str, created: &mut usize) -> Uuid {
    if let Some(g) = db
        .root
        .group(parent)
        .and_then(|p| p.groups.iter().find(|g| g.name == name))
    {
        return g.uuid;
    }
    let g = Group::new(name);
    let id = g.uuid;
    if let Some(p) = db.root.group_mut(parent) {
        p.groups.push(g);
        *created += 1;
    }
    id
}

/// Imports CSV data into `target` (a group of `db`).
pub fn import(db: &mut Database, data: &[u8], target: Uuid) -> Result<ImportReport> {
    if db.root.group(target).is_none() {
        return Err(Error::NotFound("target group".into()));
    }
    let rows = parse(data)?;
    let mut it = rows.iter();
    let header = it
        .next()
        .ok_or_else(|| Error::InvalidArgument("empty CSV file".into()))?;
    let map = map_header(header)?;
    let mut report = ImportReport {
        format: map.format,
        ..Default::default()
    };

    for (n, row) in it.enumerate() {
        let line = n + 2;
        let get = |t: Target| -> &str {
            map.columns
                .iter()
                .find(|(c, _)| *c == t)
                .and_then(|(_, i)| row.get(*i))
                .map(|c| c.as_str())
                .unwrap_or("")
        };
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        if row.len() < header.len() / 2 {
            report.skipped.push((line, format!("only {} column(s)", row.len())));
            continue;
        }

        // Destination group.
        let mut gid = target;
        let path = get(Target::Group).replace('\\', "/");
        let mut parts: Vec<&str> = path.split('/').map(str::trim).filter(|p| !p.is_empty()).collect();
        if map.keepassxc && !parts.is_empty() {
            parts.remove(0); // KeePassXC exports start with the root group name.
        }
        for p in parts {
            gid = child_group(db, gid, p, &mut report.groups);
        }

        let mut e = Entry::new();
        let url = get(Target::Url);
        let title = match get(Target::Title) {
            t if !t.trim().is_empty() => t.to_owned(),
            _ if !url.is_empty() => host_of(url),
            _ => "(sans titre)".to_owned(),
        };
        e.set(fields::TITLE, &title, false);
        e.set(fields::USERNAME, get(Target::Username), false);
        e.set(fields::PASSWORD, get(Target::Password), true);
        e.set(fields::URL, url, false);
        e.set(fields::NOTES, get(Target::Notes), false);
        e.tags = get(Target::Tags).replace(',', ";");
        if let Ok(icon) = get(Target::Icon).trim().parse::<u32>() {
            if icon < 100 {
                e.icon_id = icon;
            }
        }
        if let Some(t) = parse_time(get(Target::Created)) {
            e.times.creation = t;
        }
        e.times.last_modification = parse_time(get(Target::Modified)).unwrap_or_else(now);
        for (i, name) in &map.custom {
            if let Some(v) = row.get(*i).filter(|v| !v.trim().is_empty()) {
                let key = if fields::STANDARD.contains(&name.as_str()) {
                    format!("{name} (CSV)")
                } else {
                    name.clone()
                };
                e.set(&key, v, false);
            }
        }
        let otp = get(Target::Totp).trim();
        if !otp.is_empty() {
            match Totp::parse(otp) {
                Ok(t) => t.store_in(&mut e),
                Err(_) => {
                    e.set(totp::FIELD_OTP, otp, true);
                    report.invalid_totp += 1;
                }
            }
        }
        db.add_entry(gid, e);
        report.entries += 1;
    }
    Ok(report)
}

// ---------------------------------------------------------------- export

/// Export options.
#[derive(Debug, Clone, Default)]
pub struct ExportOptions {
    /// Prefix cells starting with `=`, `+`, `-`, `@` with `'` so spreadsheet
    /// programs do not evaluate them as formulas (CSV injection). This
    /// changes those values, so the file no longer round-trips exactly.
    pub spreadsheet_safe: bool,
    /// Also export the recycle bin.
    pub include_recycle_bin: bool,
}

fn push_cell(out: &mut String, value: &str, first: bool, safe: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    if safe && value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        out.push('\'');
    }
    for c in value.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
}

fn fmt_iso(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Exports the database as KeePassXC-compatible CSV (UTF-8, LF).
pub fn export(db: &Database, opts: &ExportOptions) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for (i, h) in [
        "Group",
        "Title",
        "Username",
        "Password",
        "URL",
        "Notes",
        "TOTP",
        "Icon",
        "Last Modified",
        "Created",
    ]
    .iter()
    .enumerate()
    {
        push_cell(&mut out, h, i == 0, false);
    }
    out.push('\n');

    fn rec(db: &Database, g: &Group, path: &str, opts: &ExportOptions, out: &mut String) {
        if !opts.include_recycle_bin && g.uuid == db.meta.recycle_bin && !g.uuid.is_nil() {
            return;
        }
        let path = if path.is_empty() {
            g.name.clone()
        } else {
            format!("{path}/{}", g.name)
        };
        for e in &g.entries {
            let otp = match Totp::from_entry(e) {
                Some(Ok(t)) => t.to_uri(e.title(), e.get(fields::USERNAME)),
                Some(Err(_)) => Zeroizing::new(e.get(totp::FIELD_OTP).to_owned()),
                None => Zeroizing::new(String::new()),
            };
            let s = opts.spreadsheet_safe;
            push_cell(out, &path, true, s);
            for v in [
                e.title(),
                e.get(fields::USERNAME),
                e.get(fields::PASSWORD),
                e.get(fields::URL),
                e.get(fields::NOTES),
                otp.as_str(),
            ] {
                push_cell(out, v, false, s);
            }
            push_cell(out, &e.icon_id.to_string(), false, false);
            push_cell(out, &fmt_iso(&e.times.last_modification), false, false);
            push_cell(out, &fmt_iso(&e.times.creation), false, false);
            out.push('\n');
        }
        for c in &g.groups {
            rec(db, c, &path, opts, out);
        }
    }
    rec(db, &db.root, "", opts, &mut out);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn parser_handles_quotes_newlines_and_delimiters() {
        let rows = parse(b"\xef\xbb\xbfa,b,c\r\n\"x, \"\"y\"\"\",\"multi\nline\",z\n\n1,,3").unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1][0].as_str(), "x, \"y\"");
        assert_eq!(rows[1][1].as_str(), "multi\nline");
        assert_eq!(rows[2][1].as_str(), "");
        let rows = parse("titre;mot de passe\nA;b;c".as_bytes()).unwrap();
        assert_eq!(rows[1].len(), 3);
        assert!(parse(b"a,\"unterminated").is_err());
    }

    fn db() -> Database {
        let mut db = Database::new("Passwords");
        db.root.name = "Passwords".into();
        db
    }

    #[test]
    fn keepassxc_roundtrip() {
        let mut src = db();
        let g = src.add_group(src.root.uuid, "Internet").unwrap();
        let mut e = Entry::new();
        e.set(fields::TITLE, "Mail \"pro\"", false);
        e.set(fields::USERNAME, "me", false);
        e.set(fields::PASSWORD, "p,a;s\"s\nword", true);
        e.set(fields::NOTES, "line1\nline2", false);
        Totp::from_base32("JBSWY3DPEHPK3PXP").unwrap().store_in(&mut e);
        src.add_entry(g, e);
        src.delete_entry(src.root.group(g).unwrap().entries[0].uuid);
        // Deleted entry is in the recycle bin: not exported by default.
        assert_eq!(export(&src, &ExportOptions::default()).lines().count(), 1);

        let mut src = db();
        let g = src.add_group(src.root.uuid, "Internet").unwrap();
        let mut e = Entry::new();
        e.set(fields::TITLE, "Mail \"pro\"", false);
        e.set(fields::PASSWORD, "p,a;s\"s\nword", true);
        Totp::from_base32("JBSWY3DPEHPK3PXP").unwrap().store_in(&mut e);
        src.add_entry(g, e);
        let csv = export(&src, &ExportOptions::default());
        assert!(csv.starts_with("\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\"Passwords/Internet\",\"Mail \"\"pro\"\"\""));

        let mut dst = db();
        let root = dst.root.uuid;
        let r = import(&mut dst, csv.as_bytes(), root).unwrap();
        assert_eq!((r.format, r.entries, r.groups), ("KeePassXC", 1, 1));
        let e = dst.find_entry_path("/Internet/Mail \"pro\"").unwrap();
        assert_eq!(e.get(fields::PASSWORD), "p,a;s\"s\nword");
        assert!(Totp::from_entry(e).unwrap().is_ok());
    }

    #[test]
    fn bitwarden_import() {
        let csv =
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                   Social,1,login,Twitter,,,0,https://twitter.com,bob,s3cret,JBSWY3DPEHPK3PXP\n\
                   ,,login,,,,0,https://www.example.org/login,alice,pw,\n";
        let mut d = db();
        let root = d.root.uuid;
        let r = import(&mut d, csv.as_bytes(), root).unwrap();
        assert_eq!((r.format, r.entries, r.groups), ("Bitwarden", 2, 1));
        let tw = d.find_entry_path("/Social/Twitter").unwrap();
        assert_eq!(tw.get(fields::USERNAME), "bob");
        assert!(Totp::entry_has_totp(tw));
        assert!(d.find_entry_path("/example.org").is_some());
    }

    #[test]
    fn chrome_firefox_lastpass_1password() {
        let cases: [(&str, &str); 4] = [
            ("name,url,username,password,note\nShop,https://shop.fr,u,p,n\n", "Chrome / Edge"),
            ("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://a.com\",\"u\",\"p\",,\"\",\"{x}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\n", "Firefox"),
            ("url,username,password,totp,extra,name,grouping,fav\nhttps://b.com,u,p,,note,B,Work\\Mail,0\n", "LastPass"),
            ("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nC,https://c.com,u,p,,false,false,a,n\n", "1Password"),
        ];
        for (csv, fmt) in cases {
            let mut d = db();
            let root = d.root.uuid;
            let r = import(&mut d, csv.as_bytes(), root).unwrap();
            assert_eq!((r.format, r.entries), (fmt, 1), "{fmt}");
        }
        let mut d = db();
        let root = d.root.uuid;
        import(
            &mut d,
            "url,username,password,totp,extra,name,grouping,fav\nhttps://b.com,u,p,,note,B,Work\\Mail,0\n".as_bytes(),
            root,
        )
        .unwrap();
        assert!(d.find_entry_path("/Work/Mail/B").is_some());
    }

    #[test]
    fn unknown_columns_become_fields_and_bad_header_rejected() {
        let mut d = db();
        let root = d.root.uuid;
        import(
            &mut d,
            b"title,password,Security question\nBank,pw,Mother's name\n",
            root,
        )
        .unwrap();
        assert_eq!(
            d.find_entry_path("/Bank").unwrap().get("Security question"),
            "Mother's name"
        );
        assert!(import(&mut d, b"foo,bar\n1,2\n", root).is_err());
    }

    #[test]
    fn spreadsheet_safe_export() {
        let mut d = db();
        let mut e = Entry::new();
        e.set(fields::TITLE, "=HYPERLINK(\"http://evil\")", false);
        let root = d.root.uuid;
        d.add_entry(root, e);
        let csv = export(
            &d,
            &ExportOptions {
                spreadsheet_safe: true,
                ..Default::default()
            },
        );
        assert!(csv.contains("\"'=HYPERLINK("));
    }
}
