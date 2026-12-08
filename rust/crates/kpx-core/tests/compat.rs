//! Compatibility tests against the database files shipped with KeePassXC
//! (`tests/data` in the original C++ project).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use kpx_core::crypto::{Cipher, Kdf};
use kpx_core::keys::{CompositeKey, KeyFile, KeyFileKind};
use kpx_core::model::{fields, Entry};
use kpx_core::secret::SecretString;
use kpx_core::{kdbx, Database, Error};
use std::path::PathBuf;

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/data")
        .join(name)
}

fn pw(p: &str) -> CompositeKey {
    CompositeKey::new().with_password(SecretString::from(p))
}

fn fast_kdf() -> Kdf {
    Kdf::Argon2 {
        id: true,
        salt: vec![0; 32],
        memory: 1024 * 1024,
        iterations: 2,
        parallelism: 1,
        version: 0x13,
    }
}

#[test]
fn format400() {
    let db = kdbx::open(&data("Format400.kdbx"), &pw("t")).unwrap();
    assert_eq!(db.source_version.unwrap().0, 4);
    assert_eq!(db.root.name, "Format400");
    assert_eq!(db.meta.name, "Format400");
    assert_eq!(db.root.entries.len(), 1);
    let e = &db.root.entries[0];
    assert_eq!(e.title(), "Format400");
    assert_eq!(e.get(fields::USERNAME), "Format400");
    assert_eq!(e.fields.len(), 6);
    assert_eq!(e.get("Format400"), "Format400");
    assert_eq!(e.attachments.len(), 1);
    assert_eq!(e.attachments[0].name, "Format400");
    assert_eq!(&e.attachments[0].binary.data[..], b"Format400\n");
}

#[test]
fn wrong_password_is_rejected() {
    match kdbx::open(&data("Format400.kdbx"), &pw("wrong")) {
        Err(Error::InvalidCredentials) => {}
        other => panic!("unexpected: {other:?}"),
    }
    assert!(matches!(
        kdbx::open(&data("Format300.kdbx"), &pw("wrong")),
        Err(Error::InvalidCredentials)
    ));
}

#[test]
fn format300_and_compressed() {
    let db = kdbx::open(&data("Format300.kdbx"), &pw("a")).unwrap();
    assert_eq!(db.source_version.unwrap().0, 3);
    assert!(!db.root.name.is_empty());
    let db = kdbx::open(&data("Compressed.kdbx"), &pw("")).unwrap();
    assert_eq!(db.meta.name, "Compressed");
}

#[test]
fn protected_strings_kdbx3() {
    let db = kdbx::open(&data("ProtectedStrings.kdbx"), &pw("masterpw")).unwrap();
    assert_eq!(db.meta.name, "Protected Strings Test");
    let e = &db.root.entries[0];
    assert_eq!(e.title(), "Sample Entry");
    assert_eq!(e.get(fields::USERNAME), "Protected User Name");
    assert_eq!(e.get(fields::PASSWORD), "ProtectedPassword");
    assert_eq!(e.get("TestProtected"), "ABC");
    assert_eq!(e.get("TestUnprotected"), "DEF");
    assert!(e.field("TestProtected").unwrap().protected);
    assert!(!e.field("TestUnprotected").unwrap().protected);
}

#[test]
fn broken_header_hash_detected() {
    assert!(matches!(
        kdbx::open(&data("BrokenHeaderHash.kdbx"), &pw("")),
        Err(Error::Corrupted(_))
    ));
}

#[test]
fn key_files() {
    let cases = [
        ("Xml", "key", Some(KeyFileKind::XmlV1)),
        ("XmlBrokenBase64", "key", None),
        ("XmlV2", "keyx", Some(KeyFileKind::XmlV2)),
        ("XmlV2HashFail", "keyx", None),
        ("XmlV2BrokenHex", "keyx", None),
        ("Binary", "key", Some(KeyFileKind::Binary32)),
        ("Hex", "key", Some(KeyFileKind::Hex64)),
        ("Hashed", "key", Some(KeyFileKind::Hashed)),
    ];
    for (name, ext, expect) in cases {
        let kf = KeyFile::load(&data(&format!("FileKey{name}.{ext}")));
        match expect {
            None => assert!(kf.is_err(), "{name} should be rejected"),
            Some(kind) => {
                let kf = kf.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(kf.kind(), kind, "{name}");
                let key = CompositeKey::new().with_keyfile(kf);
                let db =
                    kdbx::open(&data(&format!("FileKey{name}.kdbx")), &key).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(db.meta.name, format!("FileKey{name} Database"));
            }
        }
    }
}

#[test]
fn non_ascii_password() {
    // Same expectations as TestCli::testNonAscii in the C++ project.
    let db = kdbx::open(&data("NonAscii.kdbx"), &pw("Δöض")).unwrap();
    let e = db.find_entry_path("/秘密").unwrap();
    assert_eq!(e.get(fields::PASSWORD), "🚗🐎🔋📎");
}

#[test]
fn every_kdbx_in_test_data_is_handled_without_panic() {
    for entry in std::fs::read_dir(data("")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) != Some("kdbx") {
            continue;
        }
        // Any outcome is fine except a panic.
        let _ = kdbx::open(&p, &pw("a"));
    }
}

#[test]
fn roundtrip_all_ciphers() {
    for cipher in [Cipher::Aes256, Cipher::ChaCha20, Cipher::Twofish] {
        let mut db = Database::new("Round trip");
        db.settings.cipher = cipher;
        db.settings.kdf = fast_kdf();
        let root = db.root.uuid;
        let g = db.add_group(root, "Internet").unwrap();
        let mut e = Entry::new();
        e.set(fields::TITLE, "Example <&> \"quoted\"", false);
        e.set(fields::USERNAME, "alice", false);
        e.set(fields::PASSWORD, "p@ss wörd ✓", true);
        e.set("OTP", "otpauth://totp/x", true);
        e.attachments.push(kpx_core::model::Attachment {
            name: "a.txt".into(),
            binary: std::sync::Arc::new(kpx_core::model::Binary {
                data: zeroize::Zeroizing::new(b"hello".to_vec()),
                protected: true,
            }),
        });
        let id = e.uuid;
        db.add_entry(g, e);
        db.edit_entry(id, |e| e.set(fields::PASSWORD, "second", true));

        let key = pw("master");
        let bytes = kdbx::write(&db, &key).unwrap();
        let back = kdbx::read(&bytes, &key).unwrap();
        assert_eq!(back.settings.cipher, cipher);
        let e = back.root.entry(id).unwrap();
        assert_eq!(e.title(), "Example <&> \"quoted\"");
        assert_eq!(e.get(fields::PASSWORD), "second");
        assert_eq!(e.history.len(), 1);
        assert_eq!(e.history[0].get(fields::PASSWORD), "p@ss wörd ✓");
        assert_eq!(e.get("OTP"), "otpauth://totp/x");
        assert_eq!(&e.attachments[0].binary.data[..], b"hello");
        assert_eq!(back.entry_path(id).unwrap(), "/Internet/Example <&> \"quoted\"");

        assert!(matches!(
            kdbx::read(&bytes, &pw("nope")),
            Err(Error::InvalidCredentials)
        ));
    }
}

#[test]
fn upgrade_kdbx3_to_kdbx4_preserves_content() {
    let key = pw("masterpw");
    let mut db = kdbx::open(&data("ProtectedStrings.kdbx"), &key).unwrap();
    db.settings.kdf = fast_kdf();
    let bytes = kdbx::write(&db, &key).unwrap();
    let back = kdbx::read(&bytes, &key).unwrap();
    assert_eq!(back.source_version.unwrap(), (4, 1));
    let e = &back.root.entries[0];
    assert_eq!(e.get(fields::PASSWORD), "ProtectedPassword");
    assert_eq!(e.get("TestProtected"), "ABC");
}

#[test]
fn reencode_format400_and_keep_attachment() {
    let key = pw("t");
    let mut db = kdbx::open(&data("Format400.kdbx"), &key).unwrap();
    db.settings.kdf = fast_kdf();
    let back = kdbx::read(&kdbx::write(&db, &key).unwrap(), &key).unwrap();
    assert_eq!(&back.root.entries[0].attachments[0].binary.data[..], b"Format400\n");
}

#[test]
fn tampering_is_detected() {
    let mut db = Database::new("T");
    db.settings.kdf = fast_kdf();
    let key = pw("k");
    let bytes = kdbx::write(&db, &key).unwrap();
    // Flip one bit in the header, then one in the payload.
    for pos in [20usize, bytes.len() - 40] {
        let mut b = bytes.clone();
        b[pos] ^= 1;
        assert!(kdbx::read(&b, &key).is_err(), "tampering at {pos} not detected");
    }
}

#[test]
fn hostile_kdf_parameters_rejected() {
    let mut db = Database::new("T");
    db.settings.kdf = Kdf::Argon2 {
        id: true,
        salt: vec![0; 32],
        memory: 64 * 1024 * 1024 * 1024,
        iterations: 1,
        parallelism: 1,
        version: 0x13,
    };
    assert!(matches!(kdbx::write(&db, &pw("x")), Err(Error::KdfBounds(_))));
}

#[test]
fn atomic_save_and_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.kdbx");
    let mut db = Database::new("Saved");
    db.settings.kdf = fast_kdf();
    let key = pw("k");
    kdbx::save(&db, &path, &key).unwrap();
    kdbx::save(&db, &path, &key).unwrap();
    assert_eq!(kdbx::open(&path, &key).unwrap().meta.name, "Saved");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let leftovers = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(leftovers, 1);
}
