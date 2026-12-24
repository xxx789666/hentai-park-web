//! 备份约定的对照测试。只使用强制加密改动之前就已存在的公开接口，
//! 因此同一份测试可以放到改动前的源码上运行，用来对照改动前后的行为。全部使用演示数据。

use flate2::{read::MultiGzDecoder, write::GzEncoder, Compression};
use park_storage::backup::{save, DecodedBackup, Scope};
use park_storage::recovery;
use rusqlite::Connection;
use std::io::{Read, Write};
use std::path::Path;

const TITLE: &str = "demo-library-title-MARK-L0G4";
/// 演示用的备份口令。
const SECRET: &str = "demo-backup-secret";
const STAMP: &str = "20260101_000000";

fn library(root: &Path) -> Connection {
    park_storage::privacy::install(vec![7; 32]).expect("demo device key");
    std::fs::create_dir_all(root).unwrap();
    let db = Connection::open(root.join("park.db")).expect("database");
    db.execute_batch(park_storage::SCHEMA).expect("schema");
    db
}

fn favorite(db: &Connection) {
    db.execute(
        "INSERT INTO works(source,id,title,json,favorite) VALUES('demo','w1',?1,json_object('title',?1),1)",
        [TITLE],
    )
    .unwrap();
}

fn favorites(db: &Connection) -> i64 {
    db.query_row("SELECT count(*) FROM works WHERE favorite", [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn import(root: &Path, db: &mut Connection, decoded: DecodedBackup) {
    let mut plan = decoded.portable(root, |_, _| Ok(Vec::new())).unwrap();
    let files = std::mem::take(&mut plan.files);
    let cookies = std::mem::take(&mut plan.cookies);
    recovery::apply(root, db, files, cookies, None, |tx| {
        plan.merge(tx, || false)?;
        Ok(())
    })
    .unwrap();
}

#[test]
fn manual_export_without_a_password_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("app");
    let db = library(&root);
    favorite(&db);
    let out = dir.path().join("out");
    for secret in [None, Some("")] {
        let result = save(
            &db,
            &root,
            &out,
            STAMP,
            Scope::Manual,
            true,
            true,
            true,
            secret,
            || false,
        );
        if let Ok(name) = &result {
            let raw = std::fs::read(out.join(name)).unwrap();
            let mut text = String::new();
            let readable = MultiGzDecoder::new(raw.as_slice())
                .read_to_string(&mut text)
                .is_ok()
                && text.contains(TITLE);
            panic!(
                "manual export without a password wrote {name}: {} bytes starting with {:02x?}; \
                 it is a plain gzip archive in which the library can be read: {readable}",
                raw.len(),
                &raw[..2]
            );
        }
        let left = std::fs::read_dir(&out).map(|entries| entries.count());
        assert_eq!(left.unwrap_or(0), 0, "a file was left in the output folder");
    }
}

#[test]
fn legacy_plaintext_backup_is_not_imported_without_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("app");
    let mut db = library(&root);
    let file = dir.path().join("old.parkbak");
    let document = serde_json::json!({
        "format": "parkbak", "version": 1, "createdAt": 1, "origin": "manual",
        "library": {"works": [
            {"source": "demo", "id": "w1", "favorite": true, "item": {"title": TITLE}},
        ]},
    });
    let mut encoder = GzEncoder::new(
        std::fs::File::create(&file).unwrap(),
        Compression::default(),
    );
    encoder.write_all(document.to_string().as_bytes()).unwrap();
    encoder.finish().unwrap();
    let original = std::fs::read(&file).unwrap();

    if let Ok(decoded) = DecodedBackup::open(&file, None, || false) {
        import(&root, &mut db, decoded);
        panic!(
            "an unencrypted legacy backup was imported without any confirmation: \
             the library went from 0 to {} favorite(s)",
            favorites(&db)
        );
    }
    assert_eq!(favorites(&db), 0);
    assert_eq!(std::fs::read(&file).unwrap(), original);
}

/// 对照：加密导出与恢复在改动前后都成立。
#[test]
fn password_export_restores_with_the_same_password() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let db = library(&source);
    favorite(&db);
    let out = dir.path().join("out");
    let name = save(
        &db,
        &source,
        &out,
        STAMP,
        Scope::Manual,
        true,
        true,
        true,
        Some(SECRET),
        || false,
    )
    .unwrap();
    let file = out.join(name);
    let raw = std::fs::read(&file).unwrap();
    assert_eq!(&raw[..8], b"HPENC001");

    let target = dir.path().join("target");
    let mut restored = library(&target);
    assert!(DecodedBackup::open(&file, Some("another-demo-secret"), || false).is_err());
    assert_eq!(favorites(&restored), 0);
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    import(&target, &mut restored, decoded);
    assert_eq!(favorites(&restored), 1);
    assert_eq!(std::fs::read(&file).unwrap(), raw);
}
