//! 备份的导出范围、强制加密、旧明文确认与恢复。全部使用演示数据。

use super::envelope::{self, Legacy};
use super::*;
use crate::recovery;
use crate::testkit::*;
use flate2::{read::MultiGzDecoder, write::GzEncoder, Compression};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;

/// 演示用的备份口令。
const SECRET: &str = "demo-backup-secret";
const STAMP: &str = "20260101_000000";
const OLD_TITLE: &str = "旧备份里的作品";

fn export(store: &Store, dir: &Path, scope: Scope, secret: Option<&str>) -> Result<PathBuf> {
    save_declared(
        &store.db,
        store.root(),
        dir,
        STAMP,
        scope,
        true,
        true,
        true,
        secret,
        declared,
        || false,
    )
    .map(|name| dir.join(name))
}

fn export_desktop(
    store: &Store,
    dir: &Path,
    scope: Scope,
    secret: Option<&str>,
) -> Result<PathBuf> {
    save_desktop(
        &store.db,
        store.root(),
        dir,
        STAMP,
        scope,
        true,
        true,
        true,
        &desktop_registry(),
        secret,
        || false,
    )
    .map(|name| dir.join(name))
}

/// 停用之前的核心写出的含凭据备份。公开的导出入口都不再接受这个范围，这里直接用底下的写出函数，
/// 经过同一个信封、同一段编码和发布之前的回读。`desktop` 是桌面宿主的站点登记表，`None` 是移动端布局。
pub(crate) fn old_credentials(
    store: &Store,
    dir: &Path,
    desktop: Option<&Object>,
) -> Result<PathBuf> {
    use super::{archive, encode::Sites, rows::Layout};
    let root = store.root();
    archive::ready(root)?;
    let snapshot = desktop
        .map(|installed| super::desktop::snapshot(root, installed, true))
        .transpose()?;
    // 含凭据的范围不查询站点声明。
    let mut plain = |_: &str, _: &str| Ok(None);
    let layout = if desktop.is_some() {
        Layout::Desktop
    } else {
        Layout::Portable
    };
    archive::persist(
        dir,
        STAMP,
        Some(SECRET),
        layout,
        |file| {
            envelope::write(file, Scope::WithCredentials, Some(SECRET), |out| {
                super::encode::write_sections(
                    &store.db,
                    root,
                    out,
                    Scope::WithCredentials,
                    true,
                    true,
                    true,
                    archive::now_ms()? as u128,
                    || false,
                    match &snapshot {
                        Some(snapshot) => Sites::Desktop(snapshot),
                        None => Sites::Mobile(&mut plain),
                    },
                )
            })
        },
        &|| false,
    )
    .map(|(name, _)| dir.join(name))
}

/// 认证并解压后的归档正文。
fn contents(path: &Path, secret: Option<&str>) -> String {
    let reader = envelope::open(path, secret, Legacy::Reject, &|| false).expect("backup opens");
    let mut text = String::new();
    MultiGzDecoder::new(reader)
        .read_to_string(&mut text)
        .expect("gzip");
    text
}

/// 旧版本在不设口令时写出的归档：没有信封的 gzip。
fn legacy_plaintext(store: &Store, scope: Scope, path: &Path) {
    let mut file = fs::File::create(path).unwrap();
    super::encode::write_at(
        &store.db,
        store.root(),
        &mut file,
        scope,
        true,
        true,
        true,
        1_700_000_000_000,
        &mut |key, digest| declared(key, digest),
        || false,
    )
    .unwrap();
}

fn sealed_document(dir: &Path, name: &str, document: &Value, scope: Scope) -> PathBuf {
    install_key();
    let path = dir.join(name);
    let mut file = fs::File::create(&path).unwrap();
    let secret = (scope != Scope::Automatic).then_some(SECRET);
    envelope::write(&mut file, scope, secret, |writer| {
        let mut encoder = GzEncoder::new(writer, Compression::default());
        encoder.write_all(document.to_string().as_bytes())?;
        encoder.finish()?;
        Ok(())
    })
    .unwrap();
    path
}

fn restore(
    target: &mut Store,
    decoded: DecodedBackup,
    browser: &Browser,
) -> std::result::Result<(), recovery::Error> {
    let root = target.root().to_owned();
    let mut plan = decoded.portable(&root, |_, _| Ok(vec![SITE_HOST.to_owned()]))?;
    let files = std::mem::take(&mut plan.files);
    let cookies = std::mem::take(&mut plan.cookies);
    recovery::apply(&root, &mut target.db, files, cookies, Some(browser), |tx| {
        plan.merge(tx, || false)?;
        Ok(())
    })
}

fn titles(store: &Store) -> Vec<String> {
    store
        .db
        .prepare("SELECT title FROM works WHERE favorite ORDER BY id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap()
}

fn names(dir: &Path) -> Vec<String> {
    files(dir).into_keys().collect()
}

/// 文件全部字节的 SHA-256。直接计算，不经过被测的 `inspect`。
fn sha(path: &Path) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(fs::read(path).unwrap()).into()
}

#[test]
fn export_without_a_password_fails_and_leaves_no_file() {
    for desktop in [false, true] {
        let store = if desktop {
            Store::desktop()
        } else {
            Store::mobile()
        };
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("backups");
        let before = store.state();
        for scope in [Scope::Manual, Scope::WithCredentials] {
            for secret in [None, Some("")] {
                let result = if desktop {
                    export_desktop(&store, &dir, scope, secret)
                } else {
                    export(&store, &dir, scope, secret)
                };
                if let Ok(path) = &result {
                    let bytes = fs::read(path).unwrap();
                    panic!(
                        "export without a password wrote {} bytes starting with {:02x?}",
                        bytes.len(),
                        &bytes[..2]
                    );
                }
                assert!(matches!(result, Err(Error::Invalid)));
                assert_eq!(
                    names(&dir),
                    Vec::<String>::new(),
                    "output or temporary files left behind"
                );
            }
        }
        assert_eq!(before, store.state(), "a failed export changed the store");
    }
}

#[test]
fn password_export_is_encrypted_and_restores_with_the_same_password() {
    let store = Store::mobile();
    let out = tempfile::tempdir().unwrap();
    let file = export(&store, out.path(), Scope::Manual, Some(SECRET)).unwrap();
    assert_eq!(
        names(out.path()),
        vec![format!("hentaipark_{STAMP}.parkbak")]
    );
    let raw = fs::read(&file).unwrap();
    assert_eq!(&raw[..8], b"HPENC001");
    assert_eq!((raw[8], raw[9]), (1, 1));
    assert_eq!(kind(&file).unwrap(), Kind::Password);
    assert_eq!(
        leaked(&raw, &[MARK_TITLE, MARK_SETTING, "parkbak", "演示分类"]),
        Vec::<&str>::new(),
        "the encrypted file shows its content"
    );
    let text = contents(&file, Some(SECRET));
    assert!(text.contains(MARK_TITLE) && text.contains(MARK_SETTING));

    let mut target = Store::empty();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(titles(&target), vec![MARK_TITLE.to_owned()]);
    let settings: Value =
        serde_json::from_slice(&fs::read(target.root().join("settings.json")).unwrap()).unwrap();
    assert_eq!(settings["proxy"], MARK_SETTING);
    assert!(!target.root().join("backup_restore.json").exists());
    assert_eq!(
        fs::read(&file).unwrap(),
        raw,
        "restoring changed the backup"
    );

    assert!(matches!(
        DecodedBackup::open(&file, Some("another-demo-secret"), || false),
        Err(Error::Invalid)
    ));
}

#[test]
fn desktop_password_export_is_encrypted_and_restores() {
    let store = Store::desktop();
    let out = tempfile::tempdir().unwrap();
    let file = export_desktop(&store, out.path(), Scope::Manual, Some(SECRET)).unwrap();
    let raw = fs::read(&file).unwrap();
    assert_eq!(&raw[..8], b"HPENC001");
    assert_eq!(kind(&file).unwrap(), Kind::Password);
    assert_eq!(
        leaked(&raw, &[MARK_TITLE, MARK_SETTING, "parkbak"]),
        Vec::<&str>::new()
    );
    let mut target = Store::empty_desktop();
    let root = target.root().to_owned();
    let mut plan = DecodedBackup::open(&file, Some(SECRET), || false)
        .unwrap()
        .desktop(&root, &desktop_registry())
        .unwrap();
    let files = std::mem::take(&mut plan.files);
    recovery::apply(
        &root,
        &mut target.db,
        files,
        Default::default(),
        None,
        |tx| {
            plan.merge(tx, || false)?;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(titles(&target), vec![MARK_TITLE.to_owned()]);
    assert_eq!(fs::read(&file).unwrap(), raw);
}

/// 归档正文里与凭据有关的字段都不存在，而不只是标记字符串碰巧没出现。
fn assert_no_credential_sections(text: &str) {
    let document: Value = serde_json::from_str(text).unwrap();
    let sources = document["sources"].as_object().expect("sources section");
    assert!(!sources.contains_key("cookies"), "cookie jars exported");
    assert!(!sources.contains_key("data"), "site private data exported");
    for (key, options) in sources["settings"].as_object().unwrap() {
        for field in ["siteRequestHeaders", "managedAccount", "siteCookieImport"] {
            assert!(options.get(field).is_none(), "{key}.{field} exported");
        }
    }
}

#[test]
fn backups_hold_no_credentials_unless_the_credentials_scope_is_chosen() {
    let mobile = Store::mobile();
    let desktop = Store::desktop();
    let out = tempfile::tempdir().unwrap();
    let manual = export(&mobile, &out.path().join("m"), Scope::Manual, Some(SECRET)).unwrap();
    let automatic = out.path().join("a").join(
        automatic_if_due_declared(
            &mobile.db,
            mobile.root(),
            &out.path().join("a"),
            STAMP,
            declared,
            || false,
        )
        .unwrap()
        .expect("automatic backup is due"),
    );
    let desktop_manual = export_desktop(
        &desktop,
        &out.path().join("dm"),
        Scope::Manual,
        Some(SECRET),
    )
    .unwrap();
    let desktop_automatic = out.path().join("da").join(
        automatic_desktop_if_due(
            &desktop.db,
            desktop.root(),
            &out.path().join("da"),
            STAMP,
            &desktop_registry(),
            || false,
        )
        .unwrap()
        .expect("automatic backup is due"),
    );
    for (name, file, secret, origin) in [
        ("manual", &manual, Some(SECRET), "manual"),
        ("automatic", &automatic, None, "automatic"),
        ("desktop manual", &desktop_manual, Some(SECRET), "manual"),
        ("desktop automatic", &desktop_automatic, None, "automatic"),
    ] {
        let raw = fs::read(file).unwrap();
        assert_eq!(&raw[..8], b"HPENC001", "{name}");
        let text = contents(file, secret);
        assert_eq!(
            leaked(text.as_bytes(), &CREDENTIAL_MARKS),
            Vec::<&str>::new(),
            "{name} backup holds credentials"
        );
        assert_no_credential_sections(&text);
        // 归档不是空的：书库、应用设置和普通的站点设置都在。
        let document: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(document["origin"], origin, "{name}");
        assert!(text.contains(MARK_TITLE), "{name} lost the library");
        assert_eq!(document["settings"]["proxy"], MARK_SETTING, "{name}");
        assert_eq!(
            document["sources"]["settings"][SITE]["quality"], "high",
            "{name}"
        );
    }
    assert_eq!(kind(&automatic).unwrap(), Kind::Device);
    assert_eq!(kind(&desktop_automatic).unwrap(), Kind::Device);
}

#[test]
fn an_existing_credentials_backup_is_encrypted_and_carries_the_session() {
    let out = tempfile::tempdir().unwrap();
    let mobile = Store::mobile();
    let file = old_credentials(&mobile, out.path(), None).unwrap();
    let raw = fs::read(&file).unwrap();
    assert_eq!(
        leaked(&raw, &CREDENTIAL_MARKS),
        Vec::<&str>::new(),
        "credentials are readable in the encrypted file"
    );
    let text = contents(&file, Some(SECRET));
    for marker in [
        MARK_TOKEN,
        MARK_PRIVATE,
        MARK_MANAGED,
        MARK_HEADER,
        MARK_COOKIE,
        MARK_SHARED_COOKIE,
        MARK_PENDING,
    ] {
        assert!(text.contains(marker), "{marker} is missing");
    }
    // 一次性的 Cookie 导入框在任何范围都不导出。
    assert!(!text.contains(MARK_IMPORT));

    let desktop = Store::desktop();
    let dir = out.path().join("desktop");
    let file = old_credentials(&desktop, &dir, Some(&desktop_registry())).unwrap();
    assert_eq!(
        leaked(&fs::read(&file).unwrap(), &CREDENTIAL_MARKS),
        Vec::<&str>::new()
    );
    let text = contents(&file, Some(SECRET));
    for marker in [
        MARK_TOKEN,
        MARK_PRIVATE,
        MARK_MANAGED,
        MARK_HEADER,
        MARK_COOKIE,
    ] {
        assert!(text.contains(marker), "desktop: {marker} is missing");
    }
    assert!(!text.contains(MARK_IMPORT));
}

const MARK_PROXY: &str = "demo-fake-proxy-MARK-X4A9";

/// 带账号和口令的演示代理地址。用拼接生成，避免在源码里写出完整的地址。
fn credentialed_proxy(host: &str) -> String {
    [
        "http",
        "://",
        "demo-user",
        ":",
        MARK_PROXY,
        "@",
        host,
        ":8080",
    ]
    .concat()
}

fn settings_on_disk(root: &Path) -> Value {
    serde_json::from_slice(&fs::read(root.join("settings.json")).unwrap()).unwrap()
}

/// 配置文件是明文。带账号的代理地址保存时被拒绝，配置文件一个字节都不变；
/// 不带账号的地址照常保存。
#[test]
fn a_proxy_address_with_an_account_is_refused_on_save() {
    let store = Store::mobile();
    let root = store.root();
    let before = store.state();
    let address = credentialed_proxy("proxy.example");
    assert!(matches!(
        set_preferences(root, [("proxy".to_owned(), json!(address))]),
        Err(Error::Invalid)
    ));
    // 同一次调用里的其他设置也不写入。
    assert!(matches!(
        set_preferences(
            root,
            [
                ("themeMode".to_owned(), json!(1)),
                ("proxy".to_owned(), json!(address)),
            ]
        ),
        Err(Error::Invalid)
    ));
    assert_eq!(before, store.state(), "a refused save changed the store");
    assert_eq!(plaintext_residue(root, &[MARK_PROXY]), Vec::<String>::new());
    set_preferences(root, [("proxy".to_owned(), json!("proxy.example:8080"))]).unwrap();
    assert_eq!(settings_on_disk(root)["proxy"], "proxy.example:8080");
    set_preferences(root, [("proxy".to_owned(), json!(""))]).unwrap();
    assert_eq!(settings_on_disk(root)["proxy"], "");
}

/// `http://` 代理不能保存，配置文件一个字节都不变。
#[test]
fn an_http_proxy_address_is_refused_on_save() {
    let store = Store::mobile();
    let root = store.root();
    let before = store.state();
    assert!(matches!(
        set_preferences(
            root,
            [("proxy".to_owned(), json!("http://proxy.example:8080"))]
        ),
        Err(Error::Invalid)
    ));
    assert_eq!(before, store.state(), "a refused save changed the store");
    set_preferences(
        root,
        [("proxy".to_owned(), json!("https://proxy.example:8080"))],
    )
    .unwrap();
    assert_eq!(
        settings_on_disk(root)["proxy"],
        "https://proxy.example:8080"
    );
}

/// 旧版本已经保存在本机的带账号地址：不改写、不删除，原样再次提交不算新的保存，
/// 别的设置照常写入；换成另一个带账号的地址仍被拒绝。任何范围的备份都不导出它。
#[test]
fn an_existing_credentialed_proxy_is_kept_locally_and_left_out_of_every_backup() {
    for desktop in [false, true] {
        let store = if desktop {
            Store::desktop()
        } else {
            Store::mobile()
        };
        let root = store.root();
        let address = credentialed_proxy("proxy.example");
        let mut settings = settings_on_disk(root);
        settings["proxy"] = json!(address);
        fs::write(root.join("settings.json"), settings.to_string()).unwrap();

        set_preferences(
            root,
            [
                ("proxy".to_owned(), json!(address)),
                ("autoBackupKeep".to_owned(), json!(2)),
            ],
        )
        .unwrap();
        assert_eq!(settings_on_disk(root)["proxy"], json!(address));
        assert_eq!(settings_on_disk(root)["autoBackupKeep"], 2);
        assert!(matches!(
            set_preferences(
                root,
                [(
                    "proxy".to_owned(),
                    json!(credentialed_proxy("other.example"))
                )]
            ),
            Err(Error::Invalid)
        ));
        assert_eq!(settings_on_disk(root)["proxy"], json!(address));

        let out = tempfile::tempdir().unwrap();
        let mut archives = Vec::new();
        for (name, scope) in [("m", Scope::Manual), ("c", Scope::WithCredentials)] {
            let dir = out.path().join(name);
            let file = match (scope == Scope::WithCredentials, desktop) {
                (true, true) => old_credentials(&store, &dir, Some(&desktop_registry())),
                (true, false) => old_credentials(&store, &dir, None),
                (false, true) => export_desktop(&store, &dir, scope, Some(SECRET)),
                (false, false) => export(&store, &dir, scope, Some(SECRET)),
            }
            .unwrap();
            archives.push((file, Some(SECRET)));
        }
        let dir = out.path().join("a");
        let name = if desktop {
            automatic_desktop_if_due(&store.db, root, &dir, STAMP, &desktop_registry(), || false)
        } else {
            automatic_if_due(&store.db, root, &dir, STAMP, || false)
        }
        .unwrap()
        .expect("automatic backup is due");
        archives.push((dir.join(name), None));
        for (file, secret) in archives {
            let text = contents(&file, secret);
            assert!(!leaks(text.as_bytes(), MARK_PROXY), "{file:?}");
            let document: Value = serde_json::from_str(&text).unwrap();
            let exported = document["settings"].as_object().expect("settings section");
            assert!(!exported.contains_key("proxy"), "{file:?}");
            // 其余设置照常导出。
            assert!(exported.contains_key("themeMode"), "{file:?}");
        }
        // 导出不改动本机的值。
        assert_eq!(settings_on_disk(root)["proxy"], json!(address));
    }
}

/// 备份里带着带账号的代理地址（旧版本导出的，或别人给的文件）：恢复时跳过这一项而不是整体失败，
/// 本机原有的代理设置保持原样，其余设置照常恢复，带账号的地址不落盘。
#[test]
fn restoring_a_backup_skips_a_credentialed_proxy_and_keeps_the_local_one() {
    let out = tempfile::tempdir().unwrap();
    let address = credentialed_proxy("proxy.example");
    let document = |theme: Value| {
        json!({"format": "parkbak", "version": 1, "createdAt": 1, "origin": "manual",
            "settings": {"proxy": address, "themeMode": theme, "gridColumns": 4}})
    };
    // 移动端与 Apple 布局。
    let file = sealed_document(out.path(), "m.parkbak", &document(json!(1)), Scope::Manual);
    assert!(contents(&file, Some(SECRET)).contains(MARK_PROXY));
    let mut target = Store::mobile();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    let settings = settings_on_disk(target.root());
    assert_eq!(
        settings["proxy"], MARK_SETTING,
        "the local proxy was replaced"
    );
    assert_eq!(settings["themeMode"], 1);
    assert_eq!(settings["gridColumns"], 4);
    assert_eq!(residue(target.root(), &[MARK_PROXY]), Vec::<String>::new());

    // 本机原来没有代理设置时，恢复后仍然没有。
    let mut empty = Store::empty();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut empty, decoded, &Browser::default()).unwrap();
    let settings = settings_on_disk(empty.root());
    assert!(settings.get("proxy").is_none());
    assert_eq!(settings["gridColumns"], 4);
    assert_eq!(residue(empty.root(), &[MARK_PROXY]), Vec::<String>::new());

    // 桌面布局。
    let file = sealed_document(
        out.path(),
        "d.parkbak",
        &document(json!("light")),
        Scope::Manual,
    );
    let mut target = Store::desktop();
    let root = target.root().to_owned();
    let mut plan = DecodedBackup::open(&file, Some(SECRET), || false)
        .unwrap()
        .desktop(&root, &desktop_registry())
        .unwrap();
    let files = std::mem::take(&mut plan.files);
    recovery::apply(
        &root,
        &mut target.db,
        files,
        Default::default(),
        None,
        |tx| {
            plan.merge(tx, || false)?;
            Ok(())
        },
    )
    .unwrap();
    let settings = settings_on_disk(&root);
    assert_eq!(settings["proxy"], MARK_SETTING);
    assert_eq!(settings["themeMode"], "light");
    assert_eq!(residue(&root, &[MARK_PROXY]), Vec::<String>::new());
}

/// 备份里带着 `http://` 代理：恢复时跳过这一项，本机原有的代理设置保持原样。
#[test]
fn restoring_a_backup_skips_an_http_proxy_and_keeps_the_local_one() {
    let out = tempfile::tempdir().unwrap();
    let address = "http://proxy.example:8080";
    let document = |theme: Value| {
        json!({"format": "parkbak", "version": 1, "createdAt": 1, "origin": "manual",
            "settings": {"proxy": address, "themeMode": theme, "gridColumns": 4}})
    };
    let file = sealed_document(out.path(), "m.parkbak", &document(json!(1)), Scope::Manual);
    let mut target = Store::mobile();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    let settings = settings_on_disk(target.root());
    assert_eq!(
        settings["proxy"], MARK_SETTING,
        "the local proxy was replaced"
    );
    assert_eq!(settings["themeMode"], 1);
    assert_eq!(settings["gridColumns"], 4);

    let mut empty = Store::empty();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut empty, decoded, &Browser::default()).unwrap();
    let settings = settings_on_disk(empty.root());
    assert!(settings.get("proxy").is_none());
    assert_eq!(settings["gridColumns"], 4);

    let file = sealed_document(
        out.path(),
        "d.parkbak",
        &document(json!("light")),
        Scope::Manual,
    );
    let mut target = Store::desktop();
    let root = target.root().to_owned();
    let mut plan = DecodedBackup::open(&file, Some(SECRET), || false)
        .unwrap()
        .desktop(&root, &desktop_registry())
        .unwrap();
    let files = std::mem::take(&mut plan.files);
    recovery::apply(
        &root,
        &mut target.db,
        files,
        Default::default(),
        None,
        |tx| {
            plan.merge(tx, || false)?;
            Ok(())
        },
    )
    .unwrap();
    let settings = settings_on_disk(&root);
    assert_eq!(settings["proxy"], MARK_SETTING);
    assert_eq!(settings["themeMode"], "light");
}

/// 各种写法的代理地址：（说明，地址，能否保存并用来连线，连接端是否解析出账号或口令）。
/// 地址用拼接生成，源码里不出现完整的带账号地址；主机用 localhost，不是邮箱的形状。
fn proxy_forms() -> Vec<(&'static str, String, bool, bool)> {
    let account = ["demo-user", ":", MARK_PROXY, "@", "localhost:8080"].concat();
    let form = |parts: &[&str]| parts.concat();
    vec![
        (
            "plain http account",
            form(&["http://", &account]),
            false,
            true,
        ),
        (
            "plain https account",
            form(&["https://", &account]),
            false,
            true,
        ),
        // 协议后面多写斜线：按分隔符切字串看不到账号，连接端却解析得出来。
        ("extra slash", form(&["https:///", &account]), false, true),
        (
            "two extra slashes",
            form(&["https:////", &account]),
            false,
            true,
        ),
        ("no scheme", account.clone(), false, true),
        (
            "mixed-case http scheme",
            form(&["HtTp://", &account]),
            false,
            true,
        ),
        (
            "mixed-case scheme with an extra slash",
            form(&["hTTpS:///", &account]),
            false,
            true,
        ),
        (
            "user only",
            form(&["https://", "demo-user", "@", "localhost"]),
            false,
            true,
        ),
        // 账号是空的：连接端不会带上账号，仍然按不安全处理，宁可多拒绝。
        (
            "empty user",
            form(&["https://", "@", "localhost:8080"]),
            false,
            false,
        ),
        (
            "empty user and password",
            form(&["https://", ":", "@", "localhost:8080"]),
            false,
            false,
        ),
        (
            "empty user without a scheme",
            form(&["@", "localhost:8080"]),
            false,
            false,
        ),
        (
            "empty user with an extra slash",
            form(&["https:///", "@", "localhost:8080"]),
            false,
            false,
        ),
        (
            "empty user and password with an extra slash",
            form(&["https:///", ":", "@", "localhost:8080"]),
            false,
            false,
        ),
        (
            "empty user with two extra slashes and a mixed-case scheme",
            form(&["hTtPs:////", "@", "localhost:8080"]),
            false,
            false,
        ),
        // 原文里只要有 `@` 就不保存，不管它在路径、查询字串还是片段里。
        (
            "an at sign in the path",
            form(&["https://localhost:8080/", "@", "demo"]),
            false,
            false,
        ),
        (
            "an at sign in the query",
            form(&["https://localhost:8080/?demo=", "@"]),
            false,
            false,
        ),
        (
            "an at sign in the fragment",
            form(&["localhost:8080/#", "@"]),
            false,
            false,
        ),
        // 解析器会改写或丢掉的字符，一律拒绝。
        ("backslashes", form(&["https:\\\\", &account]), false, false),
        (
            "a tab inside",
            form(&["https:/\t/", &account]),
            false,
            false,
        ),
        (
            "a space inside",
            form(&["https://local host:8080"]),
            false,
            false,
        ),
        // 连接端解析不了的。
        ("no host", "https://".to_owned(), false, false),
        (
            "no host with a port",
            "https://:8080".to_owned(),
            false,
            false,
        ),
        (
            "an encoded at sign",
            form(&["https://demo-user%40", "localhost:8080"]),
            false,
            false,
        ),
        // 可以保存并用来连线的。
        ("empty", String::new(), true, false),
        ("blank", "   ".to_owned(), true, false),
        ("host and port", "localhost:8080".to_owned(), true, false),
        (
            "https",
            "https://proxy.example:8443".to_owned(),
            true,
            false,
        ),
        (
            "upper-case https scheme",
            "HTTPS://proxy.example:8443/".to_owned(),
            true,
            false,
        ),
        (
            "padded https",
            "  https://localhost:8080  ".to_owned(),
            true,
            false,
        ),
        // 全角空白与不换行空白也算前后的空白，与 iPhone 端先去掉空白的结论相同。
        (
            "padded with ideographic and no-break spaces",
            "\u{3000}https://localhost:8080\u{a0}".to_owned(),
            true,
            false,
        ),
        // 没写协议、开头是斜线：补上 `https://` 后等于多写斜线。iPhone 端也拒绝。
        (
            "no scheme, two leading slashes",
            "//localhost:8080".to_owned(),
            false,
            false,
        ),
        (
            "no scheme, one leading slash",
            "/localhost:8080".to_owned(),
            false,
            false,
        ),
        // 主机里有百分比编码：解析器会解开成 `proxy.example`，一律拒绝。iPhone 端也拒绝。
        (
            "a percent-encoded host",
            "https://proxy%2Eexample:8443".to_owned(),
            false,
            false,
        ),
        ("the demo marker", MARK_SETTING.to_owned(), true, false),
        // 不能用来连线的：非 HTTPS、多斜线、端口 0、路径或查询。
        ("http", "http://localhost:8080".to_owned(), false, false),
        (
            "upper-case http scheme",
            "HTTP://localhost:8080/".to_owned(),
            false,
            false,
        ),
        (
            "mixed-case http without an account",
            "HtTp://localhost:8080".to_owned(),
            false,
            false,
        ),
        (
            "extra slash without an account",
            "https:///localhost:8080".to_owned(),
            false,
            false,
        ),
        (
            "http extra slash without an account",
            "http:///localhost:8080".to_owned(),
            false,
            false,
        ),
        (
            "padded http",
            "  http://localhost:8080  ".to_owned(),
            false,
            false,
        ),
        ("port zero", "https://localhost:0".to_owned(), false, false),
        (
            "a scheme the connection side does not support",
            "socks5://localhost:8080".to_owned(),
            false,
            false,
        ),
        (
            "a query string",
            "https://localhost:8080/?demo=1".to_owned(),
            false,
            false,
        ),
        (
            "a path",
            "https://localhost:8080/demo".to_owned(),
            false,
            false,
        ),
    ]
}

/// 判断和连接端用同一个解析函数。每一种写法都同时核对两件事：判断的结果，
/// 以及连接端从同一段文本解析出来的账号和口令。判断为可以保存的地址，连接端一定解析得出来、
/// 而且不带账号。原文里有 `@` 的一律不可以保存，不看它落在哪一段。
#[test]
fn the_proxy_judgement_agrees_with_what_the_connection_side_parses() {
    let forms = proxy_forms();
    // 两种空账号的写法都在里面：协议后面多写斜线与否，结论相同。
    for address in ["https://@localhost:8080", "https:///@localhost:8080"] {
        assert!(
            forms
                .iter()
                .any(|(_, form, storable, _)| form == address && !storable),
            "{address} is not covered"
        );
    }
    for (name, address, storable, account) in forms {
        if address.contains('@') {
            assert!(!storable, "{name}: an at sign in a storable address");
        }
        let parsed = proxy_url(&address);
        let seen = matches!(
            &parsed,
            Ok(Some(url)) if !url.username().is_empty() || url.password().is_some()
        );
        assert_eq!(seen, account, "{name}: connection-side account");
        assert_eq!(proxy_storable(&address), storable, "{name}: judgement");
        assert_eq!(proxy_usable(&address), storable, "{name}: usable");
        if storable {
            assert!(parsed.is_ok() && !seen, "{name}: judged storable");
        }
        if seen {
            assert!(!storable, "{name}: an account the connection would send");
            // 对照：连接端拿到的确实是演示账号。
            let url = parsed.unwrap().unwrap();
            assert_eq!(url.username(), "demo-user", "{name}");
            assert_eq!(url.host_str(), Some("localhost"), "{name}");
        }
    }
}

/// 不能保存的写法：保存被拒绝而且什么都不写，已经在本机的不进任何备份，备份里带来的在恢复时跳过。
#[test]
fn every_unsafe_proxy_form_is_refused_on_save_left_out_of_backups_and_skipped_on_restore() {
    let out = tempfile::tempdir().unwrap();
    for (index, (name, address, storable, _)) in proxy_forms().into_iter().enumerate() {
        let store = Store::mobile();
        let root = store.root();
        let before = store.state();
        let saved = set_preferences(
            root,
            [
                ("gridColumns".to_owned(), json!(3)),
                ("proxy".to_owned(), json!(address)),
            ],
        );
        if storable {
            saved.unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(settings_on_disk(root)["proxy"], json!(address), "{name}");
            continue;
        }
        assert!(matches!(saved, Err(Error::Invalid)), "{name} was saved");
        assert_eq!(
            before,
            store.state(),
            "{name}: a refused save changed the store"
        );

        // 旧版本留在本机的同一个值：不改写，原样再提交不算新的保存，任何范围的备份都不带它。
        let mut settings = settings_on_disk(root);
        settings["proxy"] = json!(address);
        fs::write(root.join("settings.json"), settings.to_string()).unwrap();
        set_preferences(
            root,
            [
                ("gridColumns".to_owned(), json!(3)),
                ("proxy".to_owned(), json!(address)),
            ],
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(settings_on_disk(root)["proxy"], json!(address), "{name}");
        // 用本机密钥加密的自动备份来核对，省去每种写法都派生一次口令密钥；
        // 手动和含凭据的范围走的是同一个过滤，由上面那个带账号地址的测试覆盖。
        let dir = out.path().join(format!("export-{index}"));
        let file = automatic_if_due(&store.db, root, &dir, STAMP, || false)
            .unwrap()
            .map(|file| dir.join(file))
            .expect("an automatic backup was due");
        let document: Value = serde_json::from_str(&contents(&file, None)).unwrap();
        let exported = document["settings"].as_object().unwrap();
        assert!(!exported.contains_key("proxy"), "{name} was exported");
        assert_eq!(exported["gridColumns"], 3, "{name}");
        assert_eq!(settings_on_disk(root)["proxy"], json!(address), "{name}");

        // 备份里带来的：跳过这一项，本机原有的代理保持原样，其余设置照常恢复。
        let document = json!({"format": "parkbak", "version": 1, "createdAt": 1,
            "origin": "automatic", "settings": {"proxy": address, "gridColumns": 4}});
        let file = sealed_document(
            out.path(),
            &format!("incoming-{index}.parkbak"),
            &document,
            Scope::Automatic,
        );
        let mut target = Store::mobile();
        let decoded = DecodedBackup::open(&file, None, || false).unwrap();
        restore(&mut target, decoded, &Browser::default()).unwrap();
        let restored = settings_on_disk(target.root());
        assert_eq!(
            restored["proxy"], MARK_SETTING,
            "{name} replaced the local proxy"
        );
        assert_eq!(restored["gridColumns"], 4, "{name}");
    }
}

/// 缺少口令的导出在任何磁盘操作之前被拒绝：原本不存在的目录仍然不存在，
/// 目录建不出来或站点目录读不了时报告的也是缺少口令，而不是途中的读写错误。
#[test]
fn export_without_a_password_touches_nothing_and_reports_the_missing_password_first() {
    let out = tempfile::tempdir().unwrap();
    let blocker = out.path().join("not-a-directory");
    fs::write(&blocker, b"demo").unwrap();
    for desktop in [false, true] {
        let store = if desktop {
            Store::desktop()
        } else {
            Store::mobile()
        };
        if desktop {
            // 站点目录不在时桌面快照会读取失败，用来确认口令检查先于读取。
            fs::remove_dir_all(store.root().join("source_state")).unwrap();
        }
        let before = store.state();
        for dir in [
            out.path().join("new").join("backups"),
            blocker.join("backups"),
        ] {
            for scope in [Scope::Manual, Scope::WithCredentials] {
                for secret in [None, Some("")] {
                    let result = if desktop {
                        export_desktop(&store, &dir, scope, secret)
                    } else {
                        export(&store, &dir, scope, secret)
                    };
                    assert!(
                        matches!(result, Err(Error::Invalid)),
                        "desktop={desktop}: reported {:?}",
                        result.err().map(|e| e.to_string())
                    );
                    assert!(!dir.exists(), "{dir:?} was created");
                }
            }
        }
        assert!(
            !out.path().join("new").exists(),
            "a parent directory was created"
        );
        assert_eq!(fs::read(&blocker).unwrap(), b"demo");
        assert_eq!(before, store.state());
        // 旧的流式入口没有口令参数，同样在读取之前拒绝。
        let mut sink = Vec::new();
        for scope in [Scope::Manual, Scope::WithCredentials] {
            assert!(matches!(
                write(
                    &store.db,
                    store.root(),
                    &mut sink,
                    scope,
                    true,
                    true,
                    true,
                    || { panic!("the encoder asked about cancellation before the password check") }
                ),
                Err(Error::Invalid)
            ));
        }
        assert!(sink.is_empty());
    }
}

#[test]
fn legacy_plaintext_backup_is_imported_only_after_confirmation() {
    let source = Store::mobile();
    source
        .db
        .execute(
            "INSERT INTO works(source,id,title,json,favorite) VALUES(?,'w2',?,?,1)",
            [SITE, OLD_TITLE, &json!({"title": OLD_TITLE}).to_string()],
        )
        .unwrap();
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    legacy_plaintext(&source, Scope::Manual, &file);
    let original = fs::read(&file).unwrap();
    assert!(
        original.starts_with(&[0x1f, 0x8b]),
        "fixture is a bare gzip archive"
    );
    assert_eq!(kind(&file).unwrap(), Kind::LegacyPlaintext);

    let mut target = Store::mobile();
    let before = target.state();
    // 原来的入口：有没有口令都拒绝，现有数据不变。
    for secret in [None, Some(SECRET), Some("")] {
        let refused = DecodedBackup::open(&file, secret, || false);
        assert!(
            matches!(refused, Err(Error::Invalid)),
            "legacy plaintext was opened without confirmation"
        );
        assert_eq!(before, target.state());
        assert_eq!(fs::read(&file).unwrap(), original);
    }
    // 取消发生在读取之前。
    assert!(matches!(
        DecodedBackup::open_legacy_plaintext(&file, &sha(&file), || true),
        Err(Error::Cancelled)
    ));
    assert_eq!(before, target.state());

    // 明确确认后的入口。
    let decoded = DecodedBackup::open_legacy_plaintext(&file, &sha(&file), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(
        titles(&target),
        vec![MARK_TITLE.to_owned(), OLD_TITLE.to_owned()]
    );
    assert!(!target.root().join("backup_restore.json").exists());
    // 原文件还在，内容和位置都没有变，目录里也没有多出别的文件。
    assert_eq!(fs::read(&file).unwrap(), original);
    assert_eq!(names(out.path()), vec!["old.parkbak".to_owned()]);
}

#[test]
fn encrypted_backups_are_not_accepted_by_the_legacy_route() {
    let source = Store::mobile();
    let out = tempfile::tempdir().unwrap();
    let manual = export(&source, &out.path().join("m"), Scope::Manual, Some(SECRET)).unwrap();
    let name = automatic_if_due(
        &source.db,
        source.root(),
        &out.path().join("a"),
        STAMP,
        || false,
    )
    .unwrap()
    .unwrap();
    let automatic = out.path().join("a").join(name);
    let target = Store::mobile();
    let before = target.state();
    for file in [&manual, &automatic] {
        let raw = fs::read(file).unwrap();
        assert!(matches!(
            DecodedBackup::open_legacy_plaintext(file, &sha(file), || false),
            Err(Error::Invalid)
        ));
        assert_eq!(fs::read(file).unwrap(), raw);
    }
    assert_eq!(before, target.state());
    // 加密备份照旧由原入口恢复，不需要额外确认。
    assert!(DecodedBackup::open(&manual, Some(SECRET), || false).is_ok());
    assert!(DecodedBackup::open(&automatic, None, || false).is_ok());
}

/// 损坏的旧明文归档在确认之后同样不会改动现有数据。
#[test]
fn damaged_legacy_plaintext_is_rejected_without_touching_the_store() {
    let source = Store::mobile();
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    legacy_plaintext(&source, Scope::Manual, &file);
    let original = fs::read(&file).unwrap();
    let target = Store::mobile();
    let before = target.state();
    let middle = original.len() / 2;
    let mut flipped = original.clone();
    flipped[middle] ^= 0x10;
    let wrong_format = {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(
                json!({"format": "other", "version": 1})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        encoder.finish().unwrap()
    };
    for (name, bytes) in [
        ("truncated", original[..middle].to_vec()),
        ("flipped", flipped),
        ("magic only", vec![0x1f, 0x8b]),
        ("wrong format", wrong_format),
    ] {
        fs::write(&file, &bytes).unwrap();
        assert!(
            DecodedBackup::open_legacy_plaintext(&file, &sha(&file), || false).is_err(),
            "{name} was accepted"
        );
        assert_eq!(before, target.state(), "{name}");
        assert_eq!(fs::read(&file).unwrap(), bytes, "{name} was rewritten");
    }
}

fn old_pica_backup() -> Value {
    json!({
        "format": "parkbak", "version": 1, "createdAt": 1, "origin": "manual",
        "sources": {
            "sources": [],
            "settings": {"pica": {"quality": "high"}},
            "data": {"pica": {
                "credentials": {"password": MARK_PASSWORD, "email": MARK_LOGIN},
                "name": MARK_DISPLAY,
                "token": MARK_TOKEN,
            }},
        },
    })
}

const RETIRED: [&str; 3] = [MARK_PASSWORD, MARK_LOGIN, MARK_DISPLAY];

/// 旧版本的含凭据备份里还带着哔咔的密码、邮箱和名称。恢复后它们不落盘，令牌保留。
#[test]
fn restoring_an_old_backup_does_not_bring_retired_fields_back() {
    let out = tempfile::tempdir().unwrap();
    // 移动端与 Apple 布局。
    let file = sealed_document(
        out.path(),
        "old.parkbak",
        &old_pica_backup(),
        Scope::WithCredentials,
    );
    assert!(contents(&file, Some(SECRET)).contains(MARK_PASSWORD));
    let mut target = Store::empty();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(residue(target.root(), &RETIRED), Vec::<String>::new());
    let state: Value = serde_json::from_slice(
        &crate::privacy::read(&target.root().join("source_state_pica.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        state["data"],
        json!({"credentials": {}, "token": MARK_TOKEN})
    );
    assert!(!target.root().join("backup_restore.json").exists());

    // 桌面布局。
    let mut target = Store::empty_desktop();
    let root = target.root().to_owned();
    let mut plan = DecodedBackup::open(&file, Some(SECRET), || false)
        .unwrap()
        .desktop(&root, &serde_json::Map::new())
        .unwrap();
    let files = std::mem::take(&mut plan.files);
    recovery::apply(
        &root,
        &mut target.db,
        files,
        Default::default(),
        None,
        |tx| {
            plan.merge(tx, || false)?;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(residue(&root, &RETIRED), Vec::<String>::new());
    let state: Value = serde_json::from_slice(
        &crate::privacy::read(&root.join("source_state").join("pica.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        state["store"],
        json!({"credentials": {}, "token": MARK_TOKEN})
    );

    // 旧明文归档走确认途径时同样处理。
    let legacy = out.path().join("plain.parkbak");
    let mut encoder = GzEncoder::new(fs::File::create(&legacy).unwrap(), Compression::default());
    encoder
        .write_all(old_pica_backup().to_string().as_bytes())
        .unwrap();
    encoder.finish().unwrap();
    let mut target = Store::empty();
    let decoded = DecodedBackup::open_legacy_plaintext(&legacy, &sha(&legacy), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(residue(target.root(), &RETIRED), Vec::<String>::new());
}

/// 本机仍有旧版本写出的、带退役字段的密文时，核心写出的含凭据备份里也不再出现这些字段。
#[test]
fn a_new_backup_never_exports_retired_fields() {
    let store = Store::mobile();
    let root = store.root();
    let path = root.join("source_state_pica.json");
    let legacy = json!({"data": {
        "credentials": {"password": MARK_PASSWORD, "email": MARK_LOGIN},
        "name": MARK_DISPLAY,
        "token": MARK_TOKEN,
    }, "settings": {}});
    fs::write(
        &path,
        crate::privacy::seal_with(&DEVICE_KEY, &path, legacy.to_string().as_bytes()),
    )
    .unwrap();
    let out = tempfile::tempdir().unwrap();
    let file = old_credentials(&store, out.path(), None).unwrap();
    let text = contents(&file, Some(SECRET));
    assert_eq!(leaked(text.as_bytes(), &RETIRED), Vec::<&str>::new());
    let document: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        document["sources"]["data"]["pica"],
        json!({"credentials": {}, "token": MARK_TOKEN})
    );
}

/// 更新间隔、在线游戏和在线搜索联想的开关属于这台设备，任何范围、任何布局都不写进备份。
#[test]
fn a_backup_never_holds_the_update_intervals_or_the_online_switches() {
    let (mobile, desktop) = (Store::mobile(), Store::desktop());
    let out = tempfile::tempdir().unwrap();
    for store in [&mobile, &desktop] {
        let path = store.root().join("settings.json");
        let mut settings = settings_on_disk(store.root());
        settings["libraryUpdateHours"] = 12.into();
        settings["subscriptionUpdateHours"] = 1.into();
        settings["onlineGames"] = true.into();
        settings["onlineSearchSuggestions"] = true.into();
        settings["gridColumns"] = 3.into();
        fs::write(path, settings.to_string()).unwrap();
    }
    for name in ["manual", "credentials"] {
        let (m, d) = (
            out.path().join(format!("m-{name}")),
            out.path().join(format!("d-{name}")),
        );
        let files = if name == "manual" {
            [
                export(&mobile, &m, Scope::Manual, Some(SECRET)),
                export_desktop(&desktop, &d, Scope::Manual, Some(SECRET)),
            ]
        } else {
            [
                old_credentials(&mobile, &m, None),
                old_credentials(&desktop, &d, Some(&desktop_registry())),
            ]
        };
        for file in files {
            let text = contents(&file.unwrap(), Some(SECRET));
            let document: Value = serde_json::from_str(&text).unwrap();
            let exported = document["settings"].as_object().unwrap();
            for switch in [
                "libraryUpdateHours",
                "subscriptionUpdateHours",
                "onlineGames",
                "onlineSearchSuggestions",
            ] {
                assert!(!exported.contains_key(switch), "{name}: {switch}");
            }
            assert_eq!(exported["gridColumns"], 3, "{name}");
        }
    }
}

/// 旧版本留下的明文自动备份没有认证，保留数清理不再计入它们，也不删除它们。
/// 这里把它们的创建时间写得比谁都新：要是还算数，就会占掉保留名额，把真正的自动备份挤出去删掉。
#[test]
fn legacy_plaintext_automatic_backups_are_kept_and_take_no_retention_slot() {
    let store = Store::mobile();
    let root = store.root();
    set_preferences(root, [("autoBackupKeep".to_owned(), json!(2))]).unwrap();
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    const FAR: u128 = 9_000_000_000_000;
    let legacy = [
        ("hentaipark_20200101_000000.parkbak", FAR),
        ("hentaipark_20200102_000000.parkbak", FAR + 1),
    ];
    for (name, stamp) in legacy {
        fs::write(dir.join(name), automatic_document(&store, stamp)).unwrap();
    }
    // 本机密钥加密的两份真正的自动备份。
    let older = dir.join("hentaipark_20200103_000000.parkbak");
    let newer = dir.join("hentaipark_20200104_000000.parkbak");
    device_sealed(&older, &automatic_document(&store, 1));
    device_sealed(&newer, &automatic_document(&store, 2));
    let manual_legacy = dir.join("manual_old.parkbak");
    legacy_plaintext(&store, Scope::Manual, &manual_legacy);
    let manual = export(&store, dir, Scope::Manual, Some(SECRET)).unwrap();
    fs::write(dir.join("notes.parkbak"), b"not a backup").unwrap();

    let before = snapshot(dir);
    let created = automatic_if_due(&store.db, root, dir, "20260102_000000", || false)
        .unwrap()
        .expect("due");
    // 保留数为 2：新写出的一份，加上认证过的两份里较新的那一份。旧明文两份原封不动。
    let mut expected = before.clone();
    expected.remove("hentaipark_20200103_000000.parkbak");
    expected.insert(created.clone(), fs::read(dir.join(&created)).unwrap());
    assert_eq!(snapshot(dir), expected);
    assert!(newer.exists() && manual.exists() && manual_legacy.exists());
    for (name, _) in legacy {
        assert_eq!(kind(&dir.join(name)).unwrap(), Kind::LegacyPlaintext);
    }
    assert_eq!(kind(&dir.join(created)).unwrap(), Kind::Device);
}

/// 另一台设备的自动备份、错误口令、改动过的文件：都在取得恢复锁之前被拒绝，现有数据不变。
#[test]
fn rejected_backups_leave_the_library_and_site_data_unchanged() {
    let source = Store::mobile();
    let out = tempfile::tempdir().unwrap();
    let manual = fs::read(old_credentials(&source, &out.path().join("m"), None).unwrap()).unwrap();
    let foreign = {
        // 按信封格式用另一把密钥封装的自动备份。
        let mut body = Vec::new();
        super::encode::write_at(
            &source.db,
            source.root(),
            &mut body,
            Scope::Automatic,
            true,
            true,
            true,
            3,
            &mut |key, digest| declared(key, digest),
            || false,
        )
        .unwrap();
        let mut header = [0u8; 38];
        header[..8].copy_from_slice(b"HPENC001");
        header[8] = 2;
        header[9] = 1;
        crate::privacy::random(&mut header[10..]).unwrap();
        crate::privacy::crypt(&OTHER_KEY, &header[26..], &header, &mut body, true).unwrap();
        [header.as_slice(), &body].concat()
    };
    let last = manual.len() - 1;
    let flip = |index: usize| {
        let mut bytes = manual.clone();
        bytes[index] ^= 0x01;
        bytes
    };
    let cases: Vec<(&str, Vec<u8>, Option<&str>)> = vec![
        (
            "wrong password",
            manual.clone(),
            Some("another-demo-secret"),
        ),
        ("empty password", manual.clone(), Some("")),
        ("no password", manual.clone(), None),
        ("header", flip(12), Some(SECRET)),
        ("ciphertext", flip(40), Some(SECRET)),
        ("tag", flip(last), Some(SECRET)),
        ("truncated", manual[..last].to_vec(), Some(SECRET)),
        (
            "trailing byte",
            [manual.as_slice(), &[0]].concat(),
            Some(SECRET),
        ),
        ("other device key", foreign, None),
        ("not a backup", b"not a backup".to_vec(), Some(SECRET)),
        ("empty file", Vec::new(), None),
    ];
    let target = Store::mobile();
    let before = target.state();
    let file = out.path().join("probe.parkbak");
    for (name, bytes, secret) in cases {
        fs::write(&file, &bytes).unwrap();
        assert!(
            matches!(
                DecodedBackup::open(&file, secret, || false),
                Err(Error::Invalid)
            ),
            "{name} was accepted"
        );
        assert_eq!(before, target.state(), "{name} changed the store");
        assert!(
            !target.root().join("backup_restore.json").exists(),
            "{name}"
        );
        assert_eq!(fs::read(&file).unwrap(), bytes, "{name} was rewritten");
    }
    // 对照：未改动的文件配上正确口令可以打开。
    fs::write(&file, &manual).unwrap();
    assert!(DecodedBackup::open(&file, Some(SECRET), || false).is_ok());
}

/// 重新登录、登出与清除站点 Cookie 之后，根目录的任何文件里都找不到这个站点的凭据，
/// 包括数据库本体、WAL 与回滚日志。站点状态与 Cookie 用与运行时相同的加密边界写入。
#[test]
fn nothing_readable_remains_after_relogin_logout_and_clearing_cookies() {
    for wal in [false, true] {
        let mut store = Store::mobile();
        let root = store.root().to_owned();
        if wal {
            store.db.pragma_update(None, "journal_mode", "wal").unwrap();
        }
        let state = format!("source_state_{SITE}.json");
        assert_eq!(plaintext_residue(&root, &SITE_MARKS), Vec::<String>::new());
        assert!(
            !residue(&root, &SITE_MARKS).is_empty(),
            "fixture holds no credentials"
        );

        // 重新登录：新的令牌和 Cookie 替换旧的，旧值连密文里也不再保留。
        const NEW_TOKEN: &str = "demo-fake-token2-MARK-N5K1";
        const NEW_COOKIE: &str = "demo-fake-cookie2-MARK-B7R3";
        recovery::atomic(
            &root,
            &state,
            json!({"data": {"token": NEW_TOKEN, "credentials": {}}, "settings": {"quality": "high"}})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let jar = cookie_files(NEW_COOKIE, NEW_COOKIE);
        // 网络层先写待应用的整份快照，再逐个替换分区文件。
        seal_file(
            &partition_dir(&root, SITE).join("pending_cookies.json"),
            json!(jar).to_string().as_bytes(),
        );
        assert_eq!(
            plaintext_residue(&root, &[NEW_COOKIE]),
            Vec::<String>::new()
        );
        write_cookies(&root, SITE, &jar);
        fs::remove_file(partition_dir(&root, SITE).join("pending_cookies.json")).unwrap();
        assert_eq!(
            residue(&root, &SITE_MARKS),
            Vec::<String>::new(),
            "old session survived"
        );
        assert_eq!(
            plaintext_residue(&root, &[NEW_TOKEN, NEW_COOKIE]),
            Vec::<String>::new()
        );

        // 登录期间恢复一份含凭据的备份，让事务日志和数据库都经历一轮写入。
        let out = tempfile::tempdir().unwrap();
        let file = old_credentials(&store, out.path(), None).unwrap();
        let browser = Browser::default();
        let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
        restore(&mut store, decoded, &browser).unwrap();
        assert!(
            !browser.calls.lock().unwrap().is_empty(),
            "cookies were not synchronised"
        );
        assert_eq!(
            plaintext_residue(&root, &[NEW_TOKEN, NEW_COOKIE]),
            Vec::<String>::new()
        );

        // 登出：插件清空令牌，随后清除站点 Cookie。
        recovery::atomic(
            &root,
            &state,
            json!({"data": {"token": null, "credentials": null, "name": null}, "settings": {"quality": "high"}})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        clear_site_cookies(&root, SITE, vec![SITE_HOST.to_owned()], &browser).unwrap();

        let gone = [
            NEW_TOKEN,
            NEW_COOKIE,
            MARK_TOKEN,
            MARK_COOKIE,
            MARK_SHARED_COOKIE,
            MARK_PRIVATE,
            MARK_MANAGED,
        ];
        assert_eq!(residue(&root, &gone), Vec::<String>::new(), "wal={wal}");
        assert!(cookies_on_disk(&root, SITE).unwrap().is_empty());
        assert!(!root.join("backup_restore.json").exists());
        let listed = files(&root);
        assert!(listed.contains_key("park.db"));
        assert_eq!(
            listed.contains_key("park.db-wal"),
            wal,
            "journal mode is not the one under test"
        );
        assert!(
            listed.keys().all(|name| !name.contains(".tmp")),
            "temporary files left: {:?}",
            listed.keys().collect::<Vec<_>>()
        );
        // 浏览器收到了删除指令。
        assert!(browser
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|(_, _, header)| header.contains("Max-Age=0")));
    }
}

// 站点选项里的演示标记。前四个都不该出现在不含凭据的备份里。
const MARK_OPTION_PASSWORD: &str = "demo-fake-option-pass-MARK-E2R7";
const MARK_OPTION_SECRET: &str = "demo-fake-option-note-MARK-G5T1";
const MARK_OPTION_UNDECLARED: &str = "demo-fake-option-old-MARK-Y8U3";
const MARK_OPTION_GHOST: &str = "demo-fake-option-ghost-MARK-I6O4";
/// 声明为普通文本的选项，会随备份迁移。
const MARK_OPTION_PLAIN: &str = "demo-option-mirror-MARK-A3S9";
const OPTION_SECRETS: [&str; 4] = [
    MARK_OPTION_PASSWORD,
    MARK_OPTION_SECRET,
    MARK_OPTION_UNDECLARED,
    MARK_OPTION_GHOST,
];

fn site_state(store: &Store, desktop: bool, key: &str) -> PathBuf {
    if desktop {
        store
            .root()
            .join("source_state")
            .join(format!("{key}.json"))
    } else {
        store.root().join(format!("source_state_{key}.json"))
    }
}

fn read_state(store: &Store, desktop: bool, key: &str) -> Value {
    serde_json::from_slice(&crate::privacy::read(&site_state(store, desktop, key)).unwrap())
        .unwrap()
}

/// 给演示站点加上各种类型的选项：声明为普通的、口令类型的、标记保密的、清单里没有声明的；
/// 另外放一个没有安装的站点，它的选项无从判断类型。
fn store_with_site_options(desktop: bool) -> Store {
    let store = if desktop {
        Store::desktop()
    } else {
        Store::mobile()
    };
    let mut state = read_state(&store, desktop, SITE);
    let options = state["settings"].as_object_mut().unwrap();
    options.insert("quality".into(), json!("low"));
    options.insert("mirror".into(), json!(MARK_OPTION_PLAIN));
    options.insert("apiKey".into(), json!(MARK_OPTION_PASSWORD));
    options.insert("note".into(), json!(MARK_OPTION_SECRET));
    options.insert("legacyOption".into(), json!(MARK_OPTION_UNDECLARED));
    if desktop {
        options.insert("__enabled".into(), json!(true));
    }
    seal_file(
        &site_state(&store, desktop, SITE),
        state.to_string().as_bytes(),
    );
    seal_file(
        &site_state(&store, desktop, OTHER_SITE),
        json!({"settings": {"quality": "low", "mirror": MARK_OPTION_GHOST}})
            .to_string()
            .as_bytes(),
    );
    store
}

enum Declarations {
    Given,
    Missing,
}

/// 应用设置以外全部文件的原始字节。自动备份会在应用设置里记下完成时间，其余文件不该有任何变化。
fn site_files(store: &Store) -> BTreeMap<String, Vec<u8>> {
    let mut disk = snapshot(store.root());
    disk.remove("settings.json");
    disk
}

/// 手动范围和自动范围各导出一份，返回解开后的正文。
fn default_scope_archives(store: &Store, desktop: bool, declarations: Declarations) -> Vec<String> {
    let out = tempfile::tempdir().unwrap();
    let root = store.root();
    let (manual, automatic) = (out.path().join("m"), out.path().join("a"));
    let (manual_name, automatic_name) = match (desktop, declarations) {
        (false, Declarations::Given) => (
            save_declared(
                &store.db,
                root,
                &manual,
                STAMP,
                Scope::Manual,
                true,
                true,
                true,
                Some(SECRET),
                declared,
                || false,
            ),
            automatic_if_due_declared(&store.db, root, &automatic, STAMP, declared, || false),
        ),
        (false, Declarations::Missing) => (
            save(
                &store.db,
                root,
                &manual,
                STAMP,
                Scope::Manual,
                true,
                true,
                true,
                Some(SECRET),
                || false,
            ),
            automatic_if_due(&store.db, root, &automatic, STAMP, || false),
        ),
        (true, declarations) => {
            let registry = match declarations {
                Declarations::Given => desktop_registry(),
                Declarations::Missing => desktop_registry_without_declarations(),
            };
            (
                save_desktop(
                    &store.db,
                    root,
                    &manual,
                    STAMP,
                    Scope::Manual,
                    true,
                    true,
                    true,
                    &registry,
                    Some(SECRET),
                    || false,
                ),
                automatic_desktop_if_due(&store.db, root, &automatic, STAMP, &registry, || false),
            )
        }
    };
    vec![
        contents(&manual.join(manual_name.unwrap()), Some(SECRET)),
        contents(
            &automatic.join(automatic_name.unwrap().expect("automatic backup is due")),
            None,
        ),
    ]
}

/// 手动与自动范围只导出已安装站点声明为非机密的选项。口令类型、标记保密、没有声明的选项，
/// 以及没有安装的站点的全部选项，都不进备份。本机的站点文件不变。
#[test]
fn default_scopes_export_only_site_options_declared_as_plain() {
    for desktop in [false, true] {
        let store = store_with_site_options(desktop);
        let before = site_files(&store);
        for text in default_scope_archives(&store, desktop, Declarations::Given) {
            assert_eq!(
                leaked(text.as_bytes(), &OPTION_SECRETS),
                Vec::<&str>::new(),
                "desktop={desktop}: a secret site option was exported"
            );
            assert_eq!(
                leaked(text.as_bytes(), &CREDENTIAL_MARKS),
                Vec::<&str>::new()
            );
            let document: Value = serde_json::from_str(&text).unwrap();
            let mut expected = json!({"quality": "low", "mirror": MARK_OPTION_PLAIN});
            if desktop {
                expected["__enabled"] = json!(true);
            }
            assert_eq!(
                document["sources"]["settings"][SITE], expected,
                "desktop={desktop}"
            );
            assert_eq!(
                document["sources"]["settings"][OTHER_SITE],
                json!({}),
                "desktop={desktop}: options of a site that is not installed were exported"
            );
        }
        assert_eq!(before, site_files(&store), "exporting changed a site file");
    }
}

/// 没有声明可查时保守处理：原有的导出入口、以及登记表里不带声明的桌面宿主，
/// 在手动与自动范围里一项站点选项都不导出，连普通选项也不导出。
#[test]
fn without_declarations_no_site_option_is_exported_in_default_scopes() {
    for desktop in [false, true] {
        let store = store_with_site_options(desktop);
        for text in default_scope_archives(&store, desktop, Declarations::Missing) {
            assert_eq!(
                leaked(
                    text.as_bytes(),
                    &[OPTION_SECRETS.as_slice(), &[MARK_OPTION_PLAIN]].concat()
                ),
                Vec::<&str>::new(),
                "desktop={desktop}"
            );
            let document: Value = serde_json::from_str(&text).unwrap();
            let expected = if desktop {
                json!({"__enabled": true})
            } else {
                json!({})
            };
            assert_eq!(document["sources"]["settings"][SITE], expected);
            // 书库和应用设置照常导出。
            assert!(text.contains(MARK_TITLE));
            assert_eq!(document["settings"]["proxy"], MARK_SETTING);
        }
    }
    // 声明本身的判定：只有开关、单选、文本而且没有标记保密的才算普通选项。
    let declared = json!([
        {"key": "a", "type": "switch"},
        {"key": "b", "type": "select"},
        {"key": "c", "type": "text"},
        {"key": "d"},
        {"key": "e", "type": "text", "secret": false},
        {"key": "f", "type": "password"},
        {"key": "g", "type": "text", "secret": true},
        {"key": "h", "type": "text", "secret": 1},
        {"key": "i", "type": "textarea"},
        {"key": "j", "type": 3},
        {"type": "text"},
        {"key": "managedAccount", "type": "switch"},
        {"key": "siteRequestHeaders", "type": "text"},
        {"key": "siteCookieImport", "type": "text"},
    ]);
    assert_eq!(
        plain_options(&declared),
        Some(["a", "b", "c", "d", "e"].map(str::to_owned).to_vec())
    );
    assert_eq!(plain_options(&json!({"quality": "select"})), None);
    assert_eq!(plain_options(&Value::Null), None);
}

/// 手动范围和自动范围各导出一份，站点声明由调用方给出；返回解开后的正文。
fn archives_declaring(store: &Store, desktop: bool, declarations: &Value) -> Vec<String> {
    let out = tempfile::tempdir().unwrap();
    let root = store.root();
    let (manual, automatic) = (out.path().join("m"), out.path().join("a"));
    let (manual_name, automatic_name) = if desktop {
        let mut registry = desktop_registry_without_declarations();
        registry[SITE]["settings"] = declarations.clone();
        (
            save_desktop(
                &store.db,
                root,
                &manual,
                STAMP,
                Scope::Manual,
                true,
                true,
                true,
                &registry,
                Some(SECRET),
                || false,
            ),
            automatic_desktop_if_due(&store.db, root, &automatic, STAMP, &registry, || false),
        )
    } else {
        let plain =
            |key: &str, _: &str| Ok((key == SITE).then(|| plain_options(declarations)).flatten());
        (
            save_declared(
                &store.db,
                root,
                &manual,
                STAMP,
                Scope::Manual,
                true,
                true,
                true,
                Some(SECRET),
                plain,
                || false,
            ),
            automatic_if_due_declared(&store.db, root, &automatic, STAMP, plain, || false),
        )
    };
    vec![
        contents(&manual.join(manual_name.unwrap()), Some(SECRET)),
        contents(
            &automatic.join(automatic_name.unwrap().expect("automatic backup is due")),
            None,
        ),
    ]
}

/// 同一个选项名声明了两次，一列是口令、一列是普通文本：不管哪一列在前，这个选项都不导出。
/// 修正之前只要有一列是普通类型就放行，口令随自动备份出去，在空目录恢复后就能找回。
/// 两列互相矛盾（类型不同）的也不导出；两列完全一样的普通声明照常导出。
#[test]
fn an_option_declared_twice_is_exported_only_when_every_row_says_plain() {
    let password = json!({"key": "apiKey", "type": "password"});
    let text = json!({"key": "apiKey", "type": "text"});
    let secret = json!({"key": "apiKey", "type": "text", "secret": true});
    let mirror = json!({"key": "mirror", "type": "text"});
    let cases = [
        ("password first", json!([password, text, mirror]), false),
        ("plain first", json!([text, password, mirror]), false),
        ("secret first", json!([secret, text, mirror]), false),
        ("plain then secret", json!([text, mirror, secret]), false),
        // 类型说不清的也不导出。
        (
            "contradicting plain rows",
            json!([text, {"key": "apiKey", "type": "select"}, mirror]),
            false,
        ),
        (
            "an unknown type among the rows",
            json!([text, {"key": "apiKey", "type": 7}, mirror]),
            false,
        ),
        // 对照：两列一样的普通声明。
        ("identical plain rows", json!([text, mirror, text]), true),
        (
            "an untyped row is text",
            json!([text, {"key": "apiKey"}, mirror]),
            true,
        ),
    ];
    for (name, declarations, exported) in &cases {
        let names = plain_options(declarations).unwrap();
        assert_eq!(names.iter().any(|n| n == "apiKey"), *exported, "{name}");
        assert!(names.iter().any(|n| n == "mirror"), "{name}");
    }
    // 整条路径：导出、解密、解压之后扫描；再恢复到空目录扫描一遍。
    for desktop in [false, true] {
        for (name, declarations, exported) in &cases[..3] {
            assert!(!exported);
            let case = format!("{name}, desktop={desktop}");
            let store = store_with_site_options(desktop);
            let before = site_files(&store);
            for text in archives_declaring(&store, desktop, declarations) {
                assert_eq!(
                    leaked(text.as_bytes(), &OPTION_SECRETS),
                    Vec::<&str>::new(),
                    "{case}: a secret site option was exported"
                );
                let document: Value = serde_json::from_str(&text).unwrap();
                let mut expected = json!({"mirror": MARK_OPTION_PLAIN});
                if desktop {
                    expected["__enabled"] = json!(true);
                }
                assert_eq!(document["sources"]["settings"][SITE], expected, "{case}");

                let out = tempfile::tempdir().unwrap();
                let file =
                    sealed_document(out.path(), "again.parkbak", &document, Scope::Automatic);
                let decoded = DecodedBackup::open(&file, None, || false).unwrap();
                let mut target = if desktop {
                    Store::empty_desktop()
                } else {
                    Store::empty()
                };
                if desktop {
                    let root = target.root().to_owned();
                    let mut plan = decoded.desktop(&root, &desktop_registry()).unwrap();
                    let files = std::mem::take(&mut plan.files);
                    recovery::apply(
                        &root,
                        &mut target.db,
                        files,
                        Default::default(),
                        None,
                        |tx| {
                            plan.merge(tx, || false)?;
                            Ok(())
                        },
                    )
                    .unwrap();
                } else {
                    restore(&mut target, decoded, &Browser::default()).unwrap();
                }
                assert_eq!(
                    residue(target.root(), &OPTION_SECRETS),
                    Vec::<String>::new(),
                    "{case}: a secret came back after restoring into an empty store"
                );
                // 对照：普通选项确实恢复了，扫描找得到它。
                assert_eq!(
                    residue(target.root(), &[MARK_OPTION_PLAIN]).len(),
                    1,
                    "{case}"
                );
            }
            assert_eq!(
                before,
                site_files(&store),
                "{case}: exporting changed a site file"
            );
        }
    }
}

/// 登记表里没有完整脚本摘要的站点：声明核对不了，不含凭据的范围里一项选项都不导出，
/// 也不去读它的脚本。本机的站点文件不变，含凭据的范围不受影响。
#[test]
fn a_site_without_a_trusted_digest_exports_no_option_in_default_scopes() {
    let upper = "ABCDEF0123456789".repeat(4);
    let cases: [(&str, Option<Value>, bool); 7] = [
        ("missing", None, false),
        ("empty", Some(json!("")), false),
        ("too short", Some(json!("0".repeat(63))), false),
        ("too long", Some(json!("0".repeat(65))), false),
        ("not hex", Some(json!("g".repeat(64))), false),
        ("not a string", Some(json!(7)), false),
        // 对照：完整的摘要，大小写都可以。
        ("upper case", Some(json!(upper)), true),
    ];
    for (name, digest, trusted) in cases {
        let store = store_with_site_options(false);
        let root = store.root();
        let mut row = registry_row(SITE, 0);
        match digest {
            Some(value) => row["sha256"] = value,
            None => {
                row.as_object_mut().unwrap().remove("sha256");
            }
        }
        fs::write(
            root.join("sources.json"),
            json!({"sources": [row], "removedOfficial": []}).to_string(),
        )
        .unwrap();
        let before = site_files(&store);
        let asked = std::cell::Cell::new(0u32);
        let plain = |key: &str, digest: &str| {
            asked.set(asked.get() + 1);
            declared(key, digest)
        };
        let out = tempfile::tempdir().unwrap();
        let manual = out.path().join(
            save_declared(
                &store.db,
                root,
                out.path(),
                STAMP,
                Scope::Manual,
                true,
                true,
                true,
                Some(SECRET),
                plain,
                || false,
            )
            .unwrap(),
        );
        let automatic = out.path().join("a").join(
            automatic_if_due_declared(&store.db, root, &out.path().join("a"), STAMP, plain, || {
                false
            })
            .unwrap()
            .unwrap(),
        );
        for (file, secret) in [(&manual, Some(SECRET)), (&automatic, None)] {
            let text = contents(file, secret);
            assert_eq!(
                leaked(text.as_bytes(), &OPTION_SECRETS),
                Vec::<&str>::new(),
                "{name}"
            );
            let document: Value = serde_json::from_str(&text).unwrap();
            let expected = if trusted {
                json!({"quality": "low", "mirror": MARK_OPTION_PLAIN})
            } else {
                json!({})
            };
            assert_eq!(document["sources"]["settings"][SITE], expected, "{name}");
            assert_eq!(leaks(text.as_bytes(), MARK_OPTION_PLAIN), trusted, "{name}");
        }
        assert_eq!(asked.get(), if trusted { 2 } else { 0 }, "{name}");
        assert_eq!(before, site_files(&store), "{name}");
    }
}

/// `__enabled` 是桌面宿主写在站点设置里的启用标记，只有桌面宿主的路径无条件导出它。
/// 移动端与 Apple 的布局里，同名的选项和别的选项一样：没有声明就不导出。
#[test]
fn the_enabled_flag_is_exported_without_a_declaration_only_on_the_desktop_path() {
    const MARK_FLAG: &str = "demo-fake-flag-MARK-V3C8";
    // 自动备份做过一次就不再到期，每一轮用一个新的书库。
    let flagged = || {
        let store = store_with_site_options(false);
        let mut state = read_state(&store, false, SITE);
        state["settings"]["__enabled"] = json!(true);
        seal_file(
            &site_state(&store, false, SITE),
            state.to_string().as_bytes(),
        );
        // 没有安装的站点同样带着这个标记。
        seal_file(
            &site_state(&store, false, OTHER_SITE),
            json!({"settings": {"__enabled": false, "mirror": MARK_FLAG}})
                .to_string()
                .as_bytes(),
        );
        store
    };
    for declarations in [Declarations::Given, Declarations::Missing] {
        let given = matches!(declarations, Declarations::Given);
        let store = flagged();
        for text in default_scope_archives(&store, false, declarations) {
            let document: Value = serde_json::from_str(&text).unwrap();
            let expected = if given {
                json!({"quality": "low", "mirror": MARK_OPTION_PLAIN})
            } else {
                json!({})
            };
            assert_eq!(document["sources"]["settings"][SITE], expected);
            assert_eq!(document["sources"]["settings"][OTHER_SITE], json!({}));
            assert!(!text.contains("__enabled"), "given={given}");
            assert!(!leaks(text.as_bytes(), MARK_FLAG));
        }
        // 本机的值没有动。
        assert_eq!(
            read_state(&store, false, SITE)["settings"]["__enabled"],
            true
        );
    }
    // 站点自己把它声明成普通开关时，按声明导出。
    let declarations = json!([{"key": "__enabled", "type": "switch"}]);
    for text in archives_declaring(&flagged(), false, &declarations) {
        let document: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            document["sources"]["settings"][SITE],
            json!({"__enabled": true})
        );
    }

    // 对照：桌面宿主的路径照旧无条件导出这个标记，没有声明时也只导出它。
    let desktop = store_with_site_options(true);
    for text in default_scope_archives(&desktop, true, Declarations::Missing) {
        let document: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            document["sources"]["settings"][SITE],
            json!({"__enabled": true})
        );
    }
}

/// 既有的含凭据备份带着全部站点选项，只有一次性的 Cookie 输入框除外。
#[test]
fn an_existing_credentials_backup_holds_every_site_option() {
    for desktop in [false, true] {
        let store = store_with_site_options(desktop);
        let out = tempfile::tempdir().unwrap();
        let registry = desktop.then(desktop_registry_without_declarations);
        let file = old_credentials(&store, out.path(), registry.as_ref()).unwrap();
        let text = contents(&file, Some(SECRET));
        for marker in [
            MARK_OPTION_PASSWORD,
            MARK_OPTION_SECRET,
            MARK_OPTION_UNDECLARED,
            MARK_OPTION_GHOST,
            MARK_OPTION_PLAIN,
            MARK_HEADER,
        ] {
            assert!(text.contains(marker), "desktop={desktop}: {marker}");
        }
        assert!(!text.contains(MARK_IMPORT));
    }
}

/// 恢复不含凭据的备份：备份里有的普通选项覆盖本机的值，备份里没有的选项——
/// 包括本机的口令、保密选项和没有声明的选项——保持原样，不被清空，也不以明文落盘。
#[test]
fn restoring_a_default_scope_backup_keeps_local_secret_site_options() {
    const LOCAL_PASSWORD: &str = "demo-fake-local-pass-MARK-O1P6";
    const LOCAL_NOTE: &str = "demo-fake-local-note-MARK-Q9W2";
    for desktop in [false, true] {
        let source = store_with_site_options(desktop);
        let archive = default_scope_archives(&source, desktop, Declarations::Given).remove(0);
        let out = tempfile::tempdir().unwrap();
        let file = sealed_document(
            out.path(),
            "default.parkbak",
            &serde_json::from_str(&archive).unwrap(),
            Scope::Manual,
        );

        let mut target = if desktop {
            Store::desktop()
        } else {
            Store::mobile()
        };
        let mut state = read_state(&target, desktop, SITE);
        let options = state["settings"].as_object_mut().unwrap();
        options.insert("apiKey".into(), json!(LOCAL_PASSWORD));
        options.insert("note".into(), json!(LOCAL_NOTE));
        options.insert("legacyOption".into(), json!("local-value"));
        seal_file(
            &site_state(&target, desktop, SITE),
            state.to_string().as_bytes(),
        );
        let local = read_state(&target, desktop, SITE)["settings"].clone();

        let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
        if desktop {
            let root = target.root().to_owned();
            let mut plan = decoded.desktop(&root, &desktop_registry()).unwrap();
            let files = std::mem::take(&mut plan.files);
            recovery::apply(
                &root,
                &mut target.db,
                files,
                Default::default(),
                None,
                |tx| {
                    plan.merge(tx, || false)?;
                    Ok(())
                },
            )
            .unwrap();
        } else {
            restore(&mut target, decoded, &Browser::default()).unwrap();
        }

        let restored = read_state(&target, desktop, SITE)["settings"].clone();
        let mut expected = local.clone();
        expected["quality"] = json!("low");
        expected["mirror"] = json!(MARK_OPTION_PLAIN);
        if desktop {
            expected["__enabled"] = json!(true);
        }
        assert_eq!(restored, expected, "desktop={desktop}");
        assert_eq!(restored["apiKey"], LOCAL_PASSWORD);
        assert_eq!(restored["note"], LOCAL_NOTE);
        assert_eq!(restored["siteRequestHeaders"], local["siteRequestHeaders"]);
        // 站点文件仍是密文，标记不以明文出现在任何文件里。
        assert_eq!(
            plaintext_residue(
                target.root(),
                &[LOCAL_PASSWORD, LOCAL_NOTE, MARK_OPTION_PLAIN, MARK_HEADER]
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            residue(target.root(), &OPTION_SECRETS),
            Vec::<String>::new()
        );
    }
}

/// 改动之前导出的手动备份可能带着口令类型的站点选项。恢复时照备份写入，这是既有行为；
/// 写入的站点文件是密文。
#[test]
fn an_older_default_scope_backup_with_a_secret_option_is_restored_sealed() {
    let document = json!({
        "format": "parkbak", "version": 1, "createdAt": 1, "origin": "manual",
        "sources": {"sources": [], "settings": {SITE: {"apiKey": MARK_OPTION_PASSWORD}}},
    });
    let out = tempfile::tempdir().unwrap();
    let file = sealed_document(out.path(), "old.parkbak", &document, Scope::Manual);
    let mut target = Store::mobile();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    let state = read_state(&target, false, SITE);
    assert_eq!(state["settings"]["apiKey"], MARK_OPTION_PASSWORD);
    // 备份里没有的本机选项仍在。
    assert_eq!(state["settings"]["quality"], "high");
    assert_eq!(
        plaintext_residue(target.root(), &[MARK_OPTION_PASSWORD]),
        Vec::<String>::new()
    );
}

const MARK_URL_TOKEN: &str = "demo-fake-url-token-MARK-F4J2";
const MARK_URL_ACCOUNT: &str = "demo-fake-url-account-MARK-K7L5";
const PLAIN_URL: &str = "https://plugins.example/plain/site.js";

/// 带下载令牌的演示安装地址，用拼接生成。
fn tokened_url() -> String {
    [
        "https://plugins.example/demo/site.js",
        "?token=",
        MARK_URL_TOKEN,
        "#part-",
        MARK_URL_TOKEN,
    ]
    .concat()
}

fn accounted_url() -> String {
    [
        "https://",
        "demo-user",
        ":",
        MARK_URL_ACCOUNT,
        "@",
        "plugins.example/other/site.js",
    ]
    .concat()
}

fn url_row(key: &str, url: &str, order: i64) -> Value {
    json!({"key": key, "origin": "url", "url": url, "version": "1.0.0",
        "sha256": "0".repeat(64), "enabled": true, "order": order})
}

fn exported_rows(text: &str) -> BTreeMap<String, Value> {
    let document: Value = serde_json::from_str(text).unwrap();
    document["sources"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row["key"].as_str().unwrap().to_owned(), row.clone()))
        .collect()
}

/// 以地址安装的站点：地址带着账号、查询串或片段时，不含凭据的备份完全不导出这个地址，
/// 连来源标记一起去掉，只留下站点键、启用状态和顺序；站点的非机密设置照常导出。
/// 修正之前导出的是截短到路径为止的地址，来源仍标成地址，恢复后进了待安装清单，
/// 宿主会拿这个已经不是原来来源的地址去预览安装。本机的登记表不变。
#[test]
fn install_urls_with_tokens_are_not_exported_in_default_scope_backups() {
    const MARK_URL_OPTION: &str = "demo-fake-url-site-option-MARK-T5N1";
    let store = Store::mobile();
    let root = store.root();
    let query_only = "https://plugins.example/query/site.js?variant=mirror";
    let fragment_only = "https://plugins.example/fragment/site.js#second";
    let registry = json!({"removedOfficial": [], "sources": [
        registry_row(SITE, 0),
        url_row("tokened", &tokened_url(), 1),
        url_row("accounted", &accounted_url(), 2),
        url_row("plainurl", PLAIN_URL, 3),
        url_row("broken", "not a url", 4),
        url_row("queried", query_only, 5),
        url_row("fragment", fragment_only, 6),
    ]});
    fs::write(root.join("sources.json"), registry.to_string()).unwrap();
    // 带令牌地址的站点有一项声明为普通的设置。
    seal_file(
        &root.join("source_state_tokened.json"),
        json!({"settings": {"mirror": MARK_URL_OPTION}, "data": {}})
            .to_string()
            .as_bytes(),
    );
    // 尚未安装、等待恢复的站点也带着安装地址。
    seal_file(
        &root.join("source_state_pending.json"),
        json!({"restoreMetadata": {"key": "pending", "origin": "url", "url": tokened_url(),
            "enabled": false, "order": 9}})
        .to_string()
        .as_bytes(),
    );
    let before = site_files(&store);
    let out = tempfile::tempdir().unwrap();
    let plain = |key: &str, digest: &str| match key {
        "tokened" => Ok(Some(vec!["mirror".to_owned()])),
        _ => declared(key, digest),
    };
    let manual = out.path().join("m").join(
        save_declared(
            &store.db,
            root,
            &out.path().join("m"),
            STAMP,
            Scope::Manual,
            true,
            true,
            true,
            Some(SECRET),
            plain,
            || false,
        )
        .unwrap(),
    );
    let automatic = out.path().join("a").join(
        automatic_if_due_declared(&store.db, root, &out.path().join("a"), STAMP, plain, || {
            false
        })
        .unwrap()
        .unwrap(),
    );
    let withheld = ["tokened", "accounted", "queried", "fragment", "pending"];
    for (file, secret) in [(&manual, Some(SECRET)), (&automatic, None)] {
        let text = contents(file, secret);
        assert_eq!(
            leaked(text.as_bytes(), &[MARK_URL_TOKEN, MARK_URL_ACCOUNT]),
            Vec::<&str>::new()
        );
        // 截短之后的地址也不出现。
        for stem in [
            "plugins.example/demo/",
            "plugins.example/other/",
            "plugins.example/query/",
            "plugins.example/fragment/",
        ] {
            assert!(!text.contains(stem), "{stem} is still in the backup");
        }
        let rows = exported_rows(&text);
        for key in withheld {
            assert_eq!(rows[key]["url"], Value::Null, "{key}");
            assert_eq!(rows[key]["origin"], Value::Null, "{key}");
            assert_eq!(rows[key]["key"], key);
        }
        // 键、启用状态、顺序和非机密设置仍在。
        assert_eq!(rows["tokened"]["enabled"], true);
        assert_eq!(rows["tokened"]["order"], 1);
        assert_eq!(rows["pending"]["enabled"], false);
        assert_eq!(rows["pending"]["order"], 9);
        let document: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            document["sources"]["settings"]["tokened"],
            json!({"mirror": MARK_URL_OPTION})
        );
        // 没有需要去掉的部分时一个字符都不改，来源标记也不动。
        assert_eq!(rows["plainurl"]["url"], PLAIN_URL);
        assert_eq!(rows["plainurl"]["origin"], "url");
        assert_eq!(rows["broken"]["url"], Value::Null);
        assert_eq!(rows["broken"]["origin"], Value::Null);
        assert_eq!(rows[SITE]["url"], "");
        assert_eq!(rows[SITE]["origin"], "builtin");
    }
    assert_eq!(before, site_files(&store), "exporting rewrote the registry");

    // 恢复到一台没有这些站点的设备：待安装清单里只有地址完整的那一个，
    // 状态文件里也没有截短的地址；键、顺序和设置都在。
    for (file, secret) in [(&manual, Some(SECRET)), (&automatic, None)] {
        let mut target = Store::empty();
        let troot = target.root().to_owned();
        let decoded = DecodedBackup::open(file, secret, || false).unwrap();
        let mut plan = decoded.portable(&troot, |_, _| Ok(Vec::new())).unwrap();
        let missing = std::mem::take(&mut plan.missing_urls);
        assert_eq!(
            missing,
            BTreeMap::from([("plainurl".to_owned(), PLAIN_URL.to_owned())])
        );
        let files = std::mem::take(&mut plan.files);
        recovery::apply(
            &troot,
            &mut target.db,
            files,
            Default::default(),
            None,
            |tx| {
                plan.merge(tx, || false)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            residue(
                &troot,
                &[
                    MARK_URL_TOKEN,
                    MARK_URL_ACCOUNT,
                    "plugins.example/demo/",
                    "plugins.example/other/",
                    "plugins.example/query/",
                    "plugins.example/fragment/",
                ]
            ),
            Vec::<String>::new()
        );
        for key in withheld {
            let meta = &read_state(&target, false, key)["restoreMetadata"];
            assert_eq!(meta["key"], key);
            assert_eq!(meta["url"], Value::Null, "{key}");
            assert_eq!(meta["origin"], Value::Null, "{key}");
        }
        let tokened = read_state(&target, false, "tokened");
        assert_eq!(tokened["settings"]["mirror"], MARK_URL_OPTION);
        assert_eq!(tokened["restoreMetadata"]["order"], 1);
        assert_eq!(
            read_state(&target, false, "pending")["restoreMetadata"]["enabled"],
            false
        );
        assert_eq!(
            read_state(&target, false, "plainurl")["restoreMetadata"]["url"],
            PLAIN_URL
        );

        // 恢复出来的这台设备再导出一次：没有地址的行原样带走，不会变回“地址”来源。
        let dir = tempfile::tempdir_in(out.path()).unwrap();
        let again = dir.path().join(
            automatic_if_due_declared(&target.db, &troot, dir.path(), STAMP, declared, || false)
                .unwrap()
                .unwrap(),
        );
        let rows = exported_rows(&contents(&again, None));
        for key in withheld {
            assert_eq!(rows[key]["url"], Value::Null, "{key}");
            assert_eq!(rows[key]["origin"], Value::Null, "{key}");
        }
        assert_eq!(rows["plainurl"]["url"], PLAIN_URL);
    }

    // 含凭据的范围保留查询串和片段；账号仍然去掉，因为导入端拒绝带账号的地址，
    // 原样导出的备份恢复不了。
    let with = old_credentials(&store, &out.path().join("c"), None).unwrap();
    let text = contents(&with, Some(SECRET));
    let rows = exported_rows(&text);
    assert_eq!(rows["tokened"]["url"], tokened_url());
    assert_eq!(rows["tokened"]["origin"], "url");
    assert_eq!(rows["queried"]["url"], query_only);
    assert_eq!(rows["fragment"]["url"], fragment_only);
    assert_eq!(
        rows["accounted"]["url"],
        "https://plugins.example/other/site.js"
    );
    assert!(!leaks(text.as_bytes(), MARK_URL_ACCOUNT));
    let decoded = DecodedBackup::open(&with, Some(SECRET), || false).unwrap();
    let plan = decoded
        .portable(Store::empty().root(), |_, _| Ok(Vec::new()))
        .unwrap();
    assert_eq!(plan.missing_urls["tokened"], tokened_url());
    assert_eq!(plan.missing_urls["pending"], tokened_url());
    assert_eq!(plan.missing_urls["queried"], query_only);

    // 桌面宿主的登记表同样处理。
    let desktop = Store::desktop();
    let mut installed = desktop_registry();
    installed.insert(
        "tokened".into(),
        json!({"key": "tokened", "origin": "url", "url": tokened_url(), "enabled": true,
            "order": 1, "domains": []}),
    );
    let name = save_desktop(
        &desktop.db,
        desktop.root(),
        &out.path().join("d"),
        STAMP,
        Scope::Manual,
        true,
        true,
        true,
        &installed,
        Some(SECRET),
        || false,
    )
    .unwrap();
    let file = out.path().join("d").join(name);
    let text = contents(&file, Some(SECRET));
    assert!(!leaks(text.as_bytes(), MARK_URL_TOKEN));
    assert!(!text.contains("plugins.example/demo/"));
    let rows = exported_rows(&text);
    assert_eq!(rows["tokened"]["url"], Value::Null);
    assert_eq!(rows["tokened"]["origin"], Value::Null);
    // 这样的备份在桌面端恢复得了，站点的行原样记进状态文件。
    let target = Store::empty_desktop();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    let plan = decoded
        .desktop(target.root(), &serde_json::Map::new())
        .unwrap();
    let meta = &plan.files["source_state/tokened.json"]["restoreMetadata"];
    assert_eq!(meta["key"], "tokened");
    assert_eq!(meta["url"], Value::Null);
    assert_eq!(meta["origin"], Value::Null);
}

// ---- 流入口与旧明文的上限 ----

use super::budget::{Limits, TEST_LIMITS};

/// 在当前测试线程上换用很小的上限，离开作用域时恢复。
struct Budget;
impl Budget {
    fn set(limits: Limits) -> Self {
        TEST_LIMITS.set(Some(limits));
        Self
    }
}
impl Drop for Budget {
    fn drop(&mut self) {
        TEST_LIMITS.set(None);
    }
}

fn gzip(text: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut text = Vec::new();
    MultiGzDecoder::new(bytes).read_to_end(&mut text).unwrap();
    text
}

/// 一份有额外收藏的书库，用来造出内容不同的第二份归档。
fn store_with_old_title() -> Store {
    let store = Store::mobile();
    store
        .db
        .execute(
            "INSERT INTO works(source,id,title,json,favorite) VALUES(?,'w2',?,?,1)",
            [SITE, OLD_TITLE, &json!({"title": OLD_TITLE}).to_string()],
        )
        .unwrap();
    store
}

/// 没有口令参数的流入口只接受本机密钥加密的备份。没有信封的 gzip、口令备份、
/// 另一把密钥的备份和其他内容都在解析之前被拒绝，三个公开入口行为一致。
#[test]
fn stream_readers_refuse_archives_that_were_not_authenticated() {
    let source = store_with_old_title();
    let out = tempfile::tempdir().unwrap();
    let legacy = out.path().join("old.parkbak");
    legacy_plaintext(&source, Scope::Manual, &legacy);
    let legacy = fs::read(&legacy).unwrap();
    assert!(legacy.starts_with(&[0x1f, 0x8b]));
    let manual =
        fs::read(export(&source, &out.path().join("m"), Scope::Manual, Some(SECRET)).unwrap())
            .unwrap();
    let foreign = {
        let mut body = gzip(&gunzip(&legacy));
        let mut header = [0u8; 38];
        header[..8].copy_from_slice(b"HPENC001");
        header[8] = 2;
        header[9] = 1;
        crate::privacy::random(&mut header[10..]).unwrap();
        crate::privacy::crypt(&OTHER_KEY, &header[26..], &header, &mut body, true).unwrap();
        [header.as_slice(), &body].concat()
    };
    let name = automatic_if_due(
        &source.db,
        source.root(),
        &out.path().join("a"),
        STAMP,
        || false,
    )
    .unwrap()
    .unwrap();
    let automatic = fs::read(out.path().join("a").join(name)).unwrap();

    let target = Store::mobile();
    let desktop = Store::desktop();
    let before = (target.state(), desktop.state());
    let installed = desktop_registry();
    for (name, bytes) in [
        ("legacy plaintext", &legacy),
        ("password backup", &manual),
        ("another device key", &foreign),
        ("text", &b"not a backup".to_vec()),
        ("empty", &Vec::new()),
    ] {
        assert!(
            matches!(
                DecodedBackup::read(bytes.as_slice(), || false),
                Err(Error::Invalid)
            ),
            "DecodedBackup::read accepted {name}"
        );
        assert!(
            matches!(
                Import::read(target.root(), bytes.as_slice(), |_, _| Ok(vec![
                    SITE_HOST.to_owned()
                ])),
                Err(Error::Invalid)
            ),
            "Import::read accepted {name}"
        );
        assert!(
            matches!(
                import_desktop(desktop.root(), bytes.as_slice(), &installed),
                Err(Error::Invalid)
            ),
            "import_desktop accepted {name}"
        );
        assert_eq!(before, (target.state(), desktop.state()), "{name}");
    }
    assert!(matches!(
        DecodedBackup::read(automatic.as_slice(), || true),
        Err(Error::Cancelled)
    ));

    // 本机密钥加密的备份照旧读得进来。
    let mut fresh = Store::empty();
    let decoded = DecodedBackup::read(automatic.as_slice(), || false).unwrap();
    restore(&mut fresh, decoded, &Browser::default()).unwrap();
    assert_eq!(
        titles(&fresh),
        vec![MARK_TITLE.to_owned(), OLD_TITLE.to_owned()]
    );
    assert!(
        Import::read(target.root(), automatic.as_slice(), |_, _| Ok(vec![
            SITE_HOST.to_owned()
        ]))
        .is_ok()
    );
    assert!(import_desktop(desktop.root(), automatic.as_slice(), &installed).is_ok());
    assert_eq!(before, (target.state(), desktop.state()));
}

/// 流式的确认入口：只接受旧明文，并且必须与确认时的摘要一致。
#[test]
fn the_confirmed_stream_entry_takes_only_the_inspected_legacy_archive() {
    use sha2::{Digest, Sha256};
    let source = store_with_old_title();
    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("old.parkbak");
    legacy_plaintext(&source, Scope::Manual, &path);
    let legacy = fs::read(&path).unwrap();
    let digest: [u8; 32] = Sha256::digest(&legacy).into();
    let manual =
        fs::read(export(&source, &out.path().join("m"), Scope::Manual, Some(SECRET)).unwrap())
            .unwrap();
    let manual_digest: [u8; 32] = Sha256::digest(&manual).into();

    let mut wrong = digest;
    wrong[31] ^= 1;
    assert!(matches!(
        DecodedBackup::read_legacy_plaintext(legacy.as_slice(), &wrong, || false),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        DecodedBackup::read_legacy_plaintext(legacy.as_slice(), &digest, || true),
        Err(Error::Cancelled)
    ));
    // 加密文件即使摘要对得上也不走这条路。
    assert!(matches!(
        DecodedBackup::read_legacy_plaintext(manual.as_slice(), &manual_digest, || false),
        Err(Error::Invalid)
    ));

    let mut target = Store::empty();
    let decoded =
        DecodedBackup::read_legacy_plaintext(legacy.as_slice(), &digest, || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(
        titles(&target),
        vec![MARK_TITLE.to_owned(), OLD_TITLE.to_owned()]
    );
}

/// 每次读取只交出一个字节的来源，管道和网络流都可能这样。
struct Trickle<'a>(&'a [u8]);

impl Read for Trickle<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some((first, rest)) = self.0.split_first() else {
            return Ok(0);
        };
        let Some(slot) = buffer.first_mut() else {
            return Ok(0);
        };
        *slot = *first;
        self.0 = rest;
        Ok(1)
    }
}

/// 判断文件类型要用到的头几个字节必须真的读满：来源一次只给一个字节时，
/// 合法的旧明文配上正确的摘要照常导入，加密备份照常认证，摘要覆盖包括开头两个字节在内的全部内容。
#[test]
fn a_source_that_yields_one_byte_per_read_is_read_in_full() {
    let source = store_with_old_title();
    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("old.parkbak");
    legacy_plaintext(&source, Scope::Manual, &path);
    let legacy = fs::read(&path).unwrap();
    let digest = sha(&path);
    let name = automatic_if_due(
        &source.db,
        source.root(),
        &out.path().join("a"),
        STAMP,
        || false,
    )
    .unwrap()
    .unwrap();
    let automatic = fs::read(out.path().join("a").join(name)).unwrap();

    let mut target = Store::empty();
    let decoded =
        DecodedBackup::read_legacy_plaintext(Trickle(&legacy), &digest, || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(
        titles(&target),
        vec![MARK_TITLE.to_owned(), OLD_TITLE.to_owned()]
    );
    let mut target = Store::empty();
    let decoded = DecodedBackup::read(Trickle(&automatic), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(
        titles(&target),
        vec![MARK_TITLE.to_owned(), OLD_TITLE.to_owned()]
    );

    // 摘要仍然覆盖开头：只改第一个之后的任何一个字节、或者摘要差一位，都不导入。
    let mut wrong = digest;
    wrong[0] ^= 1;
    assert!(matches!(
        DecodedBackup::read_legacy_plaintext(Trickle(&legacy), &wrong, || false),
        Err(Error::Invalid)
    ));
    // 没有口令的入口照旧拒绝旧明文，确认入口照旧拒绝加密备份。
    assert!(matches!(
        DecodedBackup::read(Trickle(&legacy), || false),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        DecodedBackup::read_legacy_plaintext(Trickle(&automatic), &sha_bytes(&automatic), || false),
        Err(Error::Invalid)
    ));
    // 不足两个字节、不足一个头部的内容在任何切分下都只是无效。
    for length in [0, 1, 2, 3, 37, 38] {
        for bytes in [&legacy[..length], &automatic[..length]] {
            assert!(
                DecodedBackup::read(Trickle(bytes), || false).is_err(),
                "{length} bytes"
            );
            assert!(
                DecodedBackup::read_legacy_plaintext(Trickle(bytes), &sha_bytes(bytes), || false)
                    .is_err(),
                "{length} bytes"
            );
        }
    }
}

fn sha_bytes(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// 检查之后文件被换成另一份同样合法的旧明文，确认导入时被拒绝，现有数据不变。
#[test]
fn a_legacy_archive_swapped_after_inspection_is_not_imported() {
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    legacy_plaintext(&Store::mobile(), Scope::Manual, &file);
    let shown = fs::read(&file).unwrap();
    let seen = inspect(&file, || false).unwrap();
    assert_eq!(seen.kind, Kind::LegacyPlaintext);
    assert_eq!(seen.size, shown.len() as u64);
    let digest = seen.legacy_digest.expect("legacy plaintext has a digest");
    assert_eq!(digest, sha(&file));

    let other = out.path().join("other.parkbak");
    legacy_plaintext(&store_with_old_title(), Scope::Manual, &other);
    let swapped = fs::read(&other).unwrap();
    assert_ne!(shown, swapped);
    // 在原归档后面再接一个 gzip 成员：前半段仍是检查时的内容。
    let appended = [shown.as_slice(), &gzip(b" ")].concat();

    let mut target = Store::empty();
    let before = target.state();
    for (name, bytes) in [("swapped", &swapped), ("appended", &appended)] {
        fs::write(&file, bytes).unwrap();
        assert!(
            matches!(
                DecodedBackup::open_legacy_plaintext(&file, &digest, || false),
                Err(Error::Invalid)
            ),
            "{name} was imported under the digest of another file"
        );
        assert_eq!(before, target.state(), "{name}");
        assert_eq!(&fs::read(&file).unwrap(), bytes, "{name} was rewritten");
    }
    // 对照：换回检查时的内容就可以导入。
    fs::write(&file, &shown).unwrap();
    let decoded = DecodedBackup::open_legacy_plaintext(&file, &digest, || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(titles(&target), vec![MARK_TITLE.to_owned()]);
}

/// `inspect` 只给旧明文算摘要，其余类型只看头部；读文件不改文件。
#[test]
fn inspect_reports_kind_size_and_a_digest_only_for_legacy_plaintext() {
    let source = Store::mobile();
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let manual = export(&source, &dir.join("m"), Scope::Manual, Some(SECRET)).unwrap();
    let name = automatic_if_due(&source.db, source.root(), &dir.join("a"), STAMP, || false)
        .unwrap()
        .unwrap();
    let automatic = dir.join("a").join(name);
    let legacy = dir.join("old.parkbak");
    legacy_plaintext(&source, Scope::Manual, &legacy);
    let text = dir.join("notes.parkbak");
    fs::write(&text, b"not a backup").unwrap();
    let short = dir.join("short.parkbak");
    fs::write(&short, [0x1f, 0x8b]).unwrap();
    let before = snapshot(dir);
    for (path, expected) in [
        (&manual, Kind::Password),
        (&automatic, Kind::Device),
        (&legacy, Kind::LegacyPlaintext),
        (&text, Kind::Unrecognized),
        (&short, Kind::LegacyPlaintext),
    ] {
        let seen = inspect(path, || false).unwrap();
        assert_eq!(seen.kind, expected, "{path:?}");
        assert_eq!(seen.kind, kind(path).unwrap(), "{path:?}");
        assert_eq!(seen.size, fs::metadata(path).unwrap().len(), "{path:?}");
        assert_eq!(
            seen.legacy_digest,
            (expected == Kind::LegacyPlaintext).then(|| sha(path)),
            "{path:?}"
        );
        assert!(matches!(inspect(path, || true), Err(Error::Cancelled)));
    }
    assert!(matches!(
        inspect(&dir.join("missing.parkbak"), || false),
        Err(Error::Io(_))
    ));
    assert_eq!(before, snapshot(dir), "inspecting changed a file");
}

/// 解压后的正文超过上限时拒绝，两条途径都一样；刚好等于上限时接受。
#[test]
fn a_backup_that_decompresses_past_the_budget_is_refused() {
    let source = Store::mobile();
    let out = tempfile::tempdir().unwrap();
    let legacy = out.path().join("old.parkbak");
    legacy_plaintext(&source, Scope::Manual, &legacy);
    let digest = sha(&legacy);
    let text = gunzip(&fs::read(&legacy).unwrap());
    let document: Value = serde_json::from_slice(&text).unwrap();
    // 加密途径用同一份正文，原样封装，长度不变。
    install_key();
    let sealed = out.path().join("sealed.parkbak");
    envelope::write(
        &mut fs::File::create(&sealed).unwrap(),
        Scope::Manual,
        Some(SECRET),
        |writer| Ok(writer.write_all(&gzip(&text))?),
    )
    .unwrap();
    assert_eq!(document["format"], "parkbak");

    let length = text.len() as u64;
    let exact = Limits {
        decoded: length,
        ..Limits::STANDARD
    };
    {
        let _budget = Budget::set(exact);
        assert!(DecodedBackup::open_legacy_plaintext(&legacy, &digest, || false).is_ok());
        assert!(DecodedBackup::open(&sealed, Some(SECRET), || false).is_ok());
    }
    let _budget = Budget::set(Limits {
        decoded: length - 1,
        ..Limits::STANDARD
    });
    assert!(matches!(
        DecodedBackup::open_legacy_plaintext(&legacy, &digest, || false),
        Err(Error::TooLarge)
    ));
    assert!(matches!(
        DecodedBackup::open(&sealed, Some(SECRET), || false),
        Err(Error::TooLarge)
    ));
    assert!(matches!(
        DecodedBackup::read_legacy_plaintext(
            fs::read(&legacy).unwrap().as_slice(),
            &digest,
            || false
        ),
        Err(Error::TooLarge)
    ));
}

/// 压缩比极高的归档：解压到上限就停，不会把整份内容展开。
#[test]
fn a_highly_compressible_archive_stops_at_the_budget() {
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    let filler = "a".repeat(8 * 1024 * 1024);
    let document = json!({"format": "parkbak", "version": 1, "filler": filler}).to_string();
    let packed = gzip(document.as_bytes());
    assert!(
        packed.len() < 64 * 1024,
        "fixture should compress well: {}",
        packed.len()
    );
    fs::write(&file, &packed).unwrap();
    let digest = sha(&file);
    let _budget = Budget::set(Limits {
        decoded: 1024 * 1024,
        ..Limits::STANDARD
    });
    let reads = std::cell::Cell::new(0u64);
    let result = DecodedBackup::open_legacy_plaintext(&file, &digest, || {
        reads.set(reads.get() + 1);
        false
    });
    assert!(matches!(result, Err(Error::TooLarge)));
    // 每次读取都检查取消，读取次数因此是展开量的上界：远少于读完八兆字节所需的次数。
    assert!(
        reads.get() < 600,
        "kept decompressing after the budget: {} reads",
        reads.get()
    );
}

/// 结构记号按逗号和左括号计数，字符串里的不算。
#[test]
fn a_backup_with_more_structure_than_the_budget_is_refused() {
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    let document =
        r#"{"format":"parkbak","version":1,"readingNotes":[[],[],[]],"note":",,[[{{\",\\"}"#;
    // 最外层的括号 1 个，四个成员之间的逗号 3 个，外层数组 1 个，三个空数组 3 个，其间的逗号 2 个。
    const TOKENS: u64 = 10;
    assert!(serde_json::from_str::<Value>(document).is_ok());
    fs::write(&file, gzip(document.as_bytes())).unwrap();
    let digest = sha(&file);
    {
        let _budget = Budget::set(Limits {
            nodes: TOKENS,
            ..Limits::STANDARD
        });
        assert!(DecodedBackup::open_legacy_plaintext(&file, &digest, || false).is_ok());
    }
    let _budget = Budget::set(Limits {
        nodes: TOKENS - 1,
        ..Limits::STANDARD
    });
    assert!(matches!(
        DecodedBackup::open_legacy_plaintext(&file, &digest, || false),
        Err(Error::TooLarge)
    ));
}

/// 旧明文的压缩大小也有上限：检查时和导入时都拒绝，读到上限就停。
#[test]
fn a_legacy_archive_larger_than_the_input_limit_is_refused() {
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    legacy_plaintext(&Store::mobile(), Scope::Manual, &file);
    let digest = sha(&file);
    let size = fs::metadata(&file).unwrap().len();
    {
        let _budget = Budget::set(Limits {
            legacy_input: size,
            ..Limits::STANDARD
        });
        assert_eq!(
            inspect(&file, || false).unwrap().legacy_digest,
            Some(digest)
        );
        assert!(DecodedBackup::open_legacy_plaintext(&file, &digest, || false).is_ok());
    }
    let _budget = Budget::set(Limits {
        legacy_input: size - 1,
        ..Limits::STANDARD
    });
    assert!(matches!(inspect(&file, || false), Err(Error::TooLarge)));
    assert!(matches!(
        DecodedBackup::open_legacy_plaintext(&file, &digest, || false),
        Err(Error::TooLarge)
    ));
    // 加密备份另有自己的 128 MiB 上限，不受这一项影响。
    let manual = export(
        &Store::mobile(),
        &out.path().join("m"),
        Scope::Manual,
        Some(SECRET),
    )
    .unwrap();
    assert!(DecodedBackup::open(&manual, Some(SECRET), || false).is_ok());
}

/// 解码途中的取消：读取旧明文的每一次读入都检查。
#[test]
fn cancelling_while_a_legacy_archive_is_decoded_stops_the_import() {
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("old.parkbak");
    legacy_plaintext(&Store::mobile(), Scope::Manual, &file);
    let digest = sha(&file);
    let total = std::cell::Cell::new(0u32);
    DecodedBackup::open_legacy_plaintext(&file, &digest, || {
        total.set(total.get() + 1);
        false
    })
    .unwrap();
    assert!(total.get() > 3, "expected several checks: {}", total.get());
    // 在任何一次检查上取消都以取消结束。
    for at in 1..=total.get() {
        let calls = std::cell::Cell::new(0u32);
        let result = DecodedBackup::open_legacy_plaintext(&file, &digest, || {
            calls.set(calls.get() + 1);
            calls.get() >= at
        });
        assert!(
            matches!(result, Err(Error::Cancelled)),
            "a cancel at check {at} of {} was not reported",
            total.get()
        );
    }
}

/// 编码端用同一套预算：超出时导出失败、不留下文件；刚好在预算内的备份读得回来。
#[test]
fn an_export_that_would_exceed_the_decode_budget_fails_and_leaves_no_file() {
    for desktop in [false, true] {
        let store = if desktop {
            Store::desktop()
        } else {
            Store::mobile()
        };
        let out = tempfile::tempdir().unwrap();
        let run = |dir: &Path| {
            if desktop {
                export_desktop(&store, dir, Scope::Manual, Some(SECRET))
            } else {
                export(&store, dir, Scope::Manual, Some(SECRET))
            }
        };
        let first = run(&out.path().join("first")).unwrap();
        // 时间戳的位数固定，同一个书库每次导出的正文长度相同。
        let length = gunzip({
            let mut packed = Vec::new();
            envelope::open(&first, Some(SECRET), Legacy::Reject, &|| false)
                .unwrap()
                .read_to_end(&mut packed)
                .unwrap();
            &packed.clone()
        })
        .len() as u64;
        let state = store.state();
        {
            let _budget = Budget::set(Limits {
                decoded: length,
                ..Limits::STANDARD
            });
            let file = run(&out.path().join("exact")).unwrap();
            assert!(DecodedBackup::open(&file, Some(SECRET), || false).is_ok());
        }
        let _budget = Budget::set(Limits {
            decoded: length - 1,
            ..Limits::STANDARD
        });
        let dir = out.path().join("over");
        assert!(matches!(run(&dir), Err(Error::TooLarge)));
        assert_eq!(names(&dir), Vec::<String>::new(), "a file was left behind");
        assert_eq!(state, store.state(), "a failed export changed the store");
    }
}

// ---- 写出的备份一定读得回来 ----

/// 嵌套 `levels` 层的数组，最里面是一个数字。
fn nested(levels: usize) -> Value {
    (0..levels).fold(json!(0), |inner, _| json!([inner]))
}

/// 正文里数组和对象的最大嵌套层数，不看字符串里面。
fn nesting(text: &str) -> u32 {
    let (mut depth, mut deepest, mut quoted, mut escaped) = (0u32, 0u32, false, false);
    for byte in text.bytes() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else if byte == b'"' {
            quoted = true;
        } else if matches!(byte, b'[' | b'{') {
            depth += 1;
            deepest = deepest.max(depth);
        } else if matches!(byte, b']' | b'}') {
            depth -= 1;
        }
    }
    deepest
}

fn set_setting(store: &Store, name: &str, value: Value) {
    let file = store.root().join("settings.json");
    let mut settings: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    settings[name] = value;
    fs::write(&file, settings.to_string()).unwrap();
}

/// 嵌套深度的往返：本机读得进来的数据放进归档后多出几层外壳，刚好到解析器上限的备份
/// 写得出来也读得回来，再深一层的在写出时就失败，目录里不留下任何文件。
/// 手动、含凭据、自动三种范围和桌面布局各走一遍。修正之前，深一层的备份会照常写出，
/// 之后在任何设备上都打不开。
#[test]
fn a_backup_at_the_depth_limit_reads_back_and_a_deeper_one_is_never_published() {
    const LIMIT: usize = 127;
    // 设置的值在归档的第 3 层，站点私有数据的值在第 5 层。
    for (label, shell) in [
        ("manual", 2),
        ("credentials", 4),
        ("automatic", 2),
        ("desktop", 2),
    ] {
        for (levels, fits) in [(LIMIT - shell, true), (LIMIT - shell + 1, false)] {
            let store = if label == "desktop" {
                Store::desktop()
            } else {
                Store::mobile()
            };
            let root = store.root();
            if label == "credentials" {
                let mut state = logged_in_state("data");
                state["data"]["deep"] = nested(levels);
                seal_file(
                    &root.join(format!("source_state_{SITE}.json")),
                    state.to_string().as_bytes(),
                );
            } else {
                set_setting(&store, "demoNested", nested(levels));
            }
            // 本机这一份自己读得进来：问题只出在放进归档之后。
            let out = tempfile::tempdir().unwrap();
            let dir = out.path().join("backups");
            let before = store.state();
            let (result, secret) = match label {
                "manual" => (
                    export(&store, &dir, Scope::Manual, Some(SECRET)),
                    Some(SECRET),
                ),
                "credentials" => (old_credentials(&store, &dir, None), Some(SECRET)),
                "desktop" => (
                    export_desktop(&store, &dir, Scope::Manual, Some(SECRET)),
                    Some(SECRET),
                ),
                _ => (
                    automatic_if_due(&store.db, root, &dir, STAMP, || false)
                        .map(|name| dir.join(name.expect("an automatic backup was due"))),
                    None,
                ),
            };
            let case = format!("{label}, {levels} levels");
            if fits {
                let file = result.unwrap_or_else(|error| panic!("{case}: {error}"));
                assert_eq!(nesting(&contents(&file, secret)), LIMIT as u32, "{case}");
                assert!(
                    DecodedBackup::open(&file, secret, || false).is_ok(),
                    "{case}: the published backup does not open"
                );
                assert_eq!(names(&dir).len(), 1, "{case}");
            } else {
                assert!(
                    matches!(result, Err(Error::TooLarge)),
                    "{case}: {:?}",
                    result.map(|file| fs::metadata(file).unwrap().len())
                );
                assert_eq!(
                    names(&dir),
                    Vec::<String>::new(),
                    "{case}: file left behind"
                );
                if label != "automatic" {
                    assert_eq!(before, store.state(), "{case}: the store changed");
                } else {
                    // 自动备份失败时只留下它自己的进行中标记，书库和设置不变。
                    let mut after = store.state();
                    after.0.remove("auto_backup_pending.json");
                    assert_eq!(before, after, "{case}: the store changed");
                }
            }
        }
    }
}

/// 大小上限的往返，三种范围各一遍：正文刚好等于上限的备份写得出来也读得回来，
/// 少一个字节的预算下导出失败、不留下文件。
#[test]
fn a_backup_at_the_size_limit_reads_back_in_every_scope() {
    for (label, scope) in [
        ("manual", Scope::Manual),
        ("credentials", Scope::WithCredentials),
        ("automatic", Scope::Automatic),
    ] {
        let store = Store::mobile();
        let out = tempfile::tempdir().unwrap();
        let secret = (scope != Scope::Automatic).then_some(SECRET);
        let run = |dir: &Path| {
            if scope == Scope::Automatic {
                // 每次都当作到期：清掉上一次留下的时间。
                let file = store.root().join("settings.json");
                let mut settings: Value =
                    serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
                settings.as_object_mut().unwrap().remove("lastAutoBackup");
                fs::write(&file, settings.to_string()).unwrap();
                let _ = fs::remove_file(store.root().join("auto_backup_pending.json"));
                automatic_if_due(&store.db, store.root(), dir, STAMP, || false)
                    .map(|name| dir.join(name.expect("an automatic backup was due")))
            } else if scope == Scope::WithCredentials {
                old_credentials(&store, dir, None)
            } else {
                export(&store, dir, scope, secret)
            }
        };
        let first = run(&out.path().join("first")).unwrap();
        // 创建时间的位数固定，同一个书库每次导出的正文长度相同。
        let length = contents(&first, secret).len() as u64;
        {
            let _budget = Budget::set(Limits {
                decoded: length,
                ..Limits::STANDARD
            });
            let file = run(&out.path().join("exact")).unwrap();
            assert_eq!(contents(&file, secret).len() as u64, length, "{label}");
            assert!(
                DecodedBackup::open(&file, secret, || false).is_ok(),
                "{label}"
            );
        }
        let _budget = Budget::set(Limits {
            decoded: length - 1,
            ..Limits::STANDARD
        });
        let dir = out.path().join("over");
        assert!(matches!(run(&dir), Err(Error::TooLarge)), "{label}");
        assert_eq!(names(&dir), Vec::<String>::new(), "{label}");
    }
}

/// 发布之前的回读是最后一道检查，不依赖编码端的统计：写入步骤即使交出了一份
/// 恢复入口读不回来的文件，也不会被改名成正式的备份。
#[test]
fn a_file_that_does_not_read_back_is_not_published() {
    install_key();
    let out = tempfile::tempdir().unwrap();
    let dir = out.path().join("backups");
    let never = || false;
    let sealed = |body: Vec<u8>, scope: Scope| {
        move |file: &mut fs::File| {
            let secret = (scope != Scope::Automatic).then_some(SECRET);
            envelope::write(file, scope, secret, |writer| Ok(writer.write_all(&body)?))
        }
    };
    let document = json!({"format": "parkbak", "version": 1}).to_string();
    let deep = format!(
        r#"{{"format":"parkbak","version":1,"deep":{}}}"#,
        nested(126)
    );
    assert_eq!(nesting(&deep), 127);
    let deeper = format!(
        r#"{{"format":"parkbak","version":1,"deep":{}}}"#,
        nested(127)
    );
    let cases: [(&str, Vec<u8>, Option<Error>); 7] = [
        ("a readable archive", gzip(document.as_bytes()), None),
        ("the deepest readable archive", gzip(deep.as_bytes()), None),
        (
            "one level too deep",
            gzip(deeper.as_bytes()),
            Some(Error::TooLarge),
        ),
        (
            "not gzip",
            document.clone().into_bytes(),
            Some(Error::Unreadable),
        ),
        (
            "truncated gzip",
            {
                let mut packed = gzip(document.as_bytes());
                packed.truncate(packed.len() - 4);
                packed
            },
            Some(Error::Unreadable),
        ),
        (
            "not JSON",
            gzip(b"{\"format\":\"parkbak\","),
            Some(Error::Unreadable),
        ),
        (
            "another format",
            gzip(
                json!({"format": "parkbak", "version": 2})
                    .to_string()
                    .as_bytes(),
            ),
            Some(Error::Unreadable),
        ),
    ];
    for (label, scope) in [("manual", Scope::Manual), ("automatic", Scope::Automatic)] {
        let secret = (scope != Scope::Automatic).then_some(SECRET);
        for (name, body, expected) in &cases {
            let case = format!("{label}, {name}");
            let result = super::archive::persist(
                &dir,
                STAMP,
                secret,
                super::rows::Layout::Portable,
                sealed(body.clone(), scope),
                &never,
            );
            match expected {
                None => {
                    let file = dir.join(result.unwrap_or_else(|error| panic!("{case}: {error}")).0);
                    assert!(
                        DecodedBackup::open(&file, secret, || false).is_ok(),
                        "{case}"
                    );
                    fs::remove_file(file).unwrap();
                }
                Some(expected) => {
                    let error = result.expect_err(&case);
                    assert_eq!(
                        std::mem::discriminant(&error),
                        std::mem::discriminant(expected),
                        "{case}: {error}"
                    );
                }
            }
            assert_eq!(
                names(&dir),
                Vec::<String>::new(),
                "{case}: file left behind"
            );
        }
    }
    // 没有信封的内容、写错口令的内容同样不发布。
    let plain = |file: &mut fs::File| Ok(file.write_all(&gzip(document.as_bytes()))?);
    assert!(matches!(
        super::archive::persist(
            &dir,
            STAMP,
            Some(SECRET),
            super::rows::Layout::Portable,
            plain,
            &never
        ),
        Err(Error::Unreadable)
    ));
    let other = |file: &mut fs::File| {
        envelope::write(file, Scope::Manual, Some("demo-other-secret"), |writer| {
            Ok(writer.write_all(&gzip(document.as_bytes()))?)
        })
    };
    assert!(matches!(
        super::archive::persist(
            &dir,
            STAMP,
            Some(SECRET),
            super::rows::Layout::Portable,
            other,
            &never
        ),
        Err(Error::Unreadable)
    ));
    // 回读途中的取消以取消结束。
    let calls = std::cell::Cell::new(0u32);
    let late = || {
        calls.set(calls.get() + 1);
        calls.get() > 1
    };
    assert!(matches!(
        super::archive::persist(
            &dir,
            STAMP,
            None,
            super::rows::Layout::Portable,
            sealed(gzip(document.as_bytes()), Scope::Automatic),
            &late
        ),
        Err(Error::Cancelled)
    ));
    assert_eq!(names(&dir), Vec::<String>::new());
}

/// 行数上限也属于“超出上限”：订阅、酒馆资源、会话和修订的条数超过上限时，
/// 恢复以 `TooLarge` 结束而不是说成无效，书库保持原样。条数刚好在上限上的不受影响。
#[test]
fn row_counts_over_their_limits_are_reported_as_too_large() {
    let out = tempfile::tempdir().unwrap();
    let item = |n: usize| json!({"source": SITE, "target": format!("demo-target-{n}")});
    let session = |n: usize| json!({"id": format!("demo-session-{n}")});
    let empty = json!({"resources": [], "edits": [], "sessions": []});
    let cases = [
        (
            "subscriptions",
            json!({"items": (0..10001).map(item).collect::<Vec<_>>()}),
            empty.clone(),
        ),
        (
            "tavern sessions",
            json!({"items": []}),
            json!({"resources": [], "edits": [],
                "sessions": (0..10001).map(session).collect::<Vec<_>>()}),
        ),
        (
            "tavern edits",
            json!({"items": []}),
            json!({"resources": [], "sessions": [],
                "edits": (0..80001).map(|_| json!({})).collect::<Vec<_>>()}),
        ),
    ];
    for (name, subscriptions, tavern) in cases {
        let document = json!({"format": "parkbak", "version": 1,
            "subscriptions": subscriptions, "tavern": tavern});
        let file = sealed_document(out.path(), "rows.parkbak", &document, Scope::Manual);
        let mut target = Store::mobile();
        let before = target.state();
        let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
        let result = restore(&mut target, decoded, &Browser::default());
        assert!(
            matches!(result, Err(recovery::Error::Backup(Error::TooLarge))),
            "{name}: {:?}",
            result.err().map(|error| error.to_string())
        );
        assert_eq!(before, target.state(), "{name}");
    }
    // 对照：一万条订阅刚好在上限上，照常导入。
    let document = json!({"format": "parkbak", "version": 1,
        "subscriptions": {"items": (0..10000).map(item).collect::<Vec<_>>()}});
    let file = sealed_document(out.path(), "rows.parkbak", &document, Scope::Manual);
    let mut target = Store::mobile();
    let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    let count: i64 = target
        .db
        .query_row("SELECT count(*) FROM subscriptions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 10000);
}

// ---- 保留数清理只认核心写出的自动备份 ----

/// 当前编码端写出的自动备份正文，创建时间可以指定。
fn automatic_document(store: &Store, created: u128) -> Vec<u8> {
    let mut packed = Vec::new();
    super::encode::write_at(
        &store.db,
        store.root(),
        &mut packed,
        Scope::Automatic,
        true,
        true,
        true,
        created,
        &mut |key, digest| declared(key, digest),
        || false,
    )
    .unwrap();
    packed
}

/// 用本机密钥封装一份压缩好的正文，与自动备份写出的形态相同。
fn device_sealed(path: &Path, packed: &[u8]) {
    install_key();
    envelope::write(
        &mut fs::File::create(path).unwrap(),
        Scope::Automatic,
        None,
        |writer| Ok(writer.write_all(packed)?),
    )
    .unwrap();
}

fn keep(store: &Store, count: i64) {
    set_preferences(store.root(), [("autoBackupKeep".to_owned(), json!(count))]).unwrap();
}

/// 另一台设备的本机密钥封装的同一种文件：格式正确，只是这台设备认证不过。
fn foreign_sealed(path: &Path, packed: &[u8]) {
    let mut header = [0u8; 38];
    header[..8].copy_from_slice(b"HPENC001");
    header[8] = 2;
    header[9] = 1;
    crate::privacy::random(&mut header[10..]).unwrap();
    let mut body = packed.to_vec();
    crate::privacy::crypt(&OTHER_KEY, &header[26..], &header, &mut body, true).unwrap();
    fs::write(path, [header.as_slice(), &body].concat()).unwrap();
}

/// 清理只计入并删除核心命名、通过本机密钥认证、结构完整的自动备份。使用者放进来的文件、手动备份、
/// 旧明文、别的设备的备份和无法恢复的文件一个都不删，也不占保留名额。
#[test]
fn retention_only_counts_and_deletes_complete_automatic_backups_named_by_the_core() {
    let store = Store::mobile();
    let root = store.root();
    keep(&store, 2);
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    // 很大的创建时间：这些文件要是被算进去，就会排在最前面，把真正的自动备份挤出保留名额。
    const FAR: u128 = 9_000_000_000_000;

    // 真正的自动备份：本机密钥加密，其中一份带重名序号。
    let genuine = [
        "hentaipark_20200101_000000.parkbak",
        "hentaipark_20200102_000000.parkbak",
        "hentaipark_20200103_000000_000002.parkbak",
    ];
    for (name, created) in genuine.iter().zip(1u128..) {
        device_sealed(&dir.join(name), &automatic_document(&store, created));
    }

    // 内容是完整的自动备份、也通过本机密钥认证，但文件名不是核心会写出的名字。
    // 后三个的序号 `persist` 不会产生：全零、`000001`，以及放不进 32 位的值。
    let complete = automatic_document(&store, FAR);
    for name in [
        "my_copy.parkbak",
        "kept_by_user.parkbak",
        "hentaipark_20200104_000000_2.parkbak",
        "hentaipark_20200104_000000 (1).parkbak",
        "hentaipark_2020010_0000000.parkbak",
        "hentaipark_20200104_000000.parkbak.bak",
        "copy_of_hentaipark_20200104_000000.parkbak",
        "hentaipark_20200104_000000_000000.parkbak",
        "hentaipark_20200104_000000_000001.parkbak",
        "hentaipark_20200104_000000_4294967296.parkbak",
    ] {
        device_sealed(&dir.join(name), &complete);
    }

    // 文件名是核心的命名，但没有通过本机密钥认证。
    // 旧版本写出的明文自动备份：内容完整，只是谁都写得出来。
    fs::write(dir.join("hentaipark_20200105_000000.parkbak"), &complete).unwrap();
    // 六段齐全、声明为第 1 版的自动备份，各段里全是垃圾。
    let junk = gzip(
        json!({
            "format": "parkbak", "version": 1, "origin": "automatic", "createdAt": FAR as u64,
            "settings": {"junk": "junk"},
            "sources": {"junk": ["junk"]},
            "readingNotes": ["junk", 1, null],
            "subscriptions": {"items": ["junk"]},
            "tavern": {"resources": [1], "edits": [null], "sessions": ["junk"]},
            "library": {"categories": [0], "works": ["junk"], "chapters": [[]], "history": [{}]},
        })
        .to_string()
        .as_bytes(),
    );
    fs::write(dir.join("hentaipark_20200106_000000.parkbak"), &junk).unwrap();
    // 另一把本机密钥加密的完整自动备份。
    foreign_sealed(&dir.join("hentaipark_20200107_000000.parkbak"), &complete);
    fs::write(
        dir.join("hentaipark_20200108_000000.parkbak"),
        b"not a backup",
    )
    .unwrap();
    // 手动备份：旧版明文的和口令加密的，文件名同样是核心的命名。
    legacy_plaintext(
        &store,
        Scope::Manual,
        &dir.join("hentaipark_20200109_000000.parkbak"),
    );
    let manual = export(&store, dir, Scope::Manual, Some(SECRET)).unwrap();
    assert_eq!(
        manual.file_name().unwrap().to_str().unwrap(),
        format!("hentaipark_{STAMP}.parkbak")
    );

    // 文件名是核心的命名，也通过本机密钥认证，内容却不是完整的自动备份。
    let header_only = gzip(
        json!({"format": "parkbak", "version": 1, "origin": "automatic", "createdAt": FAR as u64})
            .to_string()
            .as_bytes(),
    );
    device_sealed(
        &dir.join("hentaipark_20200110_000000.parkbak"),
        &header_only,
    );
    let mut missing_history: Value = serde_json::from_slice(&gunzip(&complete)).unwrap();
    missing_history["library"]
        .as_object_mut()
        .unwrap()
        .remove("history");
    device_sealed(
        &dir.join("hentaipark_20200111_000000.parkbak"),
        &gzip(missing_history.to_string().as_bytes()),
    );
    let mut wrong_shape: Value = serde_json::from_slice(&gunzip(&complete)).unwrap();
    wrong_shape["readingNotes"] = json!({});
    device_sealed(
        &dir.join("hentaipark_20200112_000000.parkbak"),
        &gzip(wrong_shape.to_string().as_bytes()),
    );
    let mut manual_origin: Value = serde_json::from_slice(&gunzip(&complete)).unwrap();
    manual_origin["origin"] = json!("manual");
    device_sealed(
        &dir.join("hentaipark_20200113_000000.parkbak"),
        &gzip(manual_origin.to_string().as_bytes()),
    );
    device_sealed(
        &dir.join("hentaipark_20200114_000000.parkbak"),
        &complete[..complete.len() / 2],
    );
    // 同名的目录。
    fs::create_dir(dir.join("hentaipark_20200115_000000.parkbak")).unwrap();

    let before = snapshot(dir);
    let created = automatic_if_due(&store.db, root, dir, "20260102_000000", || false)
        .unwrap()
        .expect("due");
    let after = snapshot(dir);

    // 保留数为 2：新写出的这一份，加上真正的自动备份里最新的一份。
    let mut expected = before.clone();
    expected.remove(genuine[0]);
    expected.remove(genuine[1]);
    expected.insert(created.clone(), fs::read(dir.join(&created)).unwrap());
    assert_eq!(
        after.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        after, expected,
        "a file that is not an automatic backup changed"
    );
    assert!(dir.join("hentaipark_20200115_000000.parkbak").is_dir());
}

/// 写到一半中断后的承接只认通过认证的正文里的创建时间：
/// 明文文件把登记的时间戳抄进去也接不上，核心照常写出新的一份。
#[test]
fn an_interrupted_automatic_backup_is_resumed_only_from_an_authenticated_file() {
    const PENDING: u128 = 1_700_000_000_123;
    let out = tempfile::tempdir().unwrap();
    for (authentic, resumed) in [(false, false), (true, true)] {
        let store = Store::mobile();
        let root = store.root();
        let dir = out.path().join(if authentic { "sealed" } else { "plain" });
        fs::create_dir_all(&dir).unwrap();
        let left = dir.join("hentaipark_20200101_000000.parkbak");
        if authentic {
            device_sealed(&left, &automatic_document(&store, PENDING));
        } else {
            fs::write(&left, automatic_document(&store, PENDING)).unwrap();
        }
        fs::write(
            root.join("auto_backup_pending.json"),
            (PENDING as u64).to_string(),
        )
        .unwrap();
        let bytes = fs::read(&left).unwrap();
        let name = automatic_if_due(&store.db, root, &dir, "20260102_000000", || false)
            .unwrap()
            .expect("due");
        assert_eq!(
            name == "hentaipark_20200101_000000.parkbak",
            resumed,
            "authentic: {authentic}"
        );
        assert_eq!(fs::read(&left).unwrap(), bytes, "authentic: {authentic}");
        assert_eq!(names(&dir).len(), if resumed { 1 } else { 2 });
        assert!(!root.join("auto_backup_pending.json").exists());
    }
}

/// 清点之后、删除之前被换掉的文件保留下来。
#[test]
fn a_file_replaced_between_inventory_and_deletion_is_kept() {
    let store = Store::mobile();
    let root = store.root();
    keep(&store, 1);
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let swapped = dir.join("hentaipark_20200101_000000.parkbak");
    let untouched = dir.join("hentaipark_20200102_000000.parkbak");
    device_sealed(&swapped, &automatic_document(&store, 1));
    device_sealed(&untouched, &automatic_document(&store, 2));
    // 换上去的也是一份通过本机密钥认证的完整自动备份，创建时间相同，只有内容不同。
    let staged = out.path().join("staged");
    device_sealed(&staged, &automatic_document(&store_with_old_title(), 1));
    let replacement = fs::read(&staged).unwrap();
    fs::remove_file(&staged).unwrap();
    assert_ne!(fs::read(&swapped).unwrap(), replacement);

    // 站点声明的查询发生在清点之后、清理之前，借它在中间换掉文件。
    let asked = std::cell::Cell::new(0u32);
    let created = automatic_if_due_declared(
        &store.db,
        root,
        dir,
        "20260102_000000",
        |key, digest| {
            if asked.replace(asked.get() + 1) == 0 {
                fs::write(&swapped, &replacement).unwrap();
            }
            declared(key, digest)
        },
        || false,
    )
    .unwrap()
    .expect("due");
    assert!(asked.get() > 0, "the fixture never reached the swap");
    assert_eq!(
        names(dir),
        vec![
            swapped.file_name().unwrap().to_string_lossy().into_owned(),
            created,
        ]
    );
    assert_eq!(fs::read(&swapped).unwrap(), replacement);
    assert!(!untouched.exists(), "the unchanged old backup was kept");
}

/// 清点同样受预算约束：超出预算的文件不算数、不删除，自动备份照常完成。
#[test]
fn files_over_the_budget_are_left_out_of_the_inventory() {
    let store = Store::mobile();
    let root = store.root();
    keep(&store, 1);
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let ordinary = automatic_document(&store, 1);
    let size = gunzip(&ordinary).len() as u64;
    // 多一个很长的未知字段，其余与正常的自动备份相同。
    let mut padded: Value = serde_json::from_slice(&gunzip(&ordinary)).unwrap();
    padded["filler"] = json!("f".repeat(size as usize * 4));
    padded["createdAt"] = json!(2);
    let padded = gzip(padded.to_string().as_bytes());
    let legacy = dir.join("hentaipark_20200101_000000.parkbak");
    let sealed = dir.join("hentaipark_20200102_000000.parkbak");
    let small = dir.join("hentaipark_20200103_000000.parkbak");
    fs::write(&legacy, &padded).unwrap();
    device_sealed(&sealed, &padded);
    device_sealed(&small, &ordinary);

    let _budget = Budget::set(Limits {
        decoded: size * 2,
        ..Limits::STANDARD
    });
    let created = automatic_if_due(&store.db, root, dir, "20260102_000000", || false)
        .unwrap()
        .expect("due");
    let mut expected = vec![
        legacy.file_name().unwrap().to_string_lossy().into_owned(),
        sealed.file_name().unwrap().to_string_lossy().into_owned(),
        created,
    ];
    expected.sort();
    assert_eq!(names(dir), expected);
}

#[test]
fn only_names_the_core_generates_are_recognised() {
    for name in [
        "hentaipark_20260101_000000.parkbak",
        "hentaipark_20260101_000000_000002.parkbak",
        "hentaipark_20260101_000000_999999.parkbak",
        "hentaipark_20260101_000000_1000000.parkbak",
        "hentaipark_20260101_000000_4294967295.parkbak",
    ] {
        assert!(super::archive::generated_name(name), "{name}");
    }
    // `persist` 从 2 起编号、在 32 位以内、不足六位才补零。
    for name in [
        "hentaipark_20260101_000000_000000.parkbak",
        "hentaipark_20260101_000000_000001.parkbak",
        "hentaipark_20260101_000000_4294967296.parkbak",
        "hentaipark_20260101_000000_9999999999.parkbak",
        "hentaipark_20260101_000000_0000002.parkbak",
        "hentaipark_20260101_000000_0000000002.parkbak",
        "hentaipark_20260101_000000_0999999.parkbak",
        "hentaipark_20260101_000000_+00002.parkbak",
        "hentaipark_20260101_000000_2.parkbak",
    ] {
        assert!(!super::archive::generated_name(name), "{name}");
    }
    for name in [
        "",
        ".parkbak",
        "hentaipark_.parkbak",
        "hentaipark_20260101_000000",
        "hentaipark_20260101_000000.PARKBAK",
        "Hentaipark_20260101_000000.parkbak",
        "hentaipark_20260101-000000.parkbak",
        "hentaipark_2026010a_000000.parkbak",
        "hentaipark_20260101_000000_.parkbak",
        "hentaipark_20260101_000000_00002.parkbak",
        "hentaipark_20260101_000000_00000000002.parkbak",
        "hentaipark_20260101_000000_00000a.parkbak",
        "hentaipark_20260101_000000x.parkbak",
        "hentaipark_20260101_000000.parkbak.parkbak",
        "hentaipark_２０２６０１０１_000000.parkbak",
    ] {
        assert!(!super::archive::generated_name(name), "{name}");
    }
}

// ---- 桌面恢复与保留的站点键 ----

const MARK_RESERVED_OPTION: &str = "demo-reserved-site-option-MARK-Q4W8";

fn document_with_reserved_site(key: &str) -> Value {
    json!({
        "format": "parkbak", "version": 1, "createdAt": 1, "origin": "manual",
        "sources": {
            "sources": [],
            "settings": {
                key: {"mirror": MARK_RESERVED_OPTION},
                "plainsite": {"mirror": "kept"},
            },
            "data": {key: {"note": MARK_RESERVED_OPTION}},
            "cookies": {key: cookie_files(MARK_COOKIE, MARK_SHARED_COOKIE)},
        },
    })
}

/// 备份里带来的保留键，本机没有这个站点时整站跳过，其余站点照常恢复；
/// 本机已经有它的数据时照旧合并。
#[test]
fn a_desktop_restore_does_not_introduce_sites_with_reserved_keys() {
    let out = tempfile::tempdir().unwrap();
    for key in ["source_state_demo", "source_install_demo", "backup_restore"] {
        let file = sealed_document(
            out.path(),
            &format!("{key}.parkbak"),
            &document_with_reserved_site(key),
            Scope::WithCredentials,
        );
        let state_name = format!("source_state/{key}.json");
        let jar_name = format!("cookies/{key}.json");

        // 本机没有这个站点。
        let target = Store::empty_desktop();
        let root = target.root().to_owned();
        let plan = DecodedBackup::open(&file, Some(SECRET), || false)
            .unwrap()
            .desktop(&root, &serde_json::Map::new())
            .unwrap();
        assert!(
            !plan.files.contains_key(&state_name) && !plan.files.contains_key(&jar_name),
            "{key} was introduced: {:?}",
            plan.files.keys().collect::<Vec<_>>()
        );
        assert_eq!(plan.skipped_sites, [key.to_owned()].into());
        assert_eq!(
            plan.files["source_state/plainsite.json"]["settings"]["mirror"],
            "kept"
        );
        assert!(!plan
            .files
            .values()
            .any(|value| value.to_string().contains(MARK_RESERVED_OPTION)));

        // 本机已经有这个站点的状态文件：照旧合并，原有的值还在。
        let state_path = root.join("source_state").join(format!("{key}.json"));
        seal_file(
            &state_path,
            json!({"settings": {"local": "still-here"}, "store": {}})
                .to_string()
                .as_bytes(),
        );
        let plan = DecodedBackup::open(&file, Some(SECRET), || false)
            .unwrap()
            .desktop(&root, &serde_json::Map::new())
            .unwrap();
        assert!(plan.skipped_sites.is_empty(), "{key}");
        let merged = &plan.files[&state_name];
        assert_eq!(merged["settings"]["local"], "still-here", "{key}");
        assert_eq!(merged["settings"]["mirror"], MARK_RESERVED_OPTION, "{key}");
        assert_eq!(merged["store"]["note"], MARK_RESERVED_OPTION, "{key}");
    }
}

/// 移动端与 Apple 布局的恢复和桌面端用同一个判断：备份里带来的保留键，本机没有这个站点时
/// 整站跳过，不写状态文件、不写 Cookie、不进待安装清单，其余内容照常恢复。
/// 修正之前这里会写出它的状态文件，之后安装日志就把这个键当成既有站点放行。
/// 本机已经有它的登记、状态文件或 Cookie 分区时照旧合并。
#[test]
fn a_mobile_restore_does_not_introduce_sites_with_reserved_keys() {
    use crate::plugins::InstallJournal;
    let out = tempfile::tempdir().unwrap();
    let nothing = Vec::<String>::new();
    for key in ["source_state_demo", "source_install_demo", "backup_restore"] {
        let mut document = document_with_reserved_site(key);
        document["sources"]["sources"] = json!([
            url_row(key, "https://plugins.example/reserved/site.js", 0),
            url_row("plainsite", PLAIN_URL, 1),
        ]);
        document["settings"] = json!({"gridColumns": 4});
        let file = sealed_document(
            out.path(),
            &format!("mobile-{key}.parkbak"),
            &document,
            Scope::Automatic,
        );
        let open = || DecodedBackup::open(&file, None, || false).unwrap();
        let state_name = format!("source_state_{key}.json");

        // 本机没有这个站点。
        let mut target = Store::empty();
        let root = target.root().to_owned();
        assert!(InstallJournal::capture(&root, key).is_err(), "{key}");
        let plan = open()
            .portable(&root, |_, _| Ok(vec![SITE_HOST.to_owned()]))
            .unwrap();
        assert!(!plan.files.contains_key(&state_name), "{key}");
        assert!(plan.cookies.is_empty(), "{key}");
        assert_eq!(plan.skipped_sites, [key.to_owned()].into());
        assert_eq!(
            plan.missing_urls,
            BTreeMap::from([("plainsite".to_owned(), PLAIN_URL.to_owned())]),
            "{key}"
        );
        restore(&mut target, open(), &Browser::default()).unwrap();
        assert!(!root.join(&state_name).exists(), "{key}");
        assert!(!partition_dir(&root, key).exists(), "{key}");
        assert_eq!(
            residue(&root, &[MARK_RESERVED_OPTION, MARK_COOKIE]),
            nothing,
            "{key}"
        );
        // 其余内容照常恢复。
        assert_eq!(
            read_state(&target, false, "plainsite")["settings"]["mirror"],
            "kept"
        );
        assert_eq!(
            read_state(&target, false, "plainsite")["restoreMetadata"]["url"],
            PLAIN_URL
        );
        assert_eq!(settings_on_disk(&root)["gridColumns"], 4);
        // 恢复没有让这个键变成可以安装。
        assert!(
            InstallJournal::capture(&root, key).is_err(),
            "the restore made {key} installable"
        );

        // 本机已经有它的状态文件：照旧合并，原有的值还在，也照常进待安装清单。
        let mut target = Store::empty();
        let root = target.root().to_owned();
        seal_file(
            &root.join(&state_name),
            json!({"settings": {"local": "still-here"}, "data": {"kept": "local-data"}})
                .to_string()
                .as_bytes(),
        );
        let plan = open()
            .portable(&root, |_, _| Ok(vec![SITE_HOST.to_owned()]))
            .unwrap();
        assert!(plan.missing_urls.contains_key(key), "{key}");
        restore(&mut target, open(), &Browser::default()).unwrap();
        let merged = read_state(&target, false, key);
        assert_eq!(merged["settings"]["local"], "still-here", "{key}");
        assert_eq!(merged["settings"]["mirror"], MARK_RESERVED_OPTION, "{key}");
        assert_eq!(merged["data"]["note"], MARK_RESERVED_OPTION, "{key}");
        assert!(merged["restoreCookies"].is_object(), "{key}");

        // 本机只有它的 Cookie 分区：同样算作既有站点。
        let mut target = Store::empty();
        let root = target.root().to_owned();
        write_cookies(&root, key, &cookie_files(MARK_PENDING, MARK_PENDING));
        restore(&mut target, open(), &Browser::default()).unwrap();
        assert_eq!(
            read_state(&target, false, key)["settings"]["mirror"],
            MARK_RESERVED_OPTION,
            "{key}"
        );

        // 本机登记表里已经安装：合并设置，Cookie 写进它的分区。
        let mut target = Store::empty();
        let root = target.root().to_owned();
        fs::write(
            root.join("sources.json"),
            json!({"sources": [registry_row(key, 0)], "removedOfficial": []}).to_string(),
        )
        .unwrap();
        restore(&mut target, open(), &Browser::default()).unwrap();
        assert_eq!(
            read_state(&target, false, key)["settings"]["mirror"],
            MARK_RESERVED_OPTION,
            "{key}"
        );
        assert_eq!(
            residue(&partition_dir(&root, key), &[MARK_COOKIE]).len(),
            1,
            "{key}"
        );
    }
}

// ---- 行数上限与不留整棵树的回读 ----

mod readback;

// ---- 保留的站点键要有真实的本机数据才算既有站点 ----

mod reserved;

// ---- 定性测试：导入端对书库各行与站点登记表各行的接受与拒绝 ----

mod characterization;

// ---- 书库里有不合格的行时备份照样做得出来、还原得回去；登记表有不合格的行时不发布 ----

mod bad_rows;

// ---- 单独一行就让书库备份不了的内容：BLOB 列、解析器读不了的条目、放进归档才超深的行 ----

mod lone_rows;

// ---- 回读和清点对六段内容的结论与真实导入一致；导入端会拒绝的内容不发布、不顶掉上一份备份 ----

mod sections;

// ---- 有行留在本机时保住最近一份完整的自动备份 ----

mod retention;

// ---- 新的口令备份的最短长度 ----

mod password;

// ---- 含凭据的备份不再导出，既有的仍可恢复 ----

mod credentials;
