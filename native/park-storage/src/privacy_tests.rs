//! 站点私有文件在文件边界的保护。全部使用演示数据和固定的演示密钥。

use super::*;
use crate::testkit::{self, *};
use serde_json::{json, Value};

fn hex(key: &str) -> String {
    key.bytes().map(|b| format!("{b:02x}")).collect()
}

/// 核心会写出凭据的每一种逻辑路径：移动端与桌面的站点状态、Cookie 分区、
/// 待写入的 Cookie、恢复日志、安装日志及其提交后的更名，以及安装暂存目录里的副本。
fn private_paths(root: &Path) -> Vec<PathBuf> {
    let jar = root.join("cookie_jars").join(hex(SITE));
    let stage = root.join("source_stage");
    vec![
        root.join(format!("source_state_{SITE}.json")),
        jar.join("ie0_ps1").join(SITE_HOST),
        jar.join("ie0_ps1").join(".index"),
        jar.join("ie0_ps1").join(".domains"),
        jar.join("pending_cookies.json"),
        root.join("backup_restore.json"),
        root.join("source_install.json"),
        root.join(format!("source_install_{SITE}.json")),
        root.join(format!("source_withdraw_{SITE}.done")),
        root.join("source_state").join(format!("{SITE}.json")),
        root.join("cookies").join(format!("{SITE}.json")),
        stage.join(format!("source_state_{SITE}.json")),
        stage
            .join("cookie_jars")
            .join(hex(SITE))
            .join("ie0_ps1")
            .join(SITE_HOST),
    ]
}

fn secret_document() -> Vec<u8> {
    json!({"token": MARK_TOKEN, "cookie": MARK_COOKIE, "nested": {"header": MARK_HEADER}})
        .to_string()
        .into_bytes()
}

const SECRETS: [&str; 3] = [MARK_TOKEN, MARK_COOKIE, MARK_HEADER];

#[test]
fn private_files_are_sealed_on_disk_and_read_back_with_the_device_key() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let plain = secret_document();
    for path in private_paths(dir.path()) {
        let sealed = encode(&path, &plain).unwrap();
        assert!(sealed.starts_with(b"HPSEC001"), "{path:?} is not sealed");
        // 魔数 8、随机数 12、标签 16。
        assert_eq!(sealed.len(), plain.len() + 36, "{path:?}");
        assert_eq!(
            leaked(&sealed, &SECRETS),
            Vec::<&str>::new(),
            "{path:?} leaks"
        );
        assert_ne!(
            sealed,
            encode(&path, &plain).unwrap(),
            "{path:?} reused a nonce"
        );
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &sealed).unwrap();
        assert_eq!(read(&path).unwrap(), plain, "{path:?} does not read back");
        assert_eq!(decode(&path, sealed).unwrap(), plain);
    }
}

/// 盘点用：这些文件不在加密范围内，核心原样写出。它们不应保存站点凭据。
#[test]
fn files_outside_the_private_set_are_written_as_given() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "settings.json",
        "sources.json",
        "reading_notes.json",
        "source_manifests.json",
        "auto_backup_pending.json",
        "subscriptions.json",
    ] {
        let path = dir.path().join(name);
        assert_eq!(encode(&path, b"{\"a\":1}").unwrap(), b"{\"a\":1}", "{name}");
    }
    let script = dir.path().join("sources").join(format!("{SITE}.js"));
    assert_eq!(encode(&script, b"code").unwrap(), b"code");
}

#[test]
fn ciphertext_is_bound_to_its_logical_path() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let plain = secret_document();
    let state = |key: &str| root.join(format!("source_state_{key}.json"));
    let cookie = |key: &str, file: &str| {
        root.join("cookie_jars")
            .join(hex(key))
            .join("ie0_ps1")
            .join(file)
    };
    let desktop = |dir: &str, key: &str| root.join(dir).join(format!("{key}.json"));
    // 每组的第一个路径写出的密文，搬到第二个路径后必须解不开。
    let moves = [
        (state(SITE), state(OTHER_SITE)),
        (cookie(SITE, SITE_HOST), cookie(OTHER_SITE, SITE_HOST)),
        (cookie(SITE, SITE_HOST), cookie(SITE, "elsewhere.example")),
        (cookie(SITE, ".index"), cookie(SITE, ".domains")),
        (
            root.join("cookie_jars")
                .join(hex(SITE))
                .join("pending_cookies.json"),
            root.join("cookie_jars")
                .join(hex(OTHER_SITE))
                .join("pending_cookies.json"),
        ),
        (
            desktop("source_state", SITE),
            desktop("source_state", OTHER_SITE),
        ),
        (desktop("cookies", SITE), desktop("cookies", OTHER_SITE)),
        (desktop("source_state", SITE), desktop("cookies", SITE)),
        (state(SITE), root.join("backup_restore.json")),
        (
            root.join(format!("source_install_{SITE}.json")),
            root.join(format!("source_install_{OTHER_SITE}.json")),
        ),
        (
            root.join(format!("source_install_{SITE}.json")),
            root.join(format!("source_withdraw_{OTHER_SITE}.done")),
        ),
    ];
    for (from, to) in moves {
        let sealed = encode(&from, &plain).unwrap();
        assert_eq!(decode(&from, sealed.clone()).unwrap(), plain);
        assert!(
            decode(&to, sealed).is_err(),
            "{from:?} opened at {to:?}: the path is not authenticated"
        );
    }
    // 绑定的是逻辑路径，整个应用目录搬家后仍可读取。
    let elsewhere = tempfile::tempdir().unwrap();
    let moved = elsewhere.path().join(format!("source_state_{SITE}.json"));
    assert_eq!(
        decode(&moved, encode(&state(SITE), &plain).unwrap()).unwrap(),
        plain
    );
    // 卸载事务提交后更名，仍以安装日志的身份解密。
    let journal = root.join(format!("source_install_{SITE}.json"));
    let done = root.join(format!("source_withdraw_{SITE}.done"));
    assert_eq!(
        decode(&done, encode(&journal, &plain).unwrap()).unwrap(),
        plain
    );
}

#[test]
fn modified_or_truncated_ciphertext_is_rejected() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("source_state_{SITE}.json"));
    let sealed = encode(&path, &secret_document()).unwrap();
    // 魔数之后的任何一个字节被改都无法通过认证：随机数、密文与标签。
    for index in 8..sealed.len() {
        let mut bytes = sealed.clone();
        bytes[index] ^= 0x01;
        assert!(decode(&path, bytes).is_err(), "byte {index} flipped");
    }
    // 保留魔数的任何截短、以及尾部多出的字节都被拒绝。
    for length in 8..sealed.len() {
        assert!(
            decode(&path, sealed[..length].to_vec()).is_err(),
            "truncated to {length} bytes"
        );
    }
    let mut longer = sealed.clone();
    longer.push(0);
    assert!(decode(&path, longer).is_err());
    // 认证失败不会改写文件。
    std::fs::write(&path, &sealed[..sealed.len() - 1]).unwrap();
    assert!(read(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), &sealed[..sealed.len() - 1]);
}

/// 魔数本身被改或被截掉之后，文件不再被识别为密文，这一层会把字节原样交回。
/// 它不是合法的 JSON，所以读取站点状态、Cookie、事务日志的各个入口都会拒绝，迁移也不会重写它。
#[test]
fn ciphertext_with_a_damaged_magic_is_never_accepted_as_site_data_or_rewritten() {
    let store = Store::mobile();
    let root = store.root();
    let state = root.join(format!("source_state_{SITE}.json"));
    let host = partition_dir(root, SITE).join("ie0_ps1").join(SITE_HOST);
    for target in [&state, &host] {
        let sealed = std::fs::read(target).unwrap();
        let mut broken_magic = sealed.clone();
        broken_magic[0] ^= 0x01;
        for damaged in [broken_magic, sealed[..5].to_vec(), Vec::new()] {
            std::fs::write(target, &damaged).unwrap();
            let before = snapshot(root);
            assert!(
                serde_json::from_slice::<Value>(&read(target).unwrap_or_default()).is_err(),
                "damaged bytes parsed as site data"
            );
            assert!(crate::backup::cookies_on_disk(root, SITE).is_err() || target == &state);
            // 含凭据的范围才读 Cookie。它不再对外导出，这里直接用底下的写出函数。
            assert!(
                crate::backup::tests::old_credentials(&store, &root.join("out"), None).is_err(),
                "a backup was produced from damaged site data"
            );
            assert!(migrate(root).is_err(), "migration accepted damaged bytes");
            let mut after = snapshot(root);
            after.retain(|name, _| !name.starts_with("out/"));
            assert_eq!(before, after, "damaged file was rewritten");
            assert!(files(root).keys().all(|name| !name.starts_with("out/")));
        }
        std::fs::write(target, &sealed).unwrap();
    }
}

/// 保留的例外，不是安全保证：私有路径上的合法明文 JSON 仍会被读取，
/// 这是旧版本升级时迁移所依赖的行为。能改写应用目录的人可以用明文替换密文。
#[test]
fn retained_exception_plaintext_json_at_a_private_path_is_still_read() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("source_state_{SITE}.json"));
    std::fs::write(&path, b"{\"data\":{\"token\":\"x\"}}").unwrap();
    assert_eq!(read(&path).unwrap(), b"{\"data\":{\"token\":\"x\"}}");
}

fn legacy_pica(store: &str) -> Value {
    json!({
        store: {
            "credentials": {"password": MARK_PASSWORD, "email": MARK_LOGIN, "kept": "yes"},
            "name": MARK_DISPLAY,
            "token": MARK_TOKEN,
            "managedAccount": {"password": MARK_MANAGED, "name": "managed-display"},
            "route": {"name": "route-display"},
        },
        "settings": {"name": "settings-display", "quality": "high"},
        "name": "outer-display",
    })
}

fn stripped_pica(store: &str) -> Value {
    json!({
        store: {
            "credentials": {"kept": "yes"},
            "token": MARK_TOKEN,
            "managedAccount": {"password": MARK_MANAGED, "name": "managed-display"},
            "route": {"name": "route-display"},
        },
        "settings": {"name": "settings-display", "quality": "high"},
        "name": "outer-display",
    })
}

const RETIRED: [&str; 3] = [MARK_PASSWORD, MARK_LOGIN, MARK_DISPLAY];

#[test]
fn retired_fields_are_removed_when_reading_and_when_writing() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("source_state")).unwrap();
    for (path, store) in [
        (dir.path().join("source_state_pica.json"), "data"),
        (dir.path().join("source_state").join("pica.json"), "store"),
    ] {
        let legacy = legacy_pica(store).to_string().into_bytes();
        // 写入：密文里的内容已经不含退役字段。
        let sealed = encode(&path, &legacy).unwrap();
        let inside: Value = serde_json::from_slice(&decrypt(&path, sealed).unwrap()).unwrap();
        assert_eq!(inside, stripped_pica(store), "write side for {store}");
        // 读取：旧版本写出的密文仍带退役字段，读出时移除。
        let old = seal_with(device_key().unwrap(), &path, &legacy);
        let inside: Value = serde_json::from_slice(&decrypt(&path, old.clone()).unwrap()).unwrap();
        assert_eq!(
            inside,
            legacy_pica(store),
            "fixture must keep the retired fields"
        );
        let seen: Value = serde_json::from_slice(&decode(&path, old).unwrap()).unwrap();
        assert_eq!(seen, stripped_pica(store), "read side for {store}");
        // 读取：尚未迁移的明文文件同样处理。
        std::fs::write(&path, &legacy).unwrap();
        let seen: Value = serde_json::from_slice(&read(&path).unwrap()).unwrap();
        assert_eq!(seen, stripped_pica(store), "legacy plaintext for {store}");
    }
    // 规则只作用于清单点名的站点，其他站点的同名字段保留。
    let other = dir.path().join(format!("source_state_{SITE}.json"));
    let untouched = legacy_pica("data").to_string().into_bytes();
    assert_eq!(
        decode(&other, encode(&other, &untouched).unwrap()).unwrap(),
        untouched
    );
}

/// 迁移成功后会记住第一个完成的根目录，之后对它的调用直接返回。
/// 先用一个空目录占住这个位置，下面每个测试的根目录就都会走完整的迁移检查。
fn occupy_migration_cache() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    migrate(dir.path()).unwrap();
}

fn write_plain(path: &Path, value: &Value) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, value.to_string()).unwrap();
}

/// 旧版本留下的明文目录。返回根目录与其中应当被加密的文件。
fn legacy_root() -> (tempfile::TempDir, Vec<PathBuf>) {
    occupy_migration_cache();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let jar = root.join("cookie_jars").join(hex("pica"));
    let mut private = vec![
        root.join("source_state_pica.json"),
        root.join(format!("source_state_{SITE}.json")),
        root.join("source_state").join("pica.json"),
        root.join("cookies").join("pica.json"),
        jar.join("pending_cookies.json"),
        root.join(format!("source_install_{SITE}.json")),
    ];
    write_plain(&private[0], &legacy_pica("data"));
    write_plain(&private[1], &logged_in_state("data"));
    write_plain(&private[2], &legacy_pica("store"));
    write_plain(
        &private[3],
        &json!([{"Name": "sid", "Value": MARK_COOKIE, "Domain": SITE_HOST, "Path": "/",
            "Secure": true, "HttpOnly": true, "ExpiresAtMs": null, "HostOnly": true}]),
    );
    let cookies = cookie_files(MARK_COOKIE, MARK_SHARED_COOKIE);
    write_plain(&private[4], &json!(cookies));
    write_plain(
        &private[5],
        &json!({"state": {"data": {"token": MARK_TOKEN}}}),
    );
    for (name, contents) in &cookies {
        let path = jar.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, contents).unwrap();
        private.push(path);
    }
    // 不属于私有范围的文件，迁移不得触碰。
    write_plain(&root.join("settings.json"), &json!({"themeMode": 2}));
    write_plain(&root.join("sources.json"), &json!({"sources": []}));
    std::fs::create_dir_all(root.join("sources")).unwrap();
    std::fs::write(root.join("sources").join("pica.js"), b"// demo script").unwrap();
    std::fs::create_dir_all(root.join("downloads")).unwrap();
    std::fs::write(
        root.join("downloads").join("source_state_pica.json"),
        legacy_pica("data").to_string(),
    )
    .unwrap();
    (dir, private)
}

const LOGIN_SECRETS: [&str; 5] = [
    MARK_TOKEN,
    MARK_COOKIE,
    MARK_SHARED_COOKIE,
    MARK_MANAGED,
    MARK_HEADER,
];

#[test]
fn migration_seals_every_legacy_file_and_removes_retired_fields() {
    let (dir, private) = legacy_root();
    let root = dir.path();
    let before = snapshot(root);
    let untouched = [
        "settings.json",
        "sources.json",
        "sources/pica.js",
        "downloads/source_state_pica.json",
    ];
    // 迁移前这些标记确实以明文躺在磁盘上，否则下面的断言没有意义。
    assert!(!plaintext_residue(root, &LOGIN_SECRETS).is_empty());
    assert!(!plaintext_residue(root, &RETIRED).is_empty());

    migrate(root).unwrap();

    for path in &private {
        let raw = std::fs::read(path).unwrap();
        assert!(raw.starts_with(b"HPSEC001"), "{path:?} is still plaintext");
    }
    let after = snapshot(root);
    for name in untouched {
        assert_eq!(before[name], after[name], "{name} was touched");
    }
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>(),
        "migration added or removed files"
    );
    // 私有范围之外的那份同名文件原样保留，所以只检查私有文件。
    for path in &private {
        let raw = std::fs::read(path).unwrap();
        assert_eq!(leaked(&raw, &LOGIN_SECRETS), Vec::<&str>::new(), "{path:?}");
        assert_eq!(leaked(&raw, &RETIRED), Vec::<&str>::new(), "{path:?}");
        // 退役字段连密文里也不再保留。
        assert_eq!(
            leaked(&read(path).unwrap(), &RETIRED),
            Vec::<&str>::new(),
            "{path:?} keeps retired fields inside the ciphertext"
        );
    }
    let mobile: Value = serde_json::from_slice(&read(&private[0]).unwrap()).unwrap();
    assert_eq!(mobile, stripped_pica("data"));
    let desktop: Value = serde_json::from_slice(&read(&private[2]).unwrap()).unwrap();
    assert_eq!(desktop, stripped_pica("store"));
    let demo: Value = serde_json::from_slice(&read(&private[1]).unwrap()).unwrap();
    assert_eq!(demo, logged_in_state("data"));
    assert_eq!(
        crate::backup::cookies_on_disk(root, "pica").unwrap(),
        cookie_files(MARK_COOKIE, MARK_SHARED_COOKIE)
    );
    // 再跑一次不会重写任何文件。
    migrate(root).unwrap();
    assert_eq!(after, snapshot(root));
}

/// 旧版本已加密、但仍带退役字段的文件，迁移时只重写这一份。
#[test]
fn migration_rewrites_sealed_files_only_when_they_hold_retired_fields() {
    occupy_migration_cache();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let pica = root.join("source_state_pica.json");
    let demo = root.join(format!("source_state_{SITE}.json"));
    let key = device_key().unwrap();
    std::fs::write(
        &pica,
        seal_with(key, &pica, legacy_pica("data").to_string().as_bytes()),
    )
    .unwrap();
    std::fs::write(
        &demo,
        seal_with(key, &demo, logged_in_state("data").to_string().as_bytes()),
    )
    .unwrap();
    let before = snapshot(root);
    migrate(root).unwrap();
    let after = snapshot(root);
    assert_eq!(
        before[&format!("source_state_{SITE}.json")],
        after[&format!("source_state_{SITE}.json")],
        "a sealed file without retired fields was rewritten"
    );
    assert_ne!(
        before["source_state_pica.json"],
        after["source_state_pica.json"]
    );
    assert!(!files(root).keys().any(|name| name.contains(".tmp")));
    let inside: Value =
        serde_json::from_slice(&decrypt(&pica, std::fs::read(&pica).unwrap()).unwrap()).unwrap();
    assert_eq!(inside, stripped_pica("data"));
}

fn stray_files(root: &Path, expected: &std::collections::BTreeMap<String, Vec<u8>>) -> Vec<String> {
    snapshot(root)
        .into_keys()
        .filter(|name| !expected.contains_key(name))
        .collect()
}

/// 用另一把密钥写出的文件解不开时，迁移在动任何文件之前中止。
#[test]
fn migration_stops_before_writing_when_a_file_cannot_be_opened() {
    let (dir, private) = legacy_root();
    let root = dir.path();
    let foreign = root.join(format!("source_state_{OTHER_SITE}.json"));
    std::fs::write(
        &foreign,
        seal_with(&OTHER_KEY, &foreign, secret_document().as_slice()),
    )
    .unwrap();
    let before = snapshot(root);
    assert!(migrate(root).is_err());
    assert_eq!(before, snapshot(root), "a file was rewritten");
    assert_eq!(stray_files(root, &before), Vec::<String>::new());
    // 明文文件仍是明文，没有被换成用当前密钥加密的版本。
    assert!(!std::fs::read(&private[0]).unwrap().starts_with(b"HPSEC001"));
}

#[test]
fn migration_stops_before_writing_when_a_legacy_file_is_not_json() {
    let (dir, _) = legacy_root();
    let root = dir.path();
    std::fs::write(
        root.join(format!("source_state_{OTHER_SITE}.json")),
        b"{\"data\":",
    )
    .unwrap();
    let before = snapshot(root);
    assert!(migrate(root).is_err());
    assert_eq!(before, snapshot(root));
}

/// 迁移进行到一半时某个文件无法替换：已完成的文件是完整的密文，出错的文件保持原样，
/// 不留下截断的文件或临时文件，下次启动可以接着完成。
#[cfg(windows)]
#[test]
fn migration_interrupted_midway_leaves_only_complete_files() {
    use std::os::windows::fs::OpenOptionsExt;
    let (dir, private) = legacy_root();
    let root = dir.path();
    let before = snapshot(root);
    // 迁移按目录枚举顺序处理。占用最后一个文件，确保失败发生在其余文件都已替换之后。
    let mut found = Found::default();
    collect(root, &mut found, 0).unwrap();
    let order = found.files;
    assert_eq!(order.len(), private.len());
    let blocked = order.last().unwrap().clone();
    let relative = |path: &Path| {
        path.strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/")
    };
    // 只共享读取：迁移读得到内容，但无法用新文件替换它。
    let handle = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&blocked)
        .unwrap();
    assert!(migrate(root).is_err(), "replacing a locked file must fail");
    drop(handle);

    let middle = snapshot(root);
    assert_eq!(
        stray_files(root, &before),
        Vec::<String>::new(),
        "temporary files left behind"
    );
    for path in &order {
        let name = relative(path);
        if path == &blocked {
            assert_eq!(
                middle[&name], before[&name],
                "{name} is neither old nor new"
            );
        } else {
            assert!(middle[&name].starts_with(b"HPSEC001"), "{name} was skipped");
            assert!(read(path).is_ok(), "{name} is a partial ciphertext");
        }
    }
    // 解除占用后重跑即可完成，已完成的文件不再重写。
    migrate(root).unwrap();
    let done = snapshot(root);
    for path in &order {
        let name = relative(path);
        assert!(done[&name].starts_with(b"HPSEC001"), "{name}");
        if path != &blocked {
            assert_eq!(done[&name], middle[&name], "{name} was rewritten");
        }
    }
    let demo: Value =
        serde_json::from_slice(&read(&root.join(format!("source_state_{SITE}.json"))).unwrap())
            .unwrap();
    assert_eq!(demo, logged_in_state("data"));
}

/// 相当于换了设备密钥后重新启动：每个私有文件都读不出来，站点状态、Cookie、
/// 备份和迁移全部失败，磁盘上的文件一个字节都不变。
#[test]
fn files_sealed_with_another_device_key_cannot_be_read_and_are_left_untouched() {
    let store = Store::empty();
    let root = store.root();
    std::fs::write(root.join("settings.json"), b"{}").unwrap();
    std::fs::write(
        root.join("sources.json"),
        json!({"sources": [registry_row(SITE, 0)]}).to_string(),
    )
    .unwrap();
    let state = root.join(format!("source_state_{SITE}.json"));
    std::fs::write(
        &state,
        seal_with(
            &OTHER_KEY,
            &state,
            logged_in_state("data").to_string().as_bytes(),
        ),
    )
    .unwrap();
    let partition = partition_dir(root, SITE);
    for (name, contents) in cookie_files(MARK_COOKIE, MARK_SHARED_COOKIE) {
        let path = partition.join(&name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, seal_with(&OTHER_KEY, &path, contents.as_bytes())).unwrap();
    }
    let before = snapshot(root);

    assert!(read(&state).is_err());
    assert!(crate::backup::cookies_on_disk(root, SITE).is_err());
    assert!(crate::plugins::InstallJournal::capture(root, SITE).is_err());
    assert!(migrate(root).is_err());
    assert!(crate::backup::save(
        &store.db,
        root,
        &root.join("out"),
        "20260101_000000",
        crate::backup::Scope::Manual,
        true,
        true,
        true,
        Some("demo-backup-secret"),
        || false,
    )
    .is_err());
    assert!(crate::backup::tests::old_credentials(&store, &root.join("out"), None).is_err());
    let browser = testkit::Browser::default();
    assert!(
        crate::backup::clear_site_cookies(root, SITE, vec![SITE_HOST.into()], &browser).is_err()
    );

    let mut after = snapshot(root);
    after.retain(|name, _| !name.starts_with("out/"));
    assert_eq!(
        before, after,
        "a file sealed with another key was rewritten"
    );
    assert!(files(root).keys().all(|name| !name.starts_with("out/")));
    assert!(!root.join("backup_restore.json").exists());
}

#[test]
fn installing_a_different_key_in_the_same_process_is_refused() {
    install_key();
    assert!(install(OTHER_KEY.to_vec()).is_err());
    assert!(install(vec![7; 31]).is_err());
    assert!(install(DEVICE_KEY.to_vec()).is_ok());
    assert_eq!(device_key().unwrap(), &DEVICE_KEY);
}

// ---- 打开书库之前的只读密钥验证 ----

/// 密钥对得上：密文读得出，旧明文不看也不动，什么都不写，也不做迁移。
#[test]
fn verification_reads_the_ciphertext_and_writes_nothing() {
    let (dir, private) = legacy_root();
    let root = dir.path();
    // 一部分文件已经是本机密钥的密文，其余仍是旧版本留下的明文。
    seal_file(&private[1], logged_in_state("data").to_string().as_bytes());
    let jar_file = private.last().unwrap();
    let plain = std::fs::read(jar_file).unwrap();
    seal_file(jar_file, &plain);
    // 旧明文里有一个不是 JSON 的文件：迁移会因此中止，只读验证不看它。
    std::fs::write(
        root.join(format!("source_state_{OTHER_SITE}.json")),
        b"{\"data\":",
    )
    .unwrap();
    let before = snapshot(root);
    verify(root).unwrap();
    assert_eq!(before, snapshot(root), "verification wrote to the store");
    assert_eq!(stray_files(root, &before), Vec::<String>::new());
    assert!(!std::fs::read(&private[0]).unwrap().starts_with(b"HPSEC001"));
}

/// 任何一个密文用的是另一把密钥，或者被改动过，验证就失败，磁盘上什么都不变。
#[test]
fn verification_fails_without_writing_when_a_ciphertext_cannot_be_opened() {
    let (dir, private) = legacy_root();
    let root = dir.path();
    seal_file(&private[1], logged_in_state("data").to_string().as_bytes());
    verify(root).unwrap();

    // 各种位置的私有文件：根目录的站点状态、桌面布局的两个目录、Cookie 分区、恢复日志。
    let jar = root.join("cookie_jars").join(hex(OTHER_SITE));
    for foreign in [
        root.join(format!("source_state_{OTHER_SITE}.json")),
        root.join("source_state").join(format!("{OTHER_SITE}.json")),
        root.join("cookies").join(format!("{OTHER_SITE}.json")),
        jar.join("ie0_ps1").join(SITE_HOST),
        jar.join("pending_cookies.json"),
        root.join("backup_restore.json"),
    ] {
        std::fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        std::fs::write(
            &foreign,
            seal_with(&OTHER_KEY, &foreign, secret_document().as_slice()),
        )
        .unwrap();
        let before = snapshot(root);
        assert!(verify(root).is_err(), "{foreign:?} was not checked");
        assert_eq!(before, snapshot(root), "{foreign:?}");
        std::fs::remove_file(&foreign).unwrap();
        verify(root).unwrap();
    }

    // 本机密钥的密文被截断或改动。
    let sealed = std::fs::read(&private[1]).unwrap();
    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    for damaged in [&sealed[..sealed.len() - 1], &flipped[..], &sealed[..20]] {
        std::fs::write(&private[1], damaged).unwrap();
        let before = snapshot(root);
        assert!(verify(root).is_err());
        assert_eq!(before, snapshot(root));
    }
}

/// 同一个进程、同一个路径：迁移完成之后密文被改动，验证每次都实际检查，必须失败，
/// 而且磁盘上什么都不变。修正之前验证沿用“这个路径已经迁移过”的记录直接通过。
/// 那份记录在一个进程里只记第一个迁移的目录，这里和别的测试同在一个进程，不一定轮得到这个目录；
/// 必定命中记录的情形由 park-ffi 里以子进程运行的测试覆盖。
#[test]
fn verification_after_a_migration_still_reads_the_ciphertext() {
    let (dir, private) = legacy_root();
    let root = dir.path();
    migrate(root).unwrap();
    verify(root).unwrap();
    let sealed = std::fs::read(&private[1]).unwrap();
    assert!(sealed.starts_with(b"HPSEC001"));
    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let foreign = seal_with(&OTHER_KEY, &private[1], secret_document().as_slice());
    for damaged in [&flipped[..], &sealed[..sealed.len() - 1], &foreign[..]] {
        std::fs::write(&private[1], damaged).unwrap();
        let before = snapshot(root);
        assert!(
            verify(root).is_err(),
            "verification trusted the earlier migration"
        );
        assert_eq!(before, snapshot(root), "verification wrote to the store");
        assert_eq!(stray_files(root, &before), Vec::<String>::new());
    }
    // 对照：放回原来的密文就通过。
    std::fs::write(&private[1], &sealed).unwrap();
    verify(root).unwrap();
}

/// 现况记录：一份密文都没有的时候，验证无从判断密钥有没有换过，直接通过。
#[test]
fn verification_passes_when_there_is_no_ciphertext_to_check() {
    let (dir, private) = legacy_root();
    let root = dir.path();
    assert!(private
        .iter()
        .all(|path| !std::fs::read(path).unwrap().starts_with(b"HPSEC001")));
    let before = snapshot(root);
    verify(root).unwrap();
    assert_eq!(before, snapshot(root));
    // 空目录同样通过。
    let empty = tempfile::tempdir().unwrap();
    verify(empty.path()).unwrap();
    assert!(files(empty.path()).is_empty());
}

// ---- 与核心文件名相撞的站点键 ----

const RESERVED_KEYS: [&str; 6] = [
    "backup_restore",
    "source_install",
    "source_state_",
    "source_state_demo",
    "source_install_",
    "source_install_demo",
];

#[test]
fn reserved_site_keys_are_exactly_those_that_lose_the_directory_in_their_identity() {
    for key in RESERVED_KEYS {
        assert!(reserved_site_key(key), "{key}");
    }
    for key in [
        SITE,
        OTHER_SITE,
        "pica",
        "source_state",
        "source_states",
        "source_installs",
        "source_withdraw_demo",
        "pending_cookies",
        "backup_restore_2",
        "my_source_state_demo",
        "Source_State_demo",
    ] {
        assert!(!reserved_site_key(key), "{key}");
    }
    // 随本体发布的站点没有一个用到保留键。
    let index: Value =
        serde_json::from_str(include_str!("../../../assets/sources/index.json")).unwrap();
    let bundled: Vec<&str> = index["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["key"].as_str().unwrap())
        .collect();
    assert!(bundled.len() > 50, "the bundled index was not read");
    for key in bundled {
        assert!(crate::recovery::valid_key(key), "{key}");
        assert!(!reserved_site_key(key), "{key} is bundled and reserved");
    }
}

/// 现况记录：保留键在桌面布局下的两个文件认证数据相同，密文可以互换。
/// 认证数据的推导没有改，既有的这类密文因此仍然读得出来；普通的键不能互换。
#[test]
fn the_desktop_files_of_a_reserved_key_still_share_one_identity() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for key in RESERVED_KEYS {
        let state = root.join("source_state").join(format!("{key}.json"));
        let jar = root.join("cookies").join(format!("{key}.json"));
        let sealed = encode(&state, &secret_document()).unwrap();
        assert!(sealed.starts_with(b"HPSEC001"));
        assert_eq!(decode(&state, sealed.clone()).unwrap(), secret_document());
        assert_eq!(
            decode(&jar, sealed).unwrap(),
            secret_document(),
            "{key}: the two files no longer share an identity"
        );
    }
    let state = root.join("source_state").join(format!("{SITE}.json"));
    let jar = root.join("cookies").join(format!("{SITE}.json"));
    let sealed = encode(&state, &secret_document()).unwrap();
    assert!(decode(&jar, sealed).is_err());
}
