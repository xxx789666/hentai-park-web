//! 站点安装与卸载事务：日志和暂存目录在磁盘上的形态。全部使用演示数据。

use super::*;
use crate::testkit::*;

fn uninstall(root: &Path, browser: &Browser) -> Result<()> {
    InstallJournal::capture(root, SITE)?.commit(
        root,
        None,
        None,
        None,
        vec![SITE_HOST.to_owned()],
        Some(browser),
    )
}

/// 卸载做到一半停下：磁盘上只留下密封的日志，之后回滚到卸载之前。
#[test]
fn an_interrupted_uninstall_keeps_only_a_sealed_journal_and_is_rolled_back_later() {
    let store = Store::mobile();
    let root = store.root();
    let before = logical(root);
    assert!(matches!(
        uninstall(root, &Browser::failing()),
        Err(Error::PendingRecovery)
    ));

    let journal = root.join(format!("source_install_{SITE}.json"));
    assert!(fs::read(&journal).unwrap().starts_with(b"HPSEC001"));
    assert_eq!(
        plaintext_residue(root, &SITE_MARKS),
        Vec::<String>::new(),
        "the journal or a site file shows session data"
    );
    // 对照：日志解开后确实保存着会话，扫描能认出它们。
    let plain = crate::privacy::read(&journal).unwrap();
    for marker in [MARK_TOKEN, MARK_COOKIE, MARK_SHARED_COOKIE, MARK_HEADER] {
        assert!(leaks(&plain, marker), "{marker} is not in the journal");
    }
    assert!(pending(root).unwrap());
    // 日志存在时不能再开始另一次安装或卸载。
    assert!(matches!(
        InstallJournal::capture(root, SITE),
        Err(Error::PendingRecovery)
    ));

    recover(root, Some(&Browser::default())).unwrap();
    assert!(!pending(root).unwrap());
    assert_eq!(before, logical(root));
}

/// 摆出一次隔离，里面有 `demo` 与另一个站点的内容。
fn quarantined(root: &Path) -> PathBuf {
    let batch = root
        .join(crate::layout::QUARANTINE)
        .join("20261221T010203Z-0123abcd");
    fs::create_dir_all(batch.join("files")).unwrap();
    for key in [SITE, OTHER_SITE] {
        let name = format!("source_state_{key}.json");
        fs::write(batch.join("files").join(name), b"demo").unwrap();
    }
    batch
}

/// 卸载做完之后，隔离区里只有这个站点的内容被删掉。回滚的卸载不删；
/// 停在提交之后、清理之前的，下次打开时重做；删不掉时卸载照样完成。
#[test]
fn an_uninstall_also_forgets_the_quarantined_data_of_that_site() {
    use crate::privacy::quarantine::holds;
    let store = Store::mobile();
    let root = store.root();
    let batch = quarantined(root);
    assert!(uninstall(root, &Browser::failing()).is_err());
    assert!(holds(root, SITE).unwrap());
    recover(root, Some(&Browser::default())).unwrap();
    assert!(
        holds(root, SITE).unwrap(),
        "a rolled back uninstall deleted it"
    );

    uninstall(root, &Browser::default()).unwrap();
    assert!(!holds(root, SITE).unwrap() && holds(root, OTHER_SITE).unwrap());
    assert!(!root.join(format!("source_state_{SITE}.json")).exists());
    assert!(root.join("source_state_ghost.json").exists());
    assert!(!pending(root).unwrap());

    // 提交之后、清理之前被终止：留下 `.done`，下次打开时补做。
    let store = Store::mobile();
    let root = store.root();
    quarantined(root);
    assert!(uninstall(root, &Browser::failing()).is_err());
    fs::rename(
        root.join(format!("source_install_{SITE}.json")),
        root.join(format!("source_withdraw_{SITE}.done")),
    )
    .unwrap();
    recover(root, Some(&Browser::default())).unwrap();
    assert!(!holds(root, SITE).unwrap() && holds(root, OTHER_SITE).unwrap());
    assert!(!pending(root).unwrap());

    // 隔离区读不了：卸载照样完成，没有留下日志。
    let store = Store::mobile();
    let root = store.root();
    let broken = quarantined(root);
    assert_eq!(broken.file_name(), batch.file_name());
    fs::write(broken.join("returned"), b"not a directory").unwrap();
    uninstall(root, &Browser::default()).unwrap();
    assert!(!root.join(format!("source_state_{SITE}.json")).exists());
    assert!(!pending(root).unwrap());
    assert!(holds(root, SITE).is_err());
}

#[test]
fn a_damaged_install_journal_blocks_recovery_without_touching_any_file() {
    let store = Store::mobile();
    let root = store.root();
    assert!(uninstall(root, &Browser::failing()).is_err());
    let journal = root.join(format!("source_install_{SITE}.json"));
    let sealed = fs::read(&journal).unwrap();
    let mut flipped = sealed.clone();
    flipped[sealed.len() / 2] ^= 0x01;
    // 另一个站点的日志密文搬到这个站点的日志位置。
    let other = root.join(format!("source_install_{OTHER_SITE}.json"));
    let moved = crate::privacy::encode(&other, &crate::privacy::read(&journal).unwrap()).unwrap();
    for (name, bytes) in [
        ("modified", flipped),
        ("truncated", sealed[..sealed.len() - 1].to_vec()),
        ("another site", moved),
        (
            "another device key",
            crate::privacy::seal_with(&OTHER_KEY, &journal, b"{}"),
        ),
    ] {
        fs::write(&journal, &bytes).unwrap();
        let disk = snapshot(root);
        let browser = Browser::default();
        assert!(
            matches!(recover(root, Some(&browser)), Err(Error::IoFailure)),
            "{name} was accepted"
        );
        assert_eq!(disk, snapshot(root), "{name} changed a file");
        assert!(browser.calls.lock().unwrap().is_empty(), "{name}");
    }
}

#[test]
fn a_completed_uninstall_leaves_no_session_data_behind() {
    let store = Store::mobile();
    let root = store.root();
    let browser = Browser::default();
    uninstall(root, &browser).unwrap();

    assert_eq!(residue(root, &SITE_MARKS), Vec::<String>::new());
    assert!(!pending(root).unwrap());
    assert!(!root.join(format!("source_state_{SITE}.json")).exists());
    assert!(crate::backup::cookies_on_disk(root, SITE)
        .unwrap()
        .is_empty());
    let list = registry(root).unwrap();
    assert_eq!(list["sources"], json!([]));
    assert_eq!(list["removedOfficial"], json!([SITE]));
    assert!(files(root).keys().all(|name| !name.contains(".tmp")));
    // 浏览器收到了删除指令。
    assert!(browser
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|(source, _, header)| source == SITE && header.contains("Max-Age=0")));
}

/// 安装前的初始化在暂存目录里使用登录状态的副本。副本同样密封，暂存结束即删除。
#[test]
fn staged_login_state_is_sealed_and_removed_with_the_stage() {
    let store = Store::mobile();
    let root = store.root();
    let journal = InstallJournal::capture(root, SITE).unwrap();
    let stage = Stage::try_create(root).unwrap().expect("stage lock");
    journal.stage(stage.path()).unwrap();

    let staged = files(stage.path());
    assert!(staged.contains_key(&format!("source_state_{SITE}.json")));
    assert!(staged.keys().any(|name| name.contains("ie0_ps1/")));
    assert_eq!(plaintext_residue(root, &SITE_MARKS), Vec::<String>::new());
    // 对照：副本解开后确实有会话。
    let inside = residue(stage.path(), &[MARK_TOKEN, MARK_COOKIE]);
    assert_eq!(inside.len(), 2, "{inside:?}");

    drop(stage);
    assert!(!root.join("source_stage").exists());
    assert_eq!(plaintext_residue(root, &SITE_MARKS), Vec::<String>::new());
}

/// 与核心文件名相撞的站点键不能新装；已经登记或已有数据的站点照常管理。
#[test]
fn a_new_site_with_a_reserved_key_is_refused_and_an_existing_one_stays_manageable() {
    const RESERVED: [&str; 4] = [
        "backup_restore",
        "source_install",
        "source_state_demo",
        "source_install_demo",
    ];
    let store = Store::mobile();
    let root = store.root();
    let before = snapshot(root);
    for key in RESERVED {
        assert!(
            matches!(
                InstallJournal::capture(root, key),
                Err(Error::InvalidJournal)
            ),
            "{key} was accepted"
        );
    }
    assert_eq!(
        before,
        snapshot(root),
        "a refused install touched the store"
    );
    // 对照：普通的新键和已安装的站点都可以。
    assert!(InstallJournal::capture(root, "brand_new_site").is_ok());
    assert!(InstallJournal::capture(root, SITE).is_ok());

    // 旧版本留下的、键名相撞的站点：有登记、有状态或有脚本，任何一样在就照常处理。
    let key = "source_state_demo";
    seal_file(
        &root.join(format!("source_state_{key}.json")),
        json!({"data": {}, "settings": {"quality": "high"}})
            .to_string()
            .as_bytes(),
    );
    let journal = InstallJournal::capture(root, key).unwrap();
    assert_eq!(journal.state["settings"]["quality"], "high");
    fs::remove_file(root.join(format!("source_state_{key}.json"))).unwrap();
    assert!(InstallJournal::capture(root, key).is_err());

    let mut list = registry(root).unwrap();
    list["sources"]
        .as_array_mut()
        .unwrap()
        .push(registry_row(key, 9));
    fs::write(root.join("sources.json"), list.to_string()).unwrap();
    assert!(InstallJournal::capture(root, key).is_ok());
}
