//! 书库打不开时的出路，经外部接口走一遍。换密钥与只接受密文都属于整个进程，所以在子进程里做；
//! 父进程用原来的密钥准备数据，事后核对磁盘。全部使用演示数据，不访问网络。

use super::*;
use crate::{
    delete_site_data_quarantine, diagnose_private_storage, reset_unverified_site_data,
    restore_site_data_quarantine, return_site_data_again, site_data_quarantines,
    PrivateStorageDiagnosis, PrivateStorageFinding, SiteDataReturn,
};
use serde_json::Value;

const LOCKOUT_CHILD: &str = "backup_tests::lockout::lockout_child";

/// 由本文件里的测试以子进程方式运行。平常没有运行标识，直接返回。
#[test]
fn lockout_child() {
    let Some((mode, dir)) = child_run() else {
        return;
    };
    match mode.as_str() {
        "diagnose-other-key" => child_diagnose_other_key(&dir),
        "diagnose-sealed-only" => child_diagnose_sealed_only(&dir),
        "reset-other-key" => child_reset_other_key(&dir),
        "reset-new-login" => child_reset_new_login(&dir),
        "reset-sealed-only" => child_reset_sealed_only(&dir),
        "reopen" => child_reopen(&dir),
        other => panic!("unknown mode {other}"),
    }
    println!("child-done {mode}");
}

fn run(mode: &str, dir: &Path) {
    super::sealed::run_named_child(LOCKOUT_CHILD, mode, dir);
}

fn support(dir: &Path) -> PathBuf {
    dir.join("support")
}

fn state_file(root: &Path, key: &str) -> PathBuf {
    root.join(format!("source_state_{key}.json"))
}

fn diagnose(support: &Path) -> PrivateStorageDiagnosis {
    diagnose_private_storage(text(support))
}

/// 目录里全部文件的字节与全部目录，锁文件与数据库都在内。书库没有打开时才能用。
fn everything(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = text(path.strip_prefix(root).unwrap()).replace('\\', "/");
            if path.is_dir() {
                pending.push(path);
                out.insert(name, None);
            } else {
                out.insert(name, Some(std::fs::read(&path).unwrap()));
            }
        }
    }
    out
}

fn refused(support: &Path) {
    assert!(matches!(
        ProgressStore::open_library(text(support)),
        Err(StorageError::IoFailure)
    ));
}

// ---- 只读诊断 ----

#[test]
fn with_another_key_the_diagnosis_reports_unverified_files_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    prepare_restart(dir.path());
    // 在第一次诊断之前就记下来：每次都写出同样内容的诊断也要被发现。
    let before = everything(&support(dir.path()));
    let healthy = diagnose(&support(dir.path()));
    assert_eq!(before, everything(&support(dir.path())));
    assert_eq!(healthy.finding, PrivateStorageFinding::NothingFound);
    assert!(healthy.sealed > 0 && healthy.complete && !healthy.resettable);
    run("diagnose-other-key", dir.path());
    assert_eq!(before, everything(&support(dir.path())));
}

fn child_diagnose_other_key(dir: &Path) {
    let support = support(dir);
    let before = everything(&support);
    // 还没有把密钥交给核心。
    assert_eq!(
        diagnose(&support).finding,
        PrivateStorageFinding::KeyUnavailable
    );
    setup(OTHER_KEY);
    // 打开失败的前后各诊断一次，两次都不依赖书库。
    let first = diagnose(&support);
    refused(&support);
    let second = diagnose(&support);
    assert_eq!(first, second);
    assert_eq!(first.finding, PrivateStorageFinding::Unverified);
    assert_eq!(first.sealed, 0);
    assert!(first.unverified_sites > 1);
    assert_eq!(first.unverified_transactions, 0);
    assert!(first.complete && first.resettable && !first.sealed_only);
    assert_eq!(before, everything(&support));
}

#[test]
fn sealed_only_the_diagnosis_tells_plaintext_from_unverified_files() {
    let dir = tempfile::tempdir().unwrap();
    prepare_restart(dir.path());
    run("diagnose-sealed-only", dir.path());
}

fn child_diagnose_sealed_only(dir: &Path) {
    let support = support(dir);
    let root = support.join("park");
    setup(DEVICE_KEY);
    // 诊断不会把策略定下来，之后仍可以选定。
    diagnose(&support);
    crate::require_sealed_private_storage().unwrap();
    assert_eq!(
        diagnose(&support).finding,
        PrivateStorageFinding::NothingFound
    );
    std::fs::write(state_file(&root, "legacy"), b"{\"data\":{}}").unwrap();
    let before = everything(&support);
    refused(&support);
    let found = diagnose(&support);
    assert_eq!(found.finding, PrivateStorageFinding::Plaintext);
    assert_eq!((found.plaintext, found.unverified_sites), (1, 0));
    assert!(found.sealed_only && found.resettable);
    assert_eq!(before, everything(&support));
    // 诊断没有放宽策略。
    refused(&support);
    assert!(park_storage::privacy::sealed_only());
}

/// 支持目录不存在时不建立它，也不当成读写失败。
#[test]
fn diagnosing_a_missing_library_creates_nothing() {
    setup(DEVICE_KEY);
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().join("not-there");
    assert_eq!(
        diagnose(&support).finding,
        PrivateStorageFinding::NoPrivateFiles
    );
    assert!(!support.exists());
}

// ---- 隔离重设 ----

/// 会话是否读得回来：站点状态里的令牌与 Cookie。
fn session(root: &Path) -> (Value, Option<String>) {
    let state = park_runtime::SourceState::open(root, SITE).unwrap();
    let cookies = park_net::Sessions::new(root)
        .partition(SITE, park_net::Purpose::Source)
        .unwrap()
        .cookies(&site_url(), &[SITE_HOST.to_owned()])
        .unwrap();
    (
        state.snapshot()["data"]["token"].clone(),
        cookies.get("sid").cloned(),
    )
}

/// 在 `prepare_restart` 之外再放上设置、下载与同层的备份资料夹。
fn prepare_locked(dir: &Path) -> PathBuf {
    prepare_restart(dir);
    let support = support(dir);
    std::fs::write(
        support.join("park").join("settings.json"),
        json!({"themeMode": 2, "autoBackupKeep": 1}).to_string(),
    )
    .unwrap();
    for (folder, name) in [("downloads", "demo.cbz"), ("backups", "older.parkbak")] {
        std::fs::create_dir_all(support.join(folder)).unwrap();
        std::fs::write(support.join(folder).join(name), b"demo").unwrap();
    }
    support
}

fn site_file(name: &str) -> bool {
    name.starts_with("park/source_state_") || name.starts_with("park/cookie_jars/")
}

/// 换密钥之后重设：书库打得开，书库内容、下载、设置与备份不变，移走的逐字节等于原来的文件。
/// 换回原来的密钥之后移回去，原来的登录资料读得出来。
#[test]
fn a_reset_opens_the_library_and_the_original_key_can_take_the_logins_back() {
    let dir = tempfile::tempdir().unwrap();
    let support = prepare_locked(dir.path());
    let root = support.join("park");
    let before = everything(&support);
    let contents = || dump(&rusqlite::Connection::open(root.join("park.db")).unwrap());
    let library = contents();
    run("reset-other-key", dir.path());

    let after = everything(&support);
    let batches = site_data_quarantines(text(&support)).unwrap();
    assert_eq!(batches.len(), 1);
    let base = format!("park/site_quarantine/{}/files/", batches[0].id);
    for (name, bytes) in &before {
        let Some(bytes) = bytes else {
            continue;
        };
        if site_file(name) {
            assert!(!after.contains_key(name), "{name} was left in place");
            let moved = format!("{base}{}", name.strip_prefix("park/").unwrap());
            assert_eq!(after[&moved].as_ref(), Some(bytes), "{name}");
        } else if !name.starts_with("park/park.db") {
            assert_eq!(after[name].as_ref(), Some(bytes), "{name}");
        }
    }
    assert_eq!(contents(), library);

    // 原来的密钥。书库打开着的时候也可以移回，这时站点服务还握着移回之前的状态。
    let store = ProgressStore::open_library(text(&support)).unwrap();
    assert_eq!(session(&root), (Value::Null, None));
    let mut stale = park_runtime::SourceState::open(&root, SITE).unwrap();
    let back = restore_site_data_quarantine(text(&support), batches[0].id.clone()).unwrap();
    assert_eq!(
        back,
        SiteDataReturn {
            restored: 1,
            occupied: 0,
            unverified: 0
        }
    );
    let copies = |expected: usize| {
        let listed = site_data_quarantines(text(&support)).unwrap();
        assert_eq!(listed.len(), expected);
        let first = listed.into_iter().find(|b| b.id == batches[0].id).unwrap();
        assert_eq!((first.sites, first.returned_sites), (1, 1));
        assert_eq!(
            (first.files, first.bytes),
            (batches[0].files, batches[0].bytes)
        );
    };
    copies(1);
    let original = (json!(MARK_TOKEN), Some(MARK_COOKIE.into()));
    assert_eq!(session(&root), original);

    // 旧的站点服务随后又写了一次，移回的令牌被换掉。副本还在，再移回一次就回来了。
    let call = park_runtime::Invocation::new(std::time::Duration::from_secs(10));
    stale.persist(json!({"note": "stale"}), &call).unwrap();
    assert_eq!(session(&root).0, Value::Null);
    let again = restore_site_data_quarantine(text(&support), batches[0].id.clone()).unwrap();
    assert_eq!(
        (again.restored, again.occupied, again.unverified),
        (0, 0, 0)
    );
    assert_eq!(session(&root).0, Value::Null);
    let again = return_site_data_again(text(&support), batches[0].id.clone()).unwrap();
    assert_eq!(
        (again.restored, again.occupied, again.unverified),
        (1, 0, 0)
    );
    assert_eq!(session(&root), original);
    // 换上去的那一份移到了另一次隔离里。
    copies(2);
    // 两次可能落在同一秒，先后不定，按名字找。
    let mut listed = site_data_quarantines(text(&support)).unwrap();
    listed.retain(|batch| batch.id != batches[0].id);
    let newest = listed.remove(0);
    assert_eq!(
        (newest.sites, newest.files, newest.returned_sites),
        (1, 1, 0)
    );
    delete_site_data_quarantine(text(&support), newest.id).unwrap();
    drop(store);
    // 同一个进程里再打开，副本还留着；下一次启动时原位没有变过，才拿掉。
    drop(ProgressStore::open_library(text(&support)).unwrap());
    copies(1);
    run("reopen", dir.path());
    assert!(site_data_quarantines(text(&support)).unwrap().is_empty());
    assert!(!root.join("site_quarantine").exists());
    let returned = everything(&support);
    for (name, bytes) in before.iter().filter(|(name, _)| site_file(name)) {
        assert_eq!(&returned[name], bytes, "{name}");
    }
    let store = ProgressStore::open_library(text(&support)).unwrap();
    assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
}

fn child_reset_other_key(dir: &Path) {
    let support = support(dir);
    let root = support.join("park");
    setup(OTHER_KEY);
    refused(&support);
    let batch = reset_unverified_site_data(text(&support)).unwrap().unwrap();
    assert!(batch.complete && batch.sites == 1 && batch.files > 1);
    assert_eq!(
        diagnose(&support).finding,
        PrivateStorageFinding::NoPrivateFiles
    );
    let store = ProgressStore::open_library(text(&support)).unwrap();
    assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
    assert_eq!(session(&root), (Value::Null, None));
    // 密钥没有换回来，移不回去，书库照样打得开。
    let back = restore_site_data_quarantine(text(&support), batch.id).unwrap();
    assert_eq!((back.restored, back.unverified), (0, 1));
    drop(store);
    ProgressStore::open_library(text(&support)).unwrap();
}

fn child_reopen(dir: &Path) {
    setup(DEVICE_KEY);
    let store = ProgressStore::open_library(text(&support(dir))).unwrap();
    assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
}

/// 成功打开书库就表示中途停下的重设到此为止，以后的另一次重设不会接着往里面放。
#[test]
fn opening_the_library_finishes_an_interrupted_reset() {
    let library = Library::open();
    let batch = library
        .root()
        .join("site_quarantine")
        .join("20261221T010203Z-0123abcd");
    std::fs::create_dir_all(batch.join("files")).unwrap();
    std::fs::write(state_file(&batch.join("files"), SITE), b"demo").unwrap();
    std::fs::write(batch.join("moving"), b"").unwrap();
    let support = text(library.root().parent().unwrap());
    assert!(!site_data_quarantines(support.clone()).unwrap()[0].complete);
    drop(ProgressStore::open_library(support.clone()).unwrap());
    let listed = site_data_quarantines(support).unwrap();
    assert!(listed.len() == 1 && listed[0].complete && listed[0].files == 1);
}

/// 重设之后重新登录、备份与清理旧备份：都不碰隔离区，备份里也没有隔离区的内容；移回不覆盖新的登录资料。
#[test]
fn backups_and_retention_leave_the_quarantine_alone() {
    let dir = tempfile::tempdir().unwrap();
    prepare_locked(dir.path());
    run("reset-new-login", dir.path());
}

fn child_reset_new_login(dir: &Path) {
    const NEW_TOKEN: &str = "demo-fake-new-MARK-N4T7";
    const NEW_COOKIE: &str = "demo-fake-new-MARK-N8C3";
    let support = support(dir);
    let root = support.join("park");
    setup(OTHER_KEY);
    let batch = reset_unverified_site_data(text(&support)).unwrap().unwrap();
    let quarantine = everything(&root.join("site_quarantine"));
    let store = ProgressStore::open_library(text(&support)).unwrap();
    login(&root, NEW_TOKEN, NEW_COOKIE);

    // 保留一份：第二次自动备份会清掉第一份。
    let backups = support.join("backups");
    let mut automatic = Vec::new();
    for stamp in ["20260201_000000", "20260202_000000"] {
        std::fs::write(
            root.join("settings.json"),
            json!({"autoBackupKeep": 1}).to_string(),
        )
        .unwrap();
        automatic.push(
            store
                .automatic_backup_if_due(text(&backups), stamp.into(), Request::new())
                .unwrap()
                .unwrap(),
        );
    }
    assert!(!backups.join(&automatic[0]).exists() && backups.join(&automatic[1]).exists());
    let full = store
        .create_backup(
            text(&backups),
            STAMP.into(),
            BackupScope::Manual,
            true,
            true,
            true,
            Some(SECRET.to_owned()),
            Request::new(),
        )
        .unwrap();
    // 停用之前写出的含凭据备份：同样不含隔离区的内容。
    old_backup::add_credentials(&backups.join(&full), SECRET, &root);
    assert_eq!(everything(&root.join("site_quarantine")), quarantine);

    let fresh = Library::open();
    fresh
        .store
        .restore_backup(
            text(&backups.join(full)),
            String::new(),
            browser(),
            Some(SECRET.to_owned()),
            Request::new(),
        )
        .unwrap();
    assert!(!fresh.root().join("site_quarantine").exists());
    assert!(!residue(&fresh.root(), &[NEW_TOKEN]).is_empty());
    assert_eq!(
        residue(&fresh.root(), &[MARK_TOKEN, MARK_COOKIE]),
        Vec::<String>::new()
    );

    let back = restore_site_data_quarantine(text(&support), batch.id.clone()).unwrap();
    assert_eq!((back.restored, back.occupied, back.unverified), (0, 1, 0));
    assert_eq!(session(&root), (json!(NEW_TOKEN), Some(NEW_COOKIE.into())));
    assert_eq!(everything(&root.join("site_quarantine")), quarantine);

    // 外部传入的名字指不到别处。
    let before = everything(&root.join("site_quarantine"));
    for id in [
        "",
        "..",
        "../source_state",
        "../../backups",
        &text(&backups),
    ] {
        assert!(matches!(
            delete_site_data_quarantine(text(&support), id.into()),
            Err(StorageError::IoFailure)
        ));
        assert!(matches!(
            restore_site_data_quarantine(text(&support), id.into()),
            Err(StorageError::IoFailure)
        ));
        assert!(matches!(
            return_site_data_again(text(&support), id.into()),
            Err(StorageError::IoFailure)
        ));
    }
    assert_eq!(everything(&root.join("site_quarantine")), before);
    assert!(backups.join(&automatic[1]).exists());
    delete_site_data_quarantine(text(&support), batch.id).unwrap();
    assert!(!root.join("site_quarantine").exists());
    assert_eq!(session(&root).0, json!(NEW_TOKEN));
}

/// 只接受密文的进程重设之后仍然只接受密文。
#[test]
fn a_reset_does_not_relax_a_sealed_only_process() {
    let dir = tempfile::tempdir().unwrap();
    prepare_locked(dir.path());
    run("reset-sealed-only", dir.path());
}

fn child_reset_sealed_only(dir: &Path) {
    let support = support(dir);
    let root = support.join("park");
    setup(OTHER_KEY);
    crate::require_sealed_private_storage().unwrap();
    std::fs::write(state_file(&root, "legacy"), b"{\"data\":{}}").unwrap();
    refused(&support);
    let batch = reset_unverified_site_data(text(&support)).unwrap().unwrap();
    assert_eq!(batch.sites, 2);
    drop(ProgressStore::open_library(text(&support)).unwrap());
    assert!(park_storage::privacy::sealed_only());
    std::fs::write(state_file(&root, "later"), b"{\"data\":{}}").unwrap();
    refused(&support);
}

#[test]
fn resetting_a_missing_library_creates_nothing() {
    setup(DEVICE_KEY);
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().join("not-there");
    assert!(matches!(
        reset_unverified_site_data(text(&support)),
        Err(StorageError::MissingDatabase)
    ));
    assert!(site_data_quarantines(text(&support)).unwrap().is_empty());
    let id = "20261221T010203Z-0123abcd";
    assert!(restore_site_data_quarantine(text(&support), id.into()).is_err());
    assert!(delete_site_data_quarantine(text(&support), id.into()).is_err());
    assert!(!support.exists());
}
