//! 外部接口上的“只接受密文”：宿主在打开书库之前为整个进程选定，之后核心认得的私有路径上
//! 不是密文的内容被拒绝，名字只差大小写的文件和目录、宿主接口上认不出的路径同样被拒绝。
//! 策略选定之后不能放宽，所以严格策略下的检查都在子进程里做；父进程始终处在默认策略下，
//! 负责准备数据和事后核对磁盘。默认策略的对照也放在子进程里：迁移只在一个进程第一次遇到某个目录时
//! 保证完整执行，全新的进程里不受别的测试影响。全部使用演示数据，不访问网络。

use super::*;

const SEALED_CHILD: &str = "backup_tests::sealed::sealed_child";
const MAGIC: &[u8] = b"HPSEC001";
/// 旧版本留下明文状态的另一个演示站点。
const LEGACY_SITE: &str = "legacy";
const LEGACY_TOKEN: &str = "demo-fake-legacy-token-MARK-Z6H2";
const SECOND_TITLE: &str = "demo-second-title-MARK-F3V7";

/// 在一个全新的进程里运行 `sealed_child` 的一种模式，并确认它确实做完了检查。
fn run_sealed_child(mode: &str, dir: &Path) {
    run_named_child(SEALED_CHILD, mode, dir);
}

/// 同上，由调用方指定子进程里运行的那一个测试。
pub(super) fn run_named_child(test: &str, mode: &str, dir: &Path) {
    let run = run_id();
    std::fs::write(dir.join(CHILD_RUN_FILE), &run).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD_MODE, mode)
        .env(CHILD_DIR, dir)
        .env(CHILD_RUN, &run)
        .output()
        .unwrap();
    std::fs::remove_file(dir.join(CHILD_RUN_FILE)).unwrap();
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "the child process failed:\n{printed}"
    );
    assert!(
        printed.contains(&format!("child-done {mode}")),
        "the child process did not run its checks:\n{printed}"
    );
}

/// 由本文件里的测试以子进程方式运行。平常没有运行标识，直接返回。
#[test]
fn sealed_child() {
    let Some((mode, dir)) = child_run() else {
        return;
    };
    match mode.as_str() {
        "first-run" => child_first_run(&dir),
        "second-run" => child_second_run(&dir),
        "plaintext-state" => child_plaintext_state(&dir),
        "default-plaintext-state" => child_default_plaintext_state(&dir),
        "plaintext-journals" => child_plaintext_journals(&dir),
        "default-plaintext-journals" => child_default_plaintext_journals(&dir),
        "names" => child_names(&dir),
        "default-names" => child_default_names(&dir),
        "site-paths" => child_site_paths(&dir),
        "late-after-open" => child_late_after_open(),
        "late-after-unprotect" => child_late_after_unprotect(&dir),
        other => panic!("unknown mode {other}"),
    }
    println!("child-done {mode}");
}

/// 宿主的顺序：装上密钥，选定只接受密文，然后才打开书库。
fn choose_sealed_only() {
    setup(DEVICE_KEY);
    crate::require_sealed_private_storage().unwrap();
    // 多个窗口各自初始化时会重复调用。
    crate::require_sealed_private_storage().unwrap();
    assert!(park_storage::privacy::sealed_only());
}

fn add_favorite(store: &ProgressStore, id: &str, title: &str) {
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO works(source,id,title,json,favorite) VALUES(?1,?2,?3,json_object('title',?3),1)",
            [SITE, id, title],
        )
        .unwrap();
}

fn private_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    raw_files(root)
        .into_iter()
        .filter(|(name, _)| !name.contains("park.db"))
        .collect()
}

/// 默认策略下的第一次运行。数据库先按新装的方式建好，再放进旧版本留下的明文站点状态，
/// 然后只打开一次：这个目录在本进程里是第一次迁移，明文必定被加密。之后登录、收藏、写一份自动备份。
fn prepare_migrated(dir: &Path) -> PathBuf {
    setup(DEVICE_KEY);
    let support = dir.join("support");
    let root = support.join("park");
    std::fs::create_dir_all(&root).unwrap();
    rusqlite::Connection::open(root.join("park.db"))
        .unwrap()
        .execute_batch(park_storage::SCHEMA)
        .unwrap();
    let legacy = root.join(format!("source_state_{LEGACY_SITE}.json"));
    std::fs::write(
        &legacy,
        json!({"data": {"token": LEGACY_TOKEN}, "settings": {}}).to_string(),
    )
    .unwrap();
    let store = ProgressStore::open_library(text(&support)).unwrap();
    assert!(
        std::fs::read(&legacy).unwrap().starts_with(MAGIC),
        "the default policy did not migrate the legacy file"
    );
    assert!(store.private_storage_sealed().unwrap());
    login(&root, MARK_TOKEN, MARK_COOKIE);
    add_favorite(&store, "w1", MARK_TITLE);
    let backups = dir.join("backups");
    let automatic = store
        .automatic_backup_if_due(text(&backups), "20260102_000000".into(), Request::new())
        .unwrap()
        .expect("automatic backup is due");
    std::fs::rename(backups.join(automatic), backups.join("automatic.parkbak")).unwrap();
    assert!(store.private_storage_sealed().unwrap());
    drop(store);
    support
}

// ---- 全部是密文的正常数据 ----

/// 宿主预期的用法：默认策略下成功打开一次（旧明文被迁移），查询确认全部是密文，
/// 以后每次启动都先选定只接受密文。严格策略下照常打开、读出会话、重新登录、恢复备份，
/// 重启之后读得回上一次写的内容，而且启动时不重写任何私有文件。两种目录布局都走一遍。
#[test]
fn sealed_only_opens_fully_sealed_data_and_keeps_working_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    prepare_migrated(dir.path());
    prepare_desktop_restart(dir.path(), true);
    run_sealed_child("first-run", dir.path());
    let disk = || {
        (
            private_files(&dir.path().join("support")),
            private_files(&dir.path().join("desktop")),
        )
    };
    let before = disk();
    for (name, bytes) in before.0.iter().chain(&before.1) {
        let private = name.contains("source_state") || name.contains("cookie");
        assert_eq!(private, bytes.starts_with(MAGIC), "{name}");
    }
    run_sealed_child("second-run", dir.path());
    assert!(before == disk(), "restarting rewrote a private file");
}

fn child_first_run(dir: &Path) {
    choose_sealed_only();
    let support = dir.join("support");
    let root = support.join("park");
    let store = ProgressStore::open_library(text(&support)).unwrap();
    assert!(store.private_storage_sealed().unwrap());
    assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
    assert_eq!(session_token(&root), MARK_TOKEN);
    assert_eq!(session_cookie(&root).as_deref(), Some(MARK_COOKIE));
    // 上一次运行迁移过来的旧站点状态。
    let legacy = park_runtime::SourceState::open(&root, LEGACY_SITE).unwrap();
    assert_eq!(legacy.snapshot()["data"]["token"], LEGACY_TOKEN);

    // 写入：重新登录、再收藏一部作品。
    login(&root, NEW_TOKEN, NEW_COOKIE);
    add_favorite(&store, "w2", SECOND_TITLE);
    assert!(store.private_storage_sealed().unwrap());

    // 本机的自动备份恢复进一个新书库：恢复事务的日志在严格策略下写出、读回。
    let fresh = Library::open();
    fresh
        .store
        .restore_backup(
            text(&dir.join("backups").join("automatic.parkbak")),
            String::new(),
            browser(),
            None,
            Request::new(),
        )
        .unwrap();
    assert_eq!(fresh.titles(), vec![MARK_TITLE.to_owned()]);
    assert!(fresh.store.private_storage_sealed().unwrap());
    assert!(!fresh.root().join("backup_restore.json").exists());
    drop(store);

    // 同一个进程里再打开一次。
    let store = ProgressStore::open(text(&support)).unwrap();
    assert_eq!(session_token(&root), NEW_TOKEN);
    drop(store);

    // Windows 宿主的布局：宿主经核心的接口读写站点文件。
    let desktop = dir.join("desktop");
    let store = ProgressStore::open_windows_database(text(&desktop.join("park.db"))).unwrap();
    assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
    let state = desktop.join("source_state").join(format!("{SITE}.json"));
    assert_eq!(read_sealed(&state)["store"]["session"], MARK_TOKEN);
    write_sealed(&state, json!({"store": {"session": NEW_TOKEN}}));
    write_sealed(
        &desktop.join("cookies").join(format!("{SITE}.json")),
        json!([{"Name": "sid", "Value": NEW_COOKIE, "Domain": SITE_HOST, "Path": "/",
            "Secure": true, "HttpOnly": true, "ExpiresAtMs": null, "HostOnly": true}]),
    );
    assert!(store.private_storage_sealed().unwrap());
}

fn child_second_run(dir: &Path) {
    choose_sealed_only();
    let support = dir.join("support");
    let root = support.join("park");
    let store = ProgressStore::open_library(text(&support)).unwrap();
    assert!(store.private_storage_sealed().unwrap());
    assert_eq!(
        favorites(&store),
        vec![MARK_TITLE.to_owned(), SECOND_TITLE.to_owned()]
    );
    assert_eq!(session_token(&root), NEW_TOKEN);
    assert_eq!(session_cookie(&root).as_deref(), Some(NEW_COOKIE));
    drop(store);

    let desktop = dir.join("desktop");
    let store = ProgressStore::open_windows_database(text(&desktop.join("park.db"))).unwrap();
    assert!(store.private_storage_sealed().unwrap());
    let state = desktop.join("source_state").join(format!("{SITE}.json"));
    assert_eq!(read_sealed(&state)["store"]["session"], NEW_TOKEN);
    let cookies = read_sealed(&desktop.join("cookies").join(format!("{SITE}.json")));
    assert_eq!(cookies[0]["Value"], NEW_COOKIE);
}

// ---- 私有路径上出现明文 ----

/// 把一个私有文件换成它自己解开之后的内容，返回那份明文。
fn replace_with_plaintext(path: &Path) -> Vec<u8> {
    let sealed = std::fs::read(path).unwrap();
    assert!(sealed.starts_with(MAGIC), "{path:?} is not sealed");
    let plain = crate::unprotect_site_data(text(path), sealed).unwrap();
    std::fs::write(path, &plain).unwrap();
    plain
}

/// 只接受密文时，站点状态被换成明文（内容就是原来那一份）就打不开书库：每个打开入口都报 `IoFailure`，
/// 旧结构的数据库没有被升级，磁盘上的文件（包括数据库本体）一个字节都不变。
/// 对照：同样的数据在默认策略的进程里照常打开，明文被迁移成密文。
#[test]
fn sealed_only_refuses_to_open_when_a_site_file_is_plaintext_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let support = prepare_migrated(dir.path());
    let mobile = support.join("park").join("park.db");
    let desktop = prepare_desktop_restart(dir.path(), true);
    let states = [
        support
            .join("park")
            .join(format!("source_state_{SITE}.json")),
        dir.path()
            .join("desktop")
            .join("source_state")
            .join(format!("{SITE}.json")),
    ];
    for state in &states {
        replace_with_plaintext(state);
    }
    for db in [&mobile, &desktop] {
        set_schema_version(db, 7);
    }
    let disk = || {
        (
            raw_files(&dir.path().join("support")),
            raw_files(&dir.path().join("desktop")),
        )
    };
    let before = disk();
    assert!(before.0.contains_key("park/park.db") && before.1.contains_key("park.db"));

    run_sealed_child("plaintext-state", dir.path());
    assert!(before == disk(), "a refused open changed a file");
    for db in [&mobile, &desktop] {
        assert_eq!(schema_version(db), 7, "{db:?} was upgraded");
    }

    run_sealed_child("default-plaintext-state", dir.path());
    for state in &states {
        assert!(
            std::fs::read(state).unwrap().starts_with(MAGIC),
            "{state:?}"
        );
    }
    for db in [&mobile, &desktop] {
        assert_eq!(schema_version(db), 10, "{db:?} was not upgraded");
    }
}

fn child_plaintext_state(dir: &Path) {
    choose_sealed_only();
    let support = dir.join("support");
    let root = support.join("park");
    assert!(matches!(
        ProgressStore::open_library(text(&support)),
        Err(StorageError::IoFailure)
    ));
    assert!(matches!(
        ProgressStore::open(text(&support)),
        Err(StorageError::IoFailure)
    ));
    assert!(matches!(
        ProgressStore::open_library_with_browser(text(&support), browser()),
        Err(StorageError::IoFailure)
    ));
    let desktop = dir.join("desktop");
    assert!(matches!(
        ProgressStore::open_windows_database(text(&desktop.join("park.db"))),
        Err(StorageError::IoFailure)
    ));
    // 宿主和运行时直接读这些文件时同样被拒绝。
    for state in [
        root.join(format!("source_state_{SITE}.json")),
        desktop.join("source_state").join(format!("{SITE}.json")),
    ] {
        let plain = std::fs::read(&state).unwrap();
        assert!(!plain.starts_with(MAGIC));
        assert!(matches!(
            crate::unprotect_site_data(text(&state), plain),
            Err(StorageError::IoFailure)
        ));
    }
    assert!(park_runtime::SourceState::open(&root, SITE).is_err());
    // 旁边仍是密文的文件照常读出：被拒绝的只是不是密文的那一个。
    assert_eq!(session_cookie(&root).as_deref(), Some(MARK_COOKIE));
    let legacy = park_runtime::SourceState::open(&root, LEGACY_SITE).unwrap();
    assert_eq!(legacy.snapshot()["data"]["token"], LEGACY_TOKEN);
}

fn child_default_plaintext_state(dir: &Path) {
    setup(DEVICE_KEY);
    let support = dir.join("support");
    let root = support.join("park");
    let store = ProgressStore::open_library(text(&support)).unwrap();
    assert!(!park_storage::privacy::sealed_only());
    assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
    assert_eq!(session_token(&root), MARK_TOKEN);
    assert!(store.private_storage_sealed().unwrap());
    drop(store);
    let desktop = dir.join("desktop");
    let store = ProgressStore::open_windows_database(text(&desktop.join("park.db"))).unwrap();
    assert!(store.private_storage_sealed().unwrap());
    let state = desktop.join("source_state").join(format!("{SITE}.json"));
    assert_eq!(read_sealed(&state)["store"]["session"], MARK_TOKEN);
}

// ---- 日志被换成明文 ----

/// 演示站点 Cookie 分区里的文件，解开之后的内容。
fn partition_files(root: &Path) -> BTreeMap<String, String> {
    let hex: String = SITE.bytes().map(|byte| format!("{byte:02x}")).collect();
    let dir = root.join("cookie_jars").join(hex).join("ie0_ps1");
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let plain =
                crate::unprotect_site_data(text(&path), std::fs::read(&path).unwrap()).unwrap();
            (
                format!("ie0_ps1/{}", path.file_name().unwrap().to_string_lossy()),
                String::from_utf8(plain).unwrap(),
            )
        })
        .collect()
}

/// 登录过的书库。`interrupt` 在书库打开期间执行一次做到一半的事务，随后像进程中止一样关闭书库，
/// 再把留在磁盘上的日志换成它自己解开之后的内容。
fn prepare_plaintext_journal(
    support: &Path,
    journal: &str,
    interrupt: impl FnOnce(&Path, &ProgressStore),
) {
    setup(DEVICE_KEY);
    std::fs::create_dir_all(support).unwrap();
    let store = ProgressStore::open_library(text(support)).unwrap();
    let root = support.join("park");
    login(&root, MARK_TOKEN, MARK_COOKIE);
    add_favorite(&store, "w1", MARK_TITLE);
    interrupt(&root, &store);
    drop(store);
    let plain = replace_with_plaintext(&root.join(journal));
    assert!(leaks(&plain, MARK_TOKEN), "{journal} holds no session");
}

/// 一次真实的恢复事务在同步 Cookie 时停下：新会话已经写进站点文件，日志留在磁盘上。
fn interrupt_restore(root: &Path, store: &ProgressStore) {
    let before = partition_files(root);
    let after = before
        .iter()
        .map(|(name, contents)| (name.clone(), contents.replace(MARK_COOKIE, NEW_COOKIE)))
        .collect();
    let files = [(
        format!("source_state_{SITE}.json"),
        json!({"data": {"token": NEW_TOKEN, "credentials": {}}, "settings": {}}),
    )]
    .into();
    let partition = park_storage::recovery::Partition {
        before,
        after,
        domains: vec![SITE_HOST.to_owned()],
    };
    let mut db = store.lock().unwrap();
    let stopped = park_storage::recovery::apply(
        root,
        &mut db,
        files,
        [(SITE.to_owned(), partition)].into(),
        Some(&Refusing),
        |_| Ok(()),
    );
    assert!(matches!(
        stopped,
        Err(park_storage::recovery::Error::PendingRecovery)
    ));
    assert_eq!(session_token(root), NEW_TOKEN);
}

/// 一次真实的卸载在同步 Cookie 时停下，安装日志留在磁盘上。
fn interrupt_uninstall(root: &Path, _: &ProgressStore) {
    let stopped = park_storage::plugins::InstallJournal::capture(root, SITE)
        .unwrap()
        .commit(
            root,
            None,
            None,
            None,
            vec![SITE_HOST.to_owned()],
            Some(&Refusing),
        );
    assert!(matches!(
        stopped,
        Err(park_storage::recovery::Error::PendingRecovery)
    ));
}

/// 只接受密文时，恢复日志或安装日志被换成明文（内容就是核心自己写出的那一份）就打不开书库，
/// 日志没有被重放，磁盘上的文件一个字节都不变。
/// 对照：同样的数据在默认策略的进程里照常打开，日志被重放，会话回到事务开始之前。
#[test]
fn sealed_only_refuses_to_open_on_a_plaintext_journal_and_does_not_replay_it() {
    let dir = tempfile::tempdir().unwrap();
    let restore = dir.path().join("restore");
    let install = dir.path().join("install");
    prepare_plaintext_journal(&restore, "backup_restore.json", interrupt_restore);
    prepare_plaintext_journal(
        &install,
        &format!("source_install_{SITE}.json"),
        interrupt_uninstall,
    );
    let disk = || (raw_files(&restore), raw_files(&install));
    let before = disk();
    assert!(before.0.contains_key("park/backup_restore.json"));
    assert!(before
        .1
        .contains_key(&format!("park/source_install_{SITE}.json")));

    run_sealed_child("plaintext-journals", dir.path());
    assert!(before == disk(), "a refused open changed a file");

    run_sealed_child("default-plaintext-journals", dir.path());
    let after = disk();
    assert!(!after.0.contains_key("park/backup_restore.json"));
    assert!(!after
        .1
        .contains_key(&format!("park/source_install_{SITE}.json")));
}

fn child_plaintext_journals(dir: &Path) {
    choose_sealed_only();
    for support in [dir.join("restore"), dir.join("install")] {
        assert!(
            matches!(
                ProgressStore::open_library(text(&support)),
                Err(StorageError::IoFailure)
            ),
            "{support:?}"
        );
        assert!(
            matches!(
                ProgressStore::open(text(&support)),
                Err(StorageError::IoFailure)
            ),
            "{support:?}"
        );
        let recorder = Recorder::default();
        assert!(
            matches!(
                ProgressStore::open_library_with_browser(
                    text(&support),
                    Box::new(recorder.clone())
                ),
                Err(StorageError::IoFailure)
            ),
            "{support:?}"
        );
        assert!(
            recorder.0.lock().unwrap().is_empty(),
            "{support:?}: the journal reached the browser"
        );
    }
    // 恢复被打断时站点文件里已经是新会话，日志没有被重放，它还是新会话。
    assert_eq!(session_token(&dir.join("restore").join("park")), NEW_TOKEN);
}

fn child_default_plaintext_journals(dir: &Path) {
    setup(DEVICE_KEY);
    for support in [dir.join("restore"), dir.join("install")] {
        let root = support.join("park");
        let store = ProgressStore::open_library_with_browser(text(&support), browser()).unwrap();
        assert!(!park_storage::privacy::sealed_only());
        assert_eq!(favorites(&store), vec![MARK_TITLE.to_owned()]);
        assert_eq!(session_token(&root), MARK_TOKEN, "{support:?}");
        assert_eq!(
            session_cookie(&root).as_deref(),
            Some(MARK_COOKIE),
            "{support:?}"
        );
        assert!(store.private_storage_sealed().unwrap());
    }
}

// ---- 策略只能在第一次使用之前选定 ----

/// 书库打开之后、或者宿主已经读过私有文件之后再选择只接受密文：返回 `IoFailure`，
/// 策略保持默认，旧明文照旧读出。各用一个全新的进程。
#[test]
fn sealed_only_cannot_be_chosen_once_the_default_policy_was_used() {
    let dir = tempfile::tempdir().unwrap();
    run_sealed_child("late-after-open", dir.path());
    run_sealed_child("late-after-unprotect", dir.path());
}

fn refused_and_still_default(dir: &Path) {
    for _ in 0..2 {
        assert!(matches!(
            crate::require_sealed_private_storage(),
            Err(StorageError::IoFailure)
        ));
        assert!(!park_storage::privacy::sealed_only());
    }
    let path = dir.join(format!("source_state_{LEGACY_SITE}.json"));
    let plain = json!({"data": {"token": LEGACY_TOKEN}})
        .to_string()
        .into_bytes();
    assert_eq!(
        crate::unprotect_site_data(text(&path), plain.clone()).unwrap(),
        plain
    );
}

fn child_late_after_open() {
    setup(DEVICE_KEY);
    let library = Library::open();
    refused_and_still_default(&library.root());
    drop(library);
    // 之后打开的书库仍按默认策略迁移旧明文。
    let desktop = Library::open_desktop();
    let state = desktop
        .dir
        .path()
        .join("source_state")
        .join(format!("{LEGACY_SITE}.json"));
    std::fs::write(&state, b"{\"store\":{}}").unwrap();
    assert!(!desktop.store.private_storage_sealed().unwrap());
    let db = text(&desktop.dir.path().join("park.db"));
    let again = ProgressStore::open_windows_database(db).unwrap();
    assert!(again.private_storage_sealed().unwrap());
    assert!(std::fs::read(&state).unwrap().starts_with(MAGIC));
}

fn child_late_after_unprotect(dir: &Path) {
    setup(DEVICE_KEY);
    let path = dir.join("source_state").join(format!("{SITE}.json"));
    let sealed = crate::protect_site_data(text(&path), b"{\"store\":{}}".to_vec()).unwrap();
    assert!(sealed.starts_with(MAGIC));
    assert_eq!(
        crate::unprotect_site_data(text(&path), sealed).unwrap(),
        b"{\"store\":{}}"
    );
    refused_and_still_default(dir);
}

/// 同一件事在普通的测试进程里：这里已经打开过书库，选择被拒绝，别的测试不受影响。
#[test]
fn choosing_sealed_only_in_a_process_that_opened_a_library_is_refused() {
    let library = Library::open();
    refused_and_still_default(&library.root());
}

// ---- 只读查询（默认策略） ----

/// 查询跟着磁盘上的文件走：没有私有文件或全部是密文时回答“是”，出现明文时回答“否”，
/// 密文解不开时报 `IoFailure`；查询本身什么都不写。两种目录布局都看。
#[test]
fn the_sealed_query_follows_the_files_on_disk_and_writes_nothing() {
    let library = Library::open();
    let root = library.root();
    let sealed = || library.store.private_storage_sealed();
    assert!(sealed().unwrap(), "an empty store");
    login(&root, MARK_TOKEN, MARK_COOKIE);
    assert!(sealed().unwrap());

    let legacy = root.join(format!("source_state_{LEGACY_SITE}.json"));
    std::fs::write(&legacy, b"{\"data\":{}}").unwrap();
    let before = private_files(library.dir.path());
    assert!(!sealed().unwrap());
    assert!(
        before == private_files(library.dir.path()),
        "the query wrote to the store"
    );
    std::fs::remove_file(&legacy).unwrap();
    assert!(sealed().unwrap());

    let state = root.join(format!("source_state_{SITE}.json"));
    let good = std::fs::read(&state).unwrap();
    let mut damaged = good.clone();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&state, &damaged).unwrap();
    assert!(matches!(sealed(), Err(StorageError::IoFailure)));
    assert_eq!(std::fs::read(&state).unwrap(), damaged);
    std::fs::write(&state, &good).unwrap();
    assert!(sealed().unwrap());

    let desktop = Library::open_desktop();
    let cookies = desktop
        .dir
        .path()
        .join("cookies")
        .join(format!("{SITE}.json"));
    assert!(desktop.store.private_storage_sealed().unwrap());
    std::fs::write(&cookies, b"[]").unwrap();
    assert!(!desktop.store.private_storage_sealed().unwrap());
    write_sealed(&cookies, json!([]));
    assert!(desktop.store.private_storage_sealed().unwrap());
}

// ---- 只差大小写的名字 ----

/// 一种只差大小写的名字，放在哪一种目录布局里，以及里面放什么。路径相对于数据根目录。
struct NameCase {
    name: &'static str,
    desktop: bool,
    /// 名字不标准的文件。
    alias: PathBuf,
    /// 核心会用的标准写法。
    canonical: PathBuf,
    /// 文件的内容（解开之后）。
    contents: serde_json::Value,
    /// 反例里放的是按 `alias` 这个名字封装的密文，不是明文。大写十六进制的分区目录照旧会被枚举，
    /// 明文在那里本来就被拒绝，放解得开的密文才看得出目录名本身被当作“不是密文”。
    sealed_alias: bool,
}

fn name_cases() -> Vec<NameCase> {
    let path = |parts: &[&str]| parts.iter().collect::<PathBuf>();
    let lower: String = LEGACY_SITE.bytes().map(|b| format!("{b:02x}")).collect();
    let upper = lower.to_ascii_uppercase();
    assert_ne!(lower, upper);
    let state = json!({"data": {"note": "demo-note-MARK-V1C5"}, "settings": {}});
    // 没有任何文件要回滚的恢复日志和安装日志：重放它们只是把日志删掉。
    let restore = json!({"token": "demo-journal-MARK-W2Q8", "before": {}, "after": {}});
    let install = json!({"key": LEGACY_SITE, "source": null, "code": null,
        "state": {"data": {}, "settings": {}}, "cookies": {}, "domains": [],
        "wasRemoved": false, "hadState": false});
    let jar = json!({"/": {}});
    let case = |name, desktop, alias: &[&str], canonical: &[&str], contents: &serde_json::Value| {
        NameCase {
            name,
            desktop,
            alias: path(alias),
            canonical: path(canonical),
            contents: contents.clone(),
            sealed_alias: false,
        }
    };
    vec![
        case(
            "restore-journal",
            false,
            &["backup_restore.JSON"],
            &["backup_restore.json"],
            &restore,
        ),
        case(
            "site-state",
            false,
            &["source_state_legacy.JSON"],
            &["source_state_legacy.json"],
            &state,
        ),
        case(
            "install-journal",
            false,
            &["source_install_legacy.JSON"],
            &["source_install_legacy.json"],
            &install,
        ),
        case(
            "desktop-state",
            true,
            &["source_state", "legacy.JSON"],
            &["source_state", "legacy.json"],
            &json!({"store": {}}),
        ),
        case(
            "desktop-cookies",
            true,
            &["cookies", "legacy.JSON"],
            &["cookies", "legacy.json"],
            &json!([]),
        ),
        case(
            "desktop-state-directory",
            true,
            &["Source_State", "legacy.json"],
            &["source_state", "legacy.json"],
            &json!({"store": {}}),
        ),
        case(
            "desktop-cookies-directory",
            true,
            &["COOKIES", "legacy.json"],
            &["cookies", "legacy.json"],
            &json!([]),
        ),
        case(
            "jar-directory",
            false,
            &["cookie_jars", &lower, "IE0_PS1", SITE_HOST],
            &["cookie_jars", &lower, "ie0_ps1", SITE_HOST],
            &jar,
        ),
        NameCase {
            sealed_alias: true,
            ..case(
                "jar-partition",
                false,
                &["cookie_jars", &upper, "ie0_ps1", SITE_HOST],
                &["cookie_jars", &lower, "ie0_ps1", SITE_HOST],
                &jar,
            )
        },
    ]
}

/// 一个旧结构（版本 7）的书库，里面只多一个文件。返回数据根目录和数据库的路径。
fn prepare_named(dir: &Path, case: &NameCase, file: &Path, sealed: bool) -> (PathBuf, PathBuf) {
    setup(DEVICE_KEY);
    let (root, db) = if case.desktop {
        let db = prepare_desktop_restart(dir, false);
        (dir.join("desktop"), db)
    } else {
        let root = dir.join("support").join("park");
        std::fs::create_dir_all(&root).unwrap();
        let db = root.join("park.db");
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch(park_storage::SCHEMA)
            .unwrap();
        (root, db)
    };
    set_schema_version(&db, 7);
    let target = root.join(file);
    if sealed {
        write_sealed(&target, case.contents.clone());
    } else {
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, case.contents.to_string()).unwrap();
    }
    (root, db)
}

/// 每个入口各试一次打开这个目录里的书库。
fn open_entries(dir: &Path, desktop: bool) -> Vec<Result<Arc<ProgressStore>, StorageError>> {
    if desktop {
        let db = text(&dir.join("desktop").join("park.db"));
        return vec![ProgressStore::open_windows_database(db)];
    }
    let support = text(&dir.join("support"));
    vec![
        ProgressStore::open_library(support.clone()),
        ProgressStore::open(support.clone()),
        ProgressStore::open_library_with_browser(support, browser()),
    ]
}

/// 只接受密文时，数据目录里出现名字与私有名字只差大小写的文件或目录就打不开书库：
/// 每个打开入口都报 `IoFailure`，旧结构的数据库没有被升级，磁盘上的文件一个字节都不变。
/// 在不分大小写的文件系统上，这些名字与核心使用的名字是同一个文件；规则在各平台相同。
/// 对照一：同样的内容用标准写法封装成密文放着，严格策略下照常打开，查询回答“是”。
/// 对照二：同样的反例在默认策略的进程里照常打开，数据库照常升级，查询回答“否”。
#[test]
fn sealed_only_refuses_to_open_on_a_private_name_spelled_in_another_case() {
    let dir = tempfile::tempdir().unwrap();
    let mut refused = Vec::new();
    let mut defaults = Vec::new();
    for case in name_cases() {
        let base = dir.path().join(case.name);
        let (root, db) =
            prepare_named(&base.join("refused"), &case, &case.alias, case.sealed_alias);
        refused.push((case.name, raw_files(&root), root, db));
        prepare_named(&base.join("canonical"), &case, &case.canonical, true);
        let (_, db) = prepare_named(&base.join("default"), &case, &case.alias, case.sealed_alias);
        defaults.push((case.name, db));
    }

    run_sealed_child("names", dir.path());
    for (name, before, root, db) in &refused {
        assert!(
            *before == raw_files(root),
            "{name}: a refused open changed a file"
        );
        assert_eq!(schema_version(db), 7, "{name}: the database was upgraded");
    }

    run_sealed_child("default-names", dir.path());
    for (name, db) in &defaults {
        assert_eq!(
            schema_version(db),
            10,
            "{name}: the database was not upgraded"
        );
    }
}

fn child_names(dir: &Path) {
    choose_sealed_only();
    for case in name_cases() {
        let base = dir.join(case.name);
        for (entry, result) in open_entries(&base.join("refused"), case.desktop)
            .into_iter()
            .enumerate()
        {
            assert!(
                matches!(result, Err(StorageError::IoFailure)),
                "{}: entry {entry} opened or failed differently",
                case.name
            );
        }
        // 对照：标准写法的密文。
        for (entry, result) in open_entries(&base.join("canonical"), case.desktop)
            .into_iter()
            .enumerate()
        {
            let store =
                result.unwrap_or_else(|e| panic!("{}: entry {entry} failed with {e:?}", case.name));
            assert!(store.private_storage_sealed().unwrap(), "{}", case.name);
        }
    }
}

fn child_default_names(dir: &Path) {
    setup(DEVICE_KEY);
    for case in name_cases() {
        let base = dir.join(case.name);
        for (entry, result) in open_entries(&base.join("default"), case.desktop)
            .into_iter()
            .enumerate()
        {
            let store =
                result.unwrap_or_else(|e| panic!("{}: entry {entry} failed with {e:?}", case.name));
            // 名字还在，查询就回答“否”。在不分大小写的文件系统上，核心按标准名字读到
            // `backup_restore.JSON`，默认策略把这份旧明文日志重放之后删掉，那以后才回答“是”。
            let root = if case.desktop {
                base.join("default").join("desktop")
            } else {
                base.join("default").join("support").join("park")
            };
            assert_eq!(
                store.private_storage_sealed().unwrap(),
                !root.join(&case.alias).exists(),
                "{}: the query does not follow the name on disk",
                case.name
            );
        }
    }
    assert!(!park_storage::privacy::sealed_only());
}

// ---- 宿主接口上核心认不出的路径 ----

/// 宿主可能交给站点文件接口、核心却认不出的路径：大写的扩展名、大小写不同的目录、
/// 带 `..` 的路径、结尾多一个点，以及根本不是站点文件的路径。
fn unrecognised_site_paths(root: &Path) -> Vec<PathBuf> {
    let state = root.join("source_state");
    vec![
        state.join("demo.JSON"),
        root.join("cookies").join("demo.JSON"),
        root.join("Source_State").join("demo.json"),
        state.join("sub").join("..").join("demo.json"),
        state.join("demo.json."),
        root.join("settings.json"),
        root.join("notes").join("demo.txt"),
    ]
}

/// 只接受密文时，`unprotect_site_data` 和 `protect_site_data` 对核心认不出的路径报 `IoFailure`：
/// 明文、按标准写法封装的密文都不交还，要写的明文也不原样交还。标准写法照常封装和解开。
#[test]
fn sealed_only_site_data_entries_refuse_paths_the_core_does_not_recognise() {
    let dir = tempfile::tempdir().unwrap();
    run_sealed_child("site-paths", dir.path());
}

fn child_site_paths(dir: &Path) {
    choose_sealed_only();
    let plain = b"{\"store\":{}}".to_vec();
    let canonical = dir.join("source_state").join("demo.json");
    let sealed = crate::protect_site_data(text(&canonical), plain.clone()).unwrap();
    assert!(sealed.starts_with(MAGIC));
    for path in unrecognised_site_paths(dir) {
        for bytes in [&plain, &sealed] {
            assert!(
                matches!(
                    crate::unprotect_site_data(text(&path), bytes.clone()),
                    Err(StorageError::IoFailure)
                ),
                "{path:?}"
            );
        }
        assert!(
            matches!(
                crate::protect_site_data(text(&path), plain.clone()),
                Err(StorageError::IoFailure)
            ),
            "{path:?}"
        );
    }
    // 对照：标准写法。
    for path in [canonical, dir.join("cookies").join("demo.json")] {
        let sealed = crate::protect_site_data(text(&path), plain.clone()).unwrap();
        assert!(sealed.starts_with(MAGIC), "{path:?}");
        assert_eq!(
            crate::unprotect_site_data(text(&path), sealed).unwrap(),
            plain
        );
        assert!(matches!(
            crate::unprotect_site_data(text(&path), plain.clone()),
            Err(StorageError::IoFailure)
        ));
    }
}

/// 对照，默认策略：同样的路径两个方向都照旧原样交还。
#[test]
fn under_the_default_policy_site_data_entries_pass_unrecognised_paths_through() {
    setup(DEVICE_KEY);
    let dir = tempfile::tempdir().unwrap();
    let plain = b"{\"store\":{}}".to_vec();
    for path in unrecognised_site_paths(dir.path()) {
        assert_eq!(
            crate::unprotect_site_data(text(&path), plain.clone()).unwrap(),
            plain,
            "{path:?}"
        );
        assert_eq!(
            crate::protect_site_data(text(&path), plain.clone()).unwrap(),
            plain,
            "{path:?}"
        );
    }
    assert!(!park_storage::privacy::sealed_only());
}
