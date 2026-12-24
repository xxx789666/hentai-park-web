//! “只接受密文”策略在每个执行点上的行为，以及默认策略没有变的对照。
//! 策略属于整个进程，选定之后不能放宽，所以严格策略下的检查都放在子进程里：
//! 父测试以 `--exact` 重新运行本测试程序里的 `sealed_child`，子进程按模式选定策略再做检查。
//! 本文件里直接在父进程运行的测试都处在默认策略下。全部使用演示数据和固定的演示密钥。

use super::*;
use crate::recovery::Partition;
use crate::testkit::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const NEW_TOKEN: &str = "demo-fake-token2-MARK-N5K1";
const NEW_COOKIE: &str = "demo-fake-cookie2-MARK-B7R3";
const RESTORED_TITLE: &str = "demo-restored-title-MARK-X4J9";
const RETIRED: [&str; 3] = [MARK_PASSWORD, MARK_LOGIN, MARK_DISPLAY];

pub(super) fn hex(key: &str) -> String {
    key.bytes().map(|b| format!("{b:02x}")).collect()
}

/// 打开书库前的只读检查会枚举到的每一种私有路径。
pub(super) fn enumerated_paths(root: &Path) -> Vec<PathBuf> {
    let jar = root.join("cookie_jars").join(hex(SITE));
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
    ]
}

/// 安装暂存目录里的副本：私有边界认得这些路径，打开前的只读检查不枚举它们。
fn staged_paths(root: &Path) -> Vec<PathBuf> {
    let stage = root.join("source_stage");
    vec![
        stage.join(format!("source_state_{SITE}.json")),
        stage
            .join("cookie_jars")
            .join(hex(SITE))
            .join("ie0_ps1")
            .join(SITE_HOST),
    ]
}

pub(super) fn demo_document() -> Vec<u8> {
    json!({"data": {"token": MARK_TOKEN}, "settings": {"note": MARK_PRIVATE}})
        .to_string()
        .into_bytes()
}

/// 旧版本留下的、仍带退役字段的站点状态。
fn retired_document(store: &str) -> Value {
    json!({
        store: {
            "credentials": {"password": MARK_PASSWORD, "email": MARK_LOGIN, "kept": "yes"},
            "name": MARK_DISPLAY,
            "token": MARK_TOKEN,
        },
        "settings": {"quality": "high"},
    })
}

pub(super) fn put(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// 密文被改动时私有边界返回的错误，用来核对“不是密文”得到的是同一个。
fn tampered_error() -> io::Error {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("source_state_{SITE}.json"));
    let mut sealed = encode(&path, &demo_document()).unwrap();
    *sealed.last_mut().unwrap() ^= 1;
    decode(&path, sealed).expect_err("a modified ciphertext was accepted")
}

fn same_error(error: &io::Error, reference: &io::Error) -> bool {
    error.kind() == reference.kind() && error.to_string() == reference.to_string()
}

/// 用一个空目录占住“已迁移”的记录，之后每个根目录都走完整的迁移。
pub(super) fn occupy_migration_cache() {
    let dir = tempfile::tempdir().unwrap();
    migrate(dir.path()).unwrap();
}

/// 各种不是密文的内容：合法的旧明文、不是 JSON 的字节、空文件、魔数被改动或不完整的密文。
pub(super) fn unsealed_samples(path: &Path) -> Vec<(&'static str, Vec<u8>)> {
    let mut damaged = encode(path, &demo_document()).unwrap();
    damaged[7] ^= 1;
    vec![
        ("legacy json", demo_document()),
        ("not json", b"demo bytes that are not json".to_vec()),
        ("empty", Vec::new()),
        ("damaged magic", damaged),
        ("magic cut short", b"HPSEC00".to_vec()),
    ]
}

// ---- 子进程 ----

const CHILD_MODE: &str = "PARK_SEALED_CHILD";
const CHILD_DIR: &str = "PARK_SEALED_DIR";
const CHILD_RUN: &str = "PARK_SEALED_RUN";
/// 父进程把本次运行的标识写在工作目录的这个文件里。
pub(super) const CHILD_RUN_FILE: &str = "child-run-id";

/// 每次运行随机生成的标识。标准库哈希表的种子取自系统随机源，每个进程、每个实例都不同。
pub(super) fn run_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    (0..2)
        .map(|_| {
            let seed = std::collections::hash_map::RandomState::new();
            format!("{:016x}", seed.build_hasher().finish())
        })
        .collect()
}

/// 以子进程方式只运行 `sealed_child`，返回是否成功退出和全部输出。
pub(super) fn spawn_child(mode: &str, dir: &Path, run: &str) -> (bool, String) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "privacy::sealed_tests::sealed_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_MODE, mode)
        .env(CHILD_DIR, dir)
        .env(CHILD_RUN, run)
        .output()
        .unwrap();
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), printed)
}

/// 在一个全新的进程里运行一种模式，并确认它确实做完了检查。
pub(super) fn run_child(mode: &str) {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id();
    std::fs::write(dir.path().join(CHILD_RUN_FILE), &run).unwrap();
    let (succeeded, printed) = spawn_child(mode, dir.path(), &run);
    assert!(succeeded, "the child process failed:\n{printed}");
    assert!(
        printed.contains(&format!("child-done {mode}")),
        "the child process did not run its checks:\n{printed}"
    );
}

/// 三个环境变量都在，而且运行标识与父进程写在目录里的那一份相同，才算是被这里的测试启动的；
/// 外部环境碰巧设了同名变量时照常直接返回，不会在普通的测试进程里选定严格策略。
fn child_mode() -> Option<String> {
    let mode = std::env::var(CHILD_MODE).ok()?;
    let dir = PathBuf::from(std::env::var_os(CHILD_DIR)?);
    let run = std::env::var(CHILD_RUN).ok()?;
    let expected = std::fs::read_to_string(dir.join(CHILD_RUN_FILE)).ok()?;
    (run.len() == 32 && run == expected).then_some(mode)
}

/// 由本文件里的测试以子进程方式运行。平常没有运行标识，直接返回。
#[test]
fn sealed_child() {
    let Some(mode) = child_mode() else {
        return;
    };
    match mode.as_str() {
        "reads" => child_reads(),
        "open-check" => child_open_check(),
        "migration" => child_migration(),
        "restore-journal" => child_restore_journal(),
        "install-journal" => child_install_journal(),
        "normal-use" => child_normal_use(),
        "chosen-first" => child_chosen_first(),
        "lookalikes" => child_lookalikes(),
        "host-paths" => child_host_paths(),
        "host-paths-leave-the-policy-open" => child_host_paths_leave_the_policy_open(),
        "migration-rescans" => child_migration_rescans(),
        "default-migration-cache" => child_default_migration_cache(),
        "uses-that-do-not-fix-the-policy" => child_uses_that_do_not_fix_the_policy(),
        "diagnosis" => diagnosis::tests::child_sealed_only(),
        "diagnosis-without-a-key" => diagnosis::tests::child_without_a_key(),
        "quarantine" => quarantine::tests::child_sealed_only(),
        "quarantine-policy" => quarantine::tests::child_open_policy(),
        "quarantine-killed" => {
            quarantine::tests::child_killed(Path::new(&std::env::var_os(CHILD_DIR).unwrap()))
        }
        "late-after-plaintext-read" => child_late(|dir| {
            install_key();
            let path = dir.join(format!("source_state_{SITE}.json"));
            put(&path, &demo_document());
            assert_eq!(read(&path).unwrap(), demo_document());
        }),
        "late-after-sealed-read" => child_late(|dir| {
            install_key();
            let path = dir.join(format!("source_state_{SITE}.json"));
            seal_file(&path, &demo_document());
            assert_eq!(read(&path).unwrap(), demo_document());
        }),
        "late-after-open-check" => child_late(|dir| {
            install_key();
            verify(dir).unwrap();
        }),
        // 还没有装密钥，检查因此失败；默认策略同样已经定下来。
        "late-after-failed-open-check" => child_late(|dir| {
            assert!(verify(dir).is_err());
            install_key();
        }),
        "late-after-migration" => child_late(|dir| {
            install_key();
            migrate(dir).unwrap();
        }),
        other => panic!("unknown mode {other}"),
    }
    println!("child-done {mode}");
}

/// 子进程的第一步：装上演示密钥并选定只接受密文。
pub(super) fn choose_sealed_only() {
    install_key();
    assert!(!sealed_only());
    require_sealed().unwrap();
    assert!(sealed_only());
}

/// 运行标识缺失或对不上时辅助测试不进入检查；对得上时确实进入，于是在不存在的模式上失败。
/// 没有这一条，`run_child` 的成功可能只是子进程什么都没做。
#[test]
fn the_child_checks_run_only_for_the_run_id_written_by_the_parent() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id();
    assert_eq!(run.len(), 32);
    assert_ne!(run, run_id());
    let (succeeded, printed) = spawn_child("not-a-mode", dir.path(), &run);
    assert!(
        succeeded && !printed.contains("child-done") && printed.contains("1 passed"),
        "the helper entered the checks without the run id file:\n{printed}"
    );
    std::fs::write(dir.path().join(CHILD_RUN_FILE), run_id()).unwrap();
    let (succeeded, printed) = spawn_child("not-a-mode", dir.path(), &run);
    assert!(
        succeeded && !printed.contains("child-done"),
        "the helper entered the checks with another run id:\n{printed}"
    );
    std::fs::write(dir.path().join(CHILD_RUN_FILE), &run).unwrap();
    let (succeeded, printed) = spawn_child("not-a-mode", dir.path(), &run);
    assert!(
        !succeeded,
        "the matching run id did not enter the checks:\n{printed}"
    );
}

// ---- 执行点一：经私有边界读取 ----

/// 只接受密文时，任何私有路径上不是密文的内容，经 `read`、`read_text`、`decode` 读取都失败，
/// 错误与密文被改动时相同，文件原样留着；密文照常读出，不在私有范围内的文件照原样读出。
#[test]
fn sealed_only_reads_refuse_anything_but_ciphertext_at_a_private_path() {
    run_child("reads");
}

fn child_reads() {
    choose_sealed_only();
    let dir = tempfile::tempdir().unwrap();
    let reference = tampered_error();
    assert_eq!(reference.kind(), io::ErrorKind::InvalidData);
    let paths = [enumerated_paths(dir.path()), staged_paths(dir.path())].concat();
    for path in &paths {
        assert!(context(path).is_some(), "{path:?} is not a private path");
        for (name, bytes) in unsealed_samples(path) {
            put(path, &bytes);
            let attempts = [
                ("read", read(path)),
                ("read_text", read_text(path).map(String::into_bytes)),
                ("decode", decode(path, bytes.clone())),
            ];
            for (entry, result) in attempts {
                let error = result.expect_err(&format!("{entry} accepted {name} at {path:?}"));
                assert!(
                    same_error(&error, &reference),
                    "{entry} on {name} at {path:?}: {error:?}"
                );
            }
            assert_eq!(
                std::fs::read(path).unwrap(),
                bytes,
                "{name} at {path:?} was changed"
            );
        }
        // 对照：同一个路径上的密文照常读出。
        let sealed = encode(path, &demo_document()).unwrap();
        put(path, &sealed);
        assert_eq!(read(path).unwrap(), demo_document(), "{path:?}");
        assert_eq!(decode(path, sealed).unwrap(), demo_document(), "{path:?}");
    }
    // 不在私有范围内的文件不看策略。
    for name in [
        "settings.json",
        "sources.json",
        "reading_notes.json",
        "source_manifests.json",
        "auto_backup_pending.json",
        "subscriptions.json",
    ] {
        let path = dir.path().join(name);
        put(&path, b"{\"a\":1}");
        assert_eq!(read(&path).unwrap(), b"{\"a\":1}", "{name}");
        assert_eq!(read_text(&path).unwrap(), "{\"a\":1}", "{name}");
    }
    let script = dir.path().join("sources").join(format!("{SITE}.js"));
    put(&script, b"// demo script");
    assert_eq!(read(&script).unwrap(), b"// demo script");
}

// ---- 执行点二：打开书库之前的只读检查 ----

/// 一个私有文件全部是密文的数据根目录，两种布局的文件都有。
fn sealed_root() -> Store {
    let store = Store::mobile();
    for path in enumerated_paths(store.root()) {
        if !path.exists() {
            seal_file(&path, &demo_document());
        }
    }
    store
}

/// 只接受密文时，枚举范围里任何一个位置出现不是密文的文件，只读检查就失败，磁盘上什么都不变；
/// 全部是密文时通过，不在私有范围内的明文不影响。只读查询在同样的数据上回答“否”而不是失败。
#[test]
fn sealed_only_open_check_fails_on_any_unsealed_private_file_and_writes_nothing() {
    run_child("open-check");
}

fn child_open_check() {
    choose_sealed_only();
    let reference = tampered_error();
    let store = sealed_root();
    let root = store.root();
    // `Store::mobile` 里的设置、登记表和阅读笔记是明文，它们不在私有范围内。
    assert!(!std::fs::read(root.join("settings.json"))
        .unwrap()
        .starts_with(MAGIC));
    verify(root).unwrap();
    assert!(all_sealed(root).unwrap());

    let other_jar = root.join("cookie_jars").join(hex(OTHER_SITE));
    let added = [
        root.join(format!("source_state_{OTHER_SITE}.json")),
        root.join("source_state").join(format!("{OTHER_SITE}.json")),
        root.join("cookies").join(format!("{OTHER_SITE}.json")),
        other_jar.join("ie0_ps1").join(SITE_HOST),
        other_jar.join("pending_cookies.json"),
    ];
    for path in enumerated_paths(root).iter().chain(&added) {
        let original = std::fs::read(path).ok();
        for (name, bytes) in unsealed_samples(path) {
            put(path, &bytes);
            let before = snapshot(root);
            let error = verify(root).expect_err(&format!("{name} at {path:?} passed"));
            assert!(same_error(&error, &reference), "{name} at {path:?}");
            assert!(!all_sealed(root).unwrap(), "{name} at {path:?}");
            assert_eq!(before, snapshot(root), "{name} at {path:?} changed a file");
        }
        match original {
            Some(sealed) => put(path, &sealed),
            None => std::fs::remove_file(path).unwrap(),
        }
        verify(root).unwrap();
        assert!(all_sealed(root).unwrap());
    }

    // 密文被改动：只读检查失败，只读查询也失败而不是回答“否”。
    let state = root.join(format!("source_state_{SITE}.json"));
    let sealed = std::fs::read(&state).unwrap();
    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    put(&state, &flipped);
    assert!(verify(root).is_err());
    assert!(all_sealed(root).is_err());
    put(&state, &sealed);

    // 现况记录：安装暂存目录不在枚举范围内，只读检查和只读查询都不看它；
    // 读取这些文件时仍由私有边界拒绝。
    for path in staged_paths(root) {
        put(&path, &demo_document());
        let before = snapshot(root);
        verify(root).unwrap();
        assert!(all_sealed(root).unwrap());
        assert!(same_error(&read(&path).unwrap_err(), &reference));
        assert_eq!(before, snapshot(root));
    }
}

// ---- 执行点三：迁移 ----

/// 只接受密文时迁移不再加密旧明文：遇到明文就在写入任何文件之前失败，连密文里的退役字段也还没清理；
/// 明文拿走之后，密文里的退役字段照常清理，其余密文一个字节都不动。
/// 明文与带退役字段的密文在同一个目录里，文件名先后和建立先后各换一次，
/// 为的是让按名字或按建立先后列出目录的文件系统上至少有一轮是密文排在明文前面。
/// 目录实际按什么顺序列出由文件系统决定，这里没有断言实际的顺序。
#[test]
fn sealed_only_migration_never_seals_plaintext_and_stops_before_writing() {
    run_child("migration");
}

fn child_migration() {
    choose_sealed_only();
    occupy_migration_cache();
    let reference = tampered_error();
    for (legacy_name, legacy_first) in
        [("aaa", false), ("aaa", true), ("zzz", false), ("zzz", true)]
    {
        let case = format!("legacy file {legacy_name}, written first: {legacy_first}");
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let retired = root.join("source_state_pica.json");
        let legacy = root.join(format!("source_state_{legacy_name}.json"));
        let write_retired = || {
            let document = retired_document("data").to_string();
            put(
                &retired,
                &seal_with(&DEVICE_KEY, &retired, document.as_bytes()),
            );
        };
        let write_legacy = || put(&legacy, &demo_document());
        if legacy_first {
            write_legacy();
            write_retired();
        } else {
            write_retired();
            write_legacy();
        }
        let desktop = root.join("source_state").join("pica.json");
        put(
            &desktop,
            &seal_with(
                &DEVICE_KEY,
                &desktop,
                retired_document("store").to_string().as_bytes(),
            ),
        );
        let clean = root.join(format!("source_state_{SITE}.json"));
        seal_file(&clean, &demo_document());
        put(&root.join("settings.json"), b"{\"themeMode\":2}");

        let before = snapshot(root);
        let error = migrate(root).expect_err(&case);
        assert!(same_error(&error, &reference), "{case}");
        assert_eq!(before, snapshot(root), "{case}: a file was written");
        assert_eq!(std::fs::read(&legacy).unwrap(), demo_document(), "{case}");

        // 明文拿走之后：退役字段从密文里清掉，没有退役字段的密文不重写。
        std::fs::remove_file(&legacy).unwrap();
        migrate(root).unwrap();
        let after = snapshot(root);
        assert_eq!(
            before
                .keys()
                .filter(|name| !name.contains(legacy_name))
                .collect::<Vec<_>>(),
            after.keys().collect::<Vec<_>>(),
            "{case}"
        );
        for path in [&retired, &desktop] {
            let raw = std::fs::read(path).unwrap();
            assert!(raw.starts_with(MAGIC), "{case}");
            let inside = decrypt(path, raw).unwrap();
            assert_eq!(leaked(&inside, &RETIRED), Vec::<&str>::new(), "{case}");
            assert!(leaks(&inside, MARK_TOKEN), "{case}: the session was lost");
        }
        let name = format!("source_state_{SITE}.json");
        assert_eq!(before[&name], after[&name], "{case}: rewrote a clean file");
        assert_eq!(after["settings.json"], b"{\"themeMode\":2}", "{case}");
        verify(root).unwrap();
        assert!(all_sealed(root).unwrap());
    }
}

// ---- 执行点四：重放恢复日志 ----

struct Interrupted {
    store: Store,
    /// 恢复开始之前的磁盘内容与数据库内容。
    before: (BTreeMap<String, Value>, String),
    journal: PathBuf,
    /// 核心写出的日志密文，以及解开之后的内容。
    sealed: Vec<u8>,
    plain: Vec<u8>,
}

/// 一次真实的恢复做到同步 Cookie 时停下：新会话已经写进站点文件，日志由核心写出、留在磁盘上。
fn interrupted_restore() -> Interrupted {
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let before = (logical(&root), dump(&store.db));
    let files: BTreeMap<String, Value> = [
        (
            format!("source_state_{SITE}.json"),
            json!({"data": {"token": NEW_TOKEN}, "settings": {"quality": "low"}}),
        ),
        ("settings.json".to_owned(), json!({"themeMode": 1})),
    ]
    .into();
    let partition = Partition {
        before: crate::backup::cookies_on_disk(&root, SITE).unwrap(),
        after: cookie_files(NEW_COOKIE, NEW_COOKIE),
        domains: vec![SITE_HOST.to_owned()],
    };
    let result = crate::recovery::apply(
        &root,
        &mut store.db,
        files,
        [(SITE.to_owned(), partition)].into(),
        Some(&Browser::failing()),
        |tx| {
            tx.execute(
                "INSERT INTO works(source,id,title,favorite) VALUES(?1,'w9',?2,1)",
                [SITE, RESTORED_TITLE],
            )?;
            Ok(())
        },
    );
    assert!(matches!(
        result,
        Err(crate::recovery::Error::PendingRecovery)
    ));
    let journal = root.join("backup_restore.json");
    let sealed = std::fs::read(&journal).unwrap();
    assert!(sealed.starts_with(MAGIC));
    let plain = read(&journal).unwrap();
    // 日志里确实有新旧两份会话，站点文件此刻是新会话。
    for marker in [MARK_TOKEN, NEW_TOKEN, MARK_COOKIE, NEW_COOKIE] {
        assert!(leaks(&plain, marker), "{marker} is not in the journal");
    }
    let state = read(&root.join(format!("source_state_{SITE}.json"))).unwrap();
    assert!(leaks(&state, NEW_TOKEN) && !leaks(&state, MARK_TOKEN));
    Interrupted {
        store,
        before,
        journal,
        sealed,
        plain,
    }
}

/// 只接受密文时，恢复日志被换成明文（内容就是核心自己写出的那一份）就不重放：
/// 恢复入口失败，文件、数据库、浏览器都没有被动过；只读检查和迁移同样拒绝。
/// 放回核心写出的密文之后回滚照常完成。
#[test]
fn sealed_only_recovery_does_not_replay_a_plaintext_restore_journal() {
    run_child("restore-journal");
}

fn child_restore_journal() {
    choose_sealed_only();
    occupy_migration_cache();
    let case = interrupted_restore();
    let root = case.store.root().to_owned();
    put(&case.journal, &case.plain);
    let disk = snapshot(&root);
    let rows = dump(&case.store.db);
    let browser = Browser::default();
    assert!(matches!(
        crate::recovery::recover(&root, &case.store.db, Some(&browser)),
        Err(crate::recovery::Error::IoFailure)
    ));
    assert!(matches!(
        crate::recovery::recover(&root, &case.store.db, None),
        Err(crate::recovery::Error::IoFailure)
    ));
    assert!(verify(&root).is_err());
    assert!(migrate(&root).is_err());
    assert_eq!(disk, snapshot(&root), "a refused journal changed a file");
    assert_eq!(rows, dump(&case.store.db));
    assert!(browser.calls.lock().unwrap().is_empty());
    assert_eq!(browser.flushes.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 对照：核心写出的密文日志照常重放，回到恢复之前。
    put(&case.journal, &case.sealed);
    crate::recovery::recover(&root, &case.store.db, Some(&Browser::default())).unwrap();
    assert!(!case.journal.exists());
    assert_eq!(case.before, (logical(&root), dump(&case.store.db)));
}

/// 对照，默认策略没有变：同样的明文日志仍被当作旧版本留下的日志重放，回到恢复之前。
#[test]
fn under_the_default_policy_a_plaintext_restore_journal_is_still_replayed() {
    let case = interrupted_restore();
    let root = case.store.root().to_owned();
    put(&case.journal, &case.plain);
    let browser = Browser::default();
    crate::recovery::recover(&root, &case.store.db, Some(&browser)).unwrap();
    assert!(!case.journal.exists());
    assert!(!browser.calls.lock().unwrap().is_empty());
    assert_eq!(case.before, (logical(&root), dump(&case.store.db)));
    assert!(!sealed_only());
}

// ---- 执行点五：重放安装与卸载日志 ----

struct Uninstalling {
    store: Store,
    before: BTreeMap<String, Value>,
    journal: PathBuf,
    sealed: Vec<u8>,
    plain: Vec<u8>,
}

/// 一次真实的卸载做到同步 Cookie 时停下，日志由核心写出、留在磁盘上。
fn interrupted_uninstall() -> Uninstalling {
    let store = Store::mobile();
    let root = store.root().to_owned();
    let before = logical(&root);
    let stopped = crate::plugins::InstallJournal::capture(&root, SITE)
        .unwrap()
        .commit(
            &root,
            None,
            None,
            None,
            vec![SITE_HOST.to_owned()],
            Some(&Browser::failing()),
        );
    assert!(matches!(
        stopped,
        Err(crate::recovery::Error::PendingRecovery)
    ));
    let journal = root.join(format!("source_install_{SITE}.json"));
    let sealed = std::fs::read(&journal).unwrap();
    assert!(sealed.starts_with(MAGIC));
    let plain = read(&journal).unwrap();
    assert!(leaks(&plain, MARK_TOKEN), "the journal holds no session");
    Uninstalling {
        store,
        before,
        journal,
        sealed,
        plain,
    }
}

/// 只接受密文时，安装日志和卸载完成标记被换成明文就不重放，文件和浏览器都没有被动过；
/// 放回核心写出的密文之后回滚照常完成。
#[test]
fn sealed_only_recovery_does_not_replay_a_plaintext_install_journal() {
    run_child("install-journal");
}

fn child_install_journal() {
    use crate::plugins::{pending, recover};
    choose_sealed_only();
    let case = interrupted_uninstall();
    let root = case.store.root().to_owned();
    let done = root.join(format!("source_withdraw_{SITE}.done"));
    // 明文放在安装日志的位置，再放在卸载完成标记的位置。
    for target in [&case.journal, &done] {
        std::fs::remove_file(&case.journal).ok();
        put(target, &case.plain);
        let disk = snapshot(&root);
        let browser = Browser::default();
        assert!(
            matches!(
                recover(&root, Some(&browser)),
                Err(crate::recovery::Error::IoFailure)
            ),
            "{target:?} was replayed"
        );
        assert!(verify(&root).is_err(), "{target:?}");
        assert_eq!(disk, snapshot(&root), "{target:?} changed a file");
        assert!(browser.calls.lock().unwrap().is_empty(), "{target:?}");
        assert!(pending(&root).unwrap());
        std::fs::remove_file(target).unwrap();
    }

    // 对照：核心写出的密文日志照常重放，回到卸载之前。
    put(&case.journal, &case.sealed);
    recover(&root, Some(&Browser::default())).unwrap();
    assert!(!pending(&root).unwrap());
    assert_eq!(case.before, logical(&root));
}

/// 对照，默认策略没有变：同样的明文安装日志仍被重放，回到卸载之前。
#[test]
fn under_the_default_policy_a_plaintext_install_journal_is_still_replayed() {
    use crate::plugins::{pending, recover};
    let case = interrupted_uninstall();
    let root = case.store.root().to_owned();
    put(&case.journal, &case.plain);
    recover(&root, Some(&Browser::default())).unwrap();
    assert!(!pending(&root).unwrap());
    assert_eq!(case.before, logical(&root));
    assert!(!sealed_only());
}

// ---- 全部是密文的正常数据 ----

/// 只接受密文时，全部是密文的数据照常使用：只读检查和迁移通过且不重写任何文件，
/// 恢复事务照常提交，站点安装日志照常写出和回滚，之后的检查仍然通过。
#[test]
fn sealed_only_leaves_fully_sealed_data_working() {
    run_child("normal-use");
}

fn child_normal_use() {
    choose_sealed_only();
    occupy_migration_cache();
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let before = snapshot(&root);
    verify(&root).unwrap();
    migrate(&root).unwrap();
    assert!(all_sealed(&root).unwrap());
    assert_eq!(before, snapshot(&root), "a sealed store was rewritten");

    // 一次完整的恢复：读旧文件、写日志、写新会话、提交。
    let files: BTreeMap<String, Value> = [(
        format!("source_state_{SITE}.json"),
        json!({"data": {"token": NEW_TOKEN}, "settings": {}}),
    )]
    .into();
    let partition = Partition {
        before: crate::backup::cookies_on_disk(&root, SITE).unwrap(),
        after: cookie_files(NEW_COOKIE, NEW_COOKIE),
        domains: vec![SITE_HOST.to_owned()],
    };
    crate::recovery::apply(
        &root,
        &mut store.db,
        files,
        [(SITE.to_owned(), partition)].into(),
        Some(&Browser::default()),
        |_| Ok(()),
    )
    .unwrap();
    let state = root.join(format!("source_state_{SITE}.json"));
    assert!(std::fs::read(&state).unwrap().starts_with(MAGIC));
    assert!(leaks(&read(&state).unwrap(), NEW_TOKEN));
    let cookies = crate::backup::cookies_on_disk(&root, SITE).unwrap();
    assert_eq!(cookies, cookie_files(NEW_COOKIE, NEW_COOKIE));

    // 卸载做到一半再回滚：日志经同一个边界写出和读回。
    let installed = logical(&root);
    let stopped = crate::plugins::InstallJournal::capture(&root, SITE)
        .unwrap()
        .commit(
            &root,
            None,
            None,
            None,
            vec![SITE_HOST.to_owned()],
            Some(&Browser::failing()),
        );
    assert!(stopped.is_err());
    crate::plugins::recover(&root, Some(&Browser::default())).unwrap();
    assert_eq!(installed, logical(&root));

    verify(&root).unwrap();
    migrate(&root).unwrap();
    assert!(all_sealed(&root).unwrap());
    assert_eq!(
        plaintext_residue(&root, &[NEW_TOKEN, NEW_COOKIE]),
        Vec::<String>::new()
    );
}

// ---- 策略只能定一次 ----

/// 先选定只接受密文：之后一直是严格策略，重复选择没有影响；选择与安装密钥的先后无关。
#[test]
fn sealed_only_chosen_before_the_first_use_holds_for_the_whole_process() {
    run_child("chosen-first");
}

fn child_chosen_first() {
    // 还没有装密钥就可以选。
    assert!(!sealed_only());
    require_sealed().unwrap();
    assert!(sealed_only());
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("source_state_{SITE}.json"));
    put(&path, &demo_document());
    for _ in 0..2 {
        assert!(read(&path).is_err());
        assert!(verify(dir.path()).is_err());
        assert!(migrate(dir.path()).is_err());
        // 这些失败之后再选一次：仍然成功，仍然是严格策略。
        require_sealed().unwrap();
        assert!(sealed_only());
    }
    assert_eq!(std::fs::read(&path).unwrap(), demo_document());
}

/// 不按策略判断的操作不会把策略定下来：写入、读不在私有范围内的文件、读一个不存在的私有文件、
/// 只读查询。做完这些之后仍然可以选定只接受密文。
#[test]
fn uses_that_do_not_consult_the_policy_leave_it_open() {
    run_child("uses-that-do-not-fix-the-policy");
}

fn child_uses_that_do_not_fix_the_policy() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let state = root.join(format!("source_state_{SITE}.json"));
    let sealed = encode(&state, &demo_document()).unwrap();
    put(&state, &sealed);
    put(&root.join("settings.json"), b"{\"themeMode\":2}");
    assert_eq!(
        read(&root.join("settings.json")).unwrap(),
        b"{\"themeMode\":2}"
    );
    let missing = read(&root.join(format!("source_state_{OTHER_SITE}.json"))).unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    assert!(all_sealed(root).unwrap());
    let legacy = root.join(format!("source_state_{OTHER_SITE}.json"));
    put(&legacy, &demo_document());
    assert!(!all_sealed(root).unwrap());
    assert!(!sealed_only());

    require_sealed().unwrap();
    assert!(sealed_only());
    assert!(read(&legacy).is_err());
    assert_eq!(read(&state).unwrap(), demo_document());
}

/// 默认策略已经被用过之后再选择只接受密文：返回与私有存储其他失败相同的错误，策略保持默认，
/// 明文照旧读出、照旧迁移。`first_use` 是本进程里第一次按策略判断的操作。
fn child_late(first_use: impl FnOnce(&Path)) {
    let dir = tempfile::tempdir().unwrap();
    first_use(dir.path());
    let reference = tampered_error();
    for _ in 0..2 {
        let error = require_sealed().expect_err("the policy changed after its first use");
        assert!(same_error(&error, &reference));
        assert!(!sealed_only());
    }
    let fresh = tempfile::tempdir().unwrap();
    let path = fresh.path().join(format!("source_state_{OTHER_SITE}.json"));
    put(&path, &demo_document());
    assert_eq!(read(&path).unwrap(), demo_document());
    verify(fresh.path()).unwrap();
    assert!(!all_sealed(fresh.path()).unwrap());
    migrate(fresh.path()).unwrap();
    assert!(std::fs::read(&path).unwrap().starts_with(MAGIC));
    assert!(all_sealed(fresh.path()).unwrap());
}

/// 每一种“第一次按策略判断的操作”各用一个全新的进程：读私有路径上的明文、读私有路径上的密文、
/// 打开前的只读检查（成功的和因为没有密钥而失败的）、迁移。之后选择只接受密文都被拒绝。
#[test]
fn sealed_only_cannot_be_chosen_after_the_default_policy_was_used() {
    for mode in [
        "late-after-plaintext-read",
        "late-after-sealed-read",
        "late-after-open-check",
        "late-after-failed-open-check",
        "late-after-migration",
    ] {
        run_child(mode);
    }
}

/// 同一件事在普通的测试进程里：这里先读一次私有路径上的明文，默认策略于是已经定下来
/// （别的测试也可能已经把它定下来），之后的选择被拒绝，别的测试不受影响。
#[test]
fn choosing_sealed_only_in_a_process_that_already_read_private_files_is_refused() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("source_state_{SITE}.json"));
    put(&path, &demo_document());
    assert_eq!(read(&path).unwrap(), demo_document());
    let error = require_sealed().unwrap_err();
    assert!(same_error(&error, &tampered_error()));
    assert!(!sealed_only());
    assert_eq!(read(&path).unwrap(), demo_document());
}

// ---- 只读查询（默认策略） ----

/// 旧版本留下的明文还在时查询回答“否”，迁移之后回答“是”；查询本身什么都不写。
/// 密文解不开时查询失败；一个私有文件都没有时回答“是”。
#[test]
fn the_sealed_query_says_no_until_the_migration_has_run_and_writes_nothing() {
    install_key();
    let store = Store::mobile();
    let root = store.root();
    assert!(all_sealed(root).unwrap());
    let legacy = [
        root.join(format!("source_state_{OTHER_SITE}.json")),
        root.join("source_state").join(format!("{OTHER_SITE}.json")),
        root.join("cookies").join(format!("{OTHER_SITE}.json")),
        root.join("cookie_jars")
            .join(hex(OTHER_SITE))
            .join("ie0_ps1")
            .join(SITE_HOST),
        root.join("backup_restore.json"),
    ];
    for path in &legacy {
        put(path, &demo_document());
        let before = snapshot(root);
        assert!(!all_sealed(root).unwrap(), "{path:?} was not noticed");
        assert_eq!(before, snapshot(root), "the query wrote to the store");
        std::fs::remove_file(path).unwrap();
        assert!(all_sealed(root).unwrap());
    }
    // 留下旧明文做迁移；恢复日志不属于迁移之后还会留着的文件，这里不放。
    for path in &legacy[..4] {
        put(path, &demo_document());
    }
    assert!(!all_sealed(root).unwrap());
    migrate(root).unwrap();
    for path in &legacy[..4] {
        assert!(std::fs::read(path).unwrap().starts_with(MAGIC), "{path:?}");
    }
    let before = snapshot(root);
    assert!(all_sealed(root).unwrap());
    assert_eq!(before, snapshot(root));

    // 另一把密钥的密文、被改动的密文：查询失败，不回答“否”。
    let foreign = root.join(format!("source_state_{OTHER_SITE}.json"));
    let sealed = std::fs::read(&foreign).unwrap();
    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let other_key = seal_with(&OTHER_KEY, &foreign, &demo_document());
    for damaged in [&flipped[..], &sealed[..20], &other_key[..]] {
        put(&foreign, damaged);
        let before = snapshot(root);
        assert!(all_sealed(root).is_err());
        assert_eq!(before, snapshot(root));
    }
    put(&foreign, &sealed);
    assert!(all_sealed(root).unwrap());

    let empty = tempfile::tempdir().unwrap();
    assert!(all_sealed(empty.path()).unwrap());
    assert!(files(empty.path()).is_empty());
}

// ---- 只差大小写的名字、宿主接口上认不出的路径、迁移的重新枚举 ----

/// 只有一份标准写法密文的小根目录。各个反例往里面只加自己的那一个名字：
/// 同一个目录里不会同时出现只差大小写的两个名字，所以在分不分大小写的文件系统上都跑得起来。
pub(super) fn small_sealed_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(format!("source_state_{SITE}.json"));
    seal_file(&state, &demo_document());
    dir
}

/// 一个只差大小写的名字。
struct Lookalike {
    /// 磁盘上名字不标准的那个文件或目录，检查完整个拿掉。
    entry: PathBuf,
    /// 反例里放内容的文件：`entry` 本身，或者不标准的目录里面的一个文件。
    file: PathBuf,
    /// 核心会用的标准写法。
    canonical: PathBuf,
    /// 枚举照旧会进入这个目录、读到 `file`：只有大写十六进制的分区目录是这样。
    enumerated: bool,
}

fn lookalikes(root: &Path) -> Vec<Lookalike> {
    let lower = hex(OTHER_SITE);
    let upper = lower.to_ascii_uppercase();
    assert_ne!(lower, upper);
    let jars = root.join("cookie_jars");
    let named = |dir: PathBuf, alias: &str, canonical: &str| Lookalike {
        entry: dir.join(alias),
        file: dir.join(alias),
        canonical: dir.join(canonical),
        enumerated: false,
    };
    let inside = |entry: PathBuf, rest: &[&str], canonical: PathBuf| Lookalike {
        file: rest
            .iter()
            .fold(entry.clone(), |path, part| path.join(part)),
        canonical: rest.iter().fold(canonical, |path, part| path.join(part)),
        enumerated: entry.parent().is_some_and(|dir| dir == jars) && entry != jars.join(&lower),
        entry,
    };
    let state = format!("{OTHER_SITE}.json");
    vec![
        // 文件：扩展名或固定名字的大小写不同。
        named(root.join("source_state"), "other.JSON", "other.json"),
        named(root.join("cookies"), "other.JSON", "other.json"),
        named(root.into(), "backup_restore.JSON", "backup_restore.json"),
        named(root.into(), "Backup_Restore.json", "backup_restore.json"),
        named(root.into(), "source_install.JSON", "source_install.json"),
        named(
            root.into(),
            "source_state_other.JSON",
            "source_state_other.json",
        ),
        named(
            root.into(),
            "Source_State_other.json",
            "source_state_other.json",
        ),
        named(
            root.into(),
            "source_install_other.JSON",
            "source_install_other.json",
        ),
        named(
            root.into(),
            "source_withdraw_other.DONE",
            "source_withdraw_other.done",
        ),
        named(
            jars.join(&lower),
            "Pending_Cookies.json",
            "pending_cookies.json",
        ),
        // 目录：私有目录本身的大小写不同。
        inside(
            root.join("Source_State"),
            &[&state],
            root.join("source_state"),
        ),
        inside(root.join("COOKIES"), &[&state], root.join("cookies")),
        inside(
            root.join("Cookie_Jars"),
            &[&lower, "ie0_ps1", SITE_HOST],
            jars.clone(),
        ),
        inside(
            jars.join(&upper),
            &["ie0_ps1", SITE_HOST],
            jars.join(&lower),
        ),
        inside(
            jars.join(&lower).join("IE0_PS1"),
            &[SITE_HOST],
            jars.join(&lower).join("ie0_ps1"),
        ),
    ]
}

/// 放进只差大小写的名字里的内容：旧明文，以及一份解得开的密文。
/// 大写十六进制的分区目录照旧会被枚举，里面的文件按它自己的名字认证，密文就按那个名字封装；
/// 其余的名字枚举时认不出来，密文按标准写法封装（也就是把标准写法的文件改了个名字）。
fn lookalike_contents(case: &Lookalike) -> Vec<(&'static str, Vec<u8>)> {
    let identity = if case.enumerated {
        &case.file
    } else {
        &case.canonical
    };
    vec![
        ("plaintext", demo_document()),
        ("ciphertext", encode(identity, &demo_document()).unwrap()),
    ]
}

fn remove_entry(path: &Path) {
    if path.is_dir() {
        std::fs::remove_dir_all(path).unwrap();
    } else {
        std::fs::remove_file(path).unwrap();
    }
}

/// 只接受密文时，枚举走到的目录里出现名字与私有名字只差大小写的文件或目录，不管里面是明文还是
/// 解得开的密文，都当作“不是密文”：只读检查和迁移失败，错误与密文被改动时相同，磁盘上什么都不变；
/// 只读查询回答“否”。拿掉那个名字之后一切照常。对照：同样的内容用标准写法放着时全部通过。
#[test]
fn sealed_only_treats_names_differing_only_in_case_as_not_sealed() {
    run_child("lookalikes");
}

fn child_lookalikes() {
    choose_sealed_only();
    occupy_migration_cache();
    let reference = tampered_error();
    let count = lookalikes(Path::new("demo-root")).len();
    for index in 0..count {
        // 对照：标准写法的密文。
        let control = small_sealed_root();
        let case = lookalikes(control.path()).remove(index);
        seal_file(&case.canonical, &demo_document());
        verify(control.path()).unwrap();
        migrate(control.path()).unwrap();
        assert!(all_sealed(control.path()).unwrap(), "{:?}", case.canonical);

        let dir = small_sealed_root();
        let root = dir.path();
        let case = lookalikes(root).remove(index);
        assert_ne!(case.file, case.canonical);
        for (kind, bytes) in lookalike_contents(&case) {
            let what = format!("{kind} at {:?}", case.file);
            put(&case.file, &bytes);
            let before = snapshot(root);
            let error = verify(root).expect_err(&what);
            assert!(same_error(&error, &reference), "{what}");
            assert!(!all_sealed(root).unwrap(), "{what}");
            let error = migrate(root).expect_err(&what);
            assert!(same_error(&error, &reference), "{what}");
            assert_eq!(before, snapshot(root), "{what}: a file was changed");
        }
        remove_entry(&case.entry);
        verify(root).unwrap();
        migrate(root).unwrap();
        assert!(all_sealed(root).unwrap(), "{:?}", case.entry);
    }
}

/// 对照，默认策略：同样的名字不影响只读检查和迁移，枚举不到的文件原样留着，
/// 大写十六进制分区里的旧明文照旧被迁移；只读查询不看策略，照样回答“否”。
#[test]
fn under_the_default_policy_names_differing_only_in_case_change_only_the_sealed_query() {
    install_key();
    let count = lookalikes(Path::new("demo-root")).len();
    for index in 0..count {
        let dir = small_sealed_root();
        let root = dir.path();
        let case = lookalikes(root).remove(index);
        for (kind, bytes) in lookalike_contents(&case) {
            let what = format!("{kind} at {:?}", case.file);
            put(&case.file, &bytes);
            let before = snapshot(root);
            verify(root).expect(&what);
            assert!(!all_sealed(root).unwrap(), "{what}");
            assert_eq!(before, snapshot(root), "{what}: a file was changed");
            migrate(root).expect(&what);
            let after = std::fs::read(&case.file).unwrap();
            if case.enumerated {
                assert!(after.starts_with(MAGIC), "{what}");
                assert_eq!(decrypt(&case.file, after).unwrap(), demo_document());
            } else {
                assert_eq!(after, bytes, "{what}: the file was rewritten");
            }
            assert!(!all_sealed(root).unwrap(), "{what}");
        }
        remove_entry(&case.entry);
        assert!(all_sealed(root).unwrap(), "{:?}", case.entry);
    }
    assert!(!sealed_only());
}

/// 宿主接口上核心认不出的路径：同一个站点文件的另一种写法，以及根本不是站点文件的路径。
fn unrecognised_host_paths(root: &Path) -> Vec<PathBuf> {
    let state = root.join("source_state");
    vec![
        state.join("demo.JSON"),
        root.join("cookies").join("demo.JSON"),
        root.join("Source_State").join("demo.json"),
        root.join("COOKIES").join("demo.json"),
        state.join("sub").join("..").join("demo.json"),
        state.join("demo.json."),
        root.join("Source_State_demo.json"),
        root.join("backup_restore.JSON"),
        root.join("settings.json"),
        root.join("sources").join("demo.js"),
        PathBuf::from("demo.json"),
    ]
}

/// 只接受密文时，宿主接口对认不出的路径两个方向都拒绝，错误与密文被改动时相同：
/// 明文、按标准写法封装的密文都不交还，写入也不把明文原样交还。标准写法照常封装和解开。
/// 核心内部经同一个边界读写不在私有范围内的文件不受影响。
#[test]
fn sealed_only_host_entries_refuse_paths_the_core_does_not_recognise() {
    run_child("host-paths");
}

fn child_host_paths() {
    choose_sealed_only();
    let reference = tampered_error();
    let dir = tempfile::tempdir().unwrap();
    let canonical = dir.path().join("source_state").join("demo.json");
    let sealed = encode(&canonical, &demo_document()).unwrap();
    for path in unrecognised_host_paths(dir.path()) {
        assert!(context(&path).is_none(), "{path:?} is recognised");
        for (kind, bytes) in [
            ("plaintext", demo_document()),
            ("ciphertext", sealed.clone()),
        ] {
            let error = decode_for_host(&path, bytes)
                .expect_err(&format!("{kind} was handed back for {path:?}"));
            assert!(same_error(&error, &reference), "{kind} at {path:?}");
        }
        let error = encode_for_host(&path, &demo_document())
            .expect_err(&format!("plaintext was handed back for {path:?}"));
        assert!(same_error(&error, &reference), "{path:?}");
        // 核心内部的读写：不在私有范围内的路径照原样。
        assert_eq!(decode(&path, demo_document()).unwrap(), demo_document());
        assert_eq!(encode(&path, &demo_document()).unwrap(), demo_document());
    }
    // 对照：标准写法。
    for path in [
        canonical.clone(),
        dir.path().join("cookies").join("demo.json"),
        dir.path().join(format!("source_state_{SITE}.json")),
    ] {
        let sealed = encode_for_host(&path, &demo_document()).unwrap();
        assert!(sealed.starts_with(MAGIC), "{path:?}");
        assert_eq!(decode_for_host(&path, sealed).unwrap(), demo_document());
        let error = decode_for_host(&path, demo_document()).unwrap_err();
        assert!(same_error(&error, &reference), "{path:?}");
    }
}

/// 对照，默认策略：宿主接口对认不出的路径照旧原样交还，两个方向都是。
#[test]
fn under_the_default_policy_host_entries_pass_unrecognised_paths_through() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    for path in unrecognised_host_paths(dir.path()) {
        assert_eq!(
            decode_for_host(&path, demo_document()).unwrap(),
            demo_document(),
            "{path:?}"
        );
        assert_eq!(
            encode_for_host(&path, &demo_document()).unwrap(),
            demo_document(),
            "{path:?}"
        );
    }
    let canonical = dir.path().join("source_state").join("demo.json");
    let sealed = encode_for_host(&canonical, &demo_document()).unwrap();
    assert!(sealed.starts_with(MAGIC));
    assert_eq!(
        decode_for_host(&canonical, sealed).unwrap(),
        demo_document()
    );
    // 默认策略下标准写法上的旧明文照旧读出。
    assert_eq!(
        decode_for_host(&canonical, demo_document()).unwrap(),
        demo_document()
    );
    assert!(!sealed_only());
}

/// 宿主接口上认不出的路径和写入都不会把策略定下来，之后仍然可以选定只接受密文。
#[test]
fn host_entries_on_unrecognised_paths_leave_the_policy_open() {
    run_child("host-paths-leave-the-policy-open");
}

fn child_host_paths_leave_the_policy_open() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    for path in unrecognised_host_paths(dir.path()) {
        assert_eq!(
            decode_for_host(&path, demo_document()).unwrap(),
            demo_document()
        );
        assert_eq!(
            encode_for_host(&path, &demo_document()).unwrap(),
            demo_document()
        );
    }
    let canonical = dir.path().join("source_state").join("demo.json");
    assert!(encode_for_host(&canonical, &demo_document())
        .unwrap()
        .starts_with(MAGIC));
    assert!(!sealed_only());
    require_sealed().unwrap();
    assert!(sealed_only());
    let path = unrecognised_host_paths(dir.path()).remove(0);
    assert!(decode_for_host(&path, demo_document()).is_err());
}

/// 只接受密文时迁移每次都重新枚举：同一个目录在本进程里迁移过之后再放进明文，
/// 下一次迁移仍然失败，磁盘上什么都不变；拿走明文之后通过。
#[test]
fn sealed_only_migration_scans_again_for_a_root_it_already_migrated() {
    run_child("migration-rescans");
}

fn child_migration_rescans() {
    choose_sealed_only();
    let reference = tampered_error();
    let dir = small_sealed_root();
    let root = dir.path();
    migrate(root).unwrap();
    // “已迁移”的记录里现在就是这个目录。
    assert_eq!(MIGRATED.get().map(PathBuf::as_path), Some(root));
    let legacy = root.join(format!("source_state_{OTHER_SITE}.json"));
    put(&legacy, &demo_document());
    let before = snapshot(root);
    for _ in 0..2 {
        let error = migrate(root).expect_err("a root migrated earlier was not scanned again");
        assert!(same_error(&error, &reference));
        assert_eq!(before, snapshot(root), "a refused migration changed a file");
    }
    std::fs::remove_file(&legacy).unwrap();
    migrate(root).unwrap();
    assert!(all_sealed(root).unwrap());
}

/// 对照，默认策略没有变：同一个目录在本进程里迁移过之后，再次迁移直接返回，
/// 后来放进去的旧明文留到下一次启动才迁移。
#[test]
fn under_the_default_policy_a_migrated_root_is_still_not_scanned_again() {
    run_child("default-migration-cache");
}

fn child_default_migration_cache() {
    install_key();
    let dir = small_sealed_root();
    let root = dir.path();
    migrate(root).unwrap();
    assert_eq!(MIGRATED.get().map(PathBuf::as_path), Some(root));
    let legacy = root.join(format!("source_state_{OTHER_SITE}.json"));
    put(&legacy, &demo_document());
    migrate(root).unwrap();
    assert_eq!(std::fs::read(&legacy).unwrap(), demo_document());
    assert!(!sealed_only());
    assert!(!all_sealed(root).unwrap());
}
