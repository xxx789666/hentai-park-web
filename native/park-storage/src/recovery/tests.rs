//! 恢复事务的提交、回滚，以及事务日志在磁盘上的形态。全部使用演示数据。

use super::*;
use crate::testkit::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const NEW_TOKEN: &str = "demo-fake-token2-MARK-N5K1";
const NEW_COOKIE: &str = "demo-fake-cookie2-MARK-B7R3";
const JOURNAL: &str = "backup_restore.json";

type Plan = (BTreeMap<String, Value>, BTreeMap<String, Partition>);

/// 一次恢复要写入的内容：演示站点的新会话、新 Cookie 和一项应用设置。
fn plan(root: &Path) -> Plan {
    let files = [
        (
            format!("source_state_{SITE}.json"),
            json!({"data": {"token": NEW_TOKEN}, "settings": {"quality": "low"}}),
        ),
        ("settings.json".to_owned(), json!({"themeMode": 1})),
    ]
    .into();
    let partition = Partition {
        before: crate::backup::cookies_on_disk(root, SITE).unwrap(),
        after: cookie_files(NEW_COOKIE, NEW_COOKIE),
        domains: vec![SITE_HOST.to_owned()],
    };
    (files, [(SITE.to_owned(), partition)].into())
}

fn merge(tx: &Transaction<'_>) -> Result<(), crate::backup::Error> {
    tx.execute(
        "INSERT INTO works(source,id,title,favorite) VALUES(?,'w9','恢复进来的作品',1)",
        [SITE],
    )?;
    Ok(())
}

fn state(store: &Store) -> (BTreeMap<String, Value>, String) {
    (logical(store.root()), dump(&store.db))
}

fn every_mark() -> Vec<&'static str> {
    [SITE_MARKS.as_slice(), &[NEW_TOKEN, NEW_COOKIE]].concat()
}

#[test]
fn a_completed_restore_replaces_the_session_and_removes_the_journal() {
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let (files, cookies) = plan(&root);
    let browser = Browser::default();
    apply(&root, &mut store.db, files, cookies, Some(&browser), merge).unwrap();

    assert!(!root.join(JOURNAL).exists());
    let state: Value = serde_json::from_slice(
        &crate::privacy::read(&root.join(format!("source_state_{SITE}.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(state["data"]["token"], NEW_TOKEN);
    assert!(checkpoint(&root).unwrap().is_some());
    let restored: i64 = store
        .db
        .query_row("SELECT count(*) FROM works WHERE id='w9'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(restored, 1);
    // 被替换掉的会话不留在任何文件里，新会话只以密文存在。
    assert_eq!(residue(&root, &SITE_MARKS), Vec::<String>::new());
    assert_eq!(
        plaintext_residue(&root, &[NEW_TOKEN, NEW_COOKIE]),
        Vec::<String>::new()
    );
    assert!(
        files_without_temporaries(&root),
        "temporary files left behind"
    );
    let calls = browser.calls.lock().unwrap();
    assert!(calls.iter().any(|(source, url, header)| source == SITE
        && url == &format!("https://{SITE_HOST}/")
        && header.contains(NEW_COOKIE)));
}

fn files_without_temporaries(root: &Path) -> bool {
    files(root).keys().all(|name| !name.contains(".tmp"))
}

#[test]
fn a_failed_or_cancelled_merge_rolls_back_the_library_and_site_data() {
    for cancel in [false, true] {
        let mut store = Store::mobile();
        let root = store.root().to_owned();
        let before = state(&store);
        let (files, cookies) = plan(&root);
        let browser = Browser::default();
        let result = apply(&root, &mut store.db, files, cookies, Some(&browser), |tx| {
            // 合并已经写入了一部分行之后才失败。
            merge(tx)?;
            Err(if cancel {
                crate::backup::Error::Cancelled
            } else {
                crate::backup::Error::Invalid
            })
        });
        match result {
            Err(Error::Backup(crate::backup::Error::Cancelled)) => assert!(cancel),
            Err(Error::Backup(crate::backup::Error::Invalid)) => assert!(!cancel),
            _ => panic!("the merge error was not reported"),
        }
        assert_eq!(before, state(&store), "cancel={cancel}");
        assert!(!root.join(JOURNAL).exists());
        assert_eq!(
            residue(&root, &[NEW_TOKEN, NEW_COOKIE]),
            Vec::<String>::new()
        );
        assert!(files_without_temporaries(&root));
    }
}

/// 文件已经写入之后 Cookie 同步失败：文件、Cookie 分区和书库都回到恢复之前。
#[test]
fn a_cookie_sync_failure_after_the_files_were_written_is_rolled_back() {
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let before = state(&store);
    let (files, cookies) = plan(&root);
    let browser = Browser::failing_once();
    let result = apply(&root, &mut store.db, files, cookies, Some(&browser), merge);
    assert!(matches!(result, Err(Error::PendingRecovery)));
    assert_eq!(before, state(&store));
    assert!(!root.join(JOURNAL).exists());
    assert_eq!(
        residue(&root, &[NEW_TOKEN, NEW_COOKIE]),
        Vec::<String>::new()
    );
    assert!(files_without_temporaries(&root));
}

/// 回滚本身也做不完时，磁盘上只留下密封的日志。日志挡住新的备份和站点安装，
/// 之后在浏览器可用时完成回滚。
#[test]
fn an_interrupted_restore_keeps_only_a_sealed_journal_and_is_rolled_back_later() {
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let before = state(&store);
    let (files, cookies) = plan(&root);
    let result = apply(
        &root,
        &mut store.db,
        files,
        cookies,
        Some(&Browser::failing()),
        merge,
    );
    assert!(matches!(result, Err(Error::PendingRecovery)));

    let journal = root.join(JOURNAL);
    assert!(fs::read(&journal).unwrap().starts_with(b"HPSEC001"));
    assert_eq!(
        plaintext_residue(&root, &every_mark()),
        Vec::<String>::new(),
        "the journal or a site file shows session data"
    );
    // 对照：日志解开后确实有新旧两份会话，扫描能认出它们。
    let plain = crate::privacy::read(&journal).unwrap();
    for marker in [MARK_TOKEN, NEW_TOKEN, MARK_COOKIE, NEW_COOKIE] {
        assert!(leaks(&plain, marker), "{marker} is not in the journal");
    }

    let out = tempfile::tempdir().unwrap();
    assert!(matches!(
        crate::backup::save(
            &store.db,
            &root,
            out.path(),
            "20260101_000000",
            crate::backup::Scope::Automatic,
            true,
            true,
            true,
            None,
            || false,
        ),
        Err(crate::backup::Error::Invalid)
    ));
    assert!(crate::testkit::files(out.path()).is_empty());
    assert!(matches!(
        crate::plugins::InstallJournal::capture(&root, SITE),
        Err(Error::PendingRecovery)
    ));
    // 没有浏览器时不会假装完成。
    assert!(matches!(
        recover(&root, &store.db, None),
        Err(Error::PendingRecovery)
    ));
    assert!(journal.exists());

    recover(&root, &store.db, Some(&Browser::default())).unwrap();
    assert!(!journal.exists());
    assert_eq!(before, state(&store));
    assert_eq!(
        residue(&root, &[NEW_TOKEN, NEW_COOKIE]),
        Vec::<String>::new()
    );
}

/// 提交之后、删除日志之前进程中止：下次启动只丢弃日志，不把旧内容写回去。
#[test]
fn a_journal_left_behind_after_commit_is_discarded_and_not_replayed() {
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let (files, cookies) = plan(&root);
    let browser = Browser::default();
    let seen = Arc::new(Mutex::new(None));
    {
        let (seen, path) = (seen.clone(), root.join(JOURNAL));
        *browser.on_flush.lock().unwrap() = Some(Box::new(move || {
            *seen.lock().unwrap() = Some(fs::read(&path).unwrap());
        }));
    }
    apply(&root, &mut store.db, files, cookies, Some(&browser), merge).unwrap();
    *browser.on_flush.lock().unwrap() = None;
    let after = state(&store);
    let journal = seen
        .lock()
        .unwrap()
        .take()
        .expect("journal exists while cookies are synchronised");
    fs::write(root.join(JOURNAL), journal).unwrap();
    let calls = browser.calls.lock().unwrap().len();

    recover(&root, &store.db, Some(&browser)).unwrap();
    assert!(!root.join(JOURNAL).exists());
    assert_eq!(after, state(&store));
    assert_eq!(
        browser.calls.lock().unwrap().len(),
        calls,
        "a committed restore was sent to the browser again"
    );
}

#[test]
fn a_damaged_journal_blocks_recovery_without_touching_any_file() {
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let before = state(&store);
    let (files, cookies) = plan(&root);
    let result = apply(
        &root,
        &mut store.db,
        files,
        cookies,
        Some(&Browser::failing()),
        merge,
    );
    assert!(matches!(result, Err(Error::PendingRecovery)));
    let journal = root.join(JOURNAL);
    let sealed = fs::read(&journal).unwrap();

    let mut flipped = sealed.clone();
    flipped[sealed.len() / 2] ^= 0x01;
    let outside = json!({"token": "t", "before": {"../outside.json": null},
        "after": {"../outside.json": null}});
    let unbalanced = json!({"token": "t", "before": {"settings.json": null}, "after": {}});
    let anonymous = json!({"token": "", "before": {}, "after": {}});
    let site_file = root.join(format!("source_state_{SITE}.json"));
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("modified", flipped, false),
        ("truncated", sealed[..sealed.len() - 1].to_vec(), false),
        ("header only", sealed[..20].to_vec(), false),
        (
            "another device key",
            crate::privacy::seal_with(&OTHER_KEY, &journal, b"{}"),
            false,
        ),
        // 把站点状态的密文搬到日志的位置。
        ("another file", fs::read(&site_file).unwrap(), false),
        ("not a journal", b"not a journal".to_vec(), true),
        ("path outside", outside.to_string().into_bytes(), true),
        ("unbalanced", unbalanced.to_string().into_bytes(), true),
        ("no token", anonymous.to_string().into_bytes(), true),
    ];
    for (name, bytes, parsed) in cases {
        fs::write(&journal, &bytes).unwrap();
        let disk = snapshot(&root);
        let browser = Browser::default();
        let result = recover(&root, &store.db, Some(&browser));
        match result {
            Err(Error::IoFailure) => assert!(!parsed, "{name}"),
            Err(Error::InvalidJournal) => assert!(parsed, "{name}"),
            _ => panic!("{name} was accepted as a journal"),
        }
        assert_eq!(disk, snapshot(&root), "{name} changed a file");
        assert!(browser.calls.lock().unwrap().is_empty(), "{name}");
        assert!(!root.join("..").join("outside.json").exists());
    }
    // 原来的日志放回去之后可以完成回滚。
    fs::write(&journal, &sealed).unwrap();
    recover(&root, &store.db, Some(&Browser::default())).unwrap();
    assert_eq!(before, state(&store));
}

/// 一次恢复在提交标记之前共有七个取消检查点：写日志之前、业务合并之后、两个文件各自写入之前、
/// 两个 Cookie 分区各自写入之前、写入提交标记之前。
const CHECKS: usize = 7;

fn other_partition() -> String {
    format!(
        "cookie_jars/{}/",
        OTHER_SITE
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn site_partition() -> String {
    format!(
        "cookie_jars/{}/",
        SITE.bytes().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// 取消那一刻磁盘上已经写到哪里：日志、应用设置、站点状态、两个 Cookie 分区。
fn progress(disk: &BTreeMap<String, Value>) -> [bool; 5] {
    let holds = |prefix: &str, marker: &str| {
        disk.iter()
            .any(|(name, value)| name.starts_with(prefix) && value.to_string().contains(marker))
    };
    [
        disk.contains_key(JOURNAL),
        disk["settings.json"]["themeMode"] == 1,
        disk[&format!("source_state_{SITE}.json")]["data"]["token"] == NEW_TOKEN,
        holds(&site_partition(), NEW_COOKIE),
        holds(&other_partition(), NEW_COOKIE),
    ]
}

/// 在任何一个检查点取消，书库、站点文件与 Cookie 都回到恢复之前，不留日志。
/// 取消那一刻的磁盘内容证明取消确实落在写入中途，而不是开始之前。
#[test]
fn a_cancel_at_any_point_before_the_commit_marker_rolls_everything_back() {
    use std::cell::{Cell, RefCell};
    let expected = [
        [false, false, false, false, false],
        [true, false, false, false, false],
        [true, false, false, false, false],
        [true, true, false, false, false],
        [true, true, true, false, false],
        [true, true, true, true, false],
        [true, true, true, true, true],
    ];
    for stop in 0..CHECKS {
        let mut store = Store::mobile();
        let root = store.root().to_owned();
        let before = state(&store);
        let (files, mut cookies) = plan(&root);
        cookies.insert(
            OTHER_SITE.to_owned(),
            Partition {
                before: Default::default(),
                after: cookie_files(NEW_COOKIE, NEW_COOKIE),
                domains: vec![SITE_HOST.to_owned()],
            },
        );
        let browser = Browser::default();
        let calls = Cell::new(0usize);
        let seen = RefCell::new(None);
        let cancelled = || {
            let index = calls.get();
            calls.set(index + 1);
            if index == stop {
                *seen.borrow_mut() = Some(progress(&logical(&root)));
            }
            index >= stop
        };
        let result = apply_cancellable(
            &root,
            &mut store.db,
            files,
            cookies,
            Some(&browser),
            &cancelled,
            merge,
        );
        assert!(
            matches!(result, Err(Error::Backup(crate::backup::Error::Cancelled))),
            "check {stop} did not cancel the restore"
        );
        assert_eq!(calls.get(), stop + 1, "check {stop}: rollback asked again");
        assert_eq!(
            seen.borrow().expect("the check ran"),
            expected[stop],
            "check {stop} is not where it should be"
        );
        assert_eq!(before, state(&store), "check {stop} was not rolled back");
        assert!(!root.join(JOURNAL).exists(), "check {stop}");
        assert_eq!(
            residue(&root, &[NEW_TOKEN, NEW_COOKIE]),
            Vec::<String>::new(),
            "check {stop}"
        );
        assert!(files_without_temporaries(&root), "check {stop}");
        // 浏览器最后收到的是恢复之前的会话：演示站点的旧 Cookie，另一个站点的删除指令。
        let sent = browser.calls.lock().unwrap();
        if stop == 0 {
            assert!(sent.is_empty(), "nothing had been written yet");
        } else {
            let last = |source: &str| {
                sent.iter()
                    .rev()
                    .find(|(to, _, header)| to == source && header.starts_with("sid="))
                    .map(|(_, _, header)| header.clone())
                    .expect("cookie sent")
            };
            assert!(last(SITE).contains(MARK_COOKIE), "check {stop}");
            assert!(last(OTHER_SITE).contains("Max-Age=0"), "check {stop}");
        }
    }
}

/// 最后一个检查点通过之后才提出的取消不再有人理会：提交完成，恢复的内容保留。
#[test]
fn a_cancel_after_the_last_check_is_ignored_and_the_restore_completes() {
    use std::cell::Cell;
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let (files, mut cookies) = plan(&root);
    cookies.insert(
        OTHER_SITE.to_owned(),
        Partition {
            before: Default::default(),
            after: cookie_files(NEW_COOKIE, NEW_COOKIE),
            domains: vec![SITE_HOST.to_owned()],
        },
    );
    let browser = Browser::default();
    let calls = Cell::new(0usize);
    // 第七次检查返回未取消，从那以后一直是已取消。
    let cancelled = || {
        calls.set(calls.get() + 1);
        calls.get() > CHECKS
    };
    apply_cancellable(
        &root,
        &mut store.db,
        files,
        cookies,
        Some(&browser),
        &cancelled,
        merge,
    )
    .unwrap();
    assert_eq!(calls.get(), CHECKS, "a check ran after the commit marker");
    assert!(!root.join(JOURNAL).exists());
    assert!(checkpoint(&root).unwrap().is_some());
    let disk = logical(&root);
    assert_eq!(progress(&disk)[1..], [true, true, true, true]);
    let restored: i64 = store
        .db
        .query_row("SELECT count(*) FROM works WHERE id='w9'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(restored, 1);
}

/// 不接受取消的原入口行为不变。
#[test]
fn the_plain_entry_point_never_cancels() {
    let mut store = Store::mobile();
    let root = store.root().to_owned();
    let (files, cookies) = plan(&root);
    apply(
        &root,
        &mut store.db,
        files,
        cookies,
        Some(&Browser::default()),
        merge,
    )
    .unwrap();
    assert!(!root.join(JOURNAL).exists());
}
