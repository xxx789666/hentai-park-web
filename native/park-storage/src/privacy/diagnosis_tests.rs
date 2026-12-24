//! 打不开书库时的只读诊断：每一类的结论与计数、上限，以及它什么都不写、也不碰进程的策略。
//! 直接在这里运行的测试处在默认策略下；只接受密文与没有装密钥的情形放在子进程里，
//! 子进程的做法与 `sealed_tests` 相同。全部使用演示数据和固定的演示密钥。

use super::*;
use crate::privacy::sealed_tests::{
    choose_sealed_only, demo_document, enumerated_paths, hex, occupy_migration_cache, put,
    run_child, small_sealed_root, unsealed_samples,
};
use crate::privacy::{encode, migrate, require_sealed, seal_with, verify};
use crate::testkit::*;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::SystemTime;

/// 目录里的全部东西：文件的字节与修改时间，连同目录本身。锁文件也在内。
pub(in crate::privacy) fn tree(root: &Path) -> BTreeMap<PathBuf, (Option<Vec<u8>>, SystemTime)> {
    let mut out = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let changed = fs::symlink_metadata(&path).unwrap().modified().unwrap();
            let bytes = if path.is_dir() {
                pending.push(path.clone());
                None
            } else {
                Some(fs::read(&path).unwrap())
            };
            out.insert(path, (bytes, changed));
        }
    }
    out
}

/// 诊断一次，并核对数据目录里没有任何变化。
fn untouched(root: &Path) -> Diagnosis {
    let before = tree(root);
    let found = diagnose(root);
    assert_eq!(before, tree(root), "the diagnosis changed the directory");
    assert_eq!(found, diagnose(root), "the same data gave another answer");
    found
}

fn state(root: &Path, key: &str) -> PathBuf {
    root.join(format!("source_state_{key}.json"))
}

fn foreign(path: &Path) -> Vec<u8> {
    seal_with(&OTHER_KEY, path, &demo_document())
}

/// 默认策略下的每一类。`Store::mobile` 的数据库、设置和登记表都在，诊断不看它们。
#[test]
fn each_class_is_reported_and_nothing_is_written() {
    let store = Store::mobile();
    let root = store.root();
    let healthy = untouched(root);
    assert_eq!(healthy.finding, Finding::NothingFound);
    // 两份站点状态与一个 Cookie 分区的三个文件。
    assert_eq!(healthy.sealed, 5);
    assert!(healthy.complete && !healthy.sealed_only && !healthy.resettable);
    assert_eq!(
        (healthy.unverified_sites, healthy.unverified_transactions),
        (0, 0)
    );

    // 旧明文与只差大小写的名字都数出来，但默认策略下它们不会挡住打开。
    put(&state(root, OTHER_SITE), &demo_document());
    put(&root.join("source_state").join("other.JSON"), b"{}");
    let legacy = untouched(root);
    assert_eq!(legacy.finding, Finding::NothingFound);
    assert_eq!((legacy.sealed, legacy.plaintext), (5, 1));
    assert!(legacy.case_variants && !legacy.resettable);

    // 另一把密钥写的站点文件。
    let jar = root.join("cookie_jars").join(hex(OTHER_SITE));
    for path in [
        state(root, OTHER_SITE),
        jar.join("ie0_ps1").join(SITE_HOST),
        jar.join("pending_cookies.json"),
    ] {
        put(&path, &foreign(&path));
    }
    let locked = untouched(root);
    assert_eq!(locked.finding, Finding::Unverified);
    assert_eq!((locked.sealed, locked.unverified_sites), (5, 3));
    assert_eq!((locked.plaintext, locked.unverified_transactions), (0, 0));
    assert!(locked.complete && locked.resettable);

    // 没做完的恢复也通不过验证：只移开站点文件打不开书库，不提供重设。
    let journal = root.join("backup_restore.json");
    put(&journal, &foreign(&journal));
    let stuck = untouched(root);
    assert_eq!(stuck.finding, Finding::Unverified);
    assert_eq!(
        (stuck.unverified_sites, stuck.unverified_transactions),
        (3, 1)
    );
    assert!(!stuck.resettable);
}

#[test]
fn without_candidates_the_diagnosis_says_so_and_creates_nothing() {
    let store = Store::empty();
    let empty = untouched(store.root());
    assert_eq!(empty.finding, Finding::NoPrivateFiles);
    assert!(empty.complete && !empty.resettable);

    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("park");
    assert_eq!(diagnose(&missing).finding, Finding::NoPrivateFiles);
    assert!(
        !missing.exists(),
        "the diagnosis created the data directory"
    );
}

/// 读不出来与通不过验证分开报告。读不出来的时候先报读写失败，因为那时重设也做不成。
#[test]
fn unreadable_files_are_reported_as_an_io_failure() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    // 数据根目录的位置上是一个普通文件。
    let file = dir.path().join("park");
    fs::write(&file, b"demo").unwrap();
    let found = diagnose(&file);
    assert_eq!(found.finding, Finding::IoFailure);
    assert!(!found.complete && !found.resettable);
    assert_eq!(found.unreadable, 1);
    assert_eq!(fs::read(&file).unwrap(), b"demo");
}

#[cfg(windows)]
#[test]
fn a_file_held_by_another_process_is_an_io_failure() {
    use std::os::windows::fs::OpenOptionsExt;
    install_key();
    let dir = small_sealed_root();
    let other = state(dir.path(), OTHER_SITE);
    put(&other, &foreign(&other));
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(state(dir.path(), SITE))
        .unwrap();
    let found = diagnose(dir.path());
    assert_eq!(found.finding, Finding::IoFailure);
    assert_eq!((found.unreadable, found.unverified_sites), (1, 1));
    assert!(!found.complete && !found.resettable);
    drop(held);
    assert_eq!(diagnose(dir.path()).finding, Finding::Unverified);
}

/// 结论与真正的打开流程对得上：每一种私有路径放上每一种反例，
/// 只有打开前的检查或迁移会失败时才报告“没有通过验证”。
#[test]
fn the_finding_matches_what_opening_the_library_would_do() {
    install_key();
    occupy_migration_cache();
    for index in 0..enumerated_paths(Path::new("demo")).len() {
        let sample = enumerated_paths(Path::new("demo")).remove(index);
        let mut contents = unsealed_samples(&sample);
        contents.push(("another key", foreign(&sample)));
        let mut cut = foreign(&sample);
        cut.truncate(20);
        contents.push(("cut short", cut));
        contents.push(("own key", encode(&sample, &demo_document()).unwrap()));
        for (name, bytes) in contents {
            let dir = small_sealed_root();
            let root = dir.path();
            let path = enumerated_paths(root).remove(index);
            put(&path, &bytes);
            let found = untouched(root);
            let transaction = path.parent() == Some(root) && path != state(root, SITE);
            let opens = verify(root).and_then(|()| migrate(root)).is_ok();
            let what = format!("{name} at {path:?}");
            assert_eq!(found.finding == Finding::NothingFound, opens, "{what}");
            assert_eq!(found.finding == Finding::Unverified, !opens, "{what}");
            assert_eq!(found.resettable, !opens && !transaction, "{what}");
            assert_eq!(
                found.unverified_transactions > 0,
                !opens && transaction,
                "{what}"
            );
        }
    }
}

/// 条目数、总字节数与单个文件的大小都有上限。达到上限时说明没有看完，太大的文件不读。
#[test]
fn the_diagnosis_stops_at_its_limits_and_says_so() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for index in 0..30 {
        let path = state(root, &format!("many{index}"));
        put(&path, &foreign(&path));
    }
    let all = diagnose(root);
    assert_eq!((all.unverified_sites, all.complete), (30, true));

    let few = diagnose_within(root, 10, MAX_BYTES);
    assert_eq!((few.unverified_sites, few.complete), (10, false));
    assert_eq!(few.finding, Finding::Unverified);
    let none = diagnose_within(root, 0, MAX_BYTES);
    assert_eq!((none.unverified_sites, none.complete), (0, false));
    // 一个都没有看就停下时，不能说成没有候选文件。
    assert_eq!(none.finding, Finding::NothingFound);

    let one = fs::metadata(state(root, "many0")).unwrap().len();
    let little = diagnose_within(root, MAX_ENTRIES, one * 3 + 1);
    assert!((3..10).contains(&little.unverified_sites), "{little:?}");
    assert!(!little.complete);

    // 稀疏文件，不真的占用空间。
    let dir = tempfile::tempdir().unwrap();
    let huge = state(dir.path(), SITE);
    let file = fs::File::create(&huge).unwrap();
    file.set_len(MAX_FILE + 1).unwrap();
    drop(file);
    let found = diagnose(dir.path());
    assert_eq!(found.finding, Finding::NothingFound);
    assert_eq!((found.unverified_sites, found.unreadable), (0, 0));
    assert!(!found.complete && !found.resettable);
}

/// 子目录里的条目与根目录共用同一个上限。
#[test]
fn entries_inside_the_cookie_partitions_count_towards_the_limit() {
    install_key();
    let dir = tempfile::tempdir().unwrap();
    let jar = dir
        .path()
        .join("cookie_jars")
        .join(hex(SITE))
        .join("ie0_ps1");
    for index in 0..30 {
        let path = jar.join(format!("host{index}.example"));
        put(&path, &foreign(&path));
    }
    // 三层目录各占一个条目。
    let found = diagnose_within(dir.path(), 13, MAX_BYTES);
    assert_eq!((found.unverified_sites, found.complete), (10, false));
    assert_eq!(diagnose(dir.path()).unverified_sites, 30);
}

// ---- 子进程 ----

#[test]
fn sealed_only_the_diagnosis_reports_plaintext_and_keeps_the_policy() {
    run_child("diagnosis");
}

pub(in crate::privacy) fn child_sealed_only() {
    choose_sealed_only();
    let dir = small_sealed_root();
    let root = dir.path();
    let healthy = untouched(root);
    assert_eq!(healthy.finding, Finding::NothingFound);
    assert!(healthy.sealed_only && healthy.complete);

    // 站点文件的位置上是明文：挡住打开，移开它就可以。
    let legacy = state(root, OTHER_SITE);
    put(&legacy, &demo_document());
    let plain = untouched(root);
    assert_eq!(plain.finding, Finding::Plaintext);
    assert_eq!((plain.plaintext, plain.unverified_sites), (1, 0));
    assert!(plain.resettable);
    assert!(verify(root).is_err());

    // 同时有通不过验证的文件时先报告那一种，计数照旧分开。
    let jar = root.join("cookie_jars").join(hex(OTHER_SITE));
    let pending = jar.join("pending_cookies.json");
    put(&pending, &foreign(&pending));
    let both = untouched(root);
    assert_eq!(both.finding, Finding::Unverified);
    assert_eq!((both.plaintext, both.unverified_sites), (1, 1));
    assert!(both.resettable);
    fs::remove_file(&pending).unwrap();
    fs::remove_file(&legacy).unwrap();

    // 明文日志同样挡住打开，但它不是站点文件，不提供重设。
    let journal = root.join("source_install_other.json");
    put(&journal, &demo_document());
    let stuck = untouched(root);
    assert_eq!(stuck.finding, Finding::Plaintext);
    assert!(!stuck.resettable);
    fs::remove_file(&journal).unwrap();

    // 只差大小写的名字也是，核心认不出它，重设不会去动它。
    put(&root.join("source_state").join("other.JSON"), b"{}");
    let variant = untouched(root);
    assert_eq!(variant.finding, Finding::Plaintext);
    assert_eq!(variant.plaintext, 0);
    assert!(variant.case_variants && !variant.resettable);
    assert!(verify(root).is_err());
    assert!(
        crate::privacy::sealed_only(),
        "the diagnosis relaxed the policy"
    );
}

#[test]
fn without_a_key_the_diagnosis_says_so_and_leaves_the_policy_open() {
    run_child("diagnosis-without-a-key");
}

pub(in crate::privacy) fn child_without_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = state(root, SITE);
    put(&path, &demo_document());
    let found = untouched(root);
    assert_eq!(found.finding, Finding::KeyUnavailable);
    assert!(!found.complete && !found.resettable);
    install_key();
    // 装上密钥之后照常诊断；两次诊断都没有把策略定下来，仍然可以选定只接受密文。
    let found = untouched(root);
    assert_eq!((found.finding, found.plaintext), (Finding::NothingFound, 1));
    assert!(!found.sealed_only);
    require_sealed().unwrap();
    assert_eq!(untouched(root).finding, Finding::Plaintext);
}
