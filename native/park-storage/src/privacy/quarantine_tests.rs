//! 隔离重设：只移动挡住打开的站点文件，任何时刻中断都不丢文件、再调用一次就能做完，
//! 移回时不让书库变得更难打开，外部传入的名字指不到隔离区之外。
//! 直接在这里运行的测试处在默认策略下；只接受密文、策略未定与真正终止进程的情形放在子进程里，
//! 子进程的做法与 `sealed_tests` 相同。全部使用演示数据和固定的演示密钥。

use super::*;
use crate::privacy::diagnosis::{diagnose, tests::tree, Finding};
use crate::privacy::sealed_tests::{
    choose_sealed_only, demo_document, hex, occupy_migration_cache, put, run_child, run_id,
    spawn_child, CHILD_RUN_FILE,
};
use crate::privacy::{encode, migrate, require_sealed, seal_with, verify};
use crate::testkit::{
    files as all_files, install_key, Store, DEVICE_KEY, OTHER_KEY, OTHER_SITE, SITE, SITE_HOST,
};

/// 全部文件的字节，锁文件除外（它没有内容，取锁时可能刚刚建立）。
fn everything(root: &Path) -> BTreeMap<String, Vec<u8>> {
    all_files(root)
        .into_iter()
        .filter(|(name, _)| !name.ends_with(".lock"))
        .map(|(name, path)| (name, fs::read(path).unwrap()))
        .collect()
}

/// 演示站点与 `ghost` 的全部私有文件，相对位置。
fn site_files() -> Vec<PathBuf> {
    let jar = Path::new("cookie_jars").join(hex(SITE));
    vec![
        PathBuf::from(format!("source_state_{SITE}.json")),
        PathBuf::from("source_state_ghost.json"),
        jar.join("ie0_ps1").join(SITE_HOST),
        jar.join("ie0_ps1").join(".index"),
        jar.join("ie0_ps1").join(".domains"),
        jar.join("pending_cookies.json"),
        Path::new("source_state").join(format!("{SITE}.json")),
        Path::new("cookies").join(format!("{SITE}.json")),
    ]
}

/// 一个书库，`site_files` 全部由 `key` 写成；另有一个站点始终由本机密钥写成。
fn store(key: &[u8; 32]) -> Store {
    let store = Store::mobile();
    let root = store.root();
    for relative in site_files() {
        let path = root.join(relative);
        put(&path, &seal_with(key, &path, &demo_document()));
    }
    let other = root.join(format!("source_state_{OTHER_SITE}.json"));
    put(&other, &encode(&other, &demo_document()).unwrap());
    store
}

/// 直接摆出一次已经做完的重设，里面的文件由 `key` 按原来的位置写成。
/// 用来代表“换过密钥、重设过，后来又换回来”：同一个进程里不能真的换密钥。
fn set_out(root: &Path, id: &str, relatives: &[PathBuf], key: &[u8; 32]) {
    for relative in relatives {
        put(
            &root.join(QUARANTINE).join(id).join(FILES).join(relative),
            &seal_with(key, &root.join(relative), &demo_document()),
        );
    }
}

const ID: &str = "20261221T010203Z-0123abcd";

fn opens(root: &Path) -> bool {
    occupy_migration_cache();
    verify(root).and_then(|()| migrate(root)).is_ok()
}

/// 在第 `at` 次改动磁盘之前停下。返回结果，以及是否真的停过。
fn stopped<T>(at: usize, run: impl FnOnce() -> T) -> (T, bool) {
    stopped_while(at, || (), run)
}

/// 同上，另外在每一次改动磁盘之前执行 `meanwhile`，代表别的线程刚好在那时做的事。
fn stopped_while<T>(
    at: usize,
    mut meanwhile: impl FnMut() + 'static,
    run: impl FnOnce() -> T,
) -> (T, bool) {
    let seen = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = seen.clone();
    STOP.with(|stop| {
        *stop.borrow_mut() = Some(Box::new(move || {
            meanwhile();
            count.set(count.get() + 1);
            count.get() > at
        }))
    });
    let out = run();
    STOP.with(|stop| *stop.borrow_mut() = None);
    (out, seen.get() > at)
}

/// 某一次隔离里的 `files` 或 `returned`。
fn inside(root: &Path, id: &str, part: &str) -> PathBuf {
    root.join(QUARANTINE).join(id).join(part)
}

/// 像换了一个进程：以前移回过哪些不再记得。
fn restarted(root: &Path) {
    let mut here = RETURNED_HERE.lock().unwrap();
    here.retain(|directory| !directory.starts_with(root));
}

/// 每个文件恰好在一处：原位，或者某一次隔离的 `files` 里，而且内容没有变。
/// 不在 `files` 里的，留下的副本也是完整的。
fn each_file_is_in_one_place(root: &Path, originals: &BTreeMap<PathBuf, Vec<u8>>, what: &str) {
    for (relative, bytes) in originals {
        let mut places = vec![root.join(relative)];
        for id in ids(root).unwrap() {
            let waiting = inside(root, &id, FILES).join(relative);
            let copy = inside(root, &id, RETURNED).join(relative);
            if copy.exists() && !waiting.exists() {
                assert_eq!(&fs::read(&copy).unwrap(), bytes, "{what}: {copy:?}");
            }
            places.push(waiting);
        }
        places.retain(|path| path.exists());
        assert_eq!(places.len(), 1, "{what}: {relative:?} is in {places:?}");
        assert_eq!(
            &fs::read(&places[0]).unwrap(),
            bytes,
            "{what}: {relative:?}"
        );
    }
}

fn originals(base: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    site_files()
        .into_iter()
        .map(|relative| {
            let bytes = fs::read(base.join(&relative)).unwrap();
            (relative, bytes)
        })
        .collect()
}

/// 换过密钥的书库：重设之前打不开，之后打得开；移走的逐字节等于原来的文件，其余的一个字节都没有变。
#[test]
fn a_reset_moves_exactly_the_blocking_site_files() {
    let store = store(&OTHER_KEY);
    let root = store.root();
    assert!(!opens(root));
    assert!(diagnose(root).resettable);
    let moved = originals(root);
    let before = everything(root);

    let batch = set_aside(root).unwrap().unwrap();
    assert_eq!((batch.files, batch.sites), (8, 2));
    assert!(batch.complete);
    assert_eq!(
        batch.bytes,
        moved.values().map(|b| b.len() as u64).sum::<u64>()
    );
    let age = OffsetDateTime::now_utc().unix_timestamp() * 1000 - batch.created_ms;
    assert!((0..60_000).contains(&age), "{batch:?}");
    assert_eq!(batches(root).unwrap(), std::slice::from_ref(&batch));

    let base = format!("{QUARANTINE}/{}/{FILES}/", batch.id);
    let expected: BTreeMap<String, Vec<u8>> = before
        .iter()
        .map(|(name, bytes)| {
            let name = match moved.contains_key(Path::new(name)) {
                true => format!("{base}{name}"),
                false => name.clone(),
            };
            (name, bytes.clone())
        })
        .collect();
    assert_eq!(everything(root), expected);
    assert_eq!(diagnose(root).finding, Finding::NothingFound);
    assert!(opens(root));

    // 没有别的可以移，再重设一次什么都不做。
    let settled = tree(root);
    assert_eq!(set_aside(root).unwrap(), None);
    assert_eq!(tree(root), settled);

    // 密钥没有换回来：移不回去，目录与之前完全一样。
    let back = put_back(root, &batch.id).unwrap();
    assert_eq!(
        back,
        Returned {
            unverified: 2,
            ..Returned::default()
        }
    );
    assert_eq!(tree(root), settled);
    assert!(opens(root));

    discard(root, &batch.id).unwrap();
    assert!(!root.join(QUARANTINE).exists());
    assert_eq!(batches(root).unwrap(), []);
    assert!(discard(root, &batch.id).is_err());
}

/// 默认策略下的旧明文不会挡住打开，不移走；已损坏的单个文件只移走它自己。
#[test]
fn a_reset_leaves_verified_and_legacy_files_alone() {
    let store = store(&DEVICE_KEY);
    let root = store.root();
    let legacy = root.join("source_state_legacy.json");
    put(&legacy, &demo_document());
    let untouched = everything(root);
    assert_eq!(set_aside(root).unwrap(), None);
    assert_eq!(everything(root), untouched);

    let broken = root.join(&site_files()[3]);
    let mut bytes = fs::read(&broken).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    put(&broken, &bytes);
    let batch = set_aside(root).unwrap().unwrap();
    assert_eq!((batch.files, batch.sites), (1, 1));
    let mut rest = everything(root);
    rest.retain(|name, _| !name.starts_with(QUARANTINE));
    let mut expected = untouched;
    expected.retain(|name, _| Path::new(name) != site_files()[3]);
    assert_eq!(rest, expected);
    assert!(opens(root));
}

/// 移回之后原位的内容逐字节等于隔离区里的。隔离区里留着副本，确认之后删除，不影响原位。
#[test]
fn a_batch_the_current_key_opens_goes_back_unchanged() {
    let store = Store::empty();
    let root = store.root();
    set_out(root, ID, &site_files(), &DEVICE_KEY);
    let kept = originals(&root.join(QUARANTINE).join(ID).join(FILES));
    let listed = batches(root).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].created_ms, 1_797_814_923_000);

    let back = put_back(root, ID).unwrap();
    assert_eq!(
        back,
        Returned {
            restored: 2,
            ..Returned::default()
        }
    );
    assert_eq!(originals(root), kept);
    assert!(opens(root));
    assert_eq!(originals(&inside(root, ID, RETURNED)), kept);
    assert!(!inside(root, ID, FILES).exists());
    let left = batches(root).unwrap().remove(0);
    assert_eq!((left.sites, left.returned, left.files), (2, 2, 8));
    assert_eq!(left.bytes, listed[0].bytes);

    // 已经移回的不再处理；原位没有变过，再移回一次也什么都不改。
    let settled = tree(root);
    assert_eq!(put_back(root, ID).unwrap(), Returned::default());
    assert_eq!(put_back_again(root, ID).unwrap().restored, 2);
    assert_eq!(tree(root), settled);

    discard(root, ID).unwrap();
    assert!(!root.join(QUARANTINE).exists());
    assert_eq!(originals(root), kept);
}

/// 按站点决定：原位已经有新登录资料的、还有一份通不过验证的，整个站点留在隔离区。
#[test]
fn sites_go_back_whole_or_not_at_all() {
    let store = Store::empty();
    let root = store.root();
    let jar = |key: &str| Path::new("cookie_jars").join(hex(key)).join("ie0_ps1");
    let whole = [
        PathBuf::from("source_state_whole.json"),
        jar("whole").join(SITE_HOST),
    ];
    let again = [
        PathBuf::from("source_state_again.json"),
        jar("again").join(SITE_HOST),
    ];
    let broken = [
        PathBuf::from("source_state_broken.json"),
        jar("broken").join(SITE_HOST),
    ];
    for group in [&whole, &again] {
        set_out(root, ID, group, &DEVICE_KEY);
    }
    set_out(root, ID, &broken[..1], &DEVICE_KEY);
    set_out(root, ID, &broken[1..], &OTHER_KEY);
    // 重设之后重新登录过：只写了另一个文件，隔离区里那两个文件的位置都还空着。
    let fresh = root.join(jar("again")).join("new.example");
    put(&fresh, &encode(&fresh, b"{}").unwrap());

    let before = everything(root);
    let back = put_back(root, ID).unwrap();
    assert_eq!(
        back,
        Returned {
            restored: 1,
            occupied: 1,
            unverified: 1
        }
    );
    let base = format!("{QUARANTINE}/{ID}/{FILES}/");
    let mut expected = before;
    for relative in &whole {
        let name = relative.to_str().unwrap().replace('\\', "/");
        let bytes = expected.remove(&format!("{base}{name}")).unwrap();
        expected.insert(
            format!("{QUARANTINE}/{ID}/{RETURNED}/{name}"),
            bytes.clone(),
        );
        expected.insert(name, bytes);
    }
    assert_eq!(everything(root), expected);
    assert!(opens(root));
    let left = batches(root).unwrap();
    assert_eq!((left[0].files, left[0].sites, left[0].returned), (6, 3, 1));

    // 新的登录资料拿掉之后就能移回。
    fs::remove_file(&fresh).unwrap();
    assert_eq!(put_back(root, ID).unwrap().restored, 1);
}

/// 日志不是站点文件。通不过验证时在移动任何文件之前拒绝；通得过的留在原处等着重放；
/// 还有没做完的事务时也不移回。
#[test]
fn unfinished_transactions_are_never_moved() {
    for name in [
        "backup_restore.json",
        "source_install.json",
        "source_install_demo.json",
        "source_withdraw_demo.done",
    ] {
        let store = store(&OTHER_KEY);
        let root = store.root();
        let journal = root.join(name);
        put(&journal, &seal_with(&OTHER_KEY, &journal, &demo_document()));
        let before = everything(root);
        assert!(matches!(set_aside(root), Err(Error::PendingRecovery)));
        assert_eq!(everything(root), before, "{name}");

        let sealed = encode(&journal, &demo_document()).unwrap();
        put(&journal, &sealed);
        assert_eq!(set_aside(root).unwrap().unwrap().files, 8);
        assert_eq!(fs::read(&journal).unwrap(), sealed);

        set_out(root, ID, &site_files(), &DEVICE_KEY);
        let before = everything(root);
        assert!(matches!(put_back(root, ID), Err(Error::PendingRecovery)));
        assert_eq!(everything(root), before, "{name}");
        fs::remove_file(&journal).unwrap();
        assert_eq!(put_back(root, ID).unwrap().restored, 2);

        put(&journal, &sealed);
        let before = everything(root);
        assert!(matches!(
            put_back_again(root, ID),
            Err(Error::PendingRecovery)
        ));
        assert_eq!(everything(root), before, "{name}");
    }
}

/// 隔离区里被人放进一份日志：即使是有效的密文也不移回去，否则下次打开时会重放它。
#[test]
fn a_journal_planted_in_the_quarantine_stays_there() {
    let store = Store::empty();
    let root = store.root();
    let journals = [
        PathBuf::from("backup_restore.json"),
        PathBuf::from("source_install_demo.json"),
    ];
    set_out(root, ID, &journals, &DEVICE_KEY);
    assert_eq!(put_back(root, ID).unwrap().unverified, 2);
    assert!(journals.iter().all(|name| !root.join(name).exists()));
}

/// 在每一次改动磁盘之前停下，每个文件都只在一处；再调用一次就做完，而且只留下一次隔离。
#[test]
fn a_reset_stopped_anywhere_can_be_finished() {
    let mut stops = 0;
    for at in 0.. {
        let store = store(&OTHER_KEY);
        let root = store.root();
        let moved = originals(root);
        let (result, hit) = stopped(at, || set_aside(root));
        let what = format!("stopped before change {at}");
        each_file_is_in_one_place(root, &moved, &what);
        if !hit {
            assert!(result.unwrap().unwrap().complete);
            break;
        }
        stops += 1;
        assert!(result.is_err(), "{what}");
        let left = everything(root);

        // 停在半途也能看：列出来的只是已经移走的部分，标明没有做完。
        for batch in batches(root).unwrap() {
            assert!(!batch.complete, "{what}");
        }
        assert_eq!(everything(root), left, "{what}: listing changed something");
        // 不接着重设，直接移回也可以；密钥没有换回来，所以都留着。
        for id in ids(root).unwrap() {
            assert_eq!(put_back(root, &id).unwrap().restored, 0, "{what}");
        }
        each_file_is_in_one_place(root, &moved, &what);

        set_aside(root).unwrap();
        each_file_is_in_one_place(root, &moved, &what);
        assert!(opens(root), "{what}");
        let done = batches(root).unwrap();
        assert!(done.iter().all(|batch| batch.complete), "{what}");
        assert_eq!(done.iter().map(|batch| batch.files).sum::<u64>(), 8);
        assert_eq!(ids(root).unwrap().len(), done.len(), "{what}");
    }
    // 建目录、建标记、八次改名与拿掉标记都在内。
    assert!(stops > 12, "only {stops} stops");
}

/// 同上，但中断之后不做别的，直接再重设一次：接着用同一个子目录。
#[test]
fn a_stopped_reset_continues_in_the_same_batch() {
    for at in 5..12 {
        let store = store(&OTHER_KEY);
        let root = store.root();
        let moved = originals(root);
        assert!(stopped(at, || set_aside(root)).0.is_err());
        let started = ids(root).unwrap();
        assert_eq!(started.len(), 1);
        let batch = set_aside(root).unwrap().unwrap();
        assert_eq!((batch.id.as_str(), batch.files), (started[0].as_str(), 8));
        assert!(batch.complete);
        each_file_is_in_one_place(root, &moved, "continued");
        assert!(opens(root));
    }
}

/// 停在半途之后，同一个位置又有了通不过验证的文件：两份都留着，新的放进另一次隔离。
#[test]
fn a_new_blocking_file_never_replaces_one_already_set_aside() {
    let store = store(&OTHER_KEY);
    let root = store.root();
    let moved = originals(root);
    // 建好目录、标记和 `files` 之后又移走了至少一个文件。
    assert!(stopped(8, || set_aside(root)).0.is_err());
    let first = batches(root).unwrap().remove(0);
    let gone = site_files()
        .into_iter()
        .find(|relative| !root.join(relative).exists())
        .unwrap();
    let path = root.join(&gone);
    let newer = seal_with(&OTHER_KEY, &path, b"{\"newer\":true}");
    put(&path, &newer);

    let second = set_aside(root).unwrap().unwrap();
    assert_ne!(first.id, second.id);
    let base = root.join(QUARANTINE);
    let kept = |id: &str| fs::read(base.join(id).join(FILES).join(&gone)).unwrap();
    assert_eq!(kept(&first.id), moved[&gone]);
    assert_eq!(kept(&second.id), newer);
    assert!(batches(root).unwrap().iter().all(|batch| batch.complete));
    assert!(opens(root));
}

/// 移回时在每一次改动磁盘之前停下：每个文件都只在一处，书库始终打得开，再调用一次就移完。
#[test]
fn a_return_stopped_anywhere_can_be_finished() {
    let mut stops = 0;
    for at in 0.. {
        let store = Store::empty();
        let root = store.root();
        set_out(root, ID, &site_files(), &DEVICE_KEY);
        let kept = originals(&root.join(QUARANTINE).join(ID).join(FILES));
        let (result, hit) = stopped(at, || put_back(root, ID));
        let what = format!("stopped before change {at}");
        each_file_is_in_one_place(root, &kept, &what);
        assert!(opens(root), "{what}");
        if !hit {
            assert_eq!(result.unwrap().restored, 2);
            break;
        }
        stops += 1;
        assert!(result.is_err(), "{what}");
        let back = put_back(root, ID).unwrap();
        assert_eq!((back.occupied, back.unverified), (0, 0), "{what}");
        assert_eq!(originals(root), kept, "{what}");
        assert_eq!(originals(&inside(root, ID, RETURNED)), kept, "{what}");
        assert_eq!(batches(root).unwrap()[0].returned, 2, "{what}");
    }
    // 每个文件写一份副本、改一次名，还有建目录。
    assert!(stops > 20, "only {stops} stops");
}

/// 停在半途只放宽正在移回的那一个站点。别的站点在那之后重新登录过，仍然留在隔离区。
#[test]
fn an_interrupted_return_does_not_mix_in_a_new_login() {
    // `demo` 排在 `ghost` 前面，停在 `demo` 的第一次改名之后。
    let store = (0..30)
        .map(|at| {
            let store = Store::empty();
            set_out(store.root(), ID, &site_files(), &DEVICE_KEY);
            assert!(stopped(at, || put_back(store.root(), ID)).0.is_err());
            store
        })
        .find(|store| site_files().iter().any(|f| store.root().join(f).exists()))
        .unwrap();
    let root = store.root();
    assert_eq!(batches(root).unwrap()[0].returned, 0);
    let fresh = root
        .join("cookie_jars")
        .join(hex("ghost"))
        .join("ie0_ps1")
        .join(SITE_HOST);
    put(&fresh, &encode(&fresh, b"{}").unwrap());
    let back = put_back(root, ID).unwrap();
    assert_eq!((back.restored, back.occupied), (1, 1));
    assert!(!root.join("source_state_ghost.json").exists());
}

/// 验证之后、移动之前内容又变了：移回之后还会再读一遍，把整个站点退回隔离区。
/// 变得比副本早时副本也是坏的；比副本晚时副本还是好的，留着不删。
#[test]
fn a_file_changed_during_the_return_goes_back_to_the_quarantine() {
    for after_copy in [false, true] {
        let store = Store::empty();
        let root = store.root();
        set_out(root, ID, &site_files(), &DEVICE_KEY);
        let name = "source_state_ghost.json";
        let changed = inside(root, ID, FILES).join(name);
        let copy = inside(root, ID, RETURNED).join(name);
        let good = fs::read(&changed).unwrap();
        let (target, seen) = (changed.clone(), copy.clone());
        // `demo` 先移回，全部移完之后才轮到 `ghost`，那时它已经验证过了。
        let demo = root.join(format!("source_state_{SITE}.json"));
        let meanwhile = move || {
            if demo.exists() && target.exists() && seen.exists() == after_copy {
                fs::write(&target, b"changed").unwrap();
            }
        };
        let (back, _) = stopped_while(usize::MAX, meanwhile, || put_back(root, ID));
        let back = back.unwrap();
        assert_eq!((back.restored, back.unverified), (1, 1));
        assert_eq!(fs::read(&changed).unwrap(), b"changed");
        assert_eq!(fs::read(&copy).ok(), after_copy.then_some(good));
        assert!(!root.join(name).exists());
        assert!(opens(root));
    }
}

/// 检查过原位没有文件之后、改名之前，站点服务刚好写出了新的文件：新文件不被盖掉，
/// 这个站点已经移过去的部分退回隔离区。之后在每一次改动磁盘之前停下，哪一份都不会少，
/// 再调用一次得到同样的结果。
#[test]
fn a_file_written_during_the_return_is_never_replaced() {
    let jar = Path::new("cookie_jars").join(hex(SITE)).join("ie0_ps1");
    for late in [
        jar.join(".index"),
        PathBuf::from(format!("source_state_{SITE}.json")),
    ] {
        let mut collisions = 0;
        for at in 0.. {
            let store = Store::empty();
            let root = store.root();
            set_out(root, ID, &site_files(), &DEVICE_KEY);
            let mut kept = originals(&inside(root, ID, FILES));
            let original = kept.remove(&late).unwrap();
            let target = root.join(&late);
            let fresh = encode(&target, b"{\"fresh\":true}").unwrap();
            let written = std::rc::Rc::new(std::cell::Cell::new(false));
            let meanwhile = {
                let (target, fresh, written) = (target.clone(), fresh.clone(), written.clone());
                let copy = inside(root, ID, RETURNED).join(&late);
                move || {
                    // 副本写好、目录也建好了，接下来就是这个文件的改名。
                    if !written.get() && copy.exists() && target.parent().unwrap().is_dir() {
                        fs::write(&target, &fresh).unwrap();
                        written.set(true);
                    }
                }
            };
            let (result, hit) = stopped_while(at, meanwhile, || put_back(root, ID));
            let what = format!("{late:?}, stopped before change {at}");
            each_file_is_in_one_place(root, &kept, &what);
            assert!(opens(root), "{what}");
            assert_eq!(result.is_err(), hit, "{what}");
            let waiting = inside(root, ID, FILES).join(&late);
            if written.get() {
                collisions += 1;
                assert_eq!(fs::read(&target).unwrap(), fresh, "{what}");
                assert_eq!(fs::read(&waiting).unwrap(), original, "{what}");
            }
            let back = if hit {
                put_back(root, ID).unwrap()
            } else {
                result.unwrap()
            };
            let expected = if written.get() { (1, 1) } else { (2, 0) };
            assert_eq!((back.restored, back.occupied), expected, "{what}");
            each_file_is_in_one_place(root, &kept, &what);
            if written.get() {
                // 原位只有新写的那一个，隔离区里这个站点的七个文件都在，没有多余的副本。
                assert_eq!(site_files_at(root, SITE), std::slice::from_ref(&late));
                assert_eq!(site_files_at(&inside(root, ID, FILES), SITE).len(), 7);
                assert!(site_files_at(&inside(root, ID, RETURNED), SITE).is_empty());
                assert_eq!(fs::read(&target).unwrap(), fresh, "{what}");
                assert_eq!(fs::read(&waiting).unwrap(), original, "{what}");
            }
            if !hit {
                break;
            }
        }
        assert!(collisions > 1, "the window was never hit");
    }
}

fn site_files_at(base: &Path, key: &str) -> Vec<PathBuf> {
    if !base.exists() {
        return Vec::new();
    }
    super::site_files(base, &format!("site/{key}")).unwrap()
}

/// 移回之后，还握着旧快照的站点服务又写了一次，换掉了移回的文件。内容还有副本，可以再移回一次；
/// 换上去的那一份移到另一次隔离里，也不丢。在每一次改动磁盘之前停下都一样。
#[test]
fn a_return_replaced_by_a_stale_writer_can_be_repeated() {
    let state = PathBuf::from(format!("source_state_{SITE}.json"));
    let mut stops = 0;
    for at in 0.. {
        let store = Store::empty();
        let root = store.root();
        set_out(root, ID, &site_files(), &DEVICE_KEY);
        let kept = originals(&inside(root, ID, FILES));
        assert_eq!(put_back(root, ID).unwrap().restored, 2);
        // 与站点状态的写入相同：写好临时文件再改名换上去。
        let target = root.join(&state);
        let stale = encode(&target, b"{\"stale\":true}").unwrap();
        let mut temp = tempfile::NamedTempFile::new_in(root).unwrap();
        temp.write_all(&stale).unwrap();
        temp.persist(&target).unwrap();

        // 普通的移回不处理已经移回过的站点，不会动到它现在的登录资料。
        assert_eq!(put_back(root, ID).unwrap(), Returned::default());
        assert_eq!(fs::read(&target).unwrap(), stale);

        let (result, hit) = stopped(at, || put_back_again(root, ID));
        let what = format!("stopped before change {at}");
        let anywhere = |relative: &Path, bytes: &[u8]| {
            let mut places = vec![root.join(relative)];
            for id in ids(root).unwrap() {
                places.push(inside(root, &id, FILES).join(relative));
                places.push(inside(root, &id, RETURNED).join(relative));
            }
            places
                .iter()
                .any(|place| fs::read(place).is_ok_and(|b| b == bytes))
        };
        for (relative, bytes) in &kept {
            assert!(anywhere(relative, bytes), "{what}: {relative:?} is lost");
        }
        assert!(anywhere(&state, &stale), "{what}: the newer file is lost");
        assert!(opens(root), "{what}");
        for batch in batches(root).unwrap() {
            assert!(batch.complete, "{what}: a later reset would continue in it");
        }
        if hit {
            stops += 1;
            assert!(result.is_err(), "{what}");
            // 站点已经回到 `files` 里时由普通的移回做完，否则它什么都不做。
            let waiting = batches(root).unwrap();
            let waiting = waiting.iter().find(|batch| batch.id == ID).unwrap();
            let back = put_back(root, ID).unwrap();
            assert_eq!(back.restored, 2 - waiting.returned, "{what}");
            assert_eq!(put_back_again(root, ID).unwrap().restored, 2, "{what}");
        } else {
            assert_eq!(result.unwrap().restored, 2);
        }
        assert_eq!(originals(root), kept, "{what}");
        let listed = batches(root).unwrap();
        assert_eq!(listed.len(), 2, "{what}");
        let other = listed.iter().find(|batch| batch.id != ID).unwrap();
        assert_eq!((other.files, other.sites, other.returned), (1, 1, 0));
        let aside = inside(root, &other.id, FILES).join(&state);
        assert_eq!(fs::read(aside).unwrap(), stale, "{what}");
        if !hit {
            break;
        }
    }
    assert!(stops > 5, "only {stops} stops");
}

/// 副本通不过验证时不动原位；站点在移回之后退出过登录（原位没有文件）时，用副本放回去。
#[test]
fn repeating_a_return_checks_the_copy_first() {
    let store = Store::empty();
    let root = store.root();
    let files = [
        PathBuf::from("source_state_broken.json"),
        PathBuf::from("source_state_gone.json"),
    ];
    set_out(root, ID, &files, &DEVICE_KEY);
    assert_eq!(put_back(root, ID).unwrap().restored, 2);
    let gone = fs::read(root.join(&files[1])).unwrap();
    fs::remove_file(root.join(&files[1])).unwrap();
    let current = encode(&root.join(&files[0]), b"{}").unwrap();
    put(&root.join(&files[0]), &current);
    put(&inside(root, ID, RETURNED).join(&files[0]), b"changed");

    let back = put_back_again(root, ID).unwrap();
    assert_eq!((back.restored, back.unverified), (1, 1));
    assert_eq!(fs::read(root.join(&files[0])).unwrap(), current);
    assert_eq!(fs::read(root.join(&files[1])).unwrap(), gone);
    assert_eq!(batches(root).unwrap().len(), 1);
}

/// 有的文件系统没有“不覆盖的改名”，要先建硬链接再删原来的名字。停在中间时两个名字是同一份内容：
/// 再调用一次就做完；这个站点又有了新的登录资料时，退回到只在隔离区里。
#[test]
fn a_file_with_two_names_is_recognised_as_the_same_one() {
    let relative = PathBuf::from(format!("source_state_{SITE}.json"));
    for new_login in [false, true] {
        let store = Store::empty();
        let root = store.root();
        set_out(root, ID, &site_files(), &DEVICE_KEY);
        let kept = originals(&inside(root, ID, FILES));
        fs::hard_link(
            inside(root, ID, FILES).join(&relative),
            root.join(&relative),
        )
        .unwrap();
        let fresh = root.join("cookie_jars").join(hex(SITE)).join("ie0_ps1");
        if new_login {
            put(
                &fresh.join("new.example"),
                &encode(&fresh.join("new.example"), b"{}").unwrap(),
            );
        }
        let back = put_back(root, ID).unwrap();
        let expected = if new_login { (1, 1) } else { (2, 0) };
        assert_eq!((back.restored, back.occupied), expected);
        each_file_is_in_one_place(root, &kept, "two names");
        assert_eq!(root.join(&relative).exists(), !new_login);
    }
}

/// 重设时同一份内容有了两个名字：停在两步中间（标记还在），或者后一步没有做成、核心并不知道（标记已经拿掉）。
/// 这个方向认不出来，再重设一次会把原位的那一份放进另一次新的隔离，两次各有一份相同的，没有文件不见。
#[test]
fn a_reset_that_left_two_names_keeps_one_copy_in_each_batch() {
    let relative = PathBuf::from(format!("source_state_{SITE}.json"));
    for marked in [true, false] {
        let store = store(&OTHER_KEY);
        let root = store.root();
        let kept = originals(root);
        let first = inside(root, ID, FILES).join(&relative);
        fs::create_dir_all(first.parent().unwrap()).unwrap();
        fs::hard_link(root.join(&relative), &first).unwrap();
        if marked {
            put(&root.join(QUARANTINE).join(ID).join(MOVING), b"");
        }
        assert!(!opens(root));
        let second = set_aside(root).unwrap().unwrap();
        assert!(opens(root));
        assert!(second.id != ID && second.complete && second.files == 8);
        assert_eq!(originals(&inside(root, &second.id, FILES)), kept);
        assert_eq!(fs::read(&first).unwrap(), kept[&relative]);
        let listed = batches(root).unwrap();
        assert!(listed.len() == 2 && listed.iter().all(|batch| batch.complete));
    }
}

/// 副本写到一半就停下：`files` 里还有的以那一份为准，再移回时重写副本；没有移回的就留着，不当作已经移回。
#[test]
fn a_half_written_copy_is_never_used() {
    for new_login in [false, true] {
        let store = Store::empty();
        let root = store.root();
        set_out(root, ID, &site_files(), &DEVICE_KEY);
        let kept = originals(&inside(root, ID, FILES));
        for (relative, bytes) in &kept {
            put(
                &inside(root, ID, RETURNED).join(relative),
                &bytes[..bytes.len() / 2],
            );
        }
        let listed = batches(root).unwrap().remove(0);
        assert_eq!((listed.sites, listed.returned, listed.files), (2, 0, 8));
        assert_eq!(put_back_again(root, ID).unwrap(), Returned::default());
        if new_login {
            for key in [SITE, "ghost"] {
                let fresh = root.join("cookie_jars").join(hex(key)).join("ie0_ps1");
                let fresh = fresh.join("new.example");
                put(&fresh, &encode(&fresh, b"{}").unwrap());
            }
            assert_eq!(put_back(root, ID).unwrap().occupied, 2);
            assert_eq!(originals(&inside(root, ID, FILES)), kept);
        } else {
            assert_eq!(put_back(root, ID).unwrap().restored, 2);
            assert_eq!(originals(root), kept);
            assert_eq!(originals(&inside(root, ID, RETURNED)), kept);
        }
    }
}

/// 副本整个换掉，不在原地改写：`returned` 里的名字可能与 `files` 里的是同一份内容
/// （改名分成两步的文件系统上，后一步没有做成），原地截断会把两边一起清空。
#[test]
fn a_copy_replaces_the_name_and_leaves_the_other_name_alone() {
    let store = Store::empty();
    let root = store.root();
    set_out(root, ID, &site_files(), &DEVICE_KEY);
    let (files, copies) = (inside(root, ID, FILES), inside(root, ID, RETURNED));
    let kept = originals(&files);
    for relative in kept.keys() {
        fs::create_dir_all(copies.join(relative).parent().unwrap()).unwrap();
        fs::hard_link(files.join(relative), copies.join(relative)).unwrap();
        duplicate(&root.join(QUARANTINE).join(ID), relative).unwrap();
        // 两个名字已经是两个文件：在原地改动一个，另一个不变。
        assert_eq!(fs::read(copies.join(relative)).unwrap(), kept[relative]);
        fs::write(copies.join(relative), b"").unwrap();
        assert_eq!(fs::read(files.join(relative)).unwrap(), kept[relative]);
        fs::remove_file(copies.join(relative)).unwrap();
        fs::hard_link(files.join(relative), copies.join(relative)).unwrap();
    }
    assert_eq!(put_back(root, ID).unwrap().restored, 2);
    for relative in kept.keys() {
        fs::write(copies.join(relative), b"").unwrap();
    }
    assert_eq!(originals(root), kept);
}

/// 副本只限本人读写，与原来的文件一样；换掉一份权限较宽的旧副本之后也是。
#[cfg(unix)]
#[test]
fn copies_are_as_private_as_the_originals() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let store = Store::empty();
    let root = store.root();
    set_out(root, ID, &site_files(), &DEVICE_KEY);
    let (files, copies) = (inside(root, ID, FILES), inside(root, ID, RETURNED));
    for relative in site_files() {
        fs::set_permissions(files.join(&relative), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let loose = copies.join(&site_files()[0]);
    put(&loose, b"old");
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(put_back(root, ID).unwrap().restored, 2);
    for relative in site_files() {
        assert_eq!(mode(&copies.join(&relative)), 0o600);
        assert_eq!(mode(&root.join(&relative)), 0o600);
    }
}

/// 进程在写副本的途中没了：写了一半的那一份不算任何站点的内容，再移回、打开书库或退出登录时删除。
#[test]
fn a_copy_cut_short_is_not_counted_and_is_swept_up() {
    let store = Store::empty();
    let root = store.root().to_owned();
    set_out(&root, ID, &site_files(), &DEVICE_KEY);
    let kept = originals(&inside(&root, ID, FILES));
    // 每一次改动磁盘之前把整个目录照抄一份，就是进程在那一刻没了之后留下的样子。
    let frames = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let meanwhile = {
        let (frames, root) = (frames.clone(), root.clone());
        move || frames.borrow_mut().push(everything(&root))
    };
    let (back, _) = stopped_while(usize::MAX, meanwhile, || put_back(&root, ID));
    assert_eq!(back.unwrap().restored, 2);
    let unfinished = |name: &String| name.ends_with(&format!("/{COPYING}"));
    let frames = frames.take();
    let halfway: Vec<_> = frames
        .iter()
        .filter(|frame| frame.keys().any(unfinished))
        .collect();
    assert_eq!(halfway.len(), kept.len());
    for frame in halfway {
        for way in 0..3 {
            let store = Store::empty();
            let root = store.root();
            for (name, bytes) in frame {
                let half = if unfinished(name) {
                    bytes.len() / 2
                } else {
                    bytes.len()
                };
                put(&root.join(name), &bytes[..half]);
            }
            let listed = batches(root).unwrap().remove(0);
            assert_eq!((listed.sites, listed.files), (2, 8));
            match way {
                0 => assert_eq!(put_back(root, ID).unwrap().unverified, 0),
                1 => opened(root),
                _ => forget(root, SITE).unwrap(),
            }
            let left = everything(root);
            assert!(!left.keys().any(unfinished), "way {way}: {:?}", left.keys());
            match way {
                0 => assert_eq!(originals(root), kept),
                1 => {
                    put_back(root, ID).unwrap();
                    assert_eq!(originals(root), kept);
                }
                _ => assert!(!holds(root, SITE).unwrap()),
            }
        }
    }
}

/// 书库打开过就表示上一次重设到此为止：以后的另一次重设另开一个，不往旧的里面放。
#[test]
fn opening_the_library_ends_an_interrupted_reset() {
    // 停在全部移完、还没有拿掉标记的时候。
    let (store, first) = (0..40)
        .map(|at| {
            let store = store(&OTHER_KEY);
            assert!(stopped(at, || set_aside(store.root())).0.is_err());
            let first = batches(store.root()).unwrap().pop();
            (store, first)
        })
        .find(|(_, first)| first.as_ref().is_some_and(|batch| batch.files == 8))
        .unwrap();
    let (root, first) = (store.root(), first.unwrap());
    assert!(!first.complete);
    assert!(opens(root));
    opened(root);
    assert!(batches(root).unwrap()[0].complete);

    let later = root.join("source_state_later.json");
    put(&later, &seal_with(&OTHER_KEY, &later, &demo_document()));
    let second = set_aside(root).unwrap().unwrap();
    assert_ne!(second.id, first.id);
    assert_eq!(second.files, 1);
    let kept = batches(root).unwrap();
    let kept = kept.iter().find(|batch| batch.id == first.id).unwrap();
    assert_eq!((kept.files, kept.sites), (8, 2));
}

/// 多余的副本只在以后的进程成功打开书库时拿掉，而且只拿掉原位仍然完全相同的；
/// 还等着移回的、原位已经不同的都不动。
#[test]
fn redundant_copies_are_dropped_after_a_restart() {
    let state = PathBuf::from(format!("source_state_{SITE}.json"));
    let waiting = "20261221T010203Z-ffffffff";
    let mut stops = 0;
    for at in 0.. {
        let store = Store::empty();
        let root = store.root();
        set_out(root, ID, &site_files(), &DEVICE_KEY);
        set_out(root, waiting, &site_files(), &OTHER_KEY);
        let kept = originals(&inside(root, ID, FILES));
        let foreign = originals(&inside(root, waiting, FILES));
        assert_eq!(put_back(root, ID).unwrap().restored, 2);
        // 同一个进程里可能还有旧的站点服务。
        let settled = everything(root);
        opened(root);
        assert_eq!(everything(root), settled);

        let current = encode(&root.join(&state), b"{\"newer\":true}").unwrap();
        put(&root.join(&state), &current);
        restarted(root);
        let (_, hit) = stopped(at, || opened(root));
        if hit {
            stops += 1;
            opened(root);
        }
        let left = batches(root).unwrap();
        let left = left.iter().find(|batch| batch.id == ID).unwrap();
        assert_eq!((left.sites, left.returned, left.files), (1, 1, 7));
        assert_eq!(originals(&inside(root, waiting, FILES)), foreign);
        assert_eq!(fs::read(root.join(&state)).unwrap(), current);

        put(&root.join(&state), &kept[&state]);
        opened(root);
        assert_eq!(batches(root).unwrap().len(), 1);
        assert_eq!(originals(root), kept);
        if !hit {
            break;
        }
    }
    assert!(stops > 0);
}

/// 站点键彼此只差前缀、后缀或大小写的演示站点。
const NEIGHBOURS: [&str; 5] = ["demo2", "a-demo", "Demo_x", "other", "DEMO"];

/// 隔离区里有四次：第一次有 `demo`、`ghost` 与名字相近的站点；第二次只有 `demo`，已经移回，只剩副本；
/// 第三次还没有做完，也只有 `demo`；第四次只有 `DEMO` 的状态。原位也有 `demo` 的登录资料。
fn crowded() -> (Store, BTreeMap<String, Vec<u8>>) {
    let store = store(&DEVICE_KEY);
    let root = store.root();
    set_out(root, ID, &site_files(), &OTHER_KEY);
    for key in NEIGHBOURS {
        let jar = Path::new("cookie_jars").join(hex(key)).join("ie0_ps1");
        set_out(root, ID, &[jar.join(SITE_HOST)], &OTHER_KEY);
        // 有的文件系统不分大小写，只差大小写的状态文件不能和 `demo` 的放在一起。
        let id = if key == "DEMO" { TWIN } else { ID };
        let state = PathBuf::from(format!("source_state_{key}.json"));
        set_out(root, id, &[state], &OTHER_KEY);
    }
    let demo = site_files();
    let demo: Vec<&PathBuf> = demo.iter().filter(|f| site(f) == "site/demo").collect();
    for relative in &demo {
        put(&inside(root, COPIED, RETURNED).join(relative), b"copy");
        put(&inside(root, HALTED, FILES).join(relative), b"halted");
    }
    put(&root.join(QUARANTINE).join(HALTED).join(MOVING), b"");
    // 移回停在写副本的途中：副本只写了一半，`files` 里的才算数。
    put(&inside(root, HALTED, RETURNED).join(demo[0]), b"ha");
    // 不是核心放的，不看也不删。
    put(&root.join(QUARANTINE).join("keep").join(demo[0]), b"keep");
    let mut expected = everything(root);
    expected.retain(|name, _| {
        let own = name.starts_with(&format!("{QUARANTINE}/{ID}/"))
            && demo
                .iter()
                .any(|f| name.ends_with(&format!("/{FILES}/{}", f.display()).replace('\\', "/")));
        !own && !name.contains(COPIED) && !name.contains(HALTED)
    });
    (store, expected)
}

const COPIED: &str = "20261221T010203Z-aaaaaaaa";
const HALTED: &str = "20261221T010203Z-bbbbbbbb";
const TWIN: &str = "20261221T010203Z-cccccccc";

/// 只删这一个站点在隔离区里的内容。原位的文件、别的站点与别人放的东西逐字节不变；
/// 空了的那几次连同目录一起拿掉。在每一次改动磁盘之前停下，别的都不受影响，再调用一次就删完。
#[test]
fn forgetting_a_site_deletes_only_what_the_quarantine_holds_for_it() {
    let mut stops = 0;
    for at in 0.. {
        let (store, expected) = crowded();
        let root = store.root();
        assert!(holds(root, SITE).unwrap());
        let (result, hit) = stopped(at, || forget(root, SITE));
        let what = format!("stopped before change {at}");
        let left = everything(root);
        for (name, bytes) in &expected {
            assert_eq!(left.get(name), Some(bytes), "{what}: {name}");
        }
        if hit {
            stops += 1;
            assert!(result.is_err(), "{what}");
            let listed = batches(root).unwrap();
            let halted = listed.iter().find(|batch| batch.id == HALTED);
            assert!(halted.is_none_or(|batch| batch.returned == 0), "{what}");
            forget(root, SITE).unwrap();
        }
        assert_eq!(everything(root), expected, "{what}");
        assert!(!holds(root, SITE).unwrap() && holds(root, "ghost").unwrap());
        assert_eq!(ids(root).unwrap(), [TWIN, ID], "{what}");

        // 没有这个站点时什么都不动。
        let settled = tree(root);
        forget(root, SITE).unwrap();
        forget(root, "absent").unwrap();
        assert_eq!(tree(root), settled);
        if !hit {
            let jars = inside(root, ID, FILES).join("cookie_jars");
            assert!(!jars.join(hex(SITE)).exists() && jars.join(hex("other")).exists());
            // 反过来也一样：只差大小写的是两个站点。
            forget(root, "DEMO").unwrap();
            assert_eq!(ids(root).unwrap(), [ID]);
            assert!(!holds(root, "DEMO").unwrap() && holds(root, "Demo_x").unwrap());
            break;
        }
    }
    assert!(stops > 20, "only {stops} stops");
}

/// 不是站点键的一律拒绝；有一次隔离读不了时，别的几次照样删，最后返回错误。
#[test]
fn forgetting_refuses_names_that_are_not_sites_and_skips_what_it_cannot_read() {
    let (store, _) = crowded();
    let root = store.root();
    let before = everything(root);
    for key in ["", ".", "..", "_app", "demo/", "../demo", "de mo", "demo\0"] {
        assert!(forget(root, key).is_err(), "{key:?} was accepted");
    }
    assert_eq!(everything(root), before);

    fs::remove_dir_all(inside(root, COPIED, RETURNED)).unwrap();
    put(&inside(root, COPIED, RETURNED), b"not a directory");
    assert!(forget(root, SITE).is_err());
    assert_eq!(ids(root).unwrap(), [TWIN, COPIED, ID]);
    let left = held(&root.join(QUARANTINE).join(ID)).unwrap();
    assert!(!left.contains_key("site/demo") && left.contains_key("site/ghost"));
}

/// 外部传入的名字只能是核心自己起的那种。别的一律拒绝，连锁文件之外的东西都不碰。
#[test]
fn names_that_are_not_ours_are_refused() {
    let store = store(&OTHER_KEY);
    let root = store.root();
    let batch = set_aside(root).unwrap().unwrap();
    // 隔离区里别人放的目录与文件不列出来，也不删除。
    let stranger = root.join(QUARANTINE).join("keep");
    put(&stranger.join(FILES).join("source_state_demo.json"), b"{}");
    put(&root.join(QUARANTINE).join("note.txt"), b"demo");
    assert_eq!(batches(root).unwrap().len(), 1);
    let before = everything(root);
    let absolute = root.join(QUARANTINE).join(&batch.id);
    let names = [
        String::new(),
        ".".into(),
        "..".into(),
        "keep".into(),
        "note.txt".into(),
        "../source_state".into(),
        format!("../{QUARANTINE}/{}", batch.id),
        format!("./{}", batch.id),
        format!("{}/", batch.id),
        format!("{}/{FILES}", batch.id),
        format!("{}\\{FILES}", batch.id),
        format!("{}\0", batch.id),
        format!("{}.", batch.id),
        format!("{} ", batch.id),
        batch.id.to_ascii_lowercase(),
        batch.id.replace('Z', "/"),
        absolute.to_str().unwrap().to_owned(),
        // 形状对，但没有这一次。
        "20261221T010203Z-ffffffff".into(),
        // 不存在的日期与时间。
        "20261321T010203Z-0123abcd".into(),
        "20260230T010203Z-0123abcd".into(),
        "20261221T250203Z-0123abcd".into(),
        "20261221T010203Z-0123ABCD".into(),
        "+0261221T010203Z-0123abcd".into(),
    ];
    for name in &names {
        assert!(put_back(root, name).is_err(), "{name:?} was accepted");
        assert!(put_back_again(root, name).is_err(), "{name:?} was accepted");
        assert!(discard(root, name).is_err(), "{name:?} was accepted");
    }
    assert_eq!(everything(root), before);
    discard(root, &batch.id).unwrap();
    assert!(stranger.join(FILES).exists(), "a stranger was deleted");
}

/// 隔离区或其中一层被换成指向别处的联接或符号链接：不进去，也不删除那边的东西。
#[test]
fn links_out_of_the_data_directory_are_refused() {
    let outside = tempfile::tempdir().unwrap();
    let link = |target: &Path, at: &Path| {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, at).unwrap();
        #[cfg(windows)]
        {
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(at)
                .arg(target)
                .output()
                .unwrap();
            assert!(made.status.success());
        }
    };
    let demo = PathBuf::from("source_state_demo.json");

    // 整个隔离区。
    let first = store(&OTHER_KEY);
    let root = first.root();
    let base = outside.path().join("base");
    put(&base.join(ID).join(FILES).join(&demo), b"outside");
    link(&base, &root.join(QUARANTINE));
    let moved = originals(root);
    assert!(set_aside(root).is_err());
    assert!(batches(root).is_err());
    assert!(put_back(root, ID).is_err());
    assert!(discard(root, ID).is_err());
    assert_eq!(originals(root), moved);

    // 某一次，以及它里面的 `files`。
    let second = store(&OTHER_KEY);
    let root = second.root();
    fs::create_dir(root.join(QUARANTINE)).unwrap();
    link(&base.join(ID), &root.join(QUARANTINE).join(ID));
    assert!(batches(root).unwrap().is_empty());
    assert!(put_back(root, ID).is_err());
    assert!(discard(root, ID).is_err());
    let inner = "20261221T010203Z-00000000";
    fs::create_dir(root.join(QUARANTINE).join(inner)).unwrap();
    let files = base.join(ID).join(FILES);
    link(&files, &root.join(QUARANTINE).join(inner).join(FILES));
    assert!(put_back(root, inner).is_err());
    // `returned` 也一样：不读那边的内容，也不往那边写副本。
    let half = "20261221T010203Z-11111111";
    let own = PathBuf::from("source_state_own.json");
    set_out(root, half, std::slice::from_ref(&own), &DEVICE_KEY);
    let copies = outside.path().join("copies");
    put(&copies.join(&demo), b"outside");
    link(&copies, &inside(root, half, RETURNED));
    assert!(put_back(root, half).is_err());
    assert!(put_back_again(root, half).is_err());
    opened(root);
    assert!(holds(root, "own").is_err());
    assert!(forget(root, "own").is_err() && forget(root, SITE).is_err());
    assert_eq!(all_files(&copies).len(), 1);
    assert!(!root.join(&own).exists());
    // 永久删除只拿掉联接本身。
    discard(root, inner).unwrap();
    assert_eq!(fs::read(files.join(&demo)).unwrap(), b"outside");
}

/// 停在建目录那一步留下的空壳，下一次重设时收掉。
#[test]
fn an_empty_shell_is_cleaned_up_by_the_next_reset() {
    let store = store(&DEVICE_KEY);
    let root = store.root();
    fs::create_dir_all(root.join(QUARANTINE).join(ID)).unwrap();
    assert!(batches(root).unwrap().is_empty());
    assert_eq!(set_aside(root).unwrap(), None);
    assert!(!root.join(QUARANTINE).exists());
}

// ---- 子进程 ----

#[test]
fn sealed_only_a_reset_also_moves_legacy_plaintext_and_keeps_the_policy() {
    run_child("quarantine");
}

pub(in crate::privacy) fn child_sealed_only() {
    choose_sealed_only();
    let store = Store::empty();
    let root = store.root();
    let legacy = PathBuf::from("source_state_legacy.json");
    put(&root.join(&legacy), &demo_document());
    let foreign = root.join("source_state_demo.json");
    put(&foreign, &seal_with(&OTHER_KEY, &foreign, &demo_document()));

    // 只差大小写的名字移不走，先拒绝。
    let variant = root.join("source_state").join("other.JSON");
    put(&variant, b"{}");
    let before = everything(root);
    assert!(matches!(set_aside(root), Err(Error::IoFailure)));
    // 明文日志同样挡住打开，也不移走。
    fs::remove_file(&variant).unwrap();
    let journal = root.join("source_install_demo.json");
    put(&journal, &demo_document());
    assert!(matches!(set_aside(root), Err(Error::PendingRecovery)));
    fs::remove_file(&journal).unwrap();
    let mut expected = before;
    expected.remove("source_state/other.JSON");
    assert_eq!(everything(root), expected);

    assert!(verify(root).is_err());
    let batch = set_aside(root).unwrap().unwrap();
    assert_eq!((batch.files, batch.sites), (2, 2));
    let files = root.join(QUARANTINE).join(&batch.id).join(FILES);
    assert_eq!(fs::read(files.join(&legacy)).unwrap(), demo_document());
    verify(root).unwrap();
    // 明文移回去又会挡住打开，留在隔离区。
    assert_eq!(put_back(root, &batch.id).unwrap().unverified, 2);
    assert!(!root.join(&legacy).exists());
    verify(root).unwrap();
    assert!(sealed_only(), "the reset relaxed the policy");
}

#[test]
fn a_reset_leaves_an_open_policy_open() {
    run_child("quarantine-policy");
}

pub(in crate::privacy) fn child_open_policy() {
    let store = store(&OTHER_KEY);
    let root = store.root();
    let legacy = PathBuf::from("source_state_legacy.json");
    let plain = root.join(QUARANTINE).join(ID).join(FILES).join(&legacy);
    put(&plain, &demo_document());
    let batch = set_aside(root).unwrap().unwrap();
    assert_eq!(batches(root).unwrap().len(), 2);
    // 默认策略下旧明文不会挡住打开，可以移回。
    assert_eq!(put_back(root, ID).unwrap().restored, 1);
    assert_eq!(put_back(root, &batch.id).unwrap().restored, 0);
    discard(root, &batch.id).unwrap();
    require_sealed().unwrap();
}

/// 不是返回错误，而是进程真的在中途被终止：锁随进程释放，另一个进程接着做完。
#[test]
fn a_reset_survives_the_process_being_killed() {
    for at in [4, 7, 11] {
        let store = store(&OTHER_KEY);
        let root = store.root();
        let moved = originals(root);
        let dir = tempfile::tempdir().unwrap();
        let run = run_id();
        fs::write(dir.path().join(CHILD_RUN_FILE), &run).unwrap();
        fs::write(dir.path().join("root"), root.to_str().unwrap()).unwrap();
        fs::write(dir.path().join("at"), at.to_string()).unwrap();
        let (succeeded, printed) = spawn_child("quarantine-killed", dir.path(), &run);
        assert!(
            !succeeded && printed.contains("child-killed"),
            "the child process was not killed:\n{printed}"
        );
        each_file_is_in_one_place(root, &moved, "killed");
        assert!(!opens(root));
        let batch = set_aside(root).unwrap().unwrap();
        assert_eq!(batch.files, 8);
        assert_eq!(batches(root).unwrap().len(), 1);
        each_file_is_in_one_place(root, &moved, "finished");
        assert!(opens(root));
    }
}

pub(in crate::privacy) fn child_killed(dir: &Path) {
    install_key();
    let root = PathBuf::from(fs::read_to_string(dir.join("root")).unwrap());
    let mut left: usize = fs::read_to_string(dir.join("at")).unwrap().parse().unwrap();
    STOP.with(|stop| {
        *stop.borrow_mut() = Some(Box::new(move || {
            if left == 0 {
                println!("child-killed");
                std::process::abort();
            }
            left -= 1;
            false
        }))
    });
    set_aside(&root).unwrap();
    unreachable!("the reset finished before it was killed");
}
