//! 自动备份的保留数清理：最新的一份有书库的行留在本机时，最近一份完整的备份不清掉，
//! 直到下一次完整的备份成功。全部使用演示数据。

use super::bad_rows::{automatic, due, last_backup, LONG_AGO};
use super::*;

/// 演示书库里那部收藏的作品合格或不合格：不合格时阅读模式是导入端不接受的值，导出时整行留在本机。
fn damage(store: &Store, damaged: bool) {
    let mode = if damaged { 7 } else { 2 };
    let changed = store
        .db
        .execute(
            "UPDATE works SET reader_mode=?1 WHERE id='w1'",
            [i64::from(mode)],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

/// 一份自动备份的正文里记下的行数。
fn recorded(path: &Path) -> Value {
    let document: Value = serde_json::from_str(&contents(path, None)).unwrap();
    document["withheldRows"].clone()
}

fn restored_titles(path: &Path) -> Vec<String> {
    let mut target = Store::empty();
    let decoded = DecodedBackup::open(path, None, || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    titles(&target)
}

/// 目录里既有的一份自动备份，`withheld` 是正文里那个字段的值，`None` 表示没有这个字段（旧版本写的）。
fn placed(store: &Store, dir: &Path, day: u32, withheld: Option<Value>) -> String {
    let mut document: Value =
        serde_json::from_slice(&gunzip(&automatic_document(store, day.into()))).unwrap();
    match withheld {
        Some(value) => document["withheldRows"] = value,
        None => assert!(document
            .as_object_mut()
            .unwrap()
            .remove("withheldRows")
            .is_some()),
    }
    let name = format!("hentaipark_202001{day:02}_000000.parkbak");
    device_sealed(&dir.join(&name), &gzip(document.to_string().as_bytes()));
    name
}

fn counts(works: u64) -> Option<Value> {
    Some(json!({"categories": 0, "works": works, "chapters": 0, "history": 0}))
}

fn spared(store: &Store, dir: &Path) -> Option<SparedBackup> {
    spared_automatic(store.root(), dir, || false).unwrap()
}

fn complete(name: &str) -> Option<SparedBackup> {
    Some(SparedBackup {
        name: name.to_owned(),
        complete: true,
    })
}

/// 从“完整、不完整、不完整、完整”开始走，每一步之后核对留下哪几份、查询说多留了哪一份。
/// 保留 3 份时这四步还轮不到完整的那份超出份数，所以接着多走几步，直到它超出、再被放行。
#[test]
fn the_last_complete_backup_outlives_incomplete_ones_until_the_next_complete_one() {
    const WHOLE: bool = true;
    const PARTIAL: bool = false;
    // 每一步：这一次完不完整、之后留下第几步写的那几份、其中多留下的是第几步的。
    type Step = (bool, &'static [usize], Option<usize>);
    let one: &[Step] = &[
        (WHOLE, &[1], None),
        (PARTIAL, &[1, 2], Some(1)),
        (PARTIAL, &[1, 3], Some(1)),
        (WHOLE, &[4], None),
        // 之后照原本的保留数轮替。
        (WHOLE, &[5], None),
        (PARTIAL, &[5, 6], Some(5)),
    ];
    let three: &[Step] = &[
        (WHOLE, &[1], None),
        (PARTIAL, &[1, 2], None),
        (PARTIAL, &[1, 2, 3], None),
        (WHOLE, &[2, 3, 4], None),
        (PARTIAL, &[3, 4, 5], None),
        (PARTIAL, &[4, 5, 6], None),
        (PARTIAL, &[4, 5, 6, 7], Some(4)),
        (PARTIAL, &[4, 6, 7, 8], Some(4)),
        (WHOLE, &[7, 8, 9], None),
    ];
    for (count, steps) in [(1, one), (3, three)] {
        let store = Store::mobile();
        keep(&store, count);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path();
        let mut written: Vec<String> = Vec::new();
        for (index, (whole, left, extra)) in steps.iter().enumerate() {
            let case = format!("keep {count}, step {}", index + 1);
            damage(&store, !whole);
            due(&store);
            let stamp = format!("202601{:02}_000000", index + 1);
            let name = automatic_if_due(&store.db, store.root(), dir, &stamp, || false)
                .unwrap()
                .expect("due");
            assert_eq!(
                recorded(&dir.join(&name)),
                counts(u64::from(!whole)).unwrap(),
                "{case}"
            );
            written.push(name);
            let expected: Vec<String> = left.iter().map(|step| written[step - 1].clone()).collect();
            assert_eq!(names(dir), expected, "{case}");
            assert_eq!(
                spared(&store, dir),
                extra.and_then(|step| complete(&written[step - 1])),
                "{case}"
            );
            assert!(last_backup(&store) > LONG_AGO, "{case}");
            assert!(!store.root().join("auto_backup_pending.json").exists());
            // 每一步之后，最近一份完整的都还在，而且还原得出那部作品。
            let latest = steps[..=index].iter().rposition(|step| step.0).unwrap();
            assert_eq!(
                restored_titles(&dir.join(&written[latest])),
                [MARK_TITLE],
                "{case}"
            );
        }
    }
}

/// 桌面布局走同一段清理。
#[test]
fn the_desktop_layout_keeps_the_last_complete_backup_too() {
    let store = Store::desktop();
    keep(&store, 1);
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let mut written = Vec::new();
    for (whole, left) in [
        (true, &[0][..]),
        (false, &[0, 1]),
        (false, &[0, 2]),
        (true, &[3]),
    ] {
        damage(&store, !whole);
        due(&store);
        let stamp = format!("202601{:02}_000000", written.len() + 1);
        written.push(
            automatic_desktop_if_due(
                &store.db,
                store.root(),
                dir,
                &stamp,
                &desktop_registry(),
                || false,
            )
            .unwrap()
            .expect("due"),
        );
        let expected: Vec<String> = left.iter().map(|step| written[*step].clone()).collect();
        assert_eq!(names(dir), expected);
    }
}

/// 审查实测过的情境：收藏的作品只在唯一的一份备份里完好，之后它的阅读模式变成不合法的值，再备份一次。
/// 新的一份还原得回来，但里面没有那部作品；原本那一份还在，而且还原得出来。
#[test]
fn a_work_that_became_invalid_is_still_restorable_from_the_backup_made_before() {
    let store = Store::mobile();
    keep(&store, 1);
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let first = automatic(&store, dir).unwrap();
    assert_eq!(restored_titles(&first), [MARK_TITLE]);
    let bytes = fs::read(&first).unwrap();

    damage(&store, true);
    due(&store);
    let second = automatic_if_due(&store.db, store.root(), dir, "20260102_000000", || false)
        .unwrap()
        .expect("due");
    assert_eq!(restored_titles(&dir.join(second)), Vec::<String>::new());
    assert_eq!(fs::read(&first).unwrap(), bytes);
    assert_eq!(restored_titles(&first), [MARK_TITLE]);
}

/// 没有记下行数的旧备份不当成完整：有知道是完整的那一份时，留的是它，较新的旧备份照常清掉。
/// 一份知道是完整的都没有时，先留住最近一份旧备份，等到有完整的写成功再清掉。
#[test]
fn backups_without_the_recorded_count_are_never_taken_for_complete() {
    let run = |existing: &[Option<Value>], count: i64, whole: bool| {
        let store = Store::mobile();
        keep(&store, count);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path();
        for (value, day) in existing.iter().zip(1..) {
            placed(&store, dir, day, value.clone());
        }
        damage(&store, !whole);
        let created = automatic_if_due(&store.db, store.root(), dir, STAMP, || false)
            .unwrap()
            .expect("due");
        // 留下的既有文件是第几份，新写的那一份一定在。
        let mut left = names(dir);
        assert_eq!(left.pop(), Some(created));
        let extra = spared(&store, dir);
        let left: Vec<u32> = left
            .iter()
            .map(|name| name[17..19].parse().unwrap())
            .collect();
        (
            left,
            extra.map(|spared| (spared.name[17..19].parse::<u32>().unwrap(), spared.complete)),
        )
    };
    let old = || None;
    // 较新的旧备份让位给较早的完整备份。
    assert_eq!(
        run(&[counts(0), old(), old()], 1, false),
        (vec![1], Some((1, true)))
    );
    assert_eq!(
        run(&[old(), counts(0), counts(1), old()], 2, false),
        (vec![2, 4], Some((2, true)))
    );
    // 只有旧备份和不完整的：留最近一份旧备份，说明不知道它完不完整。
    assert_eq!(
        run(&[old(), old(), counts(1)], 1, false),
        (vec![2], Some((2, false)))
    );
    // 只有不完整的：没有东西可以多留。
    assert_eq!(run(&[counts(1), counts(2)], 1, false), (vec![], None));
    // 这一次是完整的：旧备份照常清掉。
    assert_eq!(run(&[old(), old()], 1, true), (vec![], None));
    assert_eq!(run(&[counts(0), old()], 2, true), (vec![2], None));
    // 字段不是核心写出的形状，与没有这个字段一样。
    for shape in [
        json!(null),
        json!(0),
        json!([]),
        json!({}),
        json!({"categories": 0, "works": 0, "chapters": 0}),
        json!({"categories": 0, "works": 0, "chapters": 0, "history": "0"}),
        json!({"categories": 0, "works": 0, "chapters": 0, "history": -1}),
    ] {
        assert_eq!(
            run(&[counts(0), Some(shape.clone())], 1, false),
            (vec![1], Some((1, true))),
            "{shape}"
        );
    }
}

/// 写到一半中断、下一次承接的那一份，完不完整取自它自己的正文，不看现在的书库。
#[test]
fn a_resumed_backup_is_judged_by_its_own_recorded_count() {
    for (resumed, damaged_now, left) in [
        (counts(1), false, vec![1, 2]),
        (None, false, vec![1, 2]),
        (counts(0), true, vec![2]),
    ] {
        let store = Store::mobile();
        keep(&store, 1);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path();
        let all = [
            placed(&store, dir, 1, counts(0)),
            placed(&store, dir, 2, resumed),
        ];
        fs::write(store.root().join("auto_backup_pending.json"), "2").unwrap();
        damage(&store, damaged_now);
        assert_eq!(
            automatic_if_due(&store.db, store.root(), dir, STAMP, || false).unwrap(),
            Some(all[1].clone())
        );
        let expected: Vec<String> = left.iter().map(|day| all[day - 1].clone()).collect();
        assert_eq!(names(dir), expected);
    }
}

/// 查询只看核心命名、本机密钥加密的文件，不改动目录；目录不存在时没有多留下的，取消照样有效。
#[test]
fn the_spared_backup_query_is_read_only_and_ignores_other_files() {
    let store = Store::mobile();
    keep(&store, 1);
    let out = tempfile::tempdir().unwrap();
    assert_eq!(spared(&store, &out.path().join("missing")), None);
    let dir = out.path();
    let first = placed(&store, dir, 1, counts(0));
    export(&store, dir, Scope::Manual, Some(SECRET)).unwrap();
    fs::write(dir.join("notes.txt"), b"demo").unwrap();
    assert_eq!(spared(&store, dir), None);
    let second = placed(&store, dir, 2, counts(3));
    let before = snapshot(dir);
    assert_eq!(spared(&store, dir), complete(&first));
    assert!(matches!(
        spared_automatic(store.root(), dir, || true),
        Err(Error::Cancelled)
    ));
    assert_eq!(snapshot(dir), before);
    // 保留份数调高之后，它不再是多留下的。
    keep(&store, 2);
    assert_eq!(spared(&store, dir), None);
    // 最新的一份完整时，超出份数的只是还没轮到清理。
    keep(&store, 1);
    fs::remove_file(dir.join(second)).unwrap();
    placed(&store, dir, 3, counts(0));
    assert_eq!(spared(&store, dir), None);
    // 最新的一份是旧版本写的也一样：不知道它有没有少内容，不能说是因此多留的。
    placed(&store, dir, 4, None);
    assert_eq!(spared(&store, dir), None);
    placed(&store, dir, 5, counts(1));
    assert_eq!(
        spared(&store, dir),
        complete("hentaipark_20200103_000000.parkbak")
    );
}

/// 行数只记在自动备份里，手动备份的正文不多出这个字段。
#[test]
fn manual_backups_do_not_carry_the_count() {
    let store = Store::mobile();
    damage(&store, true);
    let out = tempfile::tempdir().unwrap();
    let file = export(&store, out.path(), Scope::Manual, Some(SECRET)).unwrap();
    let document: Value = serde_json::from_str(&contents(&file, Some(SECRET))).unwrap();
    assert!(document.get("withheldRows").is_none());
}
