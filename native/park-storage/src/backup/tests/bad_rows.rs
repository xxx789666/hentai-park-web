//! 书库里有导入端会拒绝的行时：备份照样做得出来，写出来的备份合并得进一个全新的空书库，
//! 不合格的行留在本机、不删不改；发布之前的回读和保留数的清点对同一批样本给出与导入端相同的结论；
//! 站点登记表有不合格的行时不发布。全部使用演示数据。

use super::super::rows::{self, LibraryRow};
use super::characterization::{
    library_document, library_samples, library_shape_document, library_shapes, registry_document,
    registry_samples, registry_shape_document, registry_shapes, Fresh, MAX,
};
use super::*;

/// 很大的创建时间：算进保留数的话排在最前面。
const FAR: u128 = 9_000_000_000_000;

fn names_of(files: &[&Path]) -> Vec<String> {
    let mut list: Vec<String> = files
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    list.sort();
    list
}

/// 让自动备份到期，同时留下一个认得出来的“上次备份时间”：失败的备份不得改动它。
pub(super) const LONG_AGO: i64 = 1;
pub(super) fn due(store: &Store) {
    let file = store.root().join("settings.json");
    let mut settings = settings_on_disk(store.root());
    settings["lastAutoBackup"] = LONG_AGO.into();
    fs::write(&file, settings.to_string()).unwrap();
    let _ = fs::remove_file(store.root().join("auto_backup_pending.json"));
}

/// 做一次自动备份，返回写出的文件。本机密钥加密，不必为口令做密钥派生。
pub(super) fn automatic(store: &Store, dir: &Path) -> Result<PathBuf> {
    automatic_if_due_declared(&store.db, store.root(), dir, STAMP, declared, || false)
        .map(|name| dir.join(name.expect("due")))
}

pub(super) fn last_backup(store: &Store) -> i64 {
    settings_on_disk(store.root())["lastAutoBackup"]
        .as_i64()
        .unwrap()
}

/// 在演示书库上再放几行合格的，和每种各几行导入端会拒绝的。返回导出时应当留在本机的行数。
/// 不合格的行都是本机写得出来的：表上没有约束挡住空的标识、负的页数和超出范围的时间。
fn add_rows(store: &Store) -> WithheldRows {
    let above = MAX + 1;
    store
        .db
        .execute_batch(&format!(
            "-- 合格：另一部收藏，同时属于合格的分类和名字为空的分类。
             INSERT INTO works(source,id,title,json,favorite,favorited_at)
               VALUES('{SITE}','w2','演示作品二','{{\"title\":\"演示作品二\"}}',1,1700000000001);
             -- 不合格的分类：名字为空；排序是负数。
             INSERT INTO categories(name,sort) VALUES('',5);
             INSERT INTO categories(name,sort) VALUES('demo-bad-category-MARK-B1',-4);
             INSERT INTO work_categories(source,work_id,category_id)
               SELECT '{SITE}','w2',id FROM categories WHERE name IN ('','演示分类');
             -- 不合格的作品：阅读模式超出范围；标识为空；条目不是对象。
             INSERT INTO works(source,id,title,json,favorite,reader_mode)
               VALUES('{SITE}','w-bad-mode','demo-bad-work-MARK-B2','{{\"title\":\"demo-bad-work-MARK-B2\"}}',1,7);
             INSERT INTO works(source,id,title,json,favorite) VALUES('{SITE}','','demo-bad-work-MARK-B3','{{}}',1);
             INSERT INTO works(source,id,title,json,favorite) VALUES('{SITE}','w-bad-item','demo-bad-work-MARK-B4','[1]',1);
             -- 合格：属于不合格作品的章节和历史。导入端不要求作品在备份里。
             INSERT INTO chapters(source,work_id,chapter_id,title,read,progress_updated_at)
               VALUES('{SITE}','w-bad-mode','c-good','demo-good-chapter-MARK-G1',1,1700000000002);
             INSERT INTO history(source,work_id,time,page,page_count) VALUES('{SITE}','w-bad-mode',1700000000003,2,9);
             -- 不合格的章节：章节标识为空的已读记录；页数是负数；时间超出范围；站点标识为空。
             INSERT INTO chapters(source,work_id,chapter_id,title,read) VALUES('{SITE}','w1','','demo-bad-chapter-MARK-B5',1);
             INSERT INTO chapters(source,work_id,chapter_id,title,read,last_page)
               VALUES('{SITE}','w1','c-bad-page','demo-bad-chapter-MARK-B6',1,-2);
             INSERT INTO chapters(source,work_id,chapter_id,title,progress_updated_at)
               VALUES('{SITE}','w1','c-bad-time','demo-bad-chapter-MARK-B7',{above});
             INSERT INTO chapters(source,work_id,chapter_id,title,read) VALUES('','w1','c-bad-source','demo-bad-chapter-MARK-B8',1);
             -- 不合格的历史：页数是负数；条目不是对象（历史行的条目取自作品）。
             INSERT INTO works(source,id,title,json) VALUES('{SITE}','w-bad-history','demo-bad-history-MARK-B9','{{}}');
             INSERT INTO history(source,work_id,time,page) VALUES('{SITE}','w-bad-history',1700000000004,-1);
             INSERT INTO history(source,work_id,time,page) VALUES('{SITE}','w-bad-item',1700000000005,1);"
        ))
        .unwrap();
    WithheldRows {
        categories: 2,
        works: 3,
        chapters: 4,
        history: 2,
    }
}

/// 不合格的行里用到的标记。
const BAD_MARKS: [&str; 9] = [
    "demo-bad-category-MARK-B1",
    "demo-bad-work-MARK-B2",
    "demo-bad-work-MARK-B3",
    "demo-bad-work-MARK-B4",
    "demo-bad-chapter-MARK-B5",
    "demo-bad-chapter-MARK-B6",
    "demo-bad-chapter-MARK-B7",
    "demo-bad-chapter-MARK-B8",
    "demo-bad-history-MARK-B9",
];

pub(super) fn column(store: &Store, sql: &str) -> Vec<String> {
    store
        .db
        .prepare(sql)
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap()
}

/// `add_rows` 之后写出的备份合并进一个全新的空书库之后应有的样子。
fn assert_restored(target: &Store, case: &str) {
    assert_eq!(
        column(target, "SELECT name FROM categories ORDER BY name"),
        ["演示分类"],
        "{case}"
    );
    assert_eq!(
        column(target, "SELECT id FROM works WHERE favorite ORDER BY id"),
        ["w1", "w2"],
        "{case}"
    );
    // 历史行带着条目，导入时据此补出它的作品；补出来的不是收藏，也没有阅读模式。
    assert_eq!(
        column(
            target,
            "SELECT id FROM works WHERE NOT favorite AND reader_mode IS NULL ORDER BY id"
        ),
        ["w-bad-mode"],
        "{case}"
    );
    assert_eq!(
        column(
            target,
            "SELECT w.work_id||'/'||c.name FROM work_categories w JOIN categories c ON c.id=w.category_id ORDER BY 1"
        ),
        ["w1/演示分类", "w2/演示分类"],
        "{case}"
    );
    assert_eq!(
        column(
            target,
            "SELECT work_id||'/'||chapter_id FROM chapters ORDER BY 1"
        ),
        ["w-bad-mode/c-good", "w1/c1"],
        "{case}"
    );
    assert_eq!(
        column(target, "SELECT work_id FROM history ORDER BY 1"),
        ["w-bad-mode", "w1"],
        "{case}"
    );
    let dumped = dump(&target.db);
    for mark in BAD_MARKS {
        // 不合格的作品行不进备份；它的标题只会随合格的历史行的条目回来。
        if mark == "demo-bad-work-MARK-B2" {
            continue;
        }
        assert!(!dumped.contains(mark), "{case}: {mark} was restored");
    }
}

/// 归档正文里书库段各种行的行数。
pub(super) fn archived(text: &str) -> [usize; 4] {
    let document: Value = serde_json::from_str(text).unwrap();
    ["categories", "works", "chapters", "history"]
        .map(|field| document["library"][field].as_array().unwrap().len())
}

fn restore_desktop(
    target: &mut Store,
    decoded: DecodedBackup,
) -> std::result::Result<(), recovery::Error> {
    let root = target.root().to_owned();
    let mut plan = decoded
        .desktop(&root, &desktop_registry())
        .map_err(recovery::Error::Backup)?;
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
}

/// 分类、作品、章节、历史各有不合格的行：手动导出和自动备份都成功，写出的备份合并得进全新的空书库，
/// 不合格的行不在里面、其余的都在；本机的书库一行没动；只读查询给出的行数就是留在本机的行数。
/// 修正之前这样的备份照常写出，合并时整份被拒绝。
#[test]
fn bad_library_rows_stay_local_and_the_backup_still_restores() {
    for desktop in [false, true] {
        let case = if desktop { "desktop" } else { "mobile" };
        let store = if desktop {
            Store::desktop()
        } else {
            Store::mobile()
        };
        // 对照：没有不合格的行时查询全是 0。
        assert_eq!(
            withheld_rows(&store.db, || false).unwrap(),
            WithheldRows::default(),
            "{case}"
        );
        let withheld = add_rows(&store);
        let before = dump(&store.db);
        assert_eq!(
            withheld_rows(&store.db, || false).unwrap(),
            withheld,
            "{case}"
        );
        assert_eq!(
            dump(&store.db),
            before,
            "{case}: the query changed the library"
        );

        let out = tempfile::tempdir().unwrap();
        let manual = if desktop {
            export_desktop(&store, out.path(), Scope::Manual, Some(SECRET))
        } else {
            export(&store, out.path(), Scope::Manual, Some(SECRET))
        }
        .unwrap_or_else(|error| panic!("{case}: manual export failed: {error}"));
        let automatic_dir = out.path().join("automatic");
        let automatic = if desktop {
            automatic_desktop_if_due(
                &store.db,
                store.root(),
                &automatic_dir,
                STAMP,
                &desktop_registry(),
                || false,
            )
        } else {
            automatic_if_due_declared(
                &store.db,
                store.root(),
                &automatic_dir,
                STAMP,
                declared,
                || false,
            )
        }
        .unwrap_or_else(|error| panic!("{case}: automatic backup failed: {error}"))
        .expect("due");
        let automatic = automatic_dir.join(automatic);
        assert_eq!(
            dump(&store.db),
            before,
            "{case}: the export changed the library"
        );

        for (file, secret) in [(&manual, Some(SECRET)), (&automatic, None)] {
            let text = contents(file, secret);
            // 分类 1 行、收藏 2 部、章节 2 行、历史 2 行：本机符合导出条件的行减去留下的行。
            assert_eq!(archived(&text), [1, 2, 2, 2], "{case}");
            for mark in BAD_MARKS {
                if mark != "demo-bad-work-MARK-B2" {
                    assert!(!text.contains(mark), "{case}: {mark} was exported");
                }
            }
            let decoded = DecodedBackup::open(file, secret, || false).unwrap();
            let mut target = if desktop {
                Store::empty_desktop()
            } else {
                Store::empty()
            };
            if desktop {
                restore_desktop(&mut target, decoded)
            } else {
                restore(&mut target, decoded, &Browser::default())
            }
            .unwrap_or_else(|error| panic!("{case}: the backup does not restore: {error}"));
            assert_restored(&target, case);
        }
        // 导出之后查询的结果不变：那些行还在本机。
        assert_eq!(
            withheld_rows(&store.db, || false).unwrap(),
            withheld,
            "{case}"
        );
    }
}

/// 每一种不合格的行单独出现时也一样：导出成功、合并得进空书库，查询只在对应的种类上记一行。
#[test]
fn one_bad_row_of_each_kind_is_counted_under_its_own_kind() {
    let cases: [(&str, &str, WithheldRows); 4] = [
        (
            "category",
            "INSERT INTO categories(name,sort) VALUES('',1)",
            WithheldRows {
                categories: 1,
                ..Default::default()
            },
        ),
        (
            "work",
            "INSERT INTO works(source,id,json,favorite,favorited_at) VALUES('demo','w-bad','{}',1,-5)",
            WithheldRows {
                works: 1,
                ..Default::default()
            },
        ),
        (
            "chapter",
            "INSERT INTO chapters(source,work_id,chapter_id,read) VALUES('demo','w1','',1)",
            WithheldRows {
                chapters: 1,
                ..Default::default()
            },
        ),
        (
            "history",
            "INSERT INTO works(source,id,json) VALUES('demo','w-bad','{}');
             INSERT INTO history(source,work_id,time,page_count) VALUES('demo','w-bad',1700000000000,-9)",
            WithheldRows {
                history: 1,
                ..Default::default()
            },
        ),
    ];
    for (case, sql, expected) in cases {
        let store = Store::mobile();
        store.db.execute_batch(sql).unwrap();
        let before = dump(&store.db);
        assert_eq!(
            withheld_rows(&store.db, || false).unwrap(),
            expected,
            "{case}"
        );
        let out = tempfile::tempdir().unwrap();
        let file = automatic(&store, out.path())
            .unwrap_or_else(|error| panic!("{case}: backup failed: {error}"));
        assert_eq!(archived(&contents(&file, None)), [1, 1, 1, 1], "{case}");
        let mut target = Store::empty();
        let decoded = DecodedBackup::open(&file, None, || false).unwrap();
        restore(&mut target, decoded, &Browser::default())
            .unwrap_or_else(|error| panic!("{case}: the backup does not restore: {error}"));
        assert_eq!(titles(&target), vec![MARK_TITLE.to_owned()], "{case}");
        assert_eq!(dump(&store.db), before, "{case}");
    }
}

/// 查询可以取消，取消时不返回半截的结果。
#[test]
fn the_withheld_rows_query_can_be_cancelled() {
    let store = Store::mobile();
    assert!(matches!(
        withheld_rows(&store.db, || true),
        Err(Error::Cancelled)
    ));
}

/// 保留 1 份：先有一份合并得进去的自动备份，之后书库里出现不合格的行，再做一次自动备份。
/// 新的一份照常发布并且还原得回来，上次备份时间前进；它有行留在本机，所以旧的那份完整的不清掉。
/// 修正之前新的一份同样发布、同样顶掉旧的，但合并时被拒绝，唯一可用的备份就这样没了。
#[test]
fn with_one_backup_kept_bad_rows_do_not_cost_the_only_restorable_backup() {
    let store = Store::mobile();
    let root = store.root();
    keep(&store, 1);
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let first = automatic_if_due(&store.db, root, dir, "20260101_000000", || false)
        .unwrap()
        .expect("due");
    assert_eq!(names(dir), vec![first.clone()]);

    // 审查时的重现：章节标识为空字符串的已读记录。再加上另外几种。
    add_rows(&store);
    let before = dump(&store.db);
    due(&store);
    let second = automatic_if_due(&store.db, root, dir, "20260102_000000", || false)
        .unwrap()
        .expect("due");
    assert_ne!(second, first);
    assert_eq!(
        names(dir),
        vec![first, second.clone()],
        "the last complete backup was rotated out"
    );
    assert!(last_backup(&store) > LONG_AGO);
    assert!(!root.join("auto_backup_pending.json").exists());
    assert_eq!(dump(&store.db), before);

    let decoded = DecodedBackup::open(&dir.join(&second), None, || false).unwrap();
    let mut target = Store::empty();
    restore(&mut target, decoded, &Browser::default()).expect("the new backup restores");
    assert_restored(&target, "keep 1");
}

/// 一份由不做检查的编码端写出的自动备份：在当前编码端写出的完整正文里塞进一行不合格的内容。
/// `field` 为 `None` 时原样返回，作为对照。
fn document_with(store: &Store, created: u128, field: Option<(&str, Value)>) -> Vec<u8> {
    let mut document: Value =
        serde_json::from_slice(&gunzip(&automatic_document(store, created))).unwrap();
    match field {
        None => (),
        Some(("registry", row)) => document["sources"]["sources"]
            .as_array_mut()
            .unwrap()
            .push(row),
        Some((field, row)) => document["library"][field].as_array_mut().unwrap().push(row),
    }
    gzip(document.to_string().as_bytes())
}

/// 目录里已经有的、带着不合格行的自动备份（修正之前写出的，通过本机密钥认证、六段齐全）：
/// 导入时会被拒绝，所以不占保留名额，可用的旧备份不会因为它被清掉；登记着的中断写入恰好是它的
/// 创建时间时也不承接；文件本身保留，不由核心删除。四种书库行和登记表的行各试一次，另有一份对照。
#[test]
fn existing_backups_with_bad_rows_take_no_slot_and_are_not_resumed() {
    let cases: [Option<(&str, Value)>; 6] = [
        None,
        Some(("categories", json!({"name": "", "sort": 1}))),
        Some((
            "works",
            json!({"source": SITE, "id": "w-bad", "readerMode": 7}),
        )),
        Some((
            "chapters",
            json!({"source": SITE, "workId": "w1", "chapterId": "", "read": true}),
        )),
        Some((
            "history",
            json!({"source": SITE, "workId": "w1", "time": -1}),
        )),
        Some(("registry", json!({"key": "demo-bad", "enabled": "yes"}))),
    ];
    for bad in cases {
        let case = bad.as_ref().map_or("control", |(field, _)| field);
        let good = bad.is_none();
        let store = Store::mobile();
        let root = store.root();
        keep(&store, 2);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path();
        let older = dir.join("hentaipark_20200101_000000.parkbak");
        let newer = dir.join("hentaipark_20200102_000000.parkbak");
        let placed = dir.join("hentaipark_20200103_000000.parkbak");
        device_sealed(&older, &automatic_document(&store, 1));
        device_sealed(&newer, &automatic_document(&store, 2));
        device_sealed(&placed, &document_with(&store, FAR, bad.clone()));
        let placed_bytes = fs::read(&placed).unwrap();

        // 这一份在导入端的结论：打得开，合并时被拒绝。
        let decoded = DecodedBackup::open(&placed, None, || false).unwrap();
        let imported = restore(&mut Store::mobile(), decoded, &Browser::default());
        assert_eq!(imported.is_ok(), good, "{case}");
        assert_eq!(
            matches!(imported, Err(recovery::Error::Backup(Error::Invalid))),
            !good,
            "{case}"
        );

        let first = dir.join(
            automatic_if_due(&store.db, root, dir, "20260102_000000", || false)
                .unwrap()
                .expect("due"),
        );
        if good {
            // 对照：它是一份完整的自动备份，占掉一个名额，两份旧的都被轮替掉。
            assert_eq!(names(dir), names_of(&[&placed, &first]), "{case}");
        } else {
            // 保留数为 2：新写出的一份加上真正的备份里最新的一份。带不合格行的那份不占名额，也没有被删。
            assert_eq!(names(dir), names_of(&[&newer, &placed, &first]), "{case}");
        }
        assert_eq!(fs::read(&placed).unwrap(), placed_bytes, "{case}");

        // 登记着的中断写入恰好是它的创建时间。
        due(&store);
        fs::write(root.join("auto_backup_pending.json"), FAR.to_string()).unwrap();
        let second = dir.join(
            automatic_if_due(&store.db, root, dir, "20260103_000000", || false)
                .unwrap()
                .expect("due"),
        );
        if good {
            assert_eq!(second, placed, "{case}: the control file was not resumed");
        } else {
            assert_ne!(
                second, placed,
                "{case}: an unrestorable file was taken as the backup"
            );
            assert_eq!(names(dir), names_of(&[&placed, &first, &second]), "{case}");
            let decoded = DecodedBackup::open(&second, None, || false).unwrap();
            restore(&mut Store::mobile(), decoded, &Browser::default()).unwrap();
        }
        assert_eq!(fs::read(&placed).unwrap(), placed_bytes, "{case}");
        assert!(!root.join("auto_backup_pending.json").exists(), "{case}");
    }
}

/// 移动端与 Apple 布局里把登记表的一行改坏。
fn spoil_registry(store: &Store, edit: impl Fn(&mut Value)) {
    let file = store.root().join("sources.json");
    let mut registry: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    edit(&mut registry["sources"][0]);
    fs::write(&file, registry.to_string()).unwrap();
}

/// 站点登记表里有导入端会拒绝的行时不发布：自动备份失败，不留下文件，之前那份还在、内容没变，
/// 上次备份时间不动；带站点的手动导出同样失败，不带站点的照常成功。登记表改好之后备份恢复正常。
/// 修正之前这样的备份照常发布、顶掉旧的，合并时整份被拒绝。
#[test]
fn a_bad_registry_row_stops_the_backup_and_keeps_the_previous_one() {
    type Edit = fn(&mut Value);
    let cases: [(&str, Edit); 5] = [
        ("enabled is not a flag", |row| row["enabled"] = json!("yes")),
        ("order is negative", |row| row["order"] = json!(-1)),
        ("order is too large to read back", |row| {
            row["order"] = json!(i64::MAX as u64 + 1)
        }),
        ("address is not text", |row| row["url"] = json!(7)),
        ("installed from an address without one", |row| {
            row["origin"] = json!("url");
            row["url"] = Value::Null;
        }),
    ];
    for (case, edit) in cases {
        let store = Store::mobile();
        let root = store.root();
        keep(&store, 1);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path();
        let first = dir.join(
            automatic_if_due(&store.db, root, dir, "20260101_000000", || false)
                .unwrap()
                .expect("due"),
        );
        let first_bytes = fs::read(&first).unwrap();

        spoil_registry(&store, edit);
        due(&store);
        let before = dump(&store.db);
        let failed = automatic_if_due(&store.db, root, dir, "20260102_000000", || false);
        assert!(matches!(failed, Err(Error::Invalid)), "{case}");
        assert_eq!(names(dir), names_of(&[&first]), "{case}");
        assert_eq!(fs::read(&first).unwrap(), first_bytes, "{case}");
        assert_eq!(last_backup(&store), LONG_AGO, "{case}");
        assert_eq!(dump(&store.db), before, "{case}");
        // 下一次仍然到期、仍然失败，旧的那份一直留着。
        let again = automatic_if_due(&store.db, root, dir, "20260103_000000", || false);
        assert!(matches!(again, Err(Error::Invalid)), "{case}");
        assert_eq!(names(dir), names_of(&[&first]), "{case}");
        assert_eq!(last_backup(&store), LONG_AGO, "{case}");

        // 手动导出：带站点的失败、不留文件；不带站点的不检查登记表。
        let manual = tempfile::tempdir().unwrap();
        let refused = export(&store, manual.path(), Scope::Manual, Some(SECRET));
        assert!(matches!(refused, Err(Error::Invalid)), "{case}");
        assert_eq!(names(manual.path()), Vec::<String>::new(), "{case}");
        let partial = save(
            &store.db,
            root,
            manual.path(),
            STAMP,
            Scope::Manual,
            true,
            true,
            false,
            Some(SECRET),
            || false,
        )
        .unwrap_or_else(|error| panic!("{case}: export without sites failed: {error}"));
        let decoded =
            DecodedBackup::open(&manual.path().join(partial), Some(SECRET), || false).unwrap();
        restore(&mut Store::empty(), decoded, &Browser::default()).unwrap();

        // 登记表改好之后：新的一份发布，旧的正常轮替。
        fs::write(
            root.join("sources.json"),
            json!({"sources": [registry_row(SITE, 0)], "removedOfficial": []}).to_string(),
        )
        .unwrap();
        let second = dir.join(
            automatic_if_due(&store.db, root, dir, "20260104_000000", || false)
                .unwrap()
                .expect("due"),
        );
        assert_eq!(names(dir), names_of(&[&second]), "{case}");
        assert!(last_backup(&store) > LONG_AGO, "{case}");
    }
}

/// 桌面宿主自己提供登记表，核心原样导出；等待安装的站点留在状态文件里的登记行也会导出。
/// 这两处有导入端会拒绝的行时同样不发布。
#[test]
fn bad_registry_rows_from_the_desktop_host_or_a_pending_site_stop_the_backup() {
    // 桌面宿主传入的登记表。
    let store = Store::desktop();
    let out = tempfile::tempdir().unwrap();
    let mut installed = desktop_registry();
    installed[SITE]["order"] = json!(-3);
    let export = |installed: &Object, dir: &Path| {
        save_desktop(
            &store.db,
            store.root(),
            dir,
            STAMP,
            Scope::Manual,
            true,
            true,
            true,
            installed,
            Some(SECRET),
            || false,
        )
    };
    assert!(matches!(
        export(&installed, out.path()),
        Err(Error::Invalid)
    ));
    assert_eq!(names(out.path()), Vec::<String>::new());
    let automatic = automatic_desktop_if_due(
        &store.db,
        store.root(),
        out.path(),
        STAMP,
        &installed,
        || false,
    );
    assert!(matches!(automatic, Err(Error::Invalid)));
    assert_eq!(names(out.path()), Vec::<String>::new());
    // 对照：合格的登记表照常导出。
    export(&desktop_registry(), out.path()).unwrap();

    // 移动端布局：尚未安装的站点留在状态文件里的登记行。
    let store = Store::mobile();
    let out = tempfile::tempdir().unwrap();
    let state = store.root().join("source_state_ghost.json");
    let mut value: Value = serde_json::from_slice(&crate::privacy::read(&state).unwrap()).unwrap();
    value["restoreMetadata"]["enabled"] = json!(1);
    seal_file(&state, value.to_string().as_bytes());
    let refused = super::export(&store, out.path(), Scope::Manual, Some(SECRET));
    assert!(matches!(refused, Err(Error::Invalid)));
    assert_eq!(names(out.path()), Vec::<String>::new());
}

/// 发布之前的回读对一份压缩正文的结论：通过的话文件已经发布，这里再删掉。
fn read_back(dir: &Path, text: &str) -> bool {
    let published = dir.join("published");
    let packed = gzip(text.as_bytes());
    let result = super::super::archive::persist(
        &published,
        STAMP,
        None,
        super::super::rows::Layout::Portable,
        |file| {
            envelope::write(file, Scope::Automatic, None, |writer| {
                Ok(writer.write_all(&packed)?)
            })
        },
        &|| false,
    );
    let accepted = match result {
        Ok(name) => {
            fs::remove_file(published.join(name.0)).unwrap();
            true
        }
        Err(Error::Unreadable) => false,
        Err(other) => panic!("unexpected read-back error: {other}: {text}"),
    };
    assert_eq!(names(&published), Vec::<String>::new(), "file left behind");
    accepted
}

/// 清点对一份正文的行的结论：不建整棵树的读取之后，各行导入端接不接受。
pub(super) fn outlined(text: &str) -> bool {
    DecodedBackup::outline(
        gzip(text.as_bytes()).as_slice(),
        &Limits::current(),
        &|| false,
    )
    .unwrap_or_else(|error| panic!("the sample does not even parse ({error}): {text}"))
    .rows_accepted(super::super::rows::Layout::Portable)
}

/// 把一行样本放进一份六段齐全的自动备份正文，问保留数的清点认不认它。
fn counted(complete: &Value, place: &str, row: &str) -> bool {
    let mut document = complete.clone();
    *document.pointer_mut(place).unwrap() = json!(["demo-slot-MARK-V2"]);
    let text = document.to_string().replace("\"demo-slot-MARK-V2\"", row);
    let limits = Limits::current();
    let outline = DecodedBackup::outline(gzip(text.as_bytes()).as_slice(), &limits, &|| false)
        .unwrap_or_else(|error| panic!("the sample does not even parse ({error}): {text}"));
    super::super::archive::complete_automatic(
        &outline,
        &limits,
        super::super::rows::Layout::Portable,
    )
    .is_some()
}

/// 回读和清点对定性测试里的每一个样本给出与导入端相同的结论。导入端的结论当场再问一遍
///（合并进全新的空书库），不只是照抄样本表；逐行检查的纯函数也在同一批样本上核对。
/// 修正之前回读和清点不看各行，不合格的样本全都通过。
#[test]
fn the_readback_and_the_inventory_agree_with_the_import_on_every_recorded_sample() {
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let complete: Value =
        serde_json::from_slice(&gunzip(&automatic_document(&Store::mobile(), 1))).unwrap();
    assert!(counted(
        &complete,
        "/library/chapters",
        r#"{"source":"demo","workId":"w","chapterId":"c"}"#
    ));
    let mut fresh = Fresh::default();
    let mut refused = 0;
    for (field, samples) in library_samples() {
        let kind = LibraryRow::of(field).unwrap();
        for sample in &samples {
            let case = format!("{field}: {} ({})", sample.label, sample.row);
            let text = library_document(field, &[&sample.row]);
            let imported = fresh.imports(&case, &text, Some(field));
            assert_eq!(imported, sample.accepted, "{case}: the import");
            assert_eq!(read_back(dir, &text), imported, "{case}: the read-back");
            assert_eq!(outlined(&text), imported, "{case}: the outline");
            assert_eq!(
                counted(&complete, &format!("/library/{field}"), &sample.row),
                imported,
                "{case}: the inventory"
            );
            let row: Value = serde_json::from_str(&sample.row).unwrap();
            assert_eq!(kind.accepts(&row), imported, "{case}: the row check");
            refused += usize::from(!imported);
        }
    }
    assert!(
        refused > 100,
        "only {refused} refused samples were compared"
    );
    for shape in library_shapes() {
        let case = format!("library: {} ({})", shape.label, shape.row);
        let text = library_shape_document(&shape.row);
        let imported = fresh.imports(&case, &text, None);
        assert_eq!(imported, shape.accepted, "{case}: the import");
        assert_eq!(read_back(dir, &text), imported, "{case}: the read-back");
        assert_eq!(outlined(&text), imported, "{case}: the outline");
    }

    for sample in registry_samples() {
        let case = format!("registry: {} ({})", sample.label, sample.row);
        let text = registry_document(&[&sample.row]);
        let imported = fresh.imports(&case, &text, None);
        assert_eq!(imported, sample.accepted, "{case}: the mobile import");
        assert_eq!(
            fresh.imports_desktop(&case, &text),
            imported,
            "{case}: the desktop import"
        );
        assert_eq!(read_back(dir, &text), imported, "{case}: the read-back");
        assert_eq!(outlined(&text), imported, "{case}: the outline");
        assert_eq!(
            counted(&complete, "/sources/sources", &sample.row),
            imported,
            "{case}: the inventory"
        );
        // 不改动行的判断，与先修补旧写法再检查的结论相同。
        let row: Value = serde_json::from_str(&sample.row).unwrap();
        let mut repaired = json!({"sources": [row.clone()]});
        rows::repair_registry(&mut repaired);
        assert_eq!(
            rows::registry(&repaired["sources"][0]).is_ok(),
            imported,
            "{case}: repair, then check"
        );
        assert_eq!(
            rows::registry_accepted(&row),
            imported,
            "{case}: the row check"
        );
    }
    for shape in registry_shapes() {
        let case = format!("sources: {} ({})", shape.label, shape.row);
        let text = registry_shape_document(&shape.row);
        let imported = fresh.imports(&case, &text, None);
        assert_eq!(imported, shape.accepted, "{case}: the import");
        assert_eq!(read_back(dir, &text), imported, "{case}: the read-back");
        assert_eq!(outlined(&text), imported, "{case}: the outline");
    }
}

/// 一行不合格就不发布，不论它排在第几行；重复的键与导入端一样以最后一次出现的为准，
/// 前面被盖掉的那一次里有不合格的行不算数，反过来则不发布。
#[test]
fn the_readback_follows_the_import_on_mixed_rows_and_repeated_keys() {
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let mut fresh = Fresh::default();
    let good = r#"{"source":"demo","workId":"w-demo","chapterId":"c-one","read":true}"#;
    let other = r#"{"source":"demo","workId":"w-demo","chapterId":"c-two","read":true}"#;
    let bad = r#"{"source":"demo","workId":"w-demo","chapterId":"","read":true}"#;
    let document = |library: &str| {
        format!(
            "{{\"format\":\"parkbak\",\"version\":1,\"createdAt\":1,\"origin\":\"manual\",{library}}}"
        )
    };
    let cases = [
        (
            "bad row first",
            format!("\"library\":{{\"chapters\":[{bad},{good},{other}]}}"),
            false,
        ),
        (
            "bad row in the middle",
            format!("\"library\":{{\"chapters\":[{good},{bad},{other}]}}"),
            false,
        ),
        (
            "bad row last",
            format!("\"library\":{{\"chapters\":[{good},{other},{bad}]}}"),
            false,
        ),
        (
            "only good rows",
            format!("\"library\":{{\"chapters\":[{good},{other}]}}"),
            true,
        ),
        (
            "a bad field replaced by a good one",
            format!("\"library\":{{\"chapters\":[{bad}],\"chapters\":[{good}]}}"),
            true,
        ),
        (
            "a good field replaced by a bad one",
            format!("\"library\":{{\"chapters\":[{good}],\"chapters\":[{bad}]}}"),
            false,
        ),
        (
            "a bad section replaced by a good one",
            format!("\"library\":{{\"chapters\":[{bad}]}},\"library\":{{\"chapters\":[{good}]}}"),
            true,
        ),
        (
            "a good section replaced by a bad one",
            format!("\"library\":{{\"chapters\":[{good}]}},\"library\":{{\"chapters\":[{bad}]}}"),
            false,
        ),
        (
            "a bad section replaced by null",
            format!("\"library\":{{\"chapters\":[{bad}]}},\"library\":null"),
            true,
        ),
        (
            "a bad field replaced by something that is not an array",
            format!("\"library\":{{\"chapters\":[{bad}],\"chapters\":{{}}}}"),
            false,
        ),
        (
            "bad rows in a field the import does not read",
            format!("\"library\":{{\"demoExtra\":[{bad},7,null]}}"),
            true,
        ),
        (
            "a bad registry row replaced by a good list",
            "\"sources\":{\"sources\":[{\"key\":\"\"}],\"sources\":[{\"key\":\"demo-site\"}]}"
                .to_owned(),
            true,
        ),
        (
            "a good registry list replaced by a bad row",
            "\"sources\":{\"sources\":[{\"key\":\"demo-site\"}],\"sources\":[{\"key\":\"\"}]}"
                .to_owned(),
            false,
        ),
    ];
    for (case, library, accepted) in cases {
        let text = document(&library);
        let imported = fresh.imports(case, &text, None);
        assert_eq!(imported, accepted, "{case}: the import");
        assert_eq!(read_back(dir, &text), imported, "{case}: the read-back");
        assert_eq!(outlined(&text), imported, "{case}: the outline");
    }
}

/// 编码端即使没有把不合格的行留下，回读也不让这份文件发布：直接把带不合格行的正文交给发布流程，
/// 得到“读不回来”，目录里什么都没有留下。
#[test]
fn the_readback_alone_keeps_a_backup_with_bad_rows_from_being_published() {
    let store = Store::mobile();
    let out = tempfile::tempdir().unwrap();
    for bad in [
        ("categories", json!({"name": ""})),
        ("works", json!({"source": SITE, "id": ""})),
        (
            "chapters",
            json!({"source": SITE, "workId": "w1", "chapterId": ""}),
        ),
        (
            "history",
            json!({"source": SITE, "workId": "w1", "page": -1}),
        ),
        ("registry", json!({"key": "demo-bad", "order": -1})),
    ] {
        let case = bad.0;
        let packed = document_with(&store, 1, Some(bad));
        let result = super::super::archive::persist(
            out.path(),
            STAMP,
            None,
            super::super::rows::Layout::Portable,
            |file| {
                envelope::write(file, Scope::Automatic, None, |writer| {
                    Ok(writer.write_all(&packed)?)
                })
            },
            &|| false,
        );
        assert!(matches!(result, Err(Error::Unreadable)), "{case}");
        assert_eq!(names(out.path()), Vec::<String>::new(), "{case}");
    }
    // 对照：没有不合格的行时同一条路发布成功。
    let packed = document_with(&store, 1, None);
    super::super::archive::persist(
        out.path(),
        STAMP,
        None,
        super::super::rows::Layout::Portable,
        |file| {
            envelope::write(file, Scope::Automatic, None, |writer| {
                Ok(writer.write_all(&packed)?)
            })
        },
        &|| false,
    )
    .unwrap();
}

/// 作品的条目读不成 JSON、或者某一行的文字不是合法的 UTF-8：这样的行同样留在本机，备份照样做得出来。
/// 修正之前前一种让导出的查询整个失败，后一种让导出以格式不对失败，都是只要那一行还在就一直做不出备份。
#[test]
fn rows_that_cannot_even_be_written_as_json_stay_local() {
    let store = Store::mobile();
    store
        .db
        .execute_batch(
            "INSERT INTO works(source,id,title,json,favorite) VALUES('demo','w-bad-json','demo-bad-work-MARK-C1','not json {',1);
             INSERT INTO history(source,work_id,time) VALUES('demo','w-bad-json',1700000000006);
             INSERT INTO chapters(source,work_id,chapter_id,title,read)
               VALUES('demo','w1','c-bad-text',CAST(x'64656d6fff' AS TEXT),1);",
        )
        .unwrap();
    let before = dump(&store.db);
    assert_eq!(
        withheld_rows(&store.db, || false).unwrap(),
        WithheldRows {
            categories: 0,
            works: 1,
            chapters: 1,
            history: 1,
        }
    );
    let out = tempfile::tempdir().unwrap();
    let file = automatic(&store, out.path()).unwrap();
    let text = contents(&file, None);
    assert_eq!(archived(&text), [1, 1, 1, 1]);
    assert!(!text.contains("demo-bad-work-MARK-C1"));
    let mut target = Store::empty();
    let decoded = DecodedBackup::open(&file, None, || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(titles(&target), vec![MARK_TITLE.to_owned()]);
    assert_eq!(dump(&store.db), before);
}
