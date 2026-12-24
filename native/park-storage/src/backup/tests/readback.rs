//! 行数上限在导出、回读、清点和导入四处是同一组数值；回读不留下整棵树，
//! 但对同一份内容给出的结论与恢复入口相同。全部使用演示数据。

use super::super::budget::RowLimits;
use super::*;
use rusqlite::params;

const CARD: &str = r#"{"name":"演示角色","description":"演示描述"}"#;

/// 与 `save_target` 写入的两行相同，放在一个事务里以便一次写入很多条。
fn add_subscriptions(store: &Store, from: usize, count: usize) {
    let tx = store.db.unchecked_transaction().unwrap();
    for n in from..from + count {
        let target = format!("demo-target-{n}");
        let identity =
            crate::subscriptions::target_identity(SITE, "posts", &target, &target).unwrap();
        tx.execute(
            "INSERT INTO subscriptions(identity,source,dimension,target,label,enabled,notify,created_at)
             VALUES(?,?,?,?,?,1,1,?)",
            params![identity, SITE, "posts", target, target, n as i64],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO subscription_checks(identity) VALUES(?)",
            [&identity],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

fn resource_uid(n: usize) -> String {
    format!("tavern-local:demo-card-{n}")
}

/// 导入端验证得过的演示角色卡。
fn add_resources(store: &Store, from: usize, count: usize) {
    for n in from..from + count {
        let item = json!({"source": "tavern-local", "id": format!("demo-card-{n}"),
            "mediaKind": "tavern", "tavernKind": "character", "title": "演示角色"});
        store
            .db
            .execute(
                "INSERT INTO tavern_resources VALUES(?,?,'character','json',?,?,?)",
                params![
                    resource_uid(n),
                    item.to_string(),
                    CARD,
                    CARD.as_bytes(),
                    1_700_000_000_000i64 + n as i64
                ],
            )
            .unwrap();
    }
}

/// 属于第 0 张卡的演示会话。
fn add_sessions(store: &Store, from: usize, count: usize) {
    for n in from..from + count {
        let id = format!("demo-session-{n}");
        let data = json!({"id": id, "resourceUid": resource_uid(0), "updatedAt": 1_700_000_000_000i64,
            "title": "演示会话", "books": [], "card": serde_json::from_str::<Value>(CARD).unwrap(),
            "messages": [{"role": "user", "content": "演示消息"}]});
        store
            .db
            .execute(
                "INSERT INTO tavern_sessions VALUES(?,?,?,1700000000000)",
                params![id, resource_uid(0), data.to_string()],
            )
            .unwrap();
    }
}

/// 给一张卡加 `count` 条修订。修订号是 32 位十六进制，各不相同。
fn add_edits(store: &Store, card: usize, count: usize) {
    for n in 0..count {
        store
            .db
            .execute(
                "INSERT INTO tavern_edits VALUES(?,?,?,?)",
                params![
                    format!("{:016x}{:016x}", card, n),
                    resource_uid(card),
                    n as i64,
                    CARD
                ],
            )
            .unwrap();
    }
}

fn count(store: &Store, table: &str) -> usize {
    store
        .db
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn rows(limits: RowLimits) -> Limits {
    Limits {
        rows: limits,
        ..Limits::STANDARD
    }
}

/// 当前书库在不设行数上限时由编码端写出的压缩正文。
fn unlimited_document(store: &Store, created: u128) -> Vec<u8> {
    let _budget = Budget::set(rows(RowLimits {
        subscriptions: u64::MAX,
        resources: u64::MAX,
        sessions: u64::MAX,
        edits: u64::MAX,
    }));
    automatic_document(store, created)
}

fn due(store: &Store) {
    let file = store.root().join("settings.json");
    let mut settings = settings_on_disk(store.root());
    settings.as_object_mut().unwrap().remove("lastAutoBackup");
    fs::write(&file, settings.to_string()).unwrap();
    let _ = fs::remove_file(store.root().join("auto_backup_pending.json"));
}

/// 编码端直接写到内存里的结果，不经过回读。
fn encoded(store: &Store) -> Result<Vec<u8>> {
    let mut packed = Vec::new();
    super::super::encode::write_at(
        &store.db,
        store.root(),
        &mut packed,
        Scope::Automatic,
        true,
        true,
        true,
        1_700_000_000_000,
        &mut |key, digest| declared(key, digest),
        || false,
    )
    .map(|()| packed)
}

/// 导出端数的是实际写出的行：每一种有上限的行，刚好在上限上的书库写得出来、读得回来、
/// 导入之后一条不少；多一条时编码端自己就以“过大”失败，手动导出和自动备份都不留下文件，
/// 书库不变。修正之前多一条的备份照常写出，之后导入时才被拒绝。
#[test]
fn an_export_counts_the_rows_it_writes_against_the_import_limits() {
    const LIMIT: usize = 3;
    let limits = RowLimits {
        subscriptions: LIMIT as u64,
        resources: LIMIT as u64,
        sessions: LIMIT as u64,
        edits: 11,
    };
    type Seed = fn(&Store, usize);
    let cases: [(&str, &str, Seed); 3] = [
        ("subscriptions", "subscriptions", |store, extra| {
            add_subscriptions(store, 0, LIMIT + extra)
        }),
        ("tavern resources", "tavern_resources", |store, extra| {
            add_resources(store, 0, LIMIT + extra)
        }),
        ("tavern sessions", "tavern_sessions", |store, extra| {
            add_resources(store, 0, 1);
            add_sessions(store, 0, LIMIT + extra)
        }),
    ];
    for (label, table, seed) in cases {
        for (extra, fits) in [(0, true), (1, false)] {
            let case = format!("{label}, {extra} over");
            let store = Store::mobile();
            seed(&store, extra);
            let out = tempfile::tempdir().unwrap();
            let _budget = Budget::set(rows(limits));
            let before = store.state();
            // 编码端自己的结论，不靠回读。
            assert_eq!(
                encoded(&store)
                    .map(|_| ())
                    .map_err(|error| error.to_string()),
                if fits {
                    Ok(())
                } else {
                    Err("backup_too_large".to_owned())
                },
                "{case}"
            );
            let manual = export(
                &store,
                &out.path().join("manual"),
                Scope::Manual,
                Some(SECRET),
            );
            due(&store);
            let automatic = automatic_if_due(
                &store.db,
                store.root(),
                &out.path().join("automatic"),
                STAMP,
                || false,
            );
            if fits {
                let manual = manual.unwrap_or_else(|error| panic!("{case}: {error}"));
                let automatic = out
                    .path()
                    .join("automatic")
                    .join(automatic.unwrap().expect("due"));
                for (file, secret) in [(manual, Some(SECRET)), (automatic, None)] {
                    let mut target = Store::mobile();
                    let decoded = DecodedBackup::open(&file, secret, || false).unwrap();
                    restore(&mut target, decoded, &Browser::default())
                        .unwrap_or_else(|error| panic!("{case}: {error}"));
                    assert_eq!(count(&target, table), count(&store, table), "{case}");
                }
            } else {
                assert!(matches!(manual, Err(Error::TooLarge)), "{case}: manual");
                assert!(
                    matches!(automatic, Err(Error::TooLarge)),
                    "{case}: automatic"
                );
                assert_eq!(names(out.path()), Vec::<String>::new(), "{case}");
                let mut after = store.state();
                after.0.remove("auto_backup_pending.json");
                let mut before = before.clone();
                // `due` 清掉了上次备份时间，失败的自动备份没有把它写回来。
                before.0.insert(
                    "settings.json".into(),
                    fs::read(store.root().join("settings.json")).unwrap(),
                );
                assert_eq!(before, after, "{case}: the store changed");
                assert!(settings_on_disk(store.root())
                    .get("lastAutoBackup")
                    .is_none());
            }
        }
    }
}

/// 桌面布局的订阅另有一份 `targets`，同样受上限约束。
#[test]
fn a_desktop_export_counts_its_subscription_targets() {
    for (extra, fits) in [(0, true), (1, false)] {
        let store = Store::desktop();
        add_subscriptions(&store, 0, 3 + extra);
        let out = tempfile::tempdir().unwrap();
        let _budget = Budget::set(rows(RowLimits {
            subscriptions: 3,
            ..RowLimits::STANDARD
        }));
        let before = store.state();
        let result = export_desktop(&store, out.path(), Scope::Manual, Some(SECRET));
        if fits {
            let text = contents(&result.unwrap(), Some(SECRET));
            let document: Value = serde_json::from_str(&text).unwrap();
            for field in ["items", "targets"] {
                assert_eq!(
                    document["subscriptions"][field].as_array().unwrap().len(),
                    3
                );
            }
        } else {
            assert!(matches!(result, Err(Error::TooLarge)));
            assert_eq!(names(out.path()), Vec::<String>::new());
            assert_eq!(before, store.state());
        }
    }
}

/// 修订的上限数的是写进归档的行，也就是每张卡取最新 8 条之后的总数，
/// 与导入端数的 `edits` 数组长度是同一个量；书库里一共有多少条修订不是判断的依据。
#[test]
fn tavern_edits_are_counted_after_the_latest_eight_of_each_card_are_taken() {
    let store = Store::mobile();
    add_resources(&store, 0, 2);
    // 正常写入会被触发器裁到每张卡 8 条。去掉触发器，模拟裁剪之前留下的旧数据。
    store
        .db
        .execute_batch("DROP TRIGGER prune_tavern_edits")
        .unwrap();
    add_edits(&store, 0, 12);
    add_edits(&store, 1, 3);
    assert_eq!(count(&store, "tavern_edits"), 15);
    let out = tempfile::tempdir().unwrap();
    for (limit, fits) in [(11, true), (10, false)] {
        let _budget = Budget::set(rows(RowLimits {
            edits: limit,
            ..RowLimits::STANDARD
        }));
        let dir = out.path().join(limit.to_string());
        let result = export(&store, &dir, Scope::Manual, Some(SECRET));
        assert_eq!(encoded(&store).is_ok(), fits, "limit {limit}");
        if fits {
            let file = result.unwrap();
            let document: Value = serde_json::from_str(&contents(&file, Some(SECRET))).unwrap();
            assert_eq!(document["tavern"]["edits"].as_array().unwrap().len(), 11);
            let mut target = Store::mobile();
            let decoded = DecodedBackup::open(&file, Some(SECRET), || false).unwrap();
            restore(&mut target, decoded, &Browser::default()).unwrap();
            assert_eq!(count(&target, "tavern_edits"), 11);
        } else {
            assert!(matches!(result, Err(Error::TooLarge)), "limit {limit}");
            assert_eq!(names(&dir), Vec::<String>::new());
        }
    }
}

/// 用正式的上限走一遍审查里的情形：保留数为 1，订阅从一万条变成一万零一条。
/// 修正之前，第二次自动备份照常写出并把上一份清掉，留下的那一份导入时被拒绝。
/// 修正之后第二次以“过大”失败：上一份原样留着，上次备份时间不前进，重试结果相同；
/// 订阅回到上限以内之后才写出新的一份并替换旧的。
#[test]
fn an_automatic_backup_over_a_row_limit_keeps_the_previous_backup_and_the_last_backup_time() {
    const DAY: i64 = 86_400_000;
    let store = Store::mobile();
    let root = store.root();
    keep(&store, 1);
    add_subscriptions(&store, 0, 10_000);
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();

    let first = automatic_if_due(&store.db, root, dir, "20260101_000000", || false)
        .unwrap()
        .expect("due");
    let published = fs::read(dir.join(&first)).unwrap();
    let stamped = settings_on_disk(root)["lastAutoBackup"].as_i64().unwrap();
    assert!(stamped > 0);
    // 刚好一万条的这一份导入得回来。
    let mut target = Store::mobile();
    let decoded = DecodedBackup::open(&dir.join(&first), None, || false).unwrap();
    restore(&mut target, decoded, &Browser::default()).unwrap();
    assert_eq!(count(&target, "subscriptions"), 10_000);

    add_subscriptions(&store, 10_000, 1);
    // 把上次备份时间拨回两天前，下一次调用就到期。
    set_setting(&store, "lastAutoBackup", json!(stamped - 2 * DAY));
    let before = store.state();
    for attempt in ["20260103_000000", "20260103_000001"] {
        let result = automatic_if_due(&store.db, root, dir, attempt, || false);
        assert!(
            matches!(result, Err(Error::TooLarge)),
            "{attempt}: {:?}",
            result.map_err(|error| error.to_string())
        );
        assert_eq!(names(dir), vec![first.clone()], "{attempt}");
        assert_eq!(fs::read(dir.join(&first)).unwrap(), published, "{attempt}");
        assert_eq!(
            settings_on_disk(root)["lastAutoBackup"],
            json!(stamped - 2 * DAY),
            "{attempt}: the last backup time moved"
        );
        let mut after = store.state();
        after.0.remove("auto_backup_pending.json");
        assert_eq!(before, after, "{attempt}: the store changed");
    }
    // 手动导出同样失败，不留下文件。
    let manual = out.path().join("manual");
    assert!(matches!(
        export(&store, &manual, Scope::Manual, Some(SECRET)),
        Err(Error::TooLarge)
    ));
    assert_eq!(names(&manual), Vec::<String>::new());

    // 回到上限以内：照常写出，这时才清掉上一份。
    store
        .db
        .execute(
            "DELETE FROM subscriptions WHERE target='demo-target-10000'",
            [],
        )
        .unwrap();
    let second = automatic_if_due(&store.db, root, dir, "20260104_000000", || false)
        .unwrap()
        .expect("due");
    assert_eq!(names(dir), vec![second]);
    assert!(settings_on_disk(root)["lastAutoBackup"].as_i64().unwrap() >= stamped);
}

/// 目录里已经有的、行数超过上限的自动备份（例如修正之前写出的）：导入时会被拒绝，
/// 所以不占保留名额，也不会被当成上一次中断的写入来承接；文件本身保留，不由核心删除。
#[test]
fn existing_backups_over_a_row_limit_take_no_slot_and_are_not_resumed() {
    const FAR: u128 = 9_000_000_000_000;
    let names_of = |files: &[&PathBuf]| {
        let mut list: Vec<String> = files
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        list.sort();
        list
    };
    for limited in [false, true] {
        let store = Store::mobile();
        let root = store.root();
        keep(&store, 2);
        add_subscriptions(&store, 0, 3);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path();
        let older = dir.join("hentaipark_20200101_000000.parkbak");
        let newer = dir.join("hentaipark_20200102_000000.parkbak");
        let over = dir.join("hentaipark_20200103_000000.parkbak");
        device_sealed(&older, &automatic_document(&store, 1));
        device_sealed(&newer, &automatic_document(&store, 2));
        // 多一条订阅时写出的一份，创建时间很大：算进去的话排在最前面。
        add_subscriptions(&store, 3, 1);
        device_sealed(&over, &automatic_document(&store, FAR));
        store
            .db
            .execute("DELETE FROM subscriptions WHERE target='demo-target-3'", [])
            .unwrap();
        let over_bytes = fs::read(&over).unwrap();

        let _budget = limited.then(|| {
            Budget::set(rows(RowLimits {
                subscriptions: 3,
                ..RowLimits::STANDARD
            }))
        });
        // 这一份在导入端的结论。
        let mut target = Store::mobile();
        let decoded = DecodedBackup::open(&over, None, || false).unwrap();
        let imported = restore(&mut target, decoded, &Browser::default());
        assert_eq!(
            matches!(imported, Err(recovery::Error::Backup(Error::TooLarge))),
            limited
        );
        assert_eq!(imported.is_ok(), !limited);

        let first = dir.join(
            automatic_if_due(&store.db, root, dir, "20260102_000000", || false)
                .unwrap()
                .expect("due"),
        );
        if limited {
            // 保留数为 2：新写出的一份加上真正的备份里最新的一份。超限的那份不占名额，也没有被删。
            assert_eq!(names(dir), names_of(&[&newer, &over, &first]));
        } else {
            // 对照：上限没有收紧时它就是一份完整的自动备份，占掉一个名额。
            assert_eq!(names(dir), names_of(&[&over, &first]));
        }
        assert_eq!(fs::read(&over).unwrap(), over_bytes);

        // 登记着的中断写入恰好是它的创建时间。
        due(&store);
        fs::write(root.join("auto_backup_pending.json"), FAR.to_string()).unwrap();
        let second = dir.join(
            automatic_if_due(&store.db, root, dir, "20260103_000000", || false)
                .unwrap()
                .expect("due"),
        );
        if limited {
            assert_ne!(second, over, "an unrestorable file was taken as the backup");
            assert_eq!(names(dir), names_of(&[&over, &first, &second]));
            let decoded = DecodedBackup::open(&second, None, || false).unwrap();
            restore(&mut Store::mobile(), decoded, &Browser::default()).unwrap();
        } else {
            assert_eq!(second, over, "the control file was not resumed");
        }
        assert_eq!(fs::read(&over).unwrap(), over_bytes);
        assert!(!root.join("auto_backup_pending.json").exists());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Accepted,
    TooLarge,
    Refused,
}

/// 恢复入口对一份压缩正文的结论：先认证并整份解析，`apply` 时再真的导入一个新书库。
fn restore_outcome(dir: &Path, packed: &[u8], apply: bool) -> Outcome {
    let file = dir.join("sample.parkbak");
    device_sealed(&file, packed);
    let outcome = match DecodedBackup::open(&file, None, || false) {
        Ok(_) if !apply => Outcome::Accepted,
        Ok(decoded) => match restore(&mut Store::mobile(), decoded, &Browser::default()) {
            Ok(()) => Outcome::Accepted,
            Err(recovery::Error::Backup(Error::TooLarge)) => Outcome::TooLarge,
            Err(_) => Outcome::Refused,
        },
        Err(Error::TooLarge) => Outcome::TooLarge,
        Err(_) => Outcome::Refused,
    };
    fs::remove_file(file).unwrap();
    outcome
}

/// 发布之前的回读对同一份压缩正文的结论。通过的话文件已经发布，这里再删掉。
fn readback_outcome(dir: &Path, packed: &[u8]) -> Outcome {
    let published = dir.join("published");
    let result = super::super::archive::persist(
        &published,
        STAMP,
        None,
        super::super::rows::Layout::Portable,
        |file| {
            envelope::write(file, Scope::Automatic, None, |writer| {
                Ok(writer.write_all(packed)?)
            })
        },
        &|| false,
    );
    let outcome = match result {
        Ok(name) => {
            fs::remove_file(published.join(name.0)).unwrap();
            Outcome::Accepted
        }
        Err(Error::TooLarge) => Outcome::TooLarge,
        Err(Error::Unreadable) => Outcome::Refused,
        Err(other) => panic!("unexpected read-back error: {other}"),
    };
    assert_eq!(names(&published), Vec::<String>::new(), "file left behind");
    outcome
}

/// 两个入口对同一份内容结论相同，并且就是预期的那个。
fn same_outcome(dir: &Path, case: &str, text: &[u8], apply: bool, expected: Outcome) {
    let packed = gzip(text);
    let restored = restore_outcome(dir, &packed, apply);
    let read_back = readback_outcome(dir, &packed);
    assert_eq!(restored, read_back, "{case}: the two entries disagree");
    assert_eq!(restored, expected, "{case}");
}

/// 回读不留下各段的行，但结论与恢复入口相同。在边界上成对比较：嵌套深度刚好和多一层
///（预算的深度上限和解析器自己的递归上限分别核对）、超出浮点范围的数字、孤立的代理项、
/// 正文大小和结构记号数刚好和少一个。这些内容都放在行里面，也就是回读不留下的部分。
#[test]
fn the_readback_agrees_with_the_restore_entry_on_boundary_samples() {
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let store = Store::mobile();
    let base: Value = serde_json::from_slice(&gunzip(&automatic_document(&store, 1))).unwrap();
    assert!(base["library"]["works"][0]["item"].is_object());
    assert!(base["library"]["chapters"][0].is_object());
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut document = base.clone();
        edit(&mut document);
        document.to_string()
    };
    same_outcome(
        dir,
        "unchanged",
        base.to_string().as_bytes(),
        true,
        Outcome::Accepted,
    );

    // 行里面的值：最外层、段、行数组、行、`item` 已经占了 5 层。
    for (levels, fits) in [(122, true), (123, false)] {
        let text =
            with(&|document| document["library"]["works"][0]["item"]["deep"] = nested(levels));
        assert_eq!(nesting(&text), 5 + levels as u32);
        // 预算的深度上限先起作用。
        same_outcome(
            dir,
            &format!("budget depth, {levels} levels"),
            text.as_bytes(),
            false,
            if fits {
                Outcome::Accepted
            } else {
                Outcome::TooLarge
            },
        );
        // 放开预算的深度上限，剩下解析器自己的递归上限：回读必须受同一个上限约束。
        let _budget = Budget::set(Limits {
            depth: u32::MAX,
            ..Limits::STANDARD
        });
        same_outcome(
            dir,
            &format!("parser depth, {levels} levels"),
            text.as_bytes(),
            false,
            if fits {
                Outcome::Accepted
            } else {
                Outcome::Refused
            },
        );
    }
    // 其他位置上的深度：没有上限的行、订阅的行、段以外的值。
    for (label, shell, place) in [
        ("reading note", 3, "/readingNotes/0/deep"),
        ("history row", 4, "/library/history/0/deep"),
        ("subscription row", 4, "/subscriptions/items/0/deep"),
        ("settings", 2, "/settings/deep"),
    ] {
        for (levels, fits) in [(127 - shell, true), (128 - shell, false)] {
            let text = with(&|document| {
                // 回读现在逐行检查各段的行：每个位置都放一行合格的，只加上深层的值，
                // 这个样本比的仍然只是深度。
                document["readingNotes"] = json!([{"uid": "demo:w1", "id": "demo-note",
                    "chapterId": "c1", "quote": "", "note": "demo", "offset": 0, "time": 1}]);
                document["subscriptions"]["items"] =
                    json!([{"source": SITE, "target": "demo-target"}]);
                let row = document
                    .pointer_mut(place.rsplit_once('/').unwrap().0)
                    .unwrap();
                row["deep"] = nested(levels);
            });
            let _budget = Budget::set(Limits {
                depth: u32::MAX,
                ..Limits::STANDARD
            });
            same_outcome(
                dir,
                &format!("{label}, {levels} levels"),
                text.as_bytes(),
                false,
                if fits {
                    Outcome::Accepted
                } else {
                    Outcome::Refused
                },
            );
        }
    }

    // 数字和字符串：把行里的一个占位值换成正文里手写的记号。
    let marked = with(&|document| {
        document["library"]["works"][0]["item"]["demoSlot"] = json!("demo-slot-here");
    });
    let slot = "\"demo-slot-here\"";
    assert_eq!(marked.matches(slot).count(), 1);
    for (label, token, expected) in [
        // 这个构建的解析器保留任意精度的数字，超出浮点范围的数字解析时两边都接受。
        ("number beyond f64", "1e999", Outcome::Accepted),
        ("negative number beyond f64", "-1e999", Outcome::Accepted),
        (
            "integer beyond u64",
            "123456789012345678901234567890",
            Outcome::Accepted,
        ),
        ("surrogate pair", r#""\ud83d\ude00""#, Outcome::Accepted),
        ("lone high surrogate", r#""\ud800""#, Outcome::Refused),
        ("lone low surrogate", r#""\udc00""#, Outcome::Refused),
        ("malformed number", "01", Outcome::Refused),
        ("raw control character", "\"demo\u{1}\"", Outcome::Refused),
    ] {
        let text = marked.replace(slot, token);
        same_outcome(dir, label, text.as_bytes(), false, expected);
    }

    // 正文大小：刚好等于上限的通过，少一个字节的预算下两边都是“过大”。
    let text = base.to_string();
    for (decoded, expected) in [
        (text.len() as u64, Outcome::Accepted),
        (text.len() as u64 - 1, Outcome::TooLarge),
    ] {
        let _budget = Budget::set(Limits {
            decoded,
            ..Limits::STANDARD
        });
        same_outcome(
            dir,
            &format!("size {decoded}"),
            text.as_bytes(),
            false,
            expected,
        );
    }
    // 结构记号数：先找出这份正文刚好需要的预算。
    let needed = (1u64..100_000)
        .find(|nodes| {
            DecodedBackup::decode(
                gzip(text.as_bytes()).as_slice(),
                &Limits {
                    nodes: *nodes,
                    ..Limits::STANDARD
                },
                &|| false,
            )
            .is_ok()
        })
        .expect("the sample fits in some budget");
    assert!(needed > 20);
    for (nodes, expected) in [(needed, Outcome::Accepted), (needed - 1, Outcome::TooLarge)] {
        let _budget = Budget::set(Limits {
            nodes,
            ..Limits::STANDARD
        });
        same_outcome(
            dir,
            &format!("{nodes} tokens"),
            text.as_bytes(),
            false,
            expected,
        );
    }
}

/// 行数的边界：编码端在不设上限时写出的归档，放到收紧的上限下，回读和真正的导入结论相同。
/// 刚好在上限上的通过并且导入成功，多一条的两边都是“过大”。
#[test]
fn the_readback_applies_the_row_limits_of_the_import() {
    const LIMIT: usize = 3;
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    type Seed = fn(&Store, usize);
    let cases: [(&str, Seed); 4] = [
        ("subscriptions", |store, extra| {
            add_subscriptions(store, 0, LIMIT + extra)
        }),
        ("tavern resources", |store, extra| {
            add_resources(store, 0, LIMIT + extra)
        }),
        ("tavern sessions", |store, extra| {
            add_resources(store, 0, 1);
            add_sessions(store, 0, LIMIT + extra)
        }),
        ("tavern edits", |store, extra| {
            add_resources(store, 0, 1);
            add_edits(store, 0, LIMIT + extra)
        }),
    ];
    let limits = rows(RowLimits {
        subscriptions: LIMIT as u64,
        resources: LIMIT as u64,
        sessions: LIMIT as u64,
        edits: LIMIT as u64,
    });
    for (label, seed) in cases {
        for (extra, expected) in [(0, Outcome::Accepted), (1, Outcome::TooLarge)] {
            let store = Store::mobile();
            seed(&store, extra);
            let text = gunzip(&unlimited_document(&store, 1));
            let _budget = Budget::set(limits);
            same_outcome(
                dir,
                &format!("{label}, {extra} over"),
                &text,
                true,
                expected,
            );
        }
    }
    // 订阅没有 `items` 时导入端读 `targets`，回读数的也是它；段是空值时两边都不检查。
    let store = Store::mobile();
    add_subscriptions(&store, 0, LIMIT + 1);
    let document: Value = serde_json::from_slice(&gunzip(&unlimited_document(&store, 1))).unwrap();
    let _budget = Budget::set(limits);
    let mut renamed = document.clone();
    let items = renamed["subscriptions"]
        .as_object_mut()
        .unwrap()
        .remove("items")
        .unwrap();
    renamed["subscriptions"]["targets"] = items;
    same_outcome(
        dir,
        "targets in place of items",
        renamed.to_string().as_bytes(),
        true,
        Outcome::TooLarge,
    );
    let mut ignored = document.clone();
    ignored["subscriptions"]["targets"] = ignored["subscriptions"]["items"].clone();
    ignored["subscriptions"]["items"] = json!([]);
    same_outcome(
        dir,
        "targets beside items",
        ignored.to_string().as_bytes(),
        true,
        Outcome::Accepted,
    );
    let mut absent = document.clone();
    absent["subscriptions"] = Value::Null;
    same_outcome(
        dir,
        "no subscriptions section",
        absent.to_string().as_bytes(),
        true,
        Outcome::Accepted,
    );
}

/// 导入端只看备份内容就会拒绝的设置和阅读笔记，编码端在写出之前用同一个判断拒绝：
/// 手动导出和自动备份都不留下文件，上一份自动备份、上次备份时间和书库都不变；
/// 改回合格的值之后照常写出。修正之前这样的备份照常写出并顶掉上一份，导入时整份被拒绝。
#[test]
fn an_export_refuses_settings_and_reading_notes_the_import_would_reject() {
    const DAY: i64 = 86_400_000;
    fn note(offset: i64) -> Value {
        json!([{"uid": format!("{SITE}:w1"), "id": "demo-note-1", "chapterId": "c1",
            "offset": offset, "quote": "演示引文", "note": "演示笔记",
            "time": 1_700_000_000_000i64}])
    }
    type Arrange = fn(&Store, bool);
    let cases: [(&str, Arrange, Value); 3] = [
        (
            "a setting outside its choices",
            |store, valid| set_setting(store, "gridColumns", json!(if valid { 4 } else { 5 })),
            json!({"settings": {"gridColumns": 5}}),
        ),
        (
            "a setting of the wrong type",
            |store, valid| {
                set_setting(
                    store,
                    "incognito",
                    if valid { json!(true) } else { json!("yes") },
                )
            },
            json!({"settings": {"incognito": "yes"}}),
        ),
        (
            "a reading note with a negative offset",
            |store, valid| {
                fs::write(
                    store.root().join("reading_notes.json"),
                    note(if valid { 0 } else { -1 }).to_string(),
                )
                .unwrap()
            },
            json!({"readingNotes": note(-1)}),
        ),
    ];
    for (case, arrange, incoming) in cases {
        let store = Store::mobile();
        let root = store.root();
        keep(&store, 1);
        arrange(&store, true);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("automatic");
        let first = automatic_if_due(&store.db, root, &dir, "20260101_000000", || false)
            .unwrap_or_else(|error| panic!("{case}: {error}"))
            .expect("due");
        let published = fs::read(dir.join(&first)).unwrap();
        let stamped = settings_on_disk(root)["lastAutoBackup"].as_i64().unwrap();
        let mut target = Store::mobile();
        let decoded = DecodedBackup::open(&dir.join(&first), None, || false).unwrap();
        restore(&mut target, decoded, &Browser::default())
            .unwrap_or_else(|error| panic!("{case}: {error}"));

        // 导入端确实只凭内容就拒绝这样的备份。
        let mut document = json!({"format": "parkbak", "version": 1, "createdAt": 1,
            "origin": "automatic"});
        for (name, value) in incoming.as_object().unwrap() {
            document[name] = value.clone();
        }
        let crafted = sealed_document(out.path(), "crafted.parkbak", &document, Scope::Automatic);
        let mut target = Store::mobile();
        let decoded = DecodedBackup::open(&crafted, None, || false).unwrap();
        assert!(
            matches!(
                restore(&mut target, decoded, &Browser::default()),
                Err(recovery::Error::Backup(Error::Invalid))
            ),
            "{case}: the import accepted it"
        );

        arrange(&store, false);
        set_setting(&store, "lastAutoBackup", json!(stamped - 2 * DAY));
        let before = store.state();
        for attempt in ["20260103_000000", "20260103_000001"] {
            let result = automatic_if_due(&store.db, root, &dir, attempt, || false);
            assert!(
                matches!(result, Err(Error::Invalid)),
                "{case}, {attempt}: {:?}",
                result.map_err(|error| error.to_string())
            );
            assert_eq!(names(&dir), vec![first.clone()], "{case}, {attempt}");
            assert_eq!(fs::read(dir.join(&first)).unwrap(), published, "{case}");
            assert_eq!(
                settings_on_disk(root)["lastAutoBackup"],
                json!(stamped - 2 * DAY),
                "{case}, {attempt}: the last backup time moved"
            );
            let mut after = store.state();
            after.0.remove("auto_backup_pending.json");
            assert_eq!(before, after, "{case}, {attempt}: the store changed");
        }
        let manual = out.path().join("manual");
        assert!(
            matches!(
                export(&store, &manual, Scope::Manual, Some(SECRET)),
                Err(Error::Invalid)
            ),
            "{case}: manual"
        );
        assert_eq!(names(&manual), Vec::<String>::new(), "{case}");

        arrange(&store, true);
        let second = automatic_if_due(&store.db, root, &dir, "20260104_000000", || false)
            .unwrap_or_else(|error| panic!("{case}: {error}"))
            .expect("due");
        assert_eq!(names(&dir), vec![second], "{case}");
    }
}

/// 桌面布局的主题是文字写法，导入端先把它换成数值再校验，认不出的写法整份拒绝。
/// 编码端用的是同一个函数：认得出的照常写出，认不出的在写出之前失败。
#[test]
fn a_desktop_export_refuses_a_theme_the_import_would_reject() {
    for (theme, fits) in [("dark", true), ("demo-theme", false)] {
        let store = Store::desktop();
        set_setting(&store, "themeMode", json!(theme));
        let out = tempfile::tempdir().unwrap();
        let before = store.state();
        let result = export_desktop(&store, out.path(), Scope::Manual, Some(SECRET));
        if fits {
            let document: Value =
                serde_json::from_str(&contents(&result.unwrap(), Some(SECRET))).unwrap();
            assert_eq!(document["settings"]["themeMode"], theme);
        } else {
            assert!(matches!(result, Err(Error::Invalid)), "{theme}");
            assert_eq!(names(out.path()), Vec::<String>::new());
            assert_eq!(before, store.state());
        }
    }
}
