//! 单独一行就让书库一直备份不了的几种内容：列里存的是 BLOB；SQLite 认为是 JSON、导入端的解析器却读不了的条目；
//! 单独解析没有问题、放进归档之后嵌套才超过上限的行。这些行同样留在本机并计数，备份照样做得出来、还原得回去。
//! 每个反例核对四个结论一致：只读查询的行数、导出成功而且文件里没有这一行、回读和清点通过、
//! 还原到全新的空书库成功。另有新旧投影在正常数据上逐字节相同的对照。全部使用演示数据。

use super::super::encode::LIBRARY;
use super::bad_rows::{archived, automatic, column, outlined};
use super::*;
use rusqlite::types::{Value as Sql, ValueRef};

/// 加上存储类型保护之前的书库投影，只在这里用来对照。
const LIBRARY_BEFORE_TYPE_GUARDS: [(&str,&str);4] = [
    ("categories","SELECT json_object('name',name,'sort',sort) FROM categories ORDER BY rowid"),
    ("works", "SELECT json_object('item',json(iif(json_error_position(w.json)=0,w.json,'false')),'source',source,'id',id,
        'favorite',json(iif(favorite,'true','false')),'favoritedAt',favorited_at,'readerMode',reader_mode,
        'categories',(SELECT json_group_array(c.name) FROM work_categories wc JOIN categories c ON c.id=wc.category_id
            WHERE wc.source=w.source AND wc.work_id=w.id)) FROM works w
        WHERE favorite OR reader_mode IS NOT NULL OR EXISTS(SELECT 1 FROM work_categories wc WHERE wc.source=w.source AND wc.work_id=w.id) ORDER BY w.rowid"),
    ("chapters", "SELECT json_object('source',source,'workId',work_id,'chapterId',chapter_id,'title',title,'sort',sort,
        'read',json(iif(read,'true','false')),'lastPage',last_page,'pageCount',page_count,'progressUpdatedAt',progress_updated_at,
        'dateRead',date_read,'position',position,'duration',duration,'positionUpdatedAt',position_updated_at)
        FROM chapters WHERE read OR progress_updated_at IS NOT NULL OR position_updated_at IS NOT NULL ORDER BY rowid"),
    ("history", "SELECT json_object('item',json(iif(json_error_position(w.json)=0,w.json,'false')),'source',h.source,'workId',h.work_id,'time',h.time,
        'chapterId',h.chapter_id,'chapterTitle',h.chapter_title,'page',h.page,'pageCount',h.page_count,'position',h.position)
        FROM history h JOIN works w ON w.source=h.source AND w.id=h.work_id ORDER BY h.rowid"),
];

/// 一条投影查询的全部输出，每行的原始字节。
fn projected(db: &rusqlite::Connection, sql: &str) -> Vec<Vec<u8>> {
    let mut statement = db.prepare(sql).unwrap();
    let mut rows = statement.query([]).unwrap();
    let mut out = Vec::new();
    while let Some(row) = rows.next().unwrap() {
        match row.get_ref(0).unwrap() {
            ValueRef::Text(bytes) => out.push(bytes.to_vec()),
            other => panic!("the projection gave {other:?} for a normal row"),
        }
    }
    out
}

fn text(value: &str) -> Sql {
    Sql::Text(value.to_owned())
}

/// 正常数据上新旧投影写出的行逐字节相同。表没有声明为 STRICT：文本列存文本，可空的还有 NULL；
/// 整数列除了整数还存得进实数和转不成数字的文本。每一列轮着取这些值，步长各不相同，
/// 作品的条目另取对象、数组、不是 JSON 的文本、内容是 JSON 的 BLOB 等几种，作品挂零到三个分类。
#[test]
fn the_guarded_projection_writes_normal_rows_byte_for_byte_as_before() {
    let store = Store::empty();
    let db = &store.db;
    let texts = [
        text("demo-text-MARK-P1"),
        text(""),
        text("引号\"反斜线\\换行\n制表\t零宽\u{200b}表情😀"),
        text("42"),
        text("1.5"),
        text("null"),
        text("{\"a\":[1]}"),
    ];
    let numbers = [
        Sql::Integer(0),
        Sql::Integer(7),
        Sql::Integer(-3),
        Sql::Integer(i64::MAX),
        Sql::Integer(i64::MIN),
        Sql::Real(1.5),
        Sql::Real(-0.25),
        Sql::Real(1e300),
        text("demo-not-a-number"),
        text(""),
    ];
    let optional: Vec<Sql> = numbers.iter().cloned().chain([Sql::Null]).collect();
    let optional_texts: Vec<Sql> = texts.iter().cloned().chain([Sql::Null]).collect();
    let items = [
        text("{}"),
        text("{\"title\":\"demo-item-MARK-P2\",\"tags\":[\"a\",\"b\"],\"n\":1.25}"),
        text("[1]"),
        text("not json {"),
        text("null"),
        text("\"demo-string-item\""),
        text("{a:1,}"),
        text("{\"deep\":[[[[[[[[0]]]]]]]]}"),
        text(""),
        // 内容是合法 JSON 文本的 BLOB 一直备份得出来。
        Sql::Blob(b"{\"title\":\"demo-blob-item-MARK-P3\"}".to_vec()),
    ];
    let pick = |values: &[Sql], index: usize, stride: usize| -> Sql {
        values[(index * stride + stride) % values.len()].clone()
    };
    const ROWS: usize = 66;
    for i in 0..ROWS {
        // 分类的名字不能重复：在取到的文本后面接上序号。
        let name = match pick(&texts, i, 1) {
            Sql::Text(name) => format!("{name}#{i}"),
            _ => unreachable!(),
        };
        db.execute(
            "INSERT INTO categories(name,sort) VALUES(?1,?2)",
            rusqlite::params![name, pick(&numbers, i, 3)],
        )
        .unwrap();
        let (source, id) = (format!("demo-{}", i % 3), format!("w{i}"));
        db.execute(
            "INSERT INTO works(source,id,json,favorite,favorited_at,reader_mode) VALUES(?1,?2,?3,?4,?5,?6)",
            rusqlite::params![
                source,
                id,
                pick(&items, i, 1),
                i % 4 != 0,
                pick(&optional, i, 7),
                pick(&optional, i, 5),
            ],
        )
        .unwrap();
        for category in 0..i % 4 {
            db.execute(
                "INSERT OR IGNORE INTO work_categories(source,work_id,category_id) VALUES(?1,?2,?3)",
                rusqlite::params![source, id, 1 + (i * 5 + category * 11) % (i + 1)],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO chapters(source,work_id,chapter_id,title,sort,read,last_page,page_count,
                progress_updated_at,date_read,position,duration,position_updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            rusqlite::params![
                source,
                id,
                pick(&texts, i, 2),
                pick(&texts, i, 3),
                pick(&numbers, i, 1),
                i % 2 == 0,
                pick(&numbers, i, 3),
                pick(&numbers, i, 7),
                pick(&optional, i, 1),
                pick(&optional, i, 3),
                pick(&numbers, i, 9),
                pick(&numbers, i, 11),
                pick(&optional, i, 5),
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO history(source,work_id,time,chapter_id,chapter_title,page,page_count,position)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            rusqlite::params![
                source,
                id,
                pick(&numbers, i, 3),
                pick(&optional_texts, i, 1),
                pick(&optional_texts, i, 3),
                pick(&numbers, i, 7),
                pick(&numbers, i, 9),
                pick(&optional, i, 1),
            ],
        )
        .unwrap();
    }
    for ((section, sql), (old_section, old_sql)) in LIBRARY.iter().zip(LIBRARY_BEFORE_TYPE_GUARDS) {
        assert_eq!(*section, old_section);
        assert_ne!(*sql, old_sql);
        let (new, old) = (projected(db, sql), projected(db, old_sql));
        assert!(old.len() >= ROWS / 2, "{section}: {} rows", old.len());
        assert_eq!(new.len(), old.len(), "{section}");
        for (index, (new, old)) in new.iter().zip(&old).enumerate() {
            assert_eq!(
                new,
                old,
                "{section} row {index}: {}",
                String::from_utf8_lossy(old)
            );
        }
    }
    // 这批数据里确实有各种存储类型，作品也确实挂着多个分类。
    let kinds = column(
        &store,
        "SELECT DISTINCT typeof(sort)||'/'||typeof(position_updated_at) FROM chapters ORDER BY 1",
    );
    for kind in ["integer/null", "real/integer", "text/real", "integer/text"] {
        assert!(kinds.iter().any(|seen| seen == kind), "{kind}: {kinds:?}");
    }
    let most: i64 = db
        .query_row(
            "SELECT max(n) FROM (SELECT count(*) AS n FROM work_categories GROUP BY source,work_id)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(most >= 3);
}

/// 一个反例应有的结论。
struct Expect {
    withheld: WithheldRows,
    /// 归档里分类、作品、章节、历史的行数。
    archived: [usize; 4],
    /// 不得出现在归档里的标记。
    absent: Vec<&'static str>,
    /// 手动导出也走一遍（口令要做密钥派生，逐列的大循环里只做自动备份）。
    manual: bool,
}

/// 清点认不认这份自动备份的正文。
fn inventoried(text: &str) -> bool {
    let limits = Limits::current();
    let outline = DecodedBackup::outline(gzip(text.as_bytes()).as_slice(), &limits, &|| false)
        .unwrap_or_else(|error| panic!("the published text does not parse: {error}"));
    super::super::archive::complete_automatic(
        &outline,
        &limits,
        super::super::rows::Layout::Portable,
    )
    .is_some()
}

/// 四个结论一致：查询给出的行数；导出成功而且文件里没有留下的行；回读（发布本身）和清点通过；
/// 写出的文件还原得进一个全新的空书库。返回自动备份的正文和还原出来的书库。
fn conclusions_agree(case: &str, store: &Store, expect: &Expect) -> (String, Store) {
    let before = dump(&store.db);
    assert_eq!(
        withheld_rows(&store.db, || false)
            .unwrap_or_else(|error| panic!("{case}: the query failed: {error}")),
        expect.withheld,
        "{case}"
    );
    let out = tempfile::tempdir().unwrap();
    let mut files = vec![(
        automatic(store, &out.path().join("automatic"))
            .unwrap_or_else(|error| panic!("{case}: the automatic backup failed: {error}")),
        None,
    )];
    if expect.manual {
        files.push((
            export(
                store,
                &out.path().join("manual"),
                Scope::Manual,
                Some(SECRET),
            )
            .unwrap_or_else(|error| panic!("{case}: the manual export failed: {error}")),
            Some(SECRET),
        ));
    }
    assert_eq!(dump(&store.db), before, "{case}: the library changed");
    let mut results = Vec::new();
    for (file, secret) in &files {
        let text = contents(file, *secret);
        assert_eq!(archived(&text), expect.archived, "{case}");
        for mark in &expect.absent {
            assert!(!text.contains(mark), "{case}: {mark} was exported");
        }
        assert!(outlined(&text), "{case}: the read-back refuses the file");
        let decoded = DecodedBackup::open(file, *secret, || false)
            .unwrap_or_else(|error| panic!("{case}: the backup does not open: {error}"));
        let mut target = Store::empty();
        restore(&mut target, decoded, &Browser::default())
            .unwrap_or_else(|error| panic!("{case}: the backup does not restore: {error}"));
        results.push((text, target));
    }
    assert!(
        inventoried(&results[0].0),
        "{case}: the inventory does not count the file"
    );
    assert_eq!(
        withheld_rows(&store.db, || false).unwrap(),
        expect.withheld,
        "{case}: the rows are no longer in the library"
    );
    results.swap_remove(0)
}

fn withheld(kind: &str, count: u64) -> WithheldRows {
    let mut rows = WithheldRows::default();
    match kind {
        "categories" => rows.categories = count,
        "works" => rows.works = count,
        "chapters" => rows.chapters = count,
        "history" => rows.history = count,
        other => panic!("unknown kind {other}"),
    }
    rows
}

/// 审查时的三个重现：章节标题、作品标识、分类名字存成 BLOB。修正之前查询和导出都以数据库错误失败，
/// 只要那一行还在就一直做不出备份。分类名字是 BLOB 时，挂在它下面的作品照常写出，只是不列这个分类。
#[test]
fn a_blob_stored_in_a_title_an_identifier_or_a_category_name_stays_local() {
    let store = Store::mobile();
    store
        .db
        .execute_batch(
            "UPDATE chapters SET title=x'6162' WHERE chapter_id='c1';
             INSERT INTO chapters(source,work_id,chapter_id,title,read) VALUES('demo','w1','c2','demo-good-chapter-MARK-L1',1);
             INSERT INTO works(source,id,json,favorite) VALUES('demo',x'6162','{\"title\":\"demo-blob-work-MARK-L2\"}',1);
             INSERT INTO categories(name,sort) VALUES(x'6162',4);
             INSERT INTO work_categories(source,work_id,category_id)
               SELECT 'demo','w1',id FROM categories WHERE typeof(name)='blob';
             -- 只挂在这个分类下面的作品：不是收藏，也没有阅读模式。
             INSERT INTO works(source,id,json) VALUES('demo','w-only','{\"title\":\"demo-only-MARK-L3\"}');
             INSERT INTO work_categories(source,work_id,category_id)
               SELECT 'demo','w-only',id FROM categories WHERE typeof(name)='blob';",
        )
        .unwrap();
    let expect = Expect {
        withheld: WithheldRows {
            categories: 1,
            works: 1,
            chapters: 1,
            history: 0,
        },
        archived: [1, 2, 1, 1],
        absent: vec!["demo-blob-work-MARK-L2"],
        manual: true,
    };
    let (text, target) = conclusions_agree("reviewer blobs", &store, &expect);
    let document: Value = serde_json::from_str(&text).unwrap();
    let works = document["library"]["works"].as_array().unwrap();
    assert_eq!(works[0]["categories"], json!(["演示分类"]));
    assert_eq!(works[1]["id"], "w-only");
    assert_eq!(works[1]["categories"], json!([]));
    assert_eq!(
        column(
            &target,
            "SELECT w.work_id||'/'||c.name FROM work_categories w JOIN categories c ON c.id=w.category_id ORDER BY 1"
        ),
        ["w1/演示分类"]
    );
    assert_eq!(
        column(&target, "SELECT chapter_id FROM chapters ORDER BY 1"),
        ["c2"]
    );
    assert_eq!(
        column(&target, "SELECT id FROM works ORDER BY 1"),
        ["w-only", "w1"]
    );
}

/// 每一个直接送进 JSON 函数的列各存一次 BLOB，一次是 JSON 函数会报错的内容，一次是恰好能当作
/// JSONB 空值读出来的一个零字节：这一行都留在本机并计入它的种类，别的行照常备份和还原。
/// 历史行要连上作品才会导出，所以键是 BLOB 的历史行配一行键相同的作品。
#[test]
fn a_blob_in_any_projected_column_keeps_only_that_row_local() {
    let chapter = |column: &str| {
        let keys = ["source", "work_id", "chapter_id"];
        let values = keys.map(|key| {
            if key == column {
                "?1"
            } else {
                "'demo-blob-key'"
            }
        });
        let extra = if keys.contains(&column) {
            String::new()
        } else {
            format!(",{column}")
        };
        let bound = if keys.contains(&column) { "" } else { ",?1" };
        format!(
            "INSERT INTO chapters(source,work_id,chapter_id,read{extra}) VALUES({},1{bound})",
            values.join(",")
        )
    };
    let history = |column: &str| {
        let (source, work) = match column {
            "source" => ("?1", "'w-blob'"),
            "work_id" => ("'demo'", "?1"),
            _ => ("'demo'", "'w-blob'"),
        };
        let (extra, bound) = match column {
            "source" | "work_id" => (String::new(), ""),
            "time" => (String::new(), ""),
            other => (format!(",{other}"), ",?1"),
        };
        let time = if column == "time" { "?1" } else { "5" };
        format!(
            "INSERT INTO works(source,id,json) VALUES({source},{work},'{{}}');
             INSERT INTO history(source,work_id,time{extra}) VALUES({source},{work},{time}{bound})"
        )
    };
    let mut cases: Vec<(&str, String, String)> = vec![
        ("categories", "name".into(), "INSERT INTO categories(name,sort) VALUES(?1,3)".into()),
        (
            "categories",
            "sort".into(),
            "INSERT INTO categories(name,sort) VALUES('demo-blob-category-MARK-L4',?1)".into(),
        ),
        (
            "works",
            "source".into(),
            "INSERT INTO works(source,id,json,favorite) VALUES(?1,'w-blob','{}',1)".into(),
        ),
        (
            "works",
            "id".into(),
            "INSERT INTO works(source,id,json,favorite) VALUES('demo',?1,'{}',1)".into(),
        ),
        (
            "works",
            "favorited_at".into(),
            "INSERT INTO works(source,id,json,favorite,favorited_at) VALUES('demo','w-blob','{}',1,?1)".into(),
        ),
        (
            "works",
            "reader_mode".into(),
            "INSERT INTO works(source,id,json,reader_mode) VALUES('demo','w-blob','{}',?1)".into(),
        ),
    ];
    for column in [
        "source",
        "work_id",
        "chapter_id",
        "title",
        "sort",
        "last_page",
        "page_count",
        "progress_updated_at",
        "date_read",
        "position",
        "duration",
        "position_updated_at",
    ] {
        cases.push(("chapters", column.into(), chapter(column)));
    }
    for column in [
        "source",
        "work_id",
        "time",
        "chapter_id",
        "chapter_title",
        "page",
        "page_count",
        "position",
    ] {
        cases.push(("history", column.into(), history(column)));
    }
    assert_eq!(cases.len(), 26);
    for blob in [vec![0x61u8, 0x62], vec![0u8]] {
        for (kind, column, sql) in &cases {
            let case = format!("{kind}.{column} = {blob:02x?}");
            let store = Store::mobile();
            for statement in sql.split(';') {
                let bound = statement.matches("?1").count().min(1);
                let outcome = if bound == 1 {
                    store.db.execute(statement, [&blob])
                } else {
                    store.db.execute(statement, [])
                };
                outcome.unwrap_or_else(|error| panic!("{case}: {error}: {statement}"));
            }
            let expect = Expect {
                withheld: withheld(kind, 1),
                archived: [1, 1, 1, 1],
                absent: vec!["demo-blob-category-MARK-L4"],
                manual: false,
            };
            let (_, target) = conclusions_agree(&case, &store, &expect);
            assert_eq!(titles(&target), vec![MARK_TITLE.to_owned()], "{case}");
        }
    }
}

/// SQLite 认为是 JSON、导入端的解析器却读不了的作品条目：字符串里落单的代理码转义，
/// 以及第一个键恰好是解析器内部数字标记的对象。作品行和带着同一个条目的历史行都留在本机。
/// 修正之前查询全是 0，导出每次都以读不回来失败。
#[test]
fn an_item_sqlite_accepts_but_the_json_parser_cannot_read_stays_local() {
    let samples = [
        (
            "lone surrogate",
            r#"{"title":"demo-unreadable-MARK-L5 \ud800"}"#,
        ),
        (
            "number marker key",
            r#"{"$serde_json::private::Number":"zzz","title":"demo-unreadable-MARK-L5"}"#,
        ),
    ];
    for (case, item) in samples {
        let store = Store::mobile();
        // SQLite 接受它；解析器读不了。两个前提都当场核对。
        let position: i64 = store
            .db
            .query_row("SELECT json_error_position(?1)", [item], |row| row.get(0))
            .unwrap();
        assert_eq!(position, 0, "{case}: SQLite refuses the sample");
        assert!(
            serde_json::from_str::<Value>(item).is_err(),
            "{case}: the parser reads the sample"
        );
        store
            .db
            .execute(
                "INSERT INTO works(source,id,json,favorite) VALUES('demo','w-unreadable',?1,1)",
                [item],
            )
            .unwrap();
        store
            .db
            .execute_batch(
                "INSERT INTO history(source,work_id,time) VALUES('demo','w-unreadable',5);
                 INSERT INTO chapters(source,work_id,chapter_id,read) VALUES('demo','w-unreadable','c1',1);",
            )
            .unwrap();
        let expect = Expect {
            withheld: WithheldRows {
                works: 1,
                history: 1,
                ..Default::default()
            },
            // 章节行不带条目，照常备份。
            archived: [1, 1, 2, 1],
            absent: vec!["demo-unreadable-MARK-L5"],
            manual: true,
        };
        let (_, target) = conclusions_agree(case, &store, &expect);
        assert_eq!(titles(&target), vec![MARK_TITLE.to_owned()], "{case}");
        assert_eq!(
            column(
                &target,
                "SELECT work_id||'/'||chapter_id FROM chapters ORDER BY 1"
            ),
            ["w-unreadable/c1", "w1/c1"],
            "{case}"
        );
    }
}

/// 嵌套深度的两侧。条目里的 `tags` 嵌套 122 层时，这一行放进归档刚好到 127 层：照常备份、还原。
/// 再深一层，单独解析仍然没有问题，放进归档就超过上限：作品行和带同一个条目的历史行留在本机。
/// 126 层时连单独解析也过不了，同样留下。修正之前 123 层起查询全是 0，导出每次都以超出上限失败。
#[test]
fn a_row_too_deep_only_once_it_is_inside_the_archive_stays_local() {
    for levels in [121usize, 122, 123, 124, 125, 126, 150] {
        let case = format!("{levels} levels");
        let item = json!({"title": "demo-deep-MARK-L6", "tags": nested(levels)}).to_string();
        // 行自己的两层（行、条目）加上归档外面的三层。
        let fits = levels + 5 <= 127;
        let alone = format!("{{\"item\":{item}}}");
        assert_eq!(
            serde_json::from_str::<Value>(&alone).is_ok(),
            levels + 2 <= 127,
            "{case}: parsing the row on its own"
        );
        let store = Store::mobile();
        store
            .db
            .execute(
                "INSERT INTO works(source,id,json,favorite) VALUES('demo','w-deep',?1,1)",
                [&item],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO history(source,work_id,time) VALUES('demo','w-deep',5)",
                [],
            )
            .unwrap();
        let kept = usize::from(fits);
        let expect = Expect {
            withheld: WithheldRows {
                works: 1 - kept as u64,
                history: 1 - kept as u64,
                ..Default::default()
            },
            archived: [1, 1 + kept, 1, 1 + kept],
            absent: if fits {
                Vec::new()
            } else {
                vec!["demo-deep-MARK-L6"]
            },
            manual: levels == 122 || levels == 123,
        };
        let (text, target) = conclusions_agree(&case, &store, &expect);
        if fits {
            assert_eq!(nesting(&text), levels as u32 + 5, "{case}");
            let restored: String = target
                .db
                .query_row("SELECT json FROM works WHERE id='w-deep'", [], |row| {
                    row.get(0)
                })
                .unwrap();
            let restored: Value = serde_json::from_str(&restored).unwrap();
            assert_eq!(restored["tags"], nested(levels), "{case}");
        } else {
            assert_eq!(titles(&target), vec![MARK_TITLE.to_owned()], "{case}");
        }
    }
    // 刚好到上限的那一份确实用满了 127 层。
    assert_eq!(122 + 5, 127);
}

/// 整份备份的上限不归逐行的判断管：正文超过大小上限时导出照旧整个失败，没有哪一行被悄悄留下。
#[test]
fn whole_archive_limits_still_fail_the_export_instead_of_dropping_rows() {
    let store = Store::mobile();
    let _budget = Budget::set(Limits {
        decoded: 64,
        ..Limits::STANDARD
    });
    let out = tempfile::tempdir().unwrap();
    assert!(matches!(
        automatic(&store, out.path()),
        Err(Error::TooLarge)
    ));
    assert_eq!(names(out.path()), Vec::<String>::new());
    assert_eq!(
        withheld_rows(&store.db, || false).unwrap(),
        WithheldRows::default()
    );
}
