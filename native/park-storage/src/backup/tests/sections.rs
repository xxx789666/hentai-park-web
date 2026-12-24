//! 回读和保留数的清点对归档六段内容的结论，与把同一份归档合并进一个全新的空书库的结论相同。
//!
//! 从编码端写出的一份六段齐全的正文出发，对每一段、每一种行逐个字段换值、删掉、加上、写两遍，
//! 再加上整段、整个数组、行与行之间引用和字段先后的样本。每一个样本都真的导入一次，
//! 与回读逐个对照，两个方向都要一致：回读通过的导入成功，回读拒绝的导入失败。
//! 移动端与 Apple 的布局和桌面布局各跑一遍，各自对照自己的导入入口。样本没有穷举。
//!
//! 另有保留一份时的轮替：导入端会拒绝的内容不发布、不占保留名额、不被当成中断的写入来承接，
//! 上一份还原得回来的备份留着，上次备份时间不动。全部使用演示数据。

use super::super::rows::Layout;
use super::bad_rows::{due, last_backup, LONG_AGO};
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::params;

const CREATED: u128 = 1_700_000_000_000;
/// 演示酒馆资源的标识：一张 JSON 角色卡、一本词书、一张嵌在 PNG 里的角色卡。
const CARD: &str = "tavern-local:demo-card-1";
const BOOK: &str = "tavern-local:demo-book-1";
const PORTRAIT: &str = "tavern-local:demo-card-2";
/// 只有一个像素的 PNG。
const PIXEL: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

fn character(name: &str) -> Value {
    json!({"name": name, "description": "演示描述", "first_mes": "演示开场白"})
}

fn lorebook() -> Value {
    json!({"name": "演示词书", "entries": [{"keys": ["演示"], "content": "演示词条"}]})
}

fn add_resource(store: &Store, uid: &str, kind: &str, format: &str, card: &Value, original: &[u8]) {
    let (source, id) = uid.split_once(':').unwrap();
    let item = json!({"source": source, "id": id, "mediaKind": "tavern", "tavernKind": kind,
        "title": card["name"]});
    store
        .db
        .execute(
            "INSERT INTO tavern_resources VALUES(?,?,?,?,?,?,1700000000000)",
            params![
                uid,
                item.to_string(),
                kind,
                format,
                card.to_string(),
                original
            ],
        )
        .unwrap();
}

/// 在演示书库上给每一段都放上几行：设置、阅读笔记、订阅，酒馆的三种资源、修订和会话。
fn fill(store: &Store) {
    let root = store.root();
    let mut settings = settings_on_disk(root);
    for (name, value) in [
        ("askCategoryOnFavorite", json!(true)),
        ("blockedTags", json!(["demo-tag"])),
        ("autoBackupKeep", json!(3)),
        ("historyLimit", json!(500)),
        ("blockedWorks", json!({"demo:w9": "演示屏蔽"})),
        ("searchHistories", json!({"[\"all\"]": ["demo"]})),
        ("demoUnknown", json!({"a": 1})),
    ] {
        settings[name] = value;
    }
    fs::write(root.join("settings.json"), settings.to_string()).unwrap();
    fs::write(
        root.join("reading_notes.json"),
        json!([
            {"uid": "demo:w1", "id": "demo-note-1", "chapterId": "c1", "quote": "演示摘录",
                "note": "demo-note-MARK-N1", "offset": 3, "time": 1_700_000_000_000i64},
            {"uid": "demo:w1", "id": "demo-note-2", "chapterId": "c1", "quote": "",
                "note": "", "offset": 0, "time": 1_700_000_000_001i64},
        ])
        .to_string(),
    )
    .unwrap();
    for (n, (dimension, target, label, enabled)) in [
        ("posts", "demo-target-1", "demo-target-1", 1),
        ("tags", "demo-target-2", "演示订阅", 0),
    ]
    .into_iter()
    .enumerate()
    {
        let identity =
            crate::subscriptions::target_identity(SITE, dimension, target, label).unwrap();
        store
            .db
            .execute(
                "INSERT INTO subscriptions(identity,source,dimension,target,label,enabled,notify,created_at)
                 VALUES(?,?,?,?,?,?,1,?)",
                params![identity, SITE, dimension, target, label, enabled, n as i64],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO subscription_checks(identity) VALUES(?)",
                [&identity],
            )
            .unwrap();
    }
    let card = character("演示角色");
    let book = lorebook();
    let portrait = character("演示立绘角色");
    add_resource(
        store,
        CARD,
        "character",
        "json",
        &card,
        card.to_string().as_bytes(),
    );
    add_resource(
        store,
        BOOK,
        "lorebook",
        "json",
        &book,
        book.to_string().as_bytes(),
    );
    let image = park_domain::tavern::encode_resource(
        "character",
        Some(&STANDARD.decode(PIXEL).unwrap()),
        &portrait,
    )
    .expect("a card inside a PNG");
    add_resource(store, PORTRAIT, "character", "png", &portrait, &image);
    for (revision, uid, content) in [
        ("1", CARD, character("演示角色旧稿")),
        ("2", BOOK, lorebook()),
    ] {
        store
            .db
            .execute(
                "INSERT INTO tavern_edits VALUES(?,?,5,?)",
                params![format!("{revision:0>32}"), uid, content.to_string()],
            )
            .unwrap();
    }
    for (id, parent, books) in [
        ("demo-session-1", None, vec![BOOK]),
        ("demo-session-2", Some("demo-session-1"), vec![]),
    ] {
        let mut data = json!({"id": id, "resourceUid": CARD, "updatedAt": 1_700_000_000_000i64,
            "title": "演示会话", "books": books, "card": card,
            "messages": [{"role": "user", "content": "演示提问"},
                {"role": "assistant", "content": "演示回答"}],
            "alternatives": {"1": [{"role": "assistant", "content": "演示备选"}]},
            "cast": {"demo-cast": {"name": "演示配角"}}});
        if let Some(parent) = parent {
            data["parentId"] = parent.into();
        }
        store
            .db
            .execute(
                "INSERT INTO tavern_sessions VALUES(?,?,?,1700000000000)",
                params![id, CARD, data.to_string()],
            )
            .unwrap();
    }
}

/// 编码端写出的一份六段齐全的正文。用含凭据的范围写出，站点段最全（选项、私有数据、Cookie 都在）；
/// 保留数的清点只认自动备份，所以把来源改成自动备份，各段的内容不变。
fn base(layout: Layout) -> Value {
    let mut packed = Vec::new();
    match layout {
        Layout::Portable => {
            let store = Store::mobile();
            fill(&store);
            fs::write(
                store.root().join("sources.json"),
                json!({"sources": [registry_row(SITE, 0)], "removedOfficial": ["demo-removed"]})
                    .to_string(),
            )
            .unwrap();
            super::super::encode::write_at(
                &store.db,
                store.root(),
                &mut packed,
                Scope::WithCredentials,
                true,
                true,
                true,
                CREATED,
                &mut |key, digest| declared(key, digest),
                || false,
            )
            .unwrap();
        }
        Layout::Desktop => {
            let store = Store::desktop();
            fill(&store);
            let snapshot =
                super::super::desktop::snapshot(store.root(), &desktop_registry(), true).unwrap();
            super::super::encode::write_sections(
                &store.db,
                store.root(),
                &mut packed,
                Scope::WithCredentials,
                true,
                true,
                true,
                CREATED,
                || false,
                super::super::encode::Sites::Desktop(&snapshot),
            )
            .unwrap();
        }
    }
    let mut document: Value = serde_json::from_slice(&gunzip(&packed)).unwrap();
    document["origin"] = json!("automatic");
    // 样本表靠这些位置上有东西，先确认演示数据都写出来了。
    for place in [
        "/settings/themeMode",
        "/sources/sources/0/key",
        "/sources/settings/demo",
        "/sources/data/demo",
        "/sources/cookies/demo",
        "/readingNotes/1/id",
        "/subscriptions/items/1/target",
        "/tavern/resources/2/original",
        "/tavern/edits/1/content",
        "/tavern/sessions/1/parentId",
        "/library/categories/0/name",
        "/library/works/0/item",
        "/library/chapters/0/chapterId",
        "/library/history/0/workId",
    ] {
        assert!(
            document.pointer(place).is_some(),
            "{layout:?}: nothing at {place}"
        );
    }
    assert_eq!(document["tavern"]["resources"][0]["kind"], "character");
    assert_eq!(document["tavern"]["resources"][1]["kind"], "lorebook");
    assert_eq!(document["tavern"]["resources"][2]["format"], "png");
    document
}

// ---- 样本 ----

const SLOT: &str = "demo-slot-MARK-S7";

struct Sample {
    label: String,
    text: String,
    /// 这个样本没有改动六段的形状，也没有在清点另外计较的位置上重复键：
    /// 保留数的清点对它的结论应当与回读相同。其余样本只要求清点认的回读一定通过。
    inner: bool,
}

fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap()
}

fn brief(text: &str) -> String {
    if text.chars().count() > 48 {
        format!(
            "{}… ({} bytes)",
            text.chars().take(40).collect::<String>(),
            text.len()
        )
    } else {
        text.to_owned()
    }
}

fn child<'a>(holder: &'a Value, key: &str) -> Option<&'a Value> {
    match holder {
        Value::Array(rows) => rows.get(key.parse::<usize>().ok()?),
        other => other.get(key),
    }
}

/// 把 `parent` 指的对象或数组里 `key` 那一项换成一段 JSON 原文。对象里没有这一项时加上。
/// 原文不必是一个值：写成 `甲,"键":乙` 就是同一个键写两遍。
fn replaced(base: &Value, parent: &str, key: &str, with: &str) -> String {
    let mut document = base.clone();
    match document
        .pointer_mut(parent)
        .unwrap_or_else(|| panic!("nothing at {parent:?}"))
    {
        Value::Array(rows) => rows[key.parse::<usize>().unwrap()] = json!(SLOT),
        Value::Object(fields) => {
            fields.insert(key.to_owned(), json!(SLOT));
        }
        other => panic!("{parent} holds {other}"),
    }
    let text = document.to_string();
    let slot = quoted(SLOT);
    assert_eq!(text.matches(&slot).count(), 1, "{parent}/{key}");
    text.replace(&slot, with)
}

fn removed(base: &Value, parent: &str, key: &str) -> String {
    let mut document = base.clone();
    match document.pointer_mut(parent).unwrap() {
        Value::Array(rows) => {
            rows.remove(key.parse().unwrap());
        }
        Value::Object(fields) => {
            fields.remove(key).expect("the field is there");
        }
        other => panic!("{parent} holds {other}"),
    }
    document.to_string()
}

/// 每个字段都换一遍的值，写成 JSON 原文：空值、布尔、各种数字（零、负数、小数、指数、
/// 整数字段的上限和上限加一、64 位的边界、超出 64 位、超出浮点范围、五百位）、
/// 各种文字（空的、空白、带 NUL、带组合字符、大写、超过 64 KiB）、数组和对象。
fn palette() -> Vec<String> {
    let mut values: Vec<String> = [
        "null",
        "true",
        "false",
        "0",
        "1",
        "2",
        "3",
        "-1",
        "-0",
        "1.5",
        "1e3",
        "8640000000000000",
        "8640000000000001",
        "9223372036854775807",
        "9223372036854775808",
        "18446744073709551616",
        "1e999",
        "1e-999",
        "\"\"",
        "\" \"",
        "\"demo-value-MARK-P3\"",
        "\"a\\u0000b\"",
        "\"e\\u0301\"",
        "\"DEMO\"",
        "[]",
        "[1]",
        "[\"demo\"]",
        "[[]]",
        "{}",
        "{\"demoExtra\":1}",
        "{\"a\":{\"b\":[{}]}}",
    ]
    .iter()
    .map(|value| (*value).to_owned())
    .collect();
    values.push("7".repeat(500));
    values.push(quoted(&"长".repeat(22_000)));
    values
}

/// 布局无关的行在第二种布局上只换这几个值：那几段的检查和导入走的是同一段代码。
fn short_palette() -> Vec<String> {
    ["null", "0", "\"\"", "\"demo-value-MARK-P3\"", "[]", "{}"]
        .iter()
        .map(|value| (*value).to_owned())
        .collect()
}

/// 一个对象（或数组）里要逐个字段改的位置。
struct Target {
    label: &'static str,
    parent: String,
    keys: Vec<String>,
    inner: bool,
    /// 换值时用完整的一组值，还是只用几个。
    full: bool,
}

fn keys_of(base: &Value, parent: &str, more: &[&str]) -> Vec<String> {
    let mut keys: Vec<String> = base
        .pointer(parent)
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("no object at {parent}"))
        .keys()
        .cloned()
        .collect();
    for key in more {
        if !keys.iter().any(|known| known == key) {
            keys.push((*key).to_owned());
        }
    }
    keys
}

/// 某个字段除了通用的那组值之外还要换的值：贴着这个字段自己的规则的边界。
fn special(base: &Value, target: &str, key: &str) -> Vec<String> {
    let text = |values: &[&str]| values.iter().map(|value| quoted(value)).collect::<Vec<_>>();
    let long = |units: usize| quoted(&"字".repeat(units));
    let site_keys = || {
        let mut keys = text(&[
            "_app",
            "bad key",
            "source_install_demo",
            "backup_restore",
            "demo-other_site",
        ]);
        keys.push(quoted(&"k".repeat(100)));
        keys.push(quoted(&"k".repeat(101)));
        keys
    };
    let resource = |index: usize| base["tavern"]["resources"][index].clone();
    match (target, key) {
        ("settings", "themeMode") => text(&["system", "light", "dark", "DARK"]),
        ("settings", "autoBackupKeep") => vec!["5".into(), "4".into(), "10".into()],
        ("settings", "historyLimit") => vec!["100000".into(), "100001".into()],
        ("subscription row", "dimension") => {
            let mut values = text(&["x", "posts", "Demo", "9demo", "demo_dim_9", "demo-dim"]);
            values.push(quoted(&"d".repeat(32)));
            values.push(quoted(&"d".repeat(33)));
            values
        }
        ("subscription row", "target") => {
            vec![quoted(" demo-padded "), long(2048), long(2049)]
        }
        ("subscription row", "label") => vec![long(512), long(513)],
        ("subscription row", "source") | ("registry row", "key") => site_keys(),
        ("registry row", "origin") => text(&["url", "builtin", "local"]),
        ("registry row", "url") => text(&[
            "https://plugins.example/demo/site.js",
            "ftp://plugins.example/demo/site.js",
            "not an address",
        ]),
        ("resource row", "kind") | ("book resource", "kind") | ("portrait resource", "kind") => {
            text(&["character", "lorebook", "preset"])
        }
        ("resource row", "format")
        | ("book resource", "format")
        | ("portrait resource", "format") => text(&["json", "png", "webp"]),
        ("resource row", "original")
        | ("book resource", "original")
        | ("portrait resource", "original") => {
            let mut values: Vec<String> = (0..3)
                .map(|index| resource(index)["original"].to_string())
                .collect();
            values.extend(text(&["e30=", "e30", "!!!!", "bm90IGpzb24="]));
            values
        }
        ("resource item", "id") => text(&["demo-book-1", "demo-card-2", "demo-card-9"]),
        ("resource item", "source") => text(&["tavern-local", "tavern-other"]),
        ("edit row", "uid") | ("book edit", "uid") => {
            text(&[CARD, BOOK, PORTRAIT, "tavern-local:demo-missing"])
        }
        ("edit row", "content") | ("book edit", "content") => {
            vec![character("演示").to_string(), lorebook().to_string()]
        }
        ("edit row", "revision") => {
            let mut values = vec![
                quoted(&"a".repeat(32)),
                quoted(&"A".repeat(32)),
                quoted(&"a".repeat(31)),
                quoted(&"a".repeat(33)),
            ];
            values.push(quoted(&format!("{}g", "a".repeat(31))));
            values.push(quoted(&format!("{:0>32}", "2")));
            values
        }
        ("session row", "resourceUid") => {
            text(&[CARD, BOOK, PORTRAIT, "tavern-local:demo-missing"])
        }
        ("session row", "id") | ("child session", "id") => {
            text(&["demo-session-1", "demo-session-2", "demo-session-9"])
        }
        ("child session", "parentId") => text(&["demo-session-1", "demo-session-missing"]),
        ("session books", _) => text(&[CARD, BOOK, PORTRAIT, "tavern-local:demo-missing"]),
        ("session message", "role") | ("session alternative", "role") => {
            text(&["user", "assistant", "system"])
        }
        ("session row", "books") => vec![
            json!([BOOK, BOOK]).to_string(),
            json!([BOOK, CARD]).to_string(),
            json!([BOOK, 1]).to_string(),
        ],
        ("session row", "cast") => {
            let crowd = |count: usize| {
                Value::Object(
                    (0..count)
                        .map(|n| (format!("demo-cast-{n}"), json!({})))
                        .collect(),
                )
                .to_string()
            };
            vec![crowd(20), crowd(21)]
        }
        ("sources section", "removedOfficial") => vec![
            "[null]".into(),
            json!(["demo-removed", "_app"]).to_string(),
            json!(["demo-removed", "demo-other"]).to_string(),
        ],
        ("removed list", _) => site_keys(),
        ("work row", "readerMode") => vec!["2".into(), "3".into()],
        ("cookie row", "Name") => text(&["sid", "bad name", "demo;name"]),
        ("cookie row", "Value") => vec![quoted("a;b"), "\"a\\u0001b\"".into()],
        ("cookie row", "ExpiresAtMs") => vec!["1700000000000".into(), "-62135596800001".into()],
        ("cookie files", _) => text(&["[]", "{}", "not json", "[\"demo.example\"]"]),
        _ => Vec::new(),
    }
}

/// 一个字段的全部样本：换成每一个值；删掉；写两遍，不合格的在前或在后。
fn field_samples(base: &Value, target: &Target, key: &str, out: &mut Vec<Sample>) {
    let holder = base.pointer(&target.parent).unwrap();
    let place = format!("{} {key}", target.label);
    let values = if target.full {
        palette()
    } else {
        short_palette()
    };
    for value in values.iter().chain(&special(base, target.label, key)) {
        out.push(Sample {
            label: format!("{place} = {}", brief(value)),
            text: replaced(base, &target.parent, key, value),
            inner: target.inner,
        });
    }
    if child(holder, key).is_some() {
        out.push(Sample {
            label: format!("{place} removed"),
            text: removed(base, &target.parent, key),
            inner: target.inner,
        });
    }
    if holder.is_object() {
        let original = child(holder, key).map_or_else(|| "null".to_owned(), Value::to_string);
        let name = quoted(key);
        for other in ["[[]]", "\"\""] {
            out.push(Sample {
                label: format!("{place} written twice, {other} first"),
                text: replaced(
                    base,
                    &target.parent,
                    key,
                    &format!("{other},{name}:{original}"),
                ),
                inner: target.inner,
            });
            out.push(Sample {
                label: format!("{place} written twice, {other} last"),
                text: replaced(
                    base,
                    &target.parent,
                    key,
                    &format!("{original},{name}:{other}"),
                ),
                inner: target.inner,
            });
        }
    }
}

fn samples_of(base: &Value, targets: &[Target]) -> Vec<Sample> {
    let mut out = Vec::new();
    for target in targets {
        for key in &target.keys {
            field_samples(base, target, key, &mut out);
        }
    }
    out
}

fn target(base: &Value, label: &'static str, parent: &str, more: &[&str], full: bool) -> Target {
    Target {
        label,
        parent: parent.to_owned(),
        keys: keys_of(base, parent, more),
        inner: true,
        full,
    }
}

fn listed(label: &'static str, parent: &str, keys: &[&str], full: bool) -> Target {
    Target {
        label,
        parent: parent.to_owned(),
        keys: keys.iter().map(|key| (*key).to_owned()).collect(),
        inner: true,
        full,
    }
}

/// 归档里某个数组里，`field` 等于 `value` 的那一行的位置。
fn row_at(base: &Value, array: &str, field: &str, value: &str) -> String {
    let index = base
        .pointer(array)
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .position(|row| row[field] == value)
        .unwrap_or_else(|| panic!("no row with {field} = {value} in {array}"));
    format!("{array}/{index}")
}

/// 设置段和站点段：两种布局的导入入口不同，都用完整的一组值。
fn settings_and_site_targets(base: &Value, layout: Layout) -> Vec<Target> {
    let mut targets = vec![
        target(
            base,
            "settings",
            "/settings",
            &[
                "themeMode",
                "rememberedFilters",
                "ignoredAppUpdate",
                "downloadDirectory",
                "proxy",
            ],
            true,
        ),
        target(
            base,
            "sources section",
            "/sources",
            &["removedOfficial", "demoExtra"],
            true,
        ),
        target(
            base,
            "registry row",
            "/sources/sources/0",
            &["demoExtra"],
            true,
        ),
        listed(
            "site options",
            "/sources/settings",
            &[SITE, "demo-absent", "source_install_demo", "bad key"],
            true,
        ),
        listed(
            "site data",
            "/sources/data",
            &[SITE, "demo-absent", "source_install_demo", "bad key"],
            true,
        ),
        listed(
            "site cookies",
            "/sources/cookies",
            &[SITE, "demo-absent", "source_install_demo", "bad key"],
            true,
        ),
    ];
    match layout {
        Layout::Portable => {
            targets.push(listed(
                "removed list",
                "/sources/removedOfficial",
                &["0"],
                true,
            ));
            targets.push(target(
                base,
                "cookie files",
                "/sources/cookies/demo",
                &["ie0_ps1/demo-extra"],
                true,
            ));
        }
        Layout::Desktop => {
            targets.push(target(
                base,
                "cookie row",
                "/sources/cookies/demo/0",
                &["demoExtra"],
                true,
            ));
        }
    }
    targets
}

/// 阅读笔记和订阅的行。
fn note_and_subscription_targets(base: &Value, layout: Layout, full: bool) -> Vec<Target> {
    let mut targets = vec![
        target(base, "note row", "/readingNotes/0", &["demoExtra"], full),
        target(
            base,
            "subscription row",
            "/subscriptions/items/0",
            &["demoExtra"],
            full,
        ),
    ];
    if layout == Layout::Desktop {
        // 桌面布局另写一份 `targets`。有 `items` 时导入端不读它，里面的行怎么改都不影响结论。
        targets.push(target(
            base,
            "unread subscription row",
            "/subscriptions/targets/0",
            &[],
            false,
        ));
    }
    targets
}

/// 酒馆的资源、修订和会话。
fn tavern_targets(base: &Value, full: bool) -> Vec<Target> {
    let card_edit = row_at(base, "/tavern/edits", "uid", CARD);
    let book_edit = row_at(base, "/tavern/edits", "uid", BOOK);
    let session = row_at(base, "/tavern/sessions", "id", "demo-session-1");
    let child = row_at(base, "/tavern/sessions", "id", "demo-session-2");
    vec![
        target(
            base,
            "resource row",
            "/tavern/resources/0",
            &["demoExtra"],
            full,
        ),
        listed(
            "resource item",
            "/tavern/resources/0/item",
            &["source", "id", "title"],
            full,
        ),
        listed(
            "book resource",
            "/tavern/resources/1",
            &["kind", "format", "original"],
            false,
        ),
        listed(
            "portrait resource",
            "/tavern/resources/2",
            &["kind", "format", "original"],
            false,
        ),
        target(base, "edit row", &card_edit, &["demoExtra"], full),
        listed(
            "edit content",
            &format!("{card_edit}/content"),
            &["name", "description", "first_mes", "data", "entries"],
            false,
        ),
        listed("book edit", &book_edit, &["uid", "content"], false),
        target(
            base,
            "session row",
            &session,
            &["parentId", "demoExtra"],
            full,
        ),
        listed("child session", &child, &["id", "parentId"], false),
        listed(
            "session message",
            &format!("{session}/messages/1"),
            &["role", "content", "demoExtra"],
            full,
        ),
        listed(
            "session alternatives",
            &format!("{session}/alternatives"),
            &["0", "1", "2", "x", "-1", "01"],
            false,
        ),
        listed(
            "session alternative",
            &format!("{session}/alternatives/1/0"),
            &["role", "content", "demoExtra"],
            full,
        ),
        listed(
            "session cast",
            &format!("{session}/cast"),
            &["demo-cast", "demo-other"],
            false,
        ),
        listed(
            "session card",
            &format!("{session}/card"),
            &["name", "description", "first_mes", "data"],
            false,
        ),
        listed("session books", &format!("{session}/books"), &["0"], full),
    ]
}

/// 书库的四种行。
fn library_targets(base: &Value, full: bool) -> Vec<Target> {
    vec![
        target(
            base,
            "category row",
            "/library/categories/0",
            &["demoExtra"],
            full,
        ),
        target(base, "work row", "/library/works/0", &["demoExtra"], full),
        listed(
            "work categories",
            "/library/works/0/categories",
            &["0"],
            false,
        ),
        target(
            base,
            "chapter row",
            "/library/chapters/0",
            &["demoExtra"],
            full,
        ),
        target(
            base,
            "history row",
            "/library/history/0",
            &["demoExtra"],
            full,
        ),
    ]
}

/// 每一段里一定通不过导入的内容，写成 JSON 原文。
const BAD_SECTIONS: [(&str, &str); 6] = [
    ("settings", "{\"themeMode\":\"DARK\"}"),
    ("sources", "{\"sources\":[{\"key\":\"\"}]}"),
    ("readingNotes", "[{}]"),
    ("subscriptions", "{\"items\":[{}]}"),
    ("tavern", "{\"resources\":[{}],\"sessions\":[]}"),
    ("library", "{\"works\":[{}]}"),
];

/// 每一个行数组，和它所在的段。
fn row_arrays(layout: Layout) -> Vec<(&'static str, &'static str)> {
    let mut arrays = vec![
        ("", "readingNotes"),
        ("/sources", "sources"),
        ("/subscriptions", "items"),
        ("/tavern", "resources"),
        ("/tavern", "edits"),
        ("/tavern", "sessions"),
        ("/library", "categories"),
        ("/library", "works"),
        ("/library", "chapters"),
        ("/library", "history"),
    ];
    match layout {
        Layout::Portable => arrays.push(("/sources", "removedOfficial")),
        Layout::Desktop => arrays.push(("/subscriptions", "targets")),
    }
    arrays
}

/// 形状的样本：文件头的字段；整段换掉、删掉、写两遍；每个行数组换掉、删掉、写两遍，
/// 第一行换成别的东西、去掉、再写一遍；酒馆三个字段的先后；行与行之间的引用。
fn structural_samples(base: &Value, layout: Layout) -> Vec<Sample> {
    let mut out = Vec::new();
    let mut push = |label: String, text: String| {
        out.push(Sample {
            label,
            text,
            inner: false,
        })
    };
    let shapes = ["null", "[]", "{}", "\"demo\"", "0", "true"];
    for key in ["format", "version", "createdAt", "origin", "demoExtra"] {
        for value in [
            "null",
            "1",
            "2",
            "1.0",
            "\"1\"",
            "\"parkbak\"",
            "\"PARKBAK\"",
            "\"automatic\"",
            "\"manual\"",
            "[]",
            "{}",
        ] {
            push(
                format!("header {key} = {value}"),
                replaced(base, "", key, value),
            );
        }
        if base.get(key).is_some() {
            push(format!("header {key} removed"), removed(base, "", key));
        }
    }
    for (section, bad) in BAD_SECTIONS {
        let good = base[section].to_string();
        let name = quoted(section);
        for value in shapes {
            push(
                format!("section {section} = {value}"),
                replaced(base, "", section, value),
            );
        }
        push(
            format!("section {section} removed"),
            removed(base, "", section),
        );
        push(
            format!("section {section} = the refused sample"),
            replaced(base, "", section, bad),
        );
        for (order, first, last) in [
            ("refused then accepted", bad, good.as_str()),
            ("accepted then refused", good.as_str(), bad),
            ("refused then null", bad, "null"),
            ("null then accepted", "null", good.as_str()),
        ] {
            push(
                format!("section {section} written twice, {order}"),
                replaced(base, "", section, &format!("{first},{name}:{last}")),
            );
        }
    }
    for (parent, field) in row_arrays(layout) {
        let place = format!("{parent}/{field}");
        let good = base.pointer(&place).unwrap().to_string();
        let name = quoted(field);
        for value in [
            "null",
            "{}",
            "\"demo\"",
            "0",
            "[]",
            "[null]",
            "[{}]",
            "[[]]",
            "[1,\"demo\"]",
        ] {
            push(
                format!("array {place} = {value}"),
                replaced(base, parent, field, value),
            );
        }
        push(
            format!("array {place} removed"),
            removed(base, parent, field),
        );
        for (order, first, last) in [
            ("refused then accepted", "[{}]", good.as_str()),
            ("accepted then refused", good.as_str(), "[{}]"),
            ("accepted then empty", good.as_str(), "[]"),
            ("accepted then null", good.as_str(), "null"),
        ] {
            push(
                format!("array {place} written twice, {order}"),
                replaced(base, parent, field, &format!("{first},{name}:{last}")),
            );
        }
        let rows = base.pointer(&place).and_then(Value::as_array).unwrap();
        for value in ["null", "1", "\"demo\"", "[]", "{}"] {
            push(
                format!("first row of {place} = {value}"),
                replaced(base, &place, "0", value),
            );
        }
        push(
            format!("first row of {place} removed"),
            removed(base, &place, "0"),
        );
        // 同一行再写一遍：标识重复。
        let mut doubled = base.clone();
        doubled
            .pointer_mut(&place)
            .and_then(Value::as_array_mut)
            .unwrap()
            .push(rows[0].clone());
        push(format!("first row of {place} twice"), doubled.to_string());
        let mut emptied = base.clone();
        *emptied.pointer_mut(&place).unwrap() = json!([]);
        push(format!("array {place} emptied"), emptied.to_string());
    }
    if layout == Layout::Desktop {
        // 没有 `items` 时导入端读 `targets`。
        let mut only_targets = base.clone();
        only_targets["subscriptions"]
            .as_object_mut()
            .unwrap()
            .remove("items");
        push(
            "subscriptions with targets only".into(),
            only_targets.to_string(),
        );
        for value in ["{}", "{\"source\":\"demo\",\"target\":\"\"}", "null"] {
            push(
                format!("subscriptions with targets only, first row = {value}"),
                replaced(&only_targets, "/subscriptions/targets", "0", value),
            );
        }
    }

    // 酒馆三个字段的先后不影响结论；资源写两遍时以后一次为准。
    let field = |name: &str| base["tavern"][name].to_string();
    let (resources, edits, sessions) = (field("resources"), field("edits"), field("sessions"));
    let mut dangling = base["tavern"]["edits"].clone();
    dangling[0]["uid"] = json!("tavern-local:demo-missing");
    let dangling = dangling.to_string();
    let orders = [
        ["resources", "edits", "sessions"],
        ["resources", "sessions", "edits"],
        ["edits", "resources", "sessions"],
        ["edits", "sessions", "resources"],
        ["sessions", "resources", "edits"],
        ["sessions", "edits", "resources"],
    ];
    for order in orders {
        for (kind, edits) in [("consistent", &edits), ("dangling edit", &dangling)] {
            let body: Vec<String> = order
                .iter()
                .map(|name| {
                    let rows = match *name {
                        "resources" => &resources,
                        "edits" => edits,
                        _ => &sessions,
                    };
                    format!("{}:{rows}", quoted(name))
                })
                .collect();
            push(
                format!("tavern fields in the order {order:?}, {kind}"),
                replaced(base, "", "tavern", &format!("{{{}}}", body.join(","))),
            );
        }
    }
    for (label, body) in [
        (
            "resources emptied by a second copy",
            format!("{{\"resources\":{resources},\"edits\":{edits},\"sessions\":{sessions},\"resources\":[]}}"),
        ),
        (
            "resources supplied by a second copy",
            format!("{{\"resources\":[],\"edits\":{edits},\"sessions\":{sessions},\"resources\":{resources}}}"),
        ),
        (
            "sessions replaced by an empty copy",
            format!("{{\"resources\":{resources},\"sessions\":[{{}}],\"edits\":{edits},\"sessions\":[]}}"),
        ),
        (
            "without edits",
            format!("{{\"resources\":{resources},\"sessions\":{sessions}}}"),
        ),
        (
            "edits and sessions without resources",
            format!("{{\"resources\":[],\"edits\":{edits},\"sessions\":{sessions}}}"),
        ),
        (
            "resources only",
            format!("{{\"resources\":{resources},\"sessions\":[]}}"),
        ),
    ] {
        push(
            format!("tavern {label}"),
            replaced(base, "", "tavern", &body),
        );
    }
    // 两个资源的“站点:标识”拼出来相同，尽管站点和标识各不相同。
    let mut colliding = base.clone();
    colliding["tavern"]["resources"][0]["item"]["source"] = json!("demo-a:demo-b");
    colliding["tavern"]["resources"][0]["item"]["id"] = json!("demo-c");
    colliding["tavern"]["resources"][2]["item"]["source"] = json!("demo-a");
    colliding["tavern"]["resources"][2]["item"]["id"] = json!("demo-b:demo-c");
    colliding["tavern"]["edits"] = json!([]);
    colliding["tavern"]["sessions"] = json!([]);
    push(
        "tavern resources whose joined identifiers collide".into(),
        colliding.to_string(),
    );
    colliding["tavern"]["resources"][2]["item"]["id"] = json!("demo-b:demo-d");
    push(
        "tavern resources whose joined identifiers differ".into(),
        colliding.to_string(),
    );
    out
}

// ---- 两边的结论 ----

/// 全新的空书库。接受了样本的书库不再使用；被拒绝的样本先核对书库没有任何变化，再给下一个样本用。
/// 建好表的空数据库各留一份文件，每个新书库复制它，免得每次逐条建表；与 `Store::empty`、
/// `Store::empty_desktop` 建出来的是同一个库。
struct Fresh {
    templates: tempfile::TempDir,
    mobile: Option<Store>,
    desktop: Option<Store>,
}

impl Fresh {
    fn new() -> Self {
        let templates = tempfile::tempdir().unwrap();
        for (name, store) in [
            ("mobile.db", Store::empty()),
            ("desktop.db", Store::empty_desktop()),
        ] {
            let Store { dir, db } = store;
            drop(db);
            fs::copy(dir.path().join("park.db"), templates.path().join(name)).unwrap();
        }
        Self {
            templates,
            mobile: None,
            desktop: None,
        }
    }

    fn store(&self, layout: Layout) -> Store {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("park.db");
        let db = match layout {
            Layout::Portable => {
                fs::copy(self.templates.path().join("mobile.db"), &path).unwrap();
                let db = rusqlite::Connection::open(&path).unwrap();
                db.pragma_update(None, "foreign_keys", true).unwrap();
                db
            }
            Layout::Desktop => {
                fs::copy(self.templates.path().join("desktop.db"), &path).unwrap();
                for name in ["source_state", "cookies"] {
                    fs::create_dir_all(dir.path().join(name)).unwrap();
                }
                crate::desktop::open(&path).unwrap()
            }
        };
        Store { dir, db }
    }

    /// `layout` 的导入入口把这份文件合并进全新的空书库，成不成功。本机没有任何已安装的站点。
    fn imports(&mut self, layout: Layout, case: &str, file: &Path) -> bool {
        let slot = match layout {
            Layout::Portable => self.mobile.take(),
            Layout::Desktop => self.desktop.take(),
        };
        let mut target = slot.unwrap_or_else(|| self.store(layout));
        let before = target.state();
        let root = target.root().to_owned();
        let outcome = DecodedBackup::open(file, None, || false)
            .map_err(recovery::Error::Backup)
            .and_then(|decoded| match layout {
                Layout::Portable => restore(&mut target, decoded, &Browser::default()),
                Layout::Desktop => decoded
                    .desktop(&root, &serde_json::Map::new())
                    .map_err(recovery::Error::Backup)
                    .and_then(|mut plan| {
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
                    }),
            });
        match outcome {
            Ok(()) => true,
            Err(recovery::Error::Backup(Error::Invalid | Error::Json(_) | Error::TooLarge)) => {
                assert_eq!(
                    before,
                    target.state(),
                    "{case}: a refused backup left a trace"
                );
                match layout {
                    Layout::Portable => self.mobile = Some(target),
                    Layout::Desktop => self.desktop = Some(target),
                }
                false
            }
            Err(other) => panic!("{case}: unexpected import error {other:?}"),
        }
    }
}

/// 三个结论：发布之前的回读、真实的导入、保留数的清点。
struct Verdicts {
    read_back: bool,
    imported: bool,
    counted: bool,
}

struct Bench {
    layout: Layout,
    out: tempfile::TempDir,
    fresh: Fresh,
}

impl Bench {
    fn new(layout: Layout) -> Self {
        install_key();
        Self {
            layout,
            out: tempfile::tempdir().unwrap(),
            fresh: Fresh::new(),
        }
    }

    fn verdicts(&mut self, case: &str, text: &str) -> Verdicts {
        let packed = gzip(text.as_bytes());
        let file = self.out.path().join("sample.parkbak");
        device_sealed(&file, &packed);
        // 发布之前的回读：`persist` 对写好的临时文件调用的就是这个函数。
        let read_back = match DecodedBackup::verify_written(
            &mut fs::File::open(&file).unwrap(),
            None,
            self.layout,
            &|| false,
        ) {
            Ok(_) => true,
            Err(Error::Unreadable | Error::TooLarge) => false,
            Err(other) => panic!("{case}: unexpected read-back error {other}"),
        };
        let limits = Limits::current();
        let counted = DecodedBackup::outline(packed.as_slice(), &limits, &|| false)
            .ok()
            .and_then(|outline| {
                super::super::archive::complete_automatic(&outline, &limits, self.layout)
            })
            .is_some();
        let imported = self.fresh.imports(self.layout, case, &file);
        Verdicts {
            read_back,
            imported,
            counted,
        }
    }

    /// 逐个样本对照，全部跑完再报告不一致的。返回接受的样本数。
    fn agree(&mut self, group: &str, samples: &[Sample]) -> usize {
        let mut accepted = 0;
        let mut wrong = Vec::new();
        for sample in samples {
            let verdicts = self.verdicts(&sample.label, &sample.text);
            accepted += usize::from(verdicts.imported);
            let mut complaint = |what: &str| {
                wrong.push(format!(
                    "{}: {what} (read-back {}, import {}, inventory {})",
                    sample.label, verdicts.read_back, verdicts.imported, verdicts.counted
                ))
            };
            if verdicts.read_back != verdicts.imported {
                complaint("the read-back and the import disagree");
            } else if verdicts.counted && !verdicts.read_back {
                complaint("the inventory counts a file the read-back refuses");
            } else if sample.inner && verdicts.counted != verdicts.read_back {
                complaint("the inventory and the read-back disagree");
            }
        }
        println!(
            "{:?} {group}: {} samples, {accepted} imported",
            self.layout,
            samples.len()
        );
        assert!(
            wrong.is_empty(),
            "{:?} {group}: {} of {} samples disagree\n{}",
            self.layout,
            wrong.len(),
            samples.len(),
            wrong.join("\n")
        );
        // 两种结论都要有，不然这一组什么都没比。
        assert!(
            accepted > 0 && accepted < samples.len(),
            "{:?} {group}: {accepted} of {} samples imported",
            self.layout,
            samples.len()
        );
        accepted
    }
}

/// 没有改动的正文：回读通过，清点算数，真实导入成功，书库里每一段的行都回来了。
#[test]
fn the_unchanged_archive_reads_back_and_restores_on_both_layouts() {
    for layout in [Layout::Portable, Layout::Desktop] {
        let base = base(layout);
        let mut bench = Bench::new(layout);
        let verdicts = bench.verdicts("unchanged", &base.to_string());
        assert!(verdicts.read_back, "{layout:?}");
        assert!(verdicts.counted, "{layout:?}");
        assert!(verdicts.imported, "{layout:?}");

        // 再导入一次，看书库里的内容。
        let file = bench.out.path().join("sample.parkbak");
        device_sealed(&file, &gzip(base.to_string().as_bytes()));
        let mut target = bench.fresh.store(layout);
        let decoded = DecodedBackup::open(&file, None, || false).unwrap();
        match layout {
            Layout::Portable => restore(&mut target, decoded, &Browser::default()).unwrap(),
            Layout::Desktop => {
                let root = target.root().to_owned();
                let mut plan = decoded.desktop(&root, &serde_json::Map::new()).unwrap();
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
                .unwrap();
            }
        }
        for (table, rows) in [
            ("subscriptions", 2),
            ("tavern_resources", 3),
            ("tavern_edits", 2),
            ("tavern_sessions", 2),
            ("categories", 1),
            ("works", 1),
            ("chapters", 1),
            ("history", 1),
        ] {
            let count: i64 = target
                .db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, rows, "{layout:?}: {table}");
        }
        let notes: Value = serde_json::from_slice(
            &crate::privacy::read(&target.root().join("reading_notes.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(notes.as_array().unwrap().len(), 2, "{layout:?}");
    }
}

/// 每一组样本在一种布局上逐个对照。两种布局分开成两个测试，可以同时跑。
fn compare(layout: Layout, group: &str, samples: impl Fn(&Value) -> Vec<Sample>) {
    let base = base(layout);
    Bench::new(layout).agree(group, &samples(&base));
}

/// 布局无关的几段在桌面布局上只换几个值：检查和导入走的是与移动端相同的代码。
fn full(layout: Layout) -> bool {
    layout == Layout::Portable
}

/// 设置段和站点段的每一个字段。两种布局的导入入口不同，各用完整的一组值。
#[test]
fn settings_and_site_samples_get_the_same_answer_on_the_mobile_layout() {
    let layout = Layout::Portable;
    compare(layout, "settings and sites", |base| {
        samples_of(base, &settings_and_site_targets(base, layout))
    });
}

#[test]
fn settings_and_site_samples_get_the_same_answer_on_the_desktop_layout() {
    let layout = Layout::Desktop;
    compare(layout, "settings and sites", |base| {
        samples_of(base, &settings_and_site_targets(base, layout))
    });
}

/// 阅读笔记和订阅的每一行每一个字段。
#[test]
fn note_and_subscription_samples_get_the_same_answer_on_the_mobile_layout() {
    let layout = Layout::Portable;
    compare(layout, "notes and subscriptions", |base| {
        samples_of(
            base,
            &note_and_subscription_targets(base, layout, full(layout)),
        )
    });
}

#[test]
fn note_and_subscription_samples_get_the_same_answer_on_the_desktop_layout() {
    let layout = Layout::Desktop;
    compare(layout, "notes and subscriptions", |base| {
        samples_of(
            base,
            &note_and_subscription_targets(base, layout, full(layout)),
        )
    });
}

/// 酒馆的资源、修订和会话的每一个字段，包括指向别的行的那些。
#[test]
fn tavern_samples_get_the_same_answer_on_the_mobile_layout() {
    let layout = Layout::Portable;
    compare(layout, "tavern", |base| {
        samples_of(base, &tavern_targets(base, full(layout)))
    });
}

#[test]
fn tavern_samples_get_the_same_answer_on_the_desktop_layout() {
    let layout = Layout::Desktop;
    compare(layout, "tavern", |base| {
        samples_of(base, &tavern_targets(base, full(layout)))
    });
}

/// 书库四种行的每一个字段。
#[test]
fn library_samples_get_the_same_answer_on_the_mobile_layout() {
    let layout = Layout::Portable;
    compare(layout, "library", |base| {
        samples_of(base, &library_targets(base, full(layout)))
    });
}

#[test]
fn library_samples_get_the_same_answer_on_the_desktop_layout() {
    let layout = Layout::Desktop;
    compare(layout, "library", |base| {
        samples_of(base, &library_targets(base, full(layout)))
    });
}

/// 文件头、整段、整个行数组、重复的键、酒馆字段的先后和行与行之间的引用。
#[test]
fn structural_samples_get_the_same_answer_on_the_mobile_layout() {
    let layout = Layout::Portable;
    compare(layout, "structure", |base| structural_samples(base, layout));
}

#[test]
fn structural_samples_get_the_same_answer_on_the_desktop_layout() {
    let layout = Layout::Desktop;
    compare(layout, "structure", |base| structural_samples(base, layout));
}

/// 行数上限收紧之后两边仍然一致：刚好在上限上的通过，多一行的两边都拒绝；
/// 会话引用的词书比资源的上限还多时，回读不再往下记，结论仍然与导入相同。
#[test]
fn the_two_sides_agree_under_tight_row_limits() {
    let base = base(Layout::Portable);
    let mut bench = Bench::new(Layout::Portable);
    let limited = |resources, sessions, edits| Limits {
        rows: super::super::budget::RowLimits {
            subscriptions: 2,
            resources,
            sessions,
            edits,
        },
        ..Limits::STANDARD
    };
    let session = row_at(&base, "/tavern/sessions", "id", "demo-session-1");
    let books = |list: Value| {
        let mut document = base.clone();
        document.pointer_mut(&session).unwrap()["books"] = list;
        document.to_string()
    };
    let cases = [
        (
            "exactly at every limit",
            limited(3, 2, 2),
            base.to_string(),
            true,
        ),
        (
            "one resource too many",
            limited(2, 2, 2),
            base.to_string(),
            false,
        ),
        (
            "one session too many",
            limited(3, 1, 2),
            base.to_string(),
            false,
        ),
        (
            "one edit too many",
            limited(3, 2, 1),
            base.to_string(),
            false,
        ),
        (
            "the same book many times",
            limited(3, 2, 2),
            books(json!([BOOK, BOOK, BOOK, BOOK, BOOK])),
            true,
        ),
        (
            "more different books than resources may exist",
            limited(3, 2, 2),
            books(json!([BOOK, "demo:b1", "demo:b2", "demo:b3", "demo:b4"])),
            false,
        ),
        (
            "more different books than resources, the known one last",
            limited(3, 2, 2),
            books(json!(["demo:b1", "demo:b2", "demo:b3", "demo:b4", BOOK])),
            false,
        ),
    ];
    for (case, limits, text, accepted) in cases {
        let _budget = Budget::set(limits);
        let verdicts = bench.verdicts(case, &text);
        assert_eq!(verdicts.imported, accepted, "{case}: the import");
        assert_eq!(verdicts.read_back, accepted, "{case}: the read-back");
        assert_eq!(verdicts.counted, accepted, "{case}: the inventory");
    }
}

/// 两种布局只在各自的导入入口不同的地方不同：移动端与 Apple 的入口读“已移除的官方站点”清单、
/// 要求各站点的选项和私有数据是对象；桌面入口不读那份清单，把空值当作空对象。
/// 回读和清点跟着写出备份的那一种布局走。
#[test]
fn the_readback_follows_the_import_entry_of_its_own_layout() {
    type Edit = fn(&mut Value);
    let cases: [(&str, Edit, bool, bool); 5] = [
        (
            "the removed list holds null",
            |document| document["sources"]["removedOfficial"] = json!([null]),
            false,
            true,
        ),
        (
            "the removed list is not a list",
            |document| document["sources"]["removedOfficial"] = json!("demo"),
            false,
            true,
        ),
        (
            "a site's options are null",
            |document| document["sources"]["settings"][SITE] = Value::Null,
            false,
            true,
        ),
        (
            "a site's private data is null",
            |document| document["sources"]["data"][SITE] = Value::Null,
            false,
            true,
        ),
        (
            "a site's options are a list",
            |document| document["sources"]["settings"][SITE] = json!([]),
            false,
            false,
        ),
    ];
    for layout in [Layout::Portable, Layout::Desktop] {
        let base = base(layout);
        let mut bench = Bench::new(layout);
        for (case, edit, portable, desktop) in cases {
            let mut document = base.clone();
            edit(&mut document);
            let expected = match layout {
                Layout::Portable => portable,
                Layout::Desktop => desktop,
            };
            let verdicts = bench.verdicts(case, &document.to_string());
            assert_eq!(verdicts.imported, expected, "{layout:?} {case}: the import");
            assert_eq!(
                verdicts.read_back, expected,
                "{layout:?} {case}: the read-back"
            );
            assert_eq!(
                verdicts.counted, expected,
                "{layout:?} {case}: the inventory"
            );
        }
    }
}

/// 回读给酒馆各行留的摘要以行数上限为界：行再多、会话引用的词书再多，记下的条数也只到
/// 资源、修订、会话各自的上限为止（会话的角色不多于会话，引用的词书不多于资源的上限）。
/// 行本身解析完就丢弃，不在这份记录里。
#[test]
fn the_summaries_kept_for_tavern_rows_stay_within_the_row_limits() {
    let base = base(Layout::Portable);
    let limits = super::super::budget::RowLimits {
        subscriptions: 2,
        resources: 3,
        sessions: 2,
        edits: 2,
    };
    let mut links = super::super::tavern::Links::new(limits);
    let tavern = &base["tavern"];
    for n in 0..40 {
        let uid = format!("tavern-local:demo-many-{n}");
        let mut resource = tavern["resources"][0].clone();
        resource["item"]["id"] = json!(format!("demo-many-{n}"));
        assert!(links.resource(&resource), "resource {n}");
        let mut edit = tavern["edits"][0].clone();
        edit["uid"] = json!(uid);
        assert!(links.edit(&edit), "edit {n}");
        let mut session = tavern["sessions"][0].clone();
        session["id"] = json!(format!("demo-many-session-{n}"));
        session["resourceUid"] = json!(uid);
        session["books"] = json!([
            format!("tavern-local:demo-many-book-{n}-a"),
            format!("tavern-local:demo-many-book-{n}-b"),
        ]);
        let accepted = links.session(&session);
        if n == 0 {
            assert!(accepted, "the first session");
        }
    }
    // 每一种都记到了上限，也只记到上限。
    assert_eq!(links.recorded(), [3, 2, 2, 2, 3]);
}

/// 桌面宿主清点自己目录里的文件时按桌面的导入入口判断。站点段里带着“已移除的官方站点”清单
/// （桌面入口不读它）、某个站点的选项是空值（桌面入口当作空对象）的文件，桌面导入接受，
/// 所以它算一份完整的自动备份，占保留名额，新的一份发布之后被正常轮替。
/// 按移动端的入口来判断的话它不算数，会一直留在目录里。
/// 核心的桌面编码端自己不会写出这两样，这份文件是手工改出来的。
#[test]
fn the_desktop_host_counts_its_files_by_the_desktop_entry() {
    let mut document = base(Layout::Desktop);
    document["createdAt"] = json!(1);
    document["sources"]["removedOfficial"] = json!([null]);
    document["sources"]["settings"][SITE] = Value::Null;
    let text = document.to_string();
    let verdicts = Bench::new(Layout::Desktop).verdicts("the placed file", &text);
    assert!(verdicts.imported && verdicts.read_back && verdicts.counted);
    let verdicts = Bench::new(Layout::Portable).verdicts("the placed file", &text);
    assert!(!verdicts.imported && !verdicts.read_back && !verdicts.counted);

    let store = Store::desktop();
    fill(&store);
    let root = store.root();
    keep(&store, 1);
    let out = tempfile::tempdir().unwrap();
    let dir = out.path();
    let placed = dir.join("hentaipark_20200101_000000.parkbak");
    device_sealed(&placed, &gzip(text.as_bytes()));
    let taken = dir.join(
        automatic_desktop_if_due(
            &store.db,
            root,
            dir,
            "20260102_000000",
            &desktop_registry(),
            || false,
        )
        .unwrap()
        .expect("due"),
    );
    assert_ne!(taken, placed);
    assert_eq!(
        names(dir),
        [taken.file_name().unwrap().to_str().unwrap()],
        "the placed file was not counted as a backup of this host"
    );
}

/// 同一段写两遍时以后一遍为准，后一遍少了前一遍有的字段也一样：前一遍那个字段里通不过的行、
/// 为酒馆各行记下的摘要都不算数。导入端读到的就是后一遍，回读与它一致。
/// 保留数的清点对重复的键另外计较，这样的文件不算一份完整的自动备份。
#[test]
fn a_section_written_twice_counts_only_its_last_copy_even_when_that_drops_a_field() {
    for layout in [Layout::Portable, Layout::Desktop] {
        let base = base(layout);
        let tavern = base["tavern"].to_string();
        // 每一项：哪一段、前一遍、后一遍、前一遍单独放着时导入端接不接受。
        let cases = [
            (
                "tavern with a refused edit, then one without edits",
                "tavern",
                "{\"resources\":[],\"edits\":[{}],\"sessions\":[]}",
                "{\"resources\":[],\"sessions\":[]}",
                false,
            ),
            (
                "the full tavern, then an empty one without edits",
                "tavern",
                tavern.as_str(),
                "{\"resources\":[],\"sessions\":[]}",
                true,
            ),
            (
                "library with a refused work, then an empty one",
                "library",
                "{\"works\":[{}]}",
                "{}",
                false,
            ),
            (
                "library with a refused history row, then one without history",
                "library",
                "{\"history\":[{}]}",
                "{\"categories\":[],\"works\":[],\"chapters\":[]}",
                false,
            ),
        ];
        let mut bench = Bench::new(layout);
        for (case, section, first, last, first_alone) in cases {
            let case = format!("{layout:?} {case}");
            for (which, body, expected) in [("first", first, first_alone), ("last", last, true)] {
                let verdicts = bench.verdicts(&case, &replaced(&base, "", section, body));
                assert_eq!(
                    verdicts.imported, expected,
                    "{case}: the import of the {which} copy alone"
                );
                assert_eq!(
                    verdicts.read_back, expected,
                    "{case}: the read-back of the {which} copy alone"
                );
            }
            let twice = format!("{first},{}:{last}", quoted(section));
            let verdicts = bench.verdicts(&case, &replaced(&base, "", section, &twice));
            assert!(verdicts.imported, "{case}: the import");
            assert!(verdicts.read_back, "{case}: the read-back");
            assert!(!verdicts.counted, "{case}: the inventory");
        }
    }
}

/// 酒馆段写了就要有资源和会话两个数组，哪怕没有任何一行引用它们；修订不写或者是数组。
/// 少一个、或者不是数组，导入端拒绝，回读和清点同样拒绝。保留数的清点另外要求三个数组都写着
/// （自动备份总是写全），所以没有写修订的那一份回读通过、导入成功，清点却不算它。
#[test]
fn a_tavern_section_needs_both_row_lists_even_when_nothing_refers_to_them() {
    let cases = [
        ("{\"resources\":[],\"sessions\":[]}", true),
        ("{\"resources\":[],\"edits\":[],\"sessions\":[]}", true),
        ("{\"sessions\":[]}", false),
        ("{\"resources\":null,\"sessions\":[]}", false),
        ("{\"resources\":{},\"sessions\":[]}", false),
        (
            "{\"resources\":\"demo\",\"edits\":[],\"sessions\":[]}",
            false,
        ),
        ("{\"resources\":[]}", false),
        ("{\"resources\":[],\"sessions\":null}", false),
        ("{\"resources\":[],\"sessions\":{}}", false),
        ("{\"resources\":[],\"edits\":null,\"sessions\":[]}", false),
        ("{\"resources\":[],\"edits\":{},\"sessions\":[]}", false),
    ];
    for layout in [Layout::Portable, Layout::Desktop] {
        let base = base(layout);
        let mut bench = Bench::new(layout);
        for (tavern, expected) in cases {
            let case = format!("{layout:?} tavern = {tavern}");
            let verdicts = bench.verdicts(&case, &replaced(&base, "", "tavern", tavern));
            assert_eq!(verdicts.imported, expected, "{case}: the import");
            assert_eq!(verdicts.read_back, expected, "{case}: the read-back");
            let written_in_full = tavern.contains("\"edits\"");
            assert_eq!(
                verdicts.counted,
                expected && written_in_full,
                "{case}: the inventory"
            );
        }
    }
}

/// 与导入端共用的两处检查单独拿出来也给出各自的结论，不靠回读里排在它前后的别的检查兜着：
/// 站点段不是对象时，登记表以外内容的检查自己就拒绝；修订的内容当作角色卡和词书都不合格时，
/// 这一行自己就算不接受。
#[test]
fn the_shared_checks_answer_on_their_own() {
    use super::super::rows::site_contents_accepted;
    for layout in [Layout::Portable, Layout::Desktop] {
        for (section, expected) in [
            (Value::Null, true),
            (json!({}), true),
            (json!([]), false),
            (json!("demo"), false),
            (json!(0), false),
            (json!(true), false),
        ] {
            assert_eq!(
                site_contents_accepted(&section, layout),
                expected,
                "{layout:?} {section}"
            );
        }
    }
    let base = base(Layout::Portable);
    let limits = super::super::budget::RowLimits::STANDARD;
    let mut links = super::super::tavern::Links::new(limits);
    let mut edit = base["tavern"]["edits"][0].clone();
    assert!(links.edit(&edit), "the edit as exported");
    edit["content"] = json!({});
    assert!(
        !links.edit(&edit),
        "an edit whose content fits neither kind"
    );
}

// ---- 保留一份时的轮替 ----

fn sources_file(store: &Store) -> Value {
    serde_json::from_slice(&fs::read(store.root().join("sources.json")).unwrap()).unwrap()
}

/// 本机数据里导入端会拒绝、编码端又不会留在本机的内容：怎样弄坏，怎样改好。
struct Spoiled {
    case: &'static str,
    spoil: fn(&Store),
    mend: fn(&Store),
}

fn spoiled_cases() -> Vec<Spoiled> {
    fn bad_subscription(store: &Store, target: &str, dimension: &str) {
        store
            .db
            .execute(
                "INSERT INTO subscriptions(identity,source,dimension,target,label,enabled,notify,created_at)
                 VALUES('demo-bad-identity',?,?,?,'demo-bad-label-MARK-T4',1,1,9)",
                params![SITE, dimension, target],
            )
            .unwrap();
    }
    fn drop_subscription(store: &Store) {
        store
            .db
            .execute(
                "DELETE FROM subscriptions WHERE identity='demo-bad-identity'",
                [],
            )
            .unwrap();
    }
    vec![
        // 审查报告的两个反例。
        Spoiled {
            case: "the removed list holds null",
            spoil: |store| {
                let mut registry = sources_file(store);
                registry["removedOfficial"] = json!([null]);
                fs::write(store.root().join("sources.json"), registry.to_string()).unwrap();
            },
            mend: |store| {
                let mut registry = sources_file(store);
                registry["removedOfficial"] = json!([]);
                fs::write(store.root().join("sources.json"), registry.to_string()).unwrap();
            },
        },
        Spoiled {
            case: "a subscription with an empty target and the dimension x",
            spoil: |store| bad_subscription(store, "", "x"),
            mend: drop_subscription,
        },
        Spoiled {
            case: "a subscription with a dimension the import refuses",
            spoil: |store| bad_subscription(store, "demo-bad-target", "Demo"),
            mend: drop_subscription,
        },
        // 酒馆：原件读不出一张合格的卡片；修订的内容不合格。
        Spoiled {
            case: "a tavern resource whose original is not a card",
            spoil: |store| {
                add_resource(
                    store,
                    "tavern-local:demo-bad",
                    "character",
                    "json",
                    &json!({}),
                    b"{}",
                )
            },
            mend: |store| {
                store
                    .db
                    .execute(
                        "DELETE FROM tavern_resources WHERE uid='tavern-local:demo-bad'",
                        [],
                    )
                    .unwrap();
            },
        },
        Spoiled {
            case: "a tavern edit whose content is not a card",
            spoil: |store| {
                store
                    .db
                    .execute(
                        "INSERT INTO tavern_edits VALUES(?,?,9,'{}')",
                        params!["f".repeat(32), CARD],
                    )
                    .unwrap();
            },
            mend: |store| {
                store
                    .db
                    .execute("DELETE FROM tavern_edits WHERE content='{}'", [])
                    .unwrap();
            },
        },
    ]
}

/// 合并进一个全新的空书库。
fn restores(file: &Path) -> std::result::Result<(), recovery::Error> {
    let decoded = DecodedBackup::open(file, None, || false).map_err(recovery::Error::Backup)?;
    restore(&mut Store::empty(), decoded, &Browser::default())
}

/// 保留一份：本机数据里有导入端会拒绝的订阅行、移除清单或酒馆内容时，新的一份不发布，
/// 上一份备份留着、内容没变、仍然还原得回来，上次备份时间不动，本机的数据一行没动；
/// 下一次到期照样失败，旧的那份一直留着。数据改好之后新的一份发布，旧的正常轮替。
/// 修正之前新的一份照常发布、把唯一还原得回来的旧备份顶掉，而它自己合并时整份被拒绝。
#[test]
fn content_the_import_refuses_is_not_published_and_the_only_backup_stays() {
    for Spoiled { case, spoil, mend } in spoiled_cases() {
        let store = Store::mobile();
        fill(&store);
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
        restores(&first).unwrap_or_else(|error| panic!("{case}: the first backup: {error}"));

        spoil(&store);
        due(&store);
        let before = store.state();
        let failed = automatic_if_due(&store.db, root, dir, "20260102_000000", || false);
        assert!(
            matches!(failed, Err(Error::Unreadable)),
            "{case}: {failed:?}"
        );
        assert_eq!(
            names(dir),
            [first.file_name().unwrap().to_str().unwrap()],
            "{case}"
        );
        assert_eq!(fs::read(&first).unwrap(), first_bytes, "{case}");
        assert_eq!(last_backup(&store), LONG_AGO, "{case}");
        // 失败的这一次只留下它自己的进行中标记，别的都没动。
        let marker = root.join("auto_backup_pending.json");
        assert!(marker.exists(), "{case}");
        let mut after = store.state();
        after.0.remove("auto_backup_pending.json");
        assert_eq!(after, before, "{case}");
        restores(&first).unwrap_or_else(|error| panic!("{case}: the kept backup: {error}"));

        // 下一次仍然到期、仍然失败：标记还在，目录里没有可以承接的文件，旧的那份一直留着。
        let again = automatic_if_due(&store.db, root, dir, "20260103_000000", || false);
        assert!(matches!(again, Err(Error::Unreadable)), "{case}: {again:?}");
        assert_eq!(
            names(dir),
            [first.file_name().unwrap().to_str().unwrap()],
            "{case}"
        );
        assert_eq!(fs::read(&first).unwrap(), first_bytes, "{case}");
        assert_eq!(last_backup(&store), LONG_AGO, "{case}");

        // 改好之后：新的一份发布并且还原得回来，旧的正常轮替，标记清掉。
        mend(&store);
        let second = dir.join(
            automatic_if_due(&store.db, root, dir, "20260104_000000", || false)
                .unwrap()
                .expect("due"),
        );
        assert_ne!(second, first, "{case}");
        assert_eq!(
            names(dir),
            [second.file_name().unwrap().to_str().unwrap()],
            "{case}"
        );
        assert!(last_backup(&store) > LONG_AGO, "{case}");
        assert!(!marker.exists(), "{case}");
        restores(&second).unwrap_or_else(|error| panic!("{case}: the new backup: {error}"));
    }
}

/// 手动导出遇到同样的内容也不发布，不留下文件；这几段的行不像书库的行那样留在本机继续导出。
#[test]
fn a_manual_export_with_such_content_fails_and_leaves_no_file() {
    for Spoiled { case, spoil, .. } in spoiled_cases().into_iter().take(2) {
        let store = Store::mobile();
        fill(&store);
        spoil(&store);
        let out = tempfile::tempdir().unwrap();
        let refused = export(&store, out.path(), Scope::Manual, Some(SECRET));
        assert!(
            matches!(refused, Err(Error::Unreadable)),
            "{case}: {refused:?}"
        );
        assert_eq!(names(out.path()), Vec::<String>::new(), "{case}");
        // 只读查询数的是书库段留在本机的行，这几段不在里面。
        assert_eq!(
            withheld_rows(&store.db, || false).unwrap(),
            WithheldRows::default(),
            "{case}"
        );
    }
}

/// 一份完整的自动备份正文，按 `edit` 改动之后压缩。
fn edited_document(store: &Store, created: u128, edit: impl Fn(&mut Value)) -> Vec<u8> {
    let mut document: Value =
        serde_json::from_slice(&gunzip(&automatic_document(store, created))).unwrap();
    edit(&mut document);
    gzip(document.to_string().as_bytes())
}

/// 目录里已经有一份带着这种内容的自动备份（修正之前写出的：通过本机密钥认证、六段齐全），
/// 登记着的中断写入又恰好是它的创建时间。保留一份时：它不算数，不被承接，也不由核心删除；
/// 核心照常写出新的一份，目录里始终有一份还原得回来的备份。
/// 修正之前它被当成这一次的备份承接下来，唯一还原得回来的旧备份随即被轮替掉。
#[test]
fn an_existing_file_with_such_content_takes_no_slot_and_is_not_resumed() {
    type Edit = fn(&mut Value);
    const FAR: u128 = 9_000_000_000_000;
    let cases: [(&str, Option<Edit>); 8] = [
        ("control", None),
        (
            "the removed list holds null",
            Some(|document| document["sources"]["removedOfficial"] = json!([null])),
        ),
        (
            "a subscription with an empty target",
            Some(|document| {
                document["subscriptions"]["items"] =
                    json!([{"source": SITE, "target": "", "dimension": "x"}])
            }),
        ),
        (
            "a reading note without an identifier",
            Some(|document| document["readingNotes"] = json!([{"note": "demo"}])),
        ),
        (
            "a setting the import refuses",
            Some(|document| document["settings"]["themeMode"] = json!(7)),
        ),
        (
            "a site whose options are not an object",
            Some(|document| document["sources"]["settings"][SITE] = json!("demo")),
        ),
        (
            "a tavern edit without its resource",
            Some(|document| {
                document["tavern"]["edits"] = json!([{"uid": "tavern-local:demo-missing",
                    "revision": "a".repeat(32), "savedAt": 1, "content": character("演示")}])
            }),
        ),
        (
            "a tavern session without its resource",
            Some(|document| {
                document["tavern"]["sessions"] = json!([{"id": "demo-session",
                    "resourceUid": "tavern-local:demo-missing", "updatedAt": 1, "title": "",
                    "books": [], "card": character("演示"), "messages": []}])
            }),
        ),
    ];
    for (case, edit) in cases {
        let good = edit.is_none();
        let store = Store::mobile();
        let root = store.root();
        keep(&store, 1);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path();
        let older = dir.join("hentaipark_20200101_000000.parkbak");
        let placed = dir.join("hentaipark_20200103_000000.parkbak");
        device_sealed(&older, &automatic_document(&store, 1));
        device_sealed(
            &placed,
            &edited_document(&store, FAR, |document| {
                if let Some(edit) = edit {
                    edit(document)
                }
            }),
        );
        let placed_bytes = fs::read(&placed).unwrap();
        // 这一份在导入端的结论：打得开，合并时被拒绝。
        assert_eq!(restores(&placed).is_ok(), good, "{case}");
        restores(&older).unwrap();

        fs::write(root.join("auto_backup_pending.json"), FAR.to_string()).unwrap();
        let taken = dir.join(
            automatic_if_due(&store.db, root, dir, "20260102_000000", || false)
                .unwrap()
                .expect("due"),
        );
        if good {
            // 对照：它是一份完整的自动备份，被承接下来，旧的那份按保留数轮替掉。
            assert_eq!(taken, placed, "{case}");
            assert_eq!(
                names(dir),
                [placed.file_name().unwrap().to_str().unwrap()],
                "{case}"
            );
        } else {
            assert_ne!(
                taken, placed,
                "{case}: an unrestorable file was taken as the backup"
            );
            let mut expected = vec![
                placed.file_name().unwrap().to_str().unwrap().to_owned(),
                taken.file_name().unwrap().to_str().unwrap().to_owned(),
            ];
            expected.sort();
            assert_eq!(names(dir), expected, "{case}");
            restores(&taken).unwrap_or_else(|error| panic!("{case}: the new backup: {error}"));
        }
        assert_eq!(fs::read(&placed).unwrap(), placed_bytes, "{case}");
        assert!(!root.join("auto_backup_pending.json").exists(), "{case}");
    }
}

/// 导出失败留下的进行中标记不会让下一次把不存在或不完整的文件当成备份：
/// 失败的那一次没有发布任何文件，标记里是那一次的时间；即使目录里恰好有文件带着同一个创建时间，
/// 只要它不是清点认的完整自动备份（只有文件头、截断、带着导入端会拒绝的行），就不被承接。
/// 下一次照常写出新的一份，那些文件留在原处。
#[test]
fn a_marker_left_by_a_failed_export_is_not_taken_for_a_backup() {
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

    let cases = spoiled_cases();
    let spoiled = &cases[1];
    (spoiled.spoil)(&store);
    due(&store);
    let failed = automatic_if_due(&store.db, root, dir, "20260102_000000", || false);
    assert!(matches!(failed, Err(Error::Unreadable)), "{failed:?}");
    // 没有发布任何文件，临时文件也没有留下；标记里是这一次的时间，与留着的那份不同。
    assert_eq!(names(dir), [first.file_name().unwrap().to_str().unwrap()]);
    let marker = root.join("auto_backup_pending.json");
    let stamp: u64 = serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
    let kept: Value = serde_json::from_str(&contents(&first, None)).unwrap();
    assert_ne!(kept["createdAt"], json!(stamp));

    // 目录里出现带着同一个创建时间、却不完整的文件：只有文件头的、截断的、带着不合格订阅行的。
    let header_only = dir.join("hentaipark_20200105_000000.parkbak");
    device_sealed(
        &header_only,
        &gzip(
            json!({"format": "parkbak", "version": 1, "origin": "automatic", "createdAt": stamp})
                .to_string()
                .as_bytes(),
        ),
    );
    let complete = automatic_document(&store, u128::from(stamp));
    let truncated = dir.join("hentaipark_20200106_000000.parkbak");
    device_sealed(&truncated, &complete[..complete.len() / 2]);
    let unrestorable = dir.join("hentaipark_20200107_000000.parkbak");
    device_sealed(&unrestorable, &complete);
    assert!(restores(&unrestorable).is_err());
    let left: Vec<(PathBuf, Vec<u8>)> = [&header_only, &truncated, &unrestorable]
        .into_iter()
        .map(|path| (path.clone(), fs::read(path).unwrap()))
        .collect();

    // 数据还没改好：照样失败，哪一份都没有被承接，旧的那份还在。
    let again = automatic_if_due(&store.db, root, dir, "20260103_000000", || false);
    assert!(matches!(again, Err(Error::Unreadable)), "{again:?}");
    assert!(first.exists());
    assert_eq!(last_backup(&store), LONG_AGO);

    // 把标记放回失败那一次的时间，数据改好：写出的是新的一份，不是那三份里的任何一份。
    fs::write(&marker, stamp.to_string()).unwrap();
    (spoiled.mend)(&store);
    let second = dir.join(
        automatic_if_due(&store.db, root, dir, "20260104_000000", || false)
            .unwrap()
            .expect("due"),
    );
    assert!(left.iter().all(|(path, _)| *path != second));
    assert_ne!(second, first);
    restores(&second).unwrap();
    for (path, bytes) in &left {
        assert_eq!(&fs::read(path).unwrap(), bytes, "{}", path.display());
    }
    // 保留一份：旧的那份轮替掉，那三份不算数、也不由核心删除。
    assert!(!first.exists());
    assert!(!marker.exists());
    assert!(last_backup(&store) > LONG_AGO);
}
