//! 轮廓读取与整份解析对同一段正文给出相同的结果：接受的时候树相同（只少了各段的行），
//! 拒绝的时候连报错的文字和位置都相同。全部使用演示数据。

use super::*;
use serde_json::json;

/// 恢复时的解析：`import::parse` 对 `Value` 做的就是这一步。
fn full(text: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_reader(text)
}

/// 回读和清点时的解析，步骤与 `import::parse` 相同：读一个值，再确认后面只有空白。
fn thin(text: &[u8]) -> serde_json::Result<Outline> {
    let mut reader = serde_json::Deserializer::from_reader(text);
    let outline = Outline::read(&mut reader, &RowLimits::STANDARD)?;
    reader.end()?;
    Ok(outline)
}

/// 整份解析的结果去掉各段的行之后应有的样子，和各行数组的行数。
fn expected(mut document: Value) -> (Value, BTreeMap<&'static str, BTreeMap<String, u64>>) {
    let mut rows = BTreeMap::new();
    if let Some(top) = document.as_object_mut() {
        if let Some(notes) = top.get_mut(TOP_ROWS).and_then(Value::as_array_mut) {
            notes.clear();
        }
        for section in SECTIONS {
            let Some(fields) = top.get_mut(section).and_then(Value::as_object_mut) else {
                continue;
            };
            for (name, value) in fields.iter_mut() {
                if let Some(items) = value.as_array_mut() {
                    rows.entry(section)
                        .or_insert_with(BTreeMap::new)
                        .insert(name.clone(), items.len() as u64);
                    items.clear();
                }
            }
        }
    }
    (document, rows)
}

/// 两条路径的结果一致。返回是否接受。
fn agree(text: &[u8]) -> bool {
    let shown = String::from_utf8_lossy(&text[..text.len().min(160)]).into_owned();
    match (full(text), thin(text)) {
        (Ok(value), Ok(outline)) => {
            let (document, rows) = expected(value);
            assert_eq!(outline.document, document, "document differs: {shown}");
            // 一段里的数组后来都被同名的非数组盖掉时，轮廓这边留下一张空表，含义相同。
            let mut counted = outline.tally.rows;
            counted.retain(|_, fields| !fields.is_empty());
            assert_eq!(counted, rows, "row counts differ: {shown}");
            true
        }
        (Err(whole), Err(outlined)) => {
            assert_eq!(
                whole.to_string(),
                outlined.to_string(),
                "the two readers stop differently: {shown}"
            );
            false
        }
        (whole, outlined) => panic!(
            "one reader accepts what the other refuses: {shown}\n full: {:?}\n thin: {:?}",
            whole.map(|_| ()).map_err(|error| error.to_string()),
            outlined.map(|_| ()).map_err(|error| error.to_string()),
        ),
    }
}

/// 六段齐全、各种位置都有内容的演示归档。
fn sample() -> String {
    json!({
        "format": "parkbak", "version": 1, "createdAt": 1_700_000_000_000u64,
        "origin": "automatic",
        "settings": {"demoList": [1, {"inner": null}], "demoText": "演示 \" \\ \u{1F600}"},
        "sources": {"sources": [{"key": "demo", "order": 0}], "removedOfficial": []},
        "readingNotes": [{"id": "demo-note", "time": 1.5e3}, [], "demo"],
        "subscriptions": {
            "items": [{"source": "demo", "target": "demo-target-1"},
                {"source": "demo", "target": "demo-target-2"}],
            "targets": [1],
        },
        "tavern": {
            "resources": [{"item": {"id": "demo-card"}, "original": "AAAA"}],
            "edits": [],
            "sessions": [{"id": "demo-session", "cast": {"a": {}}}, 2, 3],
        },
        "library": {
            "categories": [{"name": "演示分类", "sort": 0}],
            "works": [],
            "chapters": [{"read": true, "lastPage": -3}, {"read": false}],
            "history": [null],
        },
    })
    .to_string()
}

#[test]
fn a_complete_archive_keeps_its_shape_and_loses_only_the_rows() {
    let text = sample();
    assert!(agree(text.as_bytes()));
    let outline = thin(text.as_bytes()).unwrap();
    assert!(!outline.repeated_keys());
    // 段以外的内容原样留下。
    assert_eq!(
        outline.document["settings"]["demoList"],
        json!([1, {"inner": null}])
    );
    assert_eq!(outline.document["sources"]["sources"][0]["key"], "demo");
    // 行数组留下的是空数组，行数另外记着。
    assert_eq!(outline.document["readingNotes"], json!([]));
    assert_eq!(outline.document["library"]["chapters"], json!([]));
    for (section, field, rows) in [
        ("subscriptions", "items", 2),
        ("subscriptions", "targets", 1),
        ("tavern", "resources", 1),
        ("tavern", "edits", 0),
        ("tavern", "sessions", 3),
        ("library", "categories", 1),
        ("library", "works", 0),
        ("library", "chapters", 2),
        ("library", "history", 1),
        ("library", "absent", 0),
    ] {
        assert_eq!(outline.rows(section, field), rows, "{section}.{field}");
    }
}

/// 截断在任何位置、任何一个字节换成别的记号，两条路径的结果都相同。
#[test]
fn truncated_and_corrupted_text_stops_both_readers_at_the_same_place() {
    let text = sample().into_bytes();
    let mut accepted = 0;
    for length in 0..=text.len() {
        accepted += usize::from(agree(&text[..length]));
    }
    assert_eq!(accepted, 1, "only the whole text is a document");
    let mut refused = 0;
    for position in 0..text.len() {
        for byte in *b"{}[]\",:\\0e-. n\x00\xff" {
            if text[position] == byte {
                continue;
            }
            let mut changed = text.clone();
            changed[position] = byte;
            refused += usize::from(!agree(&changed));
        }
    }
    assert!(refused > text.len(), "the corruptions were not exercised");
    // 正文后面多出内容。
    for tail in [" ", "\n\t", "0", "{}", ",", "]", "\u{0}"] {
        let padded = format!("{}{tail}", sample());
        assert_eq!(agree(padded.as_bytes()), tail.trim().is_empty(), "{tail:?}");
    }
}

/// 嵌套 `levels` 层，数组和对象交替，最里面是一个数字。
fn nest(levels: usize) -> String {
    let mut text = String::new();
    for level in 0..levels {
        text.push_str(if level % 2 == 0 { "[" } else { "{\"k\":" });
    }
    text.push('0');
    for level in (0..levels).rev() {
        text.push(if level % 2 == 0 { ']' } else { '}' });
    }
    text
}

/// 递归深度：行数组里面、段里面和段外面的值，刚好到解析器上限的两边都接受，
/// 深一层的两边都拒绝。行是用同一个解析器对象解析的，深度从最外层连续计数。
#[test]
fn nesting_is_limited_at_the_same_depth_in_every_position() {
    const LIMIT: usize = 127;
    // 外壳的写法，和它在被嵌套的值外面已经占掉的层数。
    let shells: [(&str, &str, usize); 12] = [
        ("", "", 0),
        ("{\"demoUnknown\":", "}", 1),
        ("{\"settings\":{\"deep\":", "}}", 2),
        ("{\"readingNotes\":", "}", 1),
        ("{\"readingNotes\":[1,", ",2]}", 2),
        ("{\"library\":", "}", 1),
        ("{\"library\":{\"works\":", "}}", 2),
        ("{\"library\":{\"works\":[{\"item\":", "}]}}", 4),
        ("{\"tavern\":{\"sessions\":[0,", "]}}", 3),
        ("{\"tavern\":{\"demoUnknown\":[", "]}}", 3),
        ("{\"subscriptions\":{\"items\":[[", "]]}}", 4),
        // 同名的段出现两次：两次都要解析。
        ("{\"library\":{\"works\":[", "]},\"library\":null}", 3),
    ];
    for (open, close, shell) in shells {
        for (levels, fits) in [
            (LIMIT - shell - 1, true),
            (LIMIT - shell, true),
            (LIMIT - shell + 1, false),
            (LIMIT - shell + 2, false),
        ] {
            let text = format!("{open}{}{close}", nest(levels));
            assert_eq!(agree(text.as_bytes()), fits, "{open} with {levels} levels");
        }
    }
}

/// 数字和字符串的校验是解析器对每个值做的，行虽然不留下，也逐个经过同样的校验。
/// 这个构建里 serde_json 带着任意精度：超出浮点范围的数字整份解析时是接受的，
/// 所以这里核对的是两条路径一致，而不是它们都拒绝。孤立的代理项两边都拒绝。
#[test]
fn numbers_and_strings_are_checked_the_same_way_in_every_position() {
    let numbers = [
        ("0", true),
        ("-0", true),
        ("18446744073709551615", true),
        ("18446744073709551616", true),
        ("-9223372036854775809", true),
        (
            "123456789012345678901234567890123456789012345678901234567890",
            true,
        ),
        ("1e999", true),
        ("-1e999", true),
        ("1E+400", true),
        ("0.1e-999", true),
        ("1e99999999999999999999", true),
        ("01", false),
        ("1.", false),
        (".5", false),
        ("-", false),
        ("1e", false),
        ("+1", false),
        ("0x10", false),
        ("NaN", false),
        ("Infinity", false),
    ];
    let strings = [
        (r#""demo""#, true),
        (r#""\ud83d\ude00""#, true),
        (r#""\u0000""#, true),
        (r#""\ud800""#, false),
        (r#""\udc00""#, false),
        (r#""\ud800\u0041""#, false),
        (r#""\ud800\ud800""#, false),
        (r#""demo \ud83d""#, false),
        (r#""\x41""#, false),
        (r#""\u12""#, false),
        ("\"demo\ttab\"", false),
        ("\"demo\u{1}\"", false),
    ];
    // 值所在的位置。
    let places = [
        ("", ""),
        ("{\"demoUnknown\":", "}"),
        ("{\"settings\":{\"demo\":[", "]}}"),
        ("{\"readingNotes\":", "}"),
        ("{\"readingNotes\":[", "]}"),
        ("{\"readingNotes\":[{\"time\":", "}]}"),
        ("{\"library\":", "}"),
        ("{\"library\":{\"chapters\":", "}}"),
        ("{\"library\":{\"chapters\":[", "]}}"),
        ("{\"library\":{\"chapters\":[1,{\"lastPage\":", "}]}}"),
        ("{\"tavern\":{\"resources\":[],\"edits\":[[", "]]}}"),
        ("{\"subscriptions\":{\"items\":[{\"label\":", "}]}}"),
    ];
    for (open, close) in places {
        for (value, fits) in numbers.iter().chain(&strings) {
            let text = format!("{open}{value}{close}");
            assert_eq!(agree(text.as_bytes()), *fits, "{text}");
        }
    }
    // 字符串当作键：最外层、段里面、行里面。
    let keys = [
        ("{", ":0}"),
        ("{\"library\":{", ":[]}}"),
        ("{\"library\":{\"works\":[{", ":0}]}}"),
        ("{\"readingNotes\":[{", ":0}]}"),
    ];
    for (open, close) in keys {
        for (key, fits) in strings {
            let text = format!("{open}{key}{close}");
            assert_eq!(agree(text.as_bytes()), fits, "{text}");
        }
    }
    // 不是合法 UTF-8 的字节。
    for (open, close) in places {
        let mut text = open.as_bytes().to_vec();
        text.extend_from_slice(b"\"demo \xff\xfe\"");
        text.extend_from_slice(close.as_bytes());
        assert!(!agree(&text), "{open}");
    }
}

/// 任意精度的数字在解析器内部用一个只有特殊键的对象表示，正文里手写这个键也会被当成数字。
/// 两条路径对它的处理相同，包括它出现在段或行数组的位置上。
#[test]
fn the_number_token_is_treated_the_same_way_in_every_position() {
    const TOKEN: &str = "$serde_json::private::Number";
    let bodies = [
        format!("{{\"{TOKEN}\":\"12\"}}"),
        format!("{{\"{TOKEN}\":\"1e999\"}}"),
        format!("{{\"{TOKEN}\":\"demo\"}}"),
        format!("{{\"{TOKEN}\":12}}"),
        format!("{{\"{TOKEN}\":[]}}"),
        format!("{{\"{TOKEN}\":\"12\",\"more\":1}}"),
        format!("{{\"more\":1,\"{TOKEN}\":\"12\"}}"),
        format!("{{\"{TOKEN}\":\"12\",\"{TOKEN}\":\"13\"}}"),
    ];
    for (open, close) in [
        ("", ""),
        ("{\"demoUnknown\":", "}"),
        ("{\"readingNotes\":", "}"),
        ("{\"readingNotes\":[", "]}"),
        ("{\"library\":", "}"),
        ("{\"library\":{\"works\":", "}}"),
        ("{\"library\":{\"works\":[", "]}}"),
        ("{\"tavern\":", ",\"tavern\":{\"edits\":[1]}}"),
    ] {
        for body in &bodies {
            let text = format!("{open}{body}{close}");
            agree(text.as_bytes());
        }
    }
    // 这种对象在段的位置上是一个数字，不是一段。
    let outline = thin(format!("{{\"library\":{{\"{TOKEN}\":\"12\"}}}}").as_bytes()).unwrap();
    assert_eq!(outline.document["library"], json!(12));
}

/// 段和字段的形状不对时，轮廓里留下的与整份解析的相同，行数只数数组。
#[test]
fn unexpected_shapes_are_kept_as_they_are() {
    for text in [
        "[]",
        "null",
        "12",
        "\"demo\"",
        "[{\"library\":{\"works\":[1,2]}}]",
        "{}",
        "{\"readingNotes\":{\"0\":[1,2]}}",
        "{\"readingNotes\":null,\"library\":[[1],[2]],\"tavern\":\"demo\",\"subscriptions\":7}",
        "{\"library\":{\"works\":{\"0\":[1]},\"chapters\":null,\"history\":\"demo\",\"categories\":[[1],[2]]}}",
        "{\"tavern\":{\"resources\":[[],[]],\"sessions\":[{\"resources\":[1,2,3]}]}}",
        "{\"library\":{\"library\":{\"works\":[1]}}}",
        "{\"demoUnknown\":{\"library\":{\"works\":[1,2,3]},\"readingNotes\":[1]}}",
        "{\"\":[1],\"library\":{\"\":[1,2]}}",
    ] {
        assert!(agree(text.as_bytes()), "{text}");
    }
}

/// 重复的键：整份解析以最后一次出现的为准，轮廓和行数也是。
#[test]
fn the_last_occurrence_of_a_repeated_key_wins() {
    let cases = [
        // 段重复出现：后一次没有的字段不沿用前一次的行数。
        (
            r#"{"tavern":{"resources":[1,2,3],"edits":[1]},"tavern":{"resources":[1]}}"#,
            vec![("tavern", "resources", 1), ("tavern", "edits", 0)],
        ),
        (
            r#"{"tavern":{"resources":[1,2,3]},"tavern":null}"#,
            vec![("tavern", "resources", 0)],
        ),
        (
            r#"{"tavern":null,"tavern":{"resources":[1,2,3]}}"#,
            vec![("tavern", "resources", 3)],
        ),
        // 字段重复出现。
        (
            r#"{"subscriptions":{"items":[1,2],"items":[1,2,3,4]}}"#,
            vec![("subscriptions", "items", 4)],
        ),
        (
            r#"{"subscriptions":{"items":[1,2],"items":null}}"#,
            vec![("subscriptions", "items", 0)],
        ),
        (
            r#"{"subscriptions":{"items":7,"items":[1,2]}}"#,
            vec![("subscriptions", "items", 2)],
        ),
        (
            r#"{"readingNotes":[1],"readingNotes":[1,2]}"#,
            vec![("library", "works", 0)],
        ),
    ];
    for (text, rows) in cases {
        assert!(agree(text.as_bytes()), "{text}");
        let outline = thin(text.as_bytes()).unwrap();
        assert!(outline.repeated_keys(), "{text}");
        for (section, field, count) in rows {
            assert_eq!(
                outline.rows(section, field),
                count,
                "{text}: {section}.{field}"
            );
        }
    }
    // 行里面和别的段里面的重复键不算在这里：那些内容整份解析时也只是照常覆盖。
    for text in [
        r#"{"library":{"works":[{"id":1,"id":2}]}}"#,
        r#"{"settings":{"a":1,"a":2}}"#,
        r#"{"readingNotes":[{"id":1,"id":2}]}"#,
    ] {
        assert!(agree(text.as_bytes()), "{text}");
        assert!(!thin(text.as_bytes()).unwrap().repeated_keys(), "{text}");
    }
}

/// 行数的判断与导入端一致：段是空值时不检查，订阅有 `items` 就数它、没有才数 `targets`，
/// 刚好在上限上的通过，多一条就不通过。
#[test]
fn row_limits_follow_the_import_side() {
    let limits = RowLimits {
        subscriptions: 2,
        resources: 3,
        sessions: 4,
        edits: 5,
    };
    let rows = |count: usize| Value::from(vec![0; count]);
    let within = |document: Value| {
        let text = document.to_string();
        assert!(agree(text.as_bytes()), "{text}");
        thin(text.as_bytes()).unwrap().rows_within(&limits)
    };
    assert!(within(json!({})));
    assert!(within(json!({"subscriptions": null, "tavern": null})));
    for (count, fits) in [(2, true), (3, false)] {
        assert_eq!(
            within(json!({"subscriptions": {"items": rows(count)}})),
            fits
        );
        assert_eq!(
            within(json!({"subscriptions": {"targets": rows(count)}})),
            fits
        );
        // 有 `items` 时导入端不读 `targets`。
        assert!(within(
            json!({"subscriptions": {"items": [], "targets": rows(count)}})
        ));
        assert_eq!(
            within(json!({"subscriptions": {"items": rows(count), "targets": []}})),
            fits
        );
        // `items` 不是数组时导入端以无效拒绝，不落到 `targets` 上。
        assert!(within(
            json!({"subscriptions": {"items": null, "targets": rows(count)}})
        ));
    }
    for (field, limit) in [("resources", 3), ("sessions", 4), ("edits", 5)] {
        for (count, fits) in [(limit, true), (limit + 1, false)] {
            let mut tavern = json!({"resources": [], "sessions": [], "edits": []});
            tavern[field] = rows(count);
            assert_eq!(within(json!({"tavern": tavern})), fits, "{field} {count}");
        }
    }
    // 没有上限的行。
    assert!(within(json!({
        "readingNotes": rows(50),
        "library": {"categories": rows(50), "works": rows(50), "chapters": rows(50),
            "history": rows(50)},
        "tavern": {"demoUnknown": rows(50)},
    })));
    // 正式的上限与导入端写的数值相同。
    let standard = RowLimits::STANDARD;
    assert_eq!(
        (
            standard.subscriptions,
            standard.resources,
            standard.sessions,
            standard.edits
        ),
        (10_000, 10_000, 10_000, 80_000)
    );
    assert_eq!(standard.of("subscriptions", "items"), Some(10_000));
    assert_eq!(standard.of("subscriptions", "targets"), Some(10_000));
    assert_eq!(standard.of("tavern", "edits"), Some(80_000));
    assert_eq!(standard.of("library", "chapters"), None);
    assert_eq!(standard.of("tavern", "demoUnknown"), None);
}
