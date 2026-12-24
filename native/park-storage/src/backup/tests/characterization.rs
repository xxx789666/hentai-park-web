//! 定性测试：导入端对书库四种行（分类、作品、章节、历史）与站点登记表各行，接受什么、拒绝什么。
//!
//! 这份文件写在把逐行检查抽成纯函数之前，只经过恢复入口：解码、规划、合并进一个全新的空书库，
//! 不调用任何内部的校验函数。样本表里写的是导入端当时的结论，之后的重构不得改动样本和断言；
//! 回读与导出端的测试拿同一批样本去比对。全部使用演示数据。

use super::*;

/// 导入端对整数字段（排序、页数、秒数、毫秒时间）接受的最大值。
pub(super) const MAX: i64 = 8_640_000_000_000_000;

/// 一行样本：说明、这一行的 JSON 文本、导入端接受还是拒绝。
/// 用文本而不是值，是为了能放进 `-0`、`1e3` 这类只有手写才写得出的数字记号。
pub(super) struct Sample {
    pub label: String,
    pub row: String,
    pub accepted: bool,
}

fn sample(label: &str, row: impl ToString, accepted: bool) -> Sample {
    Sample {
        label: label.to_owned(),
        row: row.to_string(),
        accepted,
    }
}

/// 把一行里的某个字段依次换成一组值，各得一个样本。`base` 是一行合格的对象。
fn varied(base: &Value, field: &str, cases: &[(&str, bool)]) -> Vec<Sample> {
    cases
        .iter()
        .map(|(token, accepted)| {
            // 先放一个占位的字符串，再把它换成手写的记号。
            let mut row = base.clone();
            row[field] = json!("demo-slot-MARK-V1");
            let text = row.to_string().replace("\"demo-slot-MARK-V1\"", token);
            sample(&format!("{field} = {token}"), text, *accepted)
        })
        .collect()
}

/// 把一行里的某个字段去掉。
fn without(base: &Value, field: &str, accepted: bool) -> Sample {
    let mut row = base.clone();
    row.as_object_mut().unwrap().remove(field);
    sample(&format!("{field} absent"), row, accepted)
}

/// 整数字段的写法：空值和 0 到 `MAX` 的整数接受，其余拒绝。
fn integers() -> Vec<(String, bool)> {
    vec![
        ("null".to_owned(), true),
        ("0".to_owned(), true),
        ("7".to_owned(), true),
        // 负零按整数 0 读入。
        ("-0".to_owned(), true),
        (MAX.to_string(), true),
        ((MAX + 1).to_string(), false),
        (i64::MAX.to_string(), false),
        (u64::MAX.to_string(), false),
        ("-1".to_owned(), false),
        ("1.5".to_owned(), false),
        ("7.0".to_owned(), false),
        ("1e3".to_owned(), false),
        ("\"7\"".to_owned(), false),
        ("true".to_owned(), false),
        ("[]".to_owned(), false),
        ("{}".to_owned(), false),
    ]
}

fn integer_samples(base: &Value, field: &str) -> Vec<Sample> {
    let cases = integers();
    let cases: Vec<(&str, bool)> = cases
        .iter()
        .map(|(token, accepted)| (token.as_str(), *accepted))
        .collect();
    varied(base, field, &cases)
}

/// 布尔字段的写法：空值和布尔值接受。
const FLAGS: [(&str, bool); 7] = [
    ("null", true),
    ("true", true),
    ("false", true),
    ("1", false),
    ("0", false),
    ("\"true\"", false),
    ("[]", false),
];

/// 必填的标识：非空字符串才接受。
const IDENTIFIERS: [(&str, bool); 8] = [
    ("\"demo-id\"", true),
    ("\" \"", true),
    ("\"\"", false),
    ("null", false),
    ("7", false),
    ("true", false),
    ("[]", false),
    ("{}", false),
];

/// 可以为空的文字：空值和任何字符串（包括空字符串）接受。
const TEXTS: [(&str, bool); 6] = [
    ("null", true),
    ("\"\"", true),
    ("\"演示文字\"", true),
    ("7", false),
    ("false", false),
    ("[]", false),
];

/// 不是对象的行。
fn not_objects() -> Vec<Sample> {
    ["null", "\"demo-row\"", "7", "true", "[]", "[\"demo-row\"]"]
        .into_iter()
        .map(|token| sample(&format!("row = {token}"), token, false))
        .collect()
}

pub(super) fn category_samples() -> Vec<Sample> {
    let base = json!({"name": "演示分类", "sort": 0});
    let mut samples = vec![
        sample("complete", &base, true),
        sample("name only", json!({"name": "演示分类"}), true),
        sample(
            "unknown field",
            json!({"name": "演示分类", "sort": 0, "demoExtra": [1, {"a": null}]}),
            true,
        ),
        sample("empty object", json!({}), false),
        sample("sort only", json!({"sort": 1}), false),
    ];
    samples.extend(varied(&base, "name", &IDENTIFIERS));
    samples.push(without(&base, "name", false));
    samples.extend(integer_samples(&base, "sort"));
    samples.push(without(&base, "sort", true));
    samples.extend(not_objects());
    samples
}

pub(super) fn work_samples() -> Vec<Sample> {
    let base = json!({
        "item": {"title": "演示作品", "cover": "", "tags": ["演示标签"]},
        "source": SITE, "id": "w-demo", "favorite": true, "favoritedAt": 1_700_000_000_000i64,
        "readerMode": 1, "categories": ["演示分类"],
    });
    let mut samples = vec![
        sample("complete", &base, true),
        sample(
            "identifiers only",
            json!({"source": SITE, "id": "w-demo"}),
            true,
        ),
        sample(
            "unknown field",
            json!({"source": SITE, "id": "w-demo", "demoExtra": {"a": [1]}}),
            true,
        ),
        sample("empty object", json!({}), false),
    ];
    for field in ["source", "id"] {
        samples.extend(varied(&base, field, &IDENTIFIERS));
        samples.push(without(&base, field, false));
    }
    samples.extend(varied(&base, "favorite", &FLAGS));
    samples.push(without(&base, "favorite", true));
    samples.extend(integer_samples(&base, "favoritedAt"));
    samples.push(without(&base, "favoritedAt", true));
    // 阅读模式只有 0、1、2 三种，其余与整数字段相同。
    samples.extend(varied(
        &base,
        "readerMode",
        &[
            ("null", true),
            ("0", true),
            ("1", true),
            ("2", true),
            ("-0", true),
            ("3", false),
            ("255", false),
            ("-1", false),
            ("1.0", false),
            ("\"1\"", false),
            ("true", false),
        ],
    ));
    samples.push(without(&base, "readerMode", true));
    // 条目：空值或对象。条目里的标题和封面不是字符串时按空字符串处理，来源和标识以行上的为准。
    samples.extend(varied(
        &base,
        "item",
        &[
            ("null", true),
            ("{}", true),
            ("{\"title\":7,\"cover\":null}", true),
            (
                "{\"source\":\"demo-elsewhere\",\"id\":\"demo-other-id\"}",
                true,
            ),
            ("\"demo-item\"", false),
            ("7", false),
            ("false", false),
            ("[]", false),
        ],
    ));
    samples.push(without(&base, "item", true));
    // 分类：不写，或者是字符串的数组。写成空值不算“不写”。备份里没有的分类名照样接受。
    samples.extend(varied(
        &base,
        "categories",
        &[
            ("[]", true),
            ("[\"演示分类\"]", true),
            ("[\"备份里没有的分类\"]", true),
            ("[\"\"]", true),
            ("[\"演示分类\",\"演示分类\"]", true),
            ("null", false),
            ("{}", false),
            ("\"演示分类\"", false),
            ("7", false),
            ("[7]", false),
            ("[null]", false),
            ("[\"演示分类\",7]", false),
            ("[[\"演示分类\"]]", false),
        ],
    ));
    samples.push(without(&base, "categories", true));
    samples.extend(not_objects());
    samples
}

pub(super) fn chapter_samples() -> Vec<Sample> {
    let base = json!({
        "source": SITE, "workId": "w-demo", "chapterId": "c-demo", "title": "演示章节",
        "sort": 3, "read": true, "lastPage": 4, "pageCount": 12,
        "progressUpdatedAt": 1_700_000_000_000i64, "dateRead": 1_700_000_000_000i64,
        "position": 30, "duration": 600, "positionUpdatedAt": 1_700_000_000_001i64,
    });
    let mut samples = vec![
        sample("complete", &base, true),
        sample(
            "identifiers only",
            json!({"source": SITE, "workId": "w-demo", "chapterId": "c-demo"}),
            true,
        ),
        sample(
            "unknown field",
            json!({"source": SITE, "workId": "w-demo", "chapterId": "c-demo", "demoExtra": [[]]}),
            true,
        ),
        sample("empty object", json!({}), false),
    ];
    for field in ["source", "workId", "chapterId"] {
        samples.extend(varied(&base, field, &IDENTIFIERS));
        samples.push(without(&base, field, false));
    }
    samples.extend(varied(&base, "title", &TEXTS));
    samples.push(without(&base, "title", true));
    samples.extend(varied(&base, "read", &FLAGS));
    samples.push(without(&base, "read", true));
    for field in [
        "sort",
        "lastPage",
        "pageCount",
        "progressUpdatedAt",
        "dateRead",
        "position",
        "duration",
        "positionUpdatedAt",
    ] {
        samples.extend(integer_samples(&base, field));
        samples.push(without(&base, field, true));
    }
    samples.extend(not_objects());
    samples
}

pub(super) fn history_samples() -> Vec<Sample> {
    let base = json!({
        "item": {"title": "演示作品"}, "source": SITE, "workId": "w-demo",
        "time": 1_700_000_000_000i64, "chapterId": "c-demo", "chapterTitle": "演示章节",
        "page": 4, "pageCount": 12, "position": 30,
    });
    let mut samples = vec![
        sample("complete", &base, true),
        sample(
            "identifiers only",
            json!({"source": SITE, "workId": "w-demo"}),
            true,
        ),
        sample(
            "unknown field",
            json!({"source": SITE, "workId": "w-demo", "demoExtra": "演示"}),
            true,
        ),
        sample("empty object", json!({}), false),
    ];
    for field in ["source", "workId"] {
        samples.extend(varied(&base, field, &IDENTIFIERS));
        samples.push(without(&base, field, false));
    }
    samples.extend(varied(
        &base,
        "item",
        &[
            ("null", true),
            ("{}", true),
            ("{\"title\":[]}", true),
            ("\"demo-item\"", false),
            ("7", false),
            ("[]", false),
        ],
    ));
    samples.push(without(&base, "item", true));
    // 历史行里的章节标识是可以为空的文字，空字符串也接受，与章节行不同。
    for field in ["chapterId", "chapterTitle"] {
        samples.extend(varied(&base, field, &TEXTS));
        samples.push(without(&base, field, true));
    }
    for field in ["time", "page", "pageCount", "position"] {
        samples.extend(integer_samples(&base, field));
        samples.push(without(&base, field, true));
    }
    samples.extend(not_objects());
    samples
}

/// 书库段四种行的样本，连同它所在的字段名。
pub(super) fn library_samples() -> Vec<(&'static str, Vec<Sample>)> {
    vec![
        ("categories", category_samples()),
        ("works", work_samples()),
        ("chapters", chapter_samples()),
        ("history", history_samples()),
    ]
}

/// 书库段本身的形状：段的 JSON 文本和导入端的结论。段是空值时不合并，也就不检查。
pub(super) fn library_shapes() -> Vec<Sample> {
    vec![
        sample("null section", "null", true),
        sample("empty section", "{}", true),
        sample(
            "four empty arrays",
            json!({"categories": [], "works": [], "chapters": [], "history": []}),
            true,
        ),
        sample("unknown field", json!({"demoExtra": {"a": 1}}), true),
        sample("section is an array", "[]", false),
        sample("section is a string", "\"demo\"", false),
        sample("section is a number", "7", false),
        sample("categories is null", json!({"categories": null}), false),
        sample("works is null", json!({"works": null}), false),
        sample("chapters is an object", json!({"chapters": {}}), false),
        sample("history is a string", json!({"history": "demo"}), false),
    ]
}

/// 带账号的演示安装地址，用拼接生成，源码里不写出完整的地址。
fn accounted(password: bool) -> String {
    let mut parts = vec!["https://", "demo-user"];
    if password {
        parts.extend([":", "demo-fake-url-account-MARK-R3"]);
    }
    parts.extend(["@", "plugins.example/demo/site.js"]);
    parts.concat()
}

/// 只有口令、没有账号名的演示安装地址。
fn password_only() -> String {
    [
        "https://",
        ":",
        "demo-fake-url-account-MARK-R4",
        "@",
        "plugins.example/demo/site.js",
    ]
    .concat()
}

/// 站点登记表一行的样本。两种布局的导入端结论相同。
pub(super) fn registry_samples() -> Vec<Sample> {
    let base = json!({"key": "demo-site", "origin": "builtin", "url": "",
        "enabled": true, "order": 4});
    let by_url = json!({"key": "demo-site", "origin": "url",
        "url": "https://plugins.example/demo/site.js", "enabled": true, "order": 4});
    let mut samples = vec![
        sample("complete", &base, true),
        sample("key only", json!({"key": "demo-site"}), true),
        sample(
            "unknown field",
            json!({"key": "demo-site", "version": "1.0.0", "sha256": "0".repeat(64),
                "demoExtra": [1]}),
            true,
        ),
        sample("empty object", json!({}), false),
        // 站点键：1 到 100 个字母、数字、连字符或下划线，`_app` 除外。
        sample("key of 100 bytes", json!({"key": "k".repeat(100)}), true),
        sample("key of 101 bytes", json!({"key": "k".repeat(101)}), false),
        sample("key with a dot", json!({"key": "demo.site"}), false),
        sample("key with a slash", json!({"key": "demo/site"}), false),
        sample("key with a space", json!({"key": "demo site"}), false),
        sample("key outside ascii", json!({"key": "演示"}), false),
        sample("key reserved for the app", json!({"key": "_app"}), false),
        // 与核心文件名相撞的键通过这一行的检查；本机没有这个站点时整站被略过，备份照常导入。
        sample(
            "key colliding with a journal name",
            json!({"key": "backup_restore"}),
            true,
        ),
        sample(
            "key with a state file prefix",
            json!({"key": "source_state_demo"}),
            true,
        ),
    ];
    samples.extend(varied(
        &base,
        "key",
        &[
            ("\"\"", false),
            ("null", false),
            ("7", false),
            ("[]", false),
        ],
    ));
    samples.push(without(&base, "key", false));
    samples.extend(varied(&base, "enabled", &FLAGS));
    samples.push(without(&base, "enabled", true));
    // 顺序：空值或不带符号的整数，上限是 64 位有符号整数，不是别的整数字段的上限。载入站点时按
    // 有符号的 64 位整数读，再大就读不出来；以前接受到 64 位无符号整数的上限。
    let (above_time, i64_max, above_i64, u64_max) = (
        (MAX + 1).to_string(),
        i64::MAX.to_string(),
        (i64::MAX as u64 + 1).to_string(),
        u64::MAX.to_string(),
    );
    samples.extend(varied(
        &base,
        "order",
        &[
            ("null", true),
            ("0", true),
            ("7", true),
            (&above_time, true),
            (&i64_max, true),
            (&above_i64, false),
            (&u64_max, false),
            ("18446744073709551616", false),
            ("-1", false),
            ("-0", false),
            ("1.5", false),
            ("7.0", false),
            ("1e3", false),
            ("\"7\"", false),
            ("true", false),
            ("[]", false),
        ],
    ));
    samples.push(without(&base, "order", true));
    // 来源不是“地址”时，地址只要求是空值或字符串，内容不看。
    samples.extend(varied(
        &base,
        "url",
        &[
            ("null", true),
            ("\"\"", true),
            ("\"demo text that is not an address\"", true),
            ("\"ftp://plugins.example/demo/site.js\"", true),
            ("7", false),
            ("false", false),
            ("[]", false),
            ("{}", false),
        ],
    ));
    samples.push(without(&base, "url", true));
    // 来源标记只有等于字符串 `url` 时才要求地址，别的值都不看。
    samples.extend(varied(
        &base,
        "origin",
        &[
            ("null", true),
            ("\"official\"", true),
            ("\"local\"", true),
            ("\"URL\"", true),
            ("7", true),
            ("[]", true),
            ("{\"demo\":1}", true),
            // 旧版 Windows 把本地导入的脚本标成地址来源、地址为空：导入时先去掉这两个字段再检查。
            ("\"url\"", true),
        ],
    ));
    samples.push(without(&base, "origin", true));
    // 以地址安装：地址必须是带主机、不带账号和口令的 http 或 https 地址。
    let (with_account, with_password, password_alone) = (
        json!(accounted(false)).to_string(),
        json!(accounted(true)).to_string(),
        json!(password_only()).to_string(),
    );
    samples.push(sample("installed from an address", &by_url, true));
    samples.extend(
        varied(
            &by_url,
            "url",
            &[
                ("\"http://plugins.example/demo/site.js\"", true),
                ("\"https://plugins.example/demo/site.js?demo=1#part\"", true),
                ("\"HTTPS://PLUGINS.EXAMPLE/demo/site.js\"", true),
                // 旧版 Windows 的写法，见上。
                ("\"\"", true),
                ("null", false),
                ("7", false),
                ("\"demo text that is not an address\"", false),
                ("\"plugins.example/demo/site.js\"", false),
                ("\"ftp://plugins.example/demo/site.js\"", false),
                ("\"file:///demo/site.js\"", false),
                ("\"data:text/plain,demo\"", false),
                ("\"https://\"", false),
                (&with_account, false),
                (&with_password, false),
                (&password_alone, false),
            ],
        )
        .into_iter()
        .map(|mut sample| {
            sample.label = format!("origin url, {}", sample.label);
            sample
        }),
    );
    samples.push({
        let mut sample = without(&by_url, "url", false);
        sample.label = format!("origin url, {}", sample.label);
        sample
    });
    // 旧写法的修补只去掉来源和地址，别的字段不合格照样拒绝。
    samples.push(sample(
        "empty address from an old archive beside a bad flag",
        json!({"key": "demo-site", "origin": "url", "url": "", "enabled": 1}),
        false,
    ));
    samples.push(sample(
        "empty address from an old archive beside a bad order",
        json!({"key": "demo-site", "origin": "url", "url": "", "order": -1}),
        false,
    ));
    samples.extend(not_objects());
    samples
}

/// 站点段里登记表的形状：段的 JSON 文本和导入端的结论。
pub(super) fn registry_shapes() -> Vec<Sample> {
    vec![
        sample("null section", "null", true),
        sample("empty section", "{}", true),
        sample("empty list", json!({"sources": []}), true),
        sample(
            "two rows with one key",
            json!({"sources": [{"key": "demo-site", "order": 1}, {"key": "demo-site", "order": 2}]}),
            true,
        ),
        sample("list is null", json!({"sources": null}), false),
        sample("list is an object", json!({"sources": {}}), false),
        sample("list is a string", json!({"sources": "demo-site"}), false),
        sample("section is an array", "[]", false),
        sample("section is a string", "\"demo\"", false),
    ]
}

fn document(section: &str, body: &str) -> String {
    format!(
        "{{\"format\":\"parkbak\",\"version\":1,\"createdAt\":1,\"origin\":\"manual\",\"{section}\":{body}}}"
    )
}

/// 只有书库段、段里只有一种行的归档正文。
pub(super) fn library_document(field: &str, rows: &[&str]) -> String {
    document("library", &format!("{{\"{field}\":[{}]}}", rows.join(",")))
}

/// 只有站点段、段里只有登记表的归档正文。
pub(super) fn registry_document(rows: &[&str]) -> String {
    document("sources", &format!("{{\"sources\":[{}]}}", rows.join(",")))
}

pub(super) fn library_shape_document(section: &str) -> String {
    document("library", section)
}

pub(super) fn registry_shape_document(section: &str) -> String {
    document("sources", section)
}

fn decoded(text: &str) -> DecodedBackup {
    DecodedBackup::decode(
        gzip(text.as_bytes()).as_slice(),
        &Limits::current(),
        &|| false,
    )
    .unwrap_or_else(|error| panic!("the sample does not even parse ({error}): {text}"))
}

/// 一个全新的空书库，供连续几个被拒绝的样本共用：每次拒绝之后都核对它没有任何变化，
/// 所以下一个样本面对的仍然是空书库。接受了样本的书库不再使用。
#[derive(Default)]
pub(super) struct Fresh {
    mobile: Option<Store>,
    desktop: Option<Store>,
}

impl Fresh {
    /// 移动端与 Apple 布局的恢复入口对这份正文的结论。`table` 是接受之后应当多出一行的表。
    pub(super) fn imports(&mut self, case: &str, text: &str, table: Option<&str>) -> bool {
        let mut target = self.mobile.take().unwrap_or_else(Store::empty);
        let before = target.state();
        match restore(&mut target, decoded(text), &Browser::default()) {
            Ok(()) => {
                if let Some(table) = table {
                    let count: i64 = target
                        .db
                        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                            row.get(0)
                        })
                        .unwrap();
                    assert_eq!(count, 1, "{case}: accepted, but {table} holds {count} rows");
                }
                true
            }
            Err(recovery::Error::Backup(Error::Invalid)) => {
                assert_eq!(
                    before,
                    target.state(),
                    "{case}: a refused backup left a trace"
                );
                self.mobile = Some(target);
                false
            }
            Err(other) => panic!("{case}: unexpected import error {other}"),
        }
    }

    /// 桌面布局的恢复入口对这份正文的结论。本机没有任何已安装的站点。
    pub(super) fn imports_desktop(&mut self, case: &str, text: &str) -> bool {
        let mut target = self.desktop.take().unwrap_or_else(Store::empty_desktop);
        let root = target.root().to_owned();
        let before = target.state();
        let outcome = decoded(text)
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
            });
        match outcome {
            Ok(()) => true,
            Err(recovery::Error::Backup(Error::Invalid)) => {
                assert_eq!(
                    before,
                    target.state(),
                    "{case}: a refused backup left a trace"
                );
                self.desktop = Some(target);
                false
            }
            Err(other) => panic!("{case}: unexpected import error {other}"),
        }
    }
}

/// 样本表里的标签不重复，失败信息才指得出是哪一个。
fn assert_distinct(kind: &str, samples: &[Sample]) {
    let mut seen = std::collections::BTreeSet::new();
    for sample in samples {
        assert!(
            seen.insert(sample.label.as_str()),
            "{kind}: the label {:?} is used twice",
            sample.label
        );
    }
}

/// 书库四种行：每个样本单独放进一份归档，导入端的结论与样本表一致；
/// 接受的样本在对应的表里留下一行，拒绝的样本什么都不留下。
#[test]
fn the_import_accepts_and_rejects_library_rows_as_recorded() {
    let mut fresh = Fresh::default();
    for (field, samples) in library_samples() {
        assert_distinct(field, &samples);
        assert!(samples.iter().any(|sample| sample.accepted), "{field}");
        assert!(samples.iter().any(|sample| !sample.accepted), "{field}");
        for sample in &samples {
            let case = format!("{field}: {} ({})", sample.label, sample.row);
            let text = library_document(field, &[&sample.row]);
            assert_eq!(
                fresh.imports(&case, &text, Some(field)),
                sample.accepted,
                "{case}"
            );
        }
    }
}

/// 一行不合格，整份归档被拒绝：合格的行排在它前面或后面都一样，一行也不留下。
#[test]
fn one_rejected_library_row_rejects_the_whole_archive() {
    let mut fresh = Fresh::default();
    for (field, samples) in library_samples() {
        let good: Vec<&Sample> = samples.iter().filter(|sample| sample.accepted).collect();
        let bad = samples
            .iter()
            .find(|sample| !sample.accepted && sample.label.ends_with("= \"\""))
            .expect("a sample with an empty identifier");
        let (first, second) = (good[0].row.as_str(), good[1].row.as_str());
        for rows in [
            [bad.row.as_str(), first, second],
            [first, bad.row.as_str(), second],
            [first, second, bad.row.as_str()],
        ] {
            let case = format!("{field}: {rows:?}");
            assert!(
                !fresh.imports(&case, &library_document(field, &rows), None),
                "{case}"
            );
        }
        // 对照：只有合格的行时照常导入。
        let case = format!("{field}: control");
        assert!(
            fresh.imports(&case, &library_document(field, &[first, second]), None),
            "{case}"
        );
    }
}

/// 书库段本身的形状。
#[test]
fn the_import_accepts_and_rejects_library_section_shapes_as_recorded() {
    let mut fresh = Fresh::default();
    let shapes = library_shapes();
    assert_distinct("library shapes", &shapes);
    for shape in &shapes {
        let case = format!("library: {} ({})", shape.label, shape.row);
        assert_eq!(
            fresh.imports(&case, &library_shape_document(&shape.row), None),
            shape.accepted,
            "{case}"
        );
    }
}

/// 行与行之间的引用不是拒绝的理由：作品不在备份里的章节和历史、分类不在备份里的作品，
/// 导入端都接受。历史行自带条目，导入时会据此补出一行作品；章节行不会。
#[test]
fn the_import_accepts_rows_whose_references_are_not_in_the_archive() {
    let chapter = json!({"source": SITE, "workId": "w-absent", "chapterId": "c-demo",
        "read": true, "progressUpdatedAt": 1_700_000_000_000i64});
    let history = json!({"item": {"title": "演示作品"}, "source": SITE, "workId": "w-absent",
        "time": 1_700_000_000_000i64});
    let work = json!({"source": SITE, "id": "w-demo", "favorite": true,
        "categories": ["备份里没有的分类", ""]});
    let text = document(
        "library",
        &json!({"categories": [], "works": [work], "chapters": [chapter], "history": [history]})
            .to_string(),
    );
    let mut target = Store::empty();
    restore(&mut target, decoded(&text), &Browser::default()).unwrap();
    let count = |table: &str| -> i64 {
        target
            .db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    assert_eq!(count("categories"), 0);
    assert_eq!(count("work_categories"), 0);
    assert_eq!(count("chapters"), 1);
    assert_eq!(count("history"), 1);
    // 收藏的那一行，加上历史行补出来的一行；章节引用的作品没有被补出来。
    let works: Vec<(String, bool)> = target
        .db
        .prepare("SELECT id,favorite FROM works ORDER BY id")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    assert_eq!(
        works,
        vec![("w-absent".to_owned(), false), ("w-demo".to_owned(), true)]
    );
}

/// 站点登记表的行：移动端与桌面两种布局的恢复入口结论相同，并且与样本表一致。
#[test]
fn the_import_accepts_and_rejects_registry_rows_as_recorded() {
    let mut fresh = Fresh::default();
    let samples = registry_samples();
    assert_distinct("registry", &samples);
    assert!(samples.iter().any(|sample| sample.accepted));
    assert!(samples.iter().any(|sample| !sample.accepted));
    for sample in &samples {
        let case = format!("registry: {} ({})", sample.label, sample.row);
        let text = registry_document(&[&sample.row]);
        assert_eq!(
            fresh.imports(&case, &text, None),
            sample.accepted,
            "{case}: mobile layout"
        );
        assert_eq!(
            fresh.imports_desktop(&case, &text),
            sample.accepted,
            "{case}: desktop layout"
        );
    }
}

/// 一行不合格，整份归档被拒绝，两种布局都一样。
#[test]
fn one_rejected_registry_row_rejects_the_whole_archive() {
    let mut fresh = Fresh::default();
    let good = json!({"key": "demo-site", "enabled": true, "order": 1}).to_string();
    let other = json!({"key": "demo-other", "enabled": false, "order": 2}).to_string();
    let bad = json!({"key": "demo-bad", "enabled": "yes"}).to_string();
    for rows in [
        [bad.as_str(), good.as_str(), other.as_str()],
        [good.as_str(), bad.as_str(), other.as_str()],
        [good.as_str(), other.as_str(), bad.as_str()],
    ] {
        let case = format!("registry: {rows:?}");
        let text = registry_document(&rows);
        assert!(!fresh.imports(&case, &text, None), "{case}: mobile layout");
        assert!(
            !fresh.imports_desktop(&case, &text),
            "{case}: desktop layout"
        );
    }
    let text = registry_document(&[&good, &other]);
    assert!(fresh.imports("registry: control", &text, None));
    assert!(fresh.imports_desktop("registry: control", &text));
}

/// 站点段里登记表的形状，两种布局结论相同。
#[test]
fn the_import_accepts_and_rejects_registry_shapes_as_recorded() {
    let mut fresh = Fresh::default();
    let shapes = registry_shapes();
    assert_distinct("registry shapes", &shapes);
    for shape in &shapes {
        let case = format!("sources: {} ({})", shape.label, shape.row);
        let text = registry_shape_document(&shape.row);
        assert_eq!(
            fresh.imports(&case, &text, None),
            shape.accepted,
            "{case}: mobile layout"
        );
        assert_eq!(
            fresh.imports_desktop(&case, &text),
            shape.accepted,
            "{case}: desktop layout"
        );
    }
}

/// 旧版 Windows 的写法导入之后：来源标记和空地址都不留下，站点不进待安装清单。
#[test]
fn the_old_windows_form_of_a_local_script_is_imported_without_its_origin() {
    let row = json!({"key": "demo-site", "origin": "url", "url": "", "enabled": false, "order": 3});
    let text = registry_document(&[&row.to_string()]);
    let target = Store::empty();
    let plan = decoded(&text)
        .portable(target.root(), |_, _| Ok(Vec::new()))
        .unwrap();
    assert!(plan.missing_urls.is_empty());
    assert_eq!(
        plan.files["source_state_demo-site.json"]["restoreMetadata"],
        json!({"key": "demo-site", "enabled": false, "order": 3})
    );
    let desktop = Store::empty_desktop();
    let plan = decoded(&text)
        .desktop(desktop.root(), &serde_json::Map::new())
        .unwrap();
    assert_eq!(
        plan.files["source_state/demo-site.json"]["restoreMetadata"],
        json!({"key": "demo-site", "origin": null, "url": null, "enabled": false, "order": 3})
    );
}
