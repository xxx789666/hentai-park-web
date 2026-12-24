//! “只载入通过审查的插件”开启之后的登记与取代。策略属于整个进程且不能关闭，
//! 所以单独成一个测试程序；没有开启时的对照在 default_plugins.rs。清单与站点全部是演示数据。

mod support;
use park_storage::{
    plugins::{allowed, recover, registry, retain_usable, script as read_script, seed},
    recovery::Error,
    reviewed::{self, Reviewed},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const ALPHA: &str = "// alpha, reviewed";
const BETA: &str = "// beta, reviewed";
const GAMMA: &str = "// gamma, not reviewed";
const OLD: &str = "// an older script";

fn digest(script: &str) -> String {
    format!("{:x}", Sha256::digest(script))
}

/// alpha 与 beta 通过审查，gamma 待审查，delta 被拒绝。
fn policy() {
    let row = |key: &str, script: &str, status: &str| {
        format!("{key},0.0.2,{},{status},reviews/demo.md\n", digest(script))
    };
    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\n{}{}{}{}",
        row("alpha-demo", ALPHA, "reviewed"),
        row("beta-demo", BETA, "reviewed"),
        row("gamma-demo", GAMMA, "pending"),
        row("delta-demo", GAMMA, "blocked"),
    )));
}

fn index(keys: &[&str]) -> Value {
    json!({"sources": keys.iter().map(|key| json!({"key":key,"version":"0.0.2","file":format!("{key}.js")})).collect::<Vec<_>>()})
}

/// 登记 `rows` 并把 `scripts` 写到磁盘，返回数据目录。
fn installed(rows: Value, scripts: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("sources")).unwrap();
    for (key, script) in scripts {
        fs::write(dir.path().join(format!("sources/{key}.js")), script).unwrap();
    }
    fs::write(
        dir.path().join("sources.json"),
        json!({"sources": rows}).to_string(),
    )
    .unwrap();
    dir
}

fn script(root: &Path, key: &str) -> Option<String> {
    fs::read_to_string(root.join(format!("sources/{key}.js"))).ok()
}

fn keys(registry: &Value) -> Vec<&str> {
    registry["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["key"].as_str().unwrap())
        .collect()
}

/// 宿主给出的安装包：记下被要过哪些脚本。
fn bundle(root: &Path, list: &[(&str, &str)]) -> Vec<String> {
    let mut asked = Vec::new();
    let listed: Vec<&str> = list.iter().map(|(key, _)| *key).collect();
    seed(root, &index(&listed), |name| {
        asked.push(name.to_owned());
        list.iter()
            .find(|(key, _)| format!("{key}.js") == name)
            .map(|(_, script)| script.as_bytes().to_vec())
    })
    .unwrap();
    asked
}

#[test]
fn only_reviewed_scripts_are_registered_and_written() {
    policy();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // beta 在清单里，但安装包给的内容不是通过审查的那一份。
    let asked = bundle(
        root,
        &[
            ("gamma-demo", GAMMA),
            ("beta-demo", "// beta, changed"),
            ("delta-demo", GAMMA),
            ("alpha-demo", ALPHA),
        ],
    );
    assert_eq!(asked, ["beta-demo.js", "alpha-demo.js"]);
    let list = registry(root).unwrap();
    assert_eq!(keys(&list), ["alpha-demo"]);
    assert_eq!(list["sources"][0]["sha256"], digest(ALPHA));
    assert_eq!(list["sources"][0]["origin"], "builtin");
    let written: Vec<_> = fs::read_dir(root.join("sources"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(written, ["alpha-demo.js"]);
}

#[test]
fn the_bundled_reviewed_script_replaces_any_other_copy_and_keeps_the_site_data() {
    policy();
    let good = digest(ALPHA);
    let old = digest(OLD);
    // 名称、登记的来源、登记的摘要、磁盘上的脚本。每一行只有一处不对。
    let cases = [
        ("old build", "builtin", old.as_str(), Some(OLD)),
        ("third party", "url", good.as_str(), Some(ALPHA)),
        ("empty digest", "official", "", Some(ALPHA)),
        ("changed on disk", "official", good.as_str(), Some(OLD)),
        ("missing on disk", "builtin", good.as_str(), None),
    ];
    for (name, origin, registered, on_disk) in cases {
        let row = json!({"key":"alpha-demo","origin":origin,"url":"https://example.com/alpha-demo.js",
            "version":"0.0.1","sha256":registered,"enabled":false,"order":7,"categoryOverride":"comic",
            "repositoryUrl":"https://example.com/index.json","installGeneration":"42"});
        let scripts: Vec<_> = on_disk
            .map(|script| ("alpha-demo", script))
            .into_iter()
            .collect();
        let dir = installed(json!([row]), &scripts);
        let root = dir.path();
        let state = root.join("source_state_alpha-demo.json");
        fs::write(&state, r#"{"data":{"kept":1},"settings":{"mode":"b"}}"#).unwrap();

        assert_eq!(
            bundle(root, &[("alpha-demo", ALPHA)]),
            ["alpha-demo.js"],
            "{name}"
        );
        assert_eq!(script(root, "alpha-demo").as_deref(), Some(ALPHA), "{name}");
        assert_eq!(
            registry(root).unwrap()["sources"],
            json!([{"key":"alpha-demo","origin":"builtin","url":"","version":"0.0.2","sha256":good,
                "enabled":false,"order":7,"categoryOverride":"comic"}]),
            "{name}"
        );
        assert_eq!(
            fs::read_to_string(&state).unwrap(),
            r#"{"data":{"kept":1},"settings":{"mode":"b"}}"#,
            "{name}"
        );
        // 取代之后已经是通过审查的那一份，下一次启动不再动它。
        assert_eq!(
            bundle(root, &[("alpha-demo", ALPHA)]),
            Vec::<String>::new(),
            "{name}"
        );
    }
}

#[test]
fn a_reviewed_site_that_is_already_installed_is_left_alone() {
    policy();
    let dir = installed(
        json!([{"key":"alpha-demo","origin":"official","url":"","version":"0.0.2","sha256":digest(ALPHA),
            "enabled":true,"order":3,"installGeneration":"42"}]),
        &[("alpha-demo", ALPHA)],
    );
    let before = fs::read(dir.path().join("sources.json")).unwrap();
    assert_eq!(
        bundle(dir.path(), &[("alpha-demo", ALPHA)]),
        Vec::<String>::new()
    );
    assert_eq!(fs::read(dir.path().join("sources.json")).unwrap(), before);
}

#[test]
fn a_site_without_a_reviewed_replacement_stays_on_disk_but_cannot_be_used() {
    policy();
    let dir = installed(
        json!([
            {"key":"gamma-demo","origin":"builtin","sha256":digest(GAMMA),"order":0},
            {"key":"delta-demo","origin":"official","sha256":digest(GAMMA),"order":1},
            {"key":"beta-demo","origin":"builtin","sha256":digest(OLD),"order":2},
            {"key":"other-demo","origin":"url","sha256":digest(ALPHA),"order":3},
            {"key":"alpha-demo","origin":"builtin","sha256":digest(ALPHA),"order":4},
        ]),
        &[
            ("gamma-demo", GAMMA),
            ("delta-demo", GAMMA),
            ("beta-demo", OLD),
            ("other-demo", ALPHA),
            ("alpha-demo", ALPHA),
        ],
    );
    let root = dir.path();
    let before = fs::read(root.join("sources.json")).unwrap();
    bundle(
        root,
        &[
            ("gamma-demo", GAMMA),
            ("delta-demo", GAMMA),
            ("beta-demo", "// beta, changed"),
        ],
    );
    assert_eq!(fs::read(root.join("sources.json")).unwrap(), before);
    assert_eq!(script(root, "beta-demo").as_deref(), Some(OLD));
    let mut list = registry(root).unwrap();
    let usable: Vec<bool> = list["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(allowed)
        .collect();
    assert_eq!(usable, [false, false, false, false, true]);
    retain_usable(root, &mut list).unwrap();
    assert_eq!(keys(&list), ["alpha-demo"]);
}

#[test]
fn a_reviewed_script_from_a_third_party_is_not_usable_until_it_is_replaced() {
    policy();
    let row =
        |origin: Value, digest: Value| json!({"key":"alpha-demo","origin":origin,"sha256":digest});
    let good = json!(digest(ALPHA));
    assert!(allowed(&row(json!("builtin"), good.clone())));
    assert!(allowed(&row(json!("official"), good.clone())));
    assert!(
        allowed(&json!({"key":"alpha-demo","sha256":good})),
        "a row written before origins existed"
    );
    for origin in [json!("url"), json!("repository"), json!(null), json!(1)] {
        assert!(!allowed(&row(origin.clone(), good.clone())), "{origin}");
    }
    for digest in [
        json!(""),
        json!(null),
        json!(digest(BETA)),
        json!(digest(OLD)),
    ] {
        assert!(!allowed(&row(json!("builtin"), digest.clone())), "{digest}");
    }
    assert!(
        !allowed(&json!({"key":"alpha-demo","origin":"builtin"})),
        "no digest"
    );
}

#[test]
fn an_unregistered_leftover_script_is_replaced_and_a_removed_site_stays_removed() {
    policy();
    let dir = installed(json!([]), &[("alpha-demo", OLD)]);
    let root = dir.path();
    fs::write(
        root.join("sources.json"),
        json!({"sources":[],"removedOfficial":["beta-demo"]}).to_string(),
    )
    .unwrap();
    assert_eq!(
        bundle(root, &[("alpha-demo", ALPHA), ("beta-demo", BETA)]),
        ["alpha-demo.js"]
    );
    assert_eq!(script(root, "alpha-demo").as_deref(), Some(ALPHA));
    assert_eq!(script(root, "beta-demo"), None);
    assert_eq!(keys(&registry(root).unwrap()), ["alpha-demo"]);
}

/// 数据目录里的每一个文件与内容。
fn tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(tree(&path));
        } else {
            files.insert(path.clone(), fs::read(&path).unwrap());
        }
    }
    files
}

/// 只差大小写的站点键在不区分大小写的文件系统上共用同一个文件。每一行只有一处已经被另一种写法占着，
/// 这时不登记也不写入 alpha，原来的文件一个字节都不变，其余站点照常处理。
#[test]
fn a_site_whose_name_differs_only_in_case_from_another_is_not_written() {
    policy();
    let taken = |name: &str| (json!([]), vec![(name.to_owned(), GAMMA)]);
    let cases = [
        (
            "registered",
            (
                json!([{"key":"Alpha-Demo","origin":"url","sha256":digest(GAMMA),"order":0}]),
                Vec::new(),
            ),
        ),
        ("script", taken("sources/Alpha-Demo.js")),
        ("script extension", taken("sources/alpha-demo.JS")),
        ("site data", taken("source_state_ALPHA-DEMO.json")),
        ("desktop site data", taken("source_state/alpha-Demo.json")),
        ("desktop cookies", taken("cookies/Alpha-demo.json")),
    ];
    for (name, (rows, files)) in cases {
        let dir = installed(rows.clone(), &[("beta-demo", BETA)]);
        let root = dir.path();
        for (file, content) in &files {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        let before = tree(root);
        assert_eq!(
            bundle(root, &[("alpha-demo", ALPHA), ("beta-demo", BETA)]),
            ["beta-demo.js"],
            "{name}"
        );
        let mut after = tree(root);
        let list = registry(root).unwrap();
        let registered = keys(&list);
        assert!(registered.contains(&"beta-demo"), "{name}");
        assert!(!registered.contains(&"alpha-demo"), "{name}");
        assert_eq!(registered.len(), rows.as_array().unwrap().len() + 1);
        for row in rows.as_array().unwrap() {
            assert!(list["sources"].as_array().unwrap().contains(row), "{name}");
        }
        let table = root.join("sources.json");
        after.insert(table.clone(), before[&table].clone());
        assert!(after == before, "{name}: a file was changed");
    }

    // 安装包的清单里同时有两种写法时，两个都不写。
    let dir = tempfile::tempdir().unwrap();
    let both = [
        ("Alpha-Demo", ALPHA),
        ("alpha-demo", ALPHA),
        ("beta-demo", BETA),
    ];
    assert_eq!(bundle(dir.path(), &both), ["beta-demo.js"]);
    assert_eq!(keys(&registry(dir.path()).unwrap()), ["beta-demo"]);

    // 已经登记而且完好的站点不需要写入，照常可用。
    let good = json!({"key":"alpha-demo","origin":"builtin","sha256":digest(ALPHA),"order":0});
    let other = json!({"key":"Alpha-Demo","origin":"url","sha256":digest(GAMMA),"order":1});
    let dir = installed(json!([good, other]), &[("alpha-demo", ALPHA)]);
    let before = tree(dir.path());
    assert!(bundle(dir.path(), &[("alpha-demo", ALPHA)]).is_empty());
    assert!(tree(dir.path()) == before);
    let mut list = registry(dir.path()).unwrap();
    retain_usable(dir.path(), &mut list).unwrap();
    assert_eq!(keys(&list), ["alpha-demo"]);
}

/// “已移除”记录不占用名字：记录里有另一种写法时，通过审查的站点照常登记，也照常取代旧版。
/// 记录本身原样留着。写法完全相同的记录仍然有效。
#[test]
fn a_removal_record_with_another_spelling_does_not_hold_a_site_back() {
    policy();
    let old = json!({"key":"alpha-demo","origin":"url","sha256":digest(GAMMA),"order":0});
    for (name, rows, scripts) in [
        ("not installed", json!([]), Vec::new()),
        ("an older copy", json!([old]), vec![("alpha-demo", GAMMA)]),
    ] {
        let dir = installed(rows, &scripts);
        let root = dir.path();
        let table = root.join("sources.json");
        let mut list: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
        list["removedOfficial"] = json!(["Alpha-Demo", "ALPHA-DEMO", "beta-demo"]);
        fs::write(&table, list.to_string()).unwrap();
        assert_eq!(
            bundle(root, &[("alpha-demo", ALPHA), ("beta-demo", BETA)]),
            ["alpha-demo.js"],
            "{name}"
        );
        let after = registry(root).unwrap();
        assert_eq!(after["removedOfficial"], list["removedOfficial"], "{name}");
        let mut shown = after;
        retain_usable(root, &mut shown).unwrap();
        assert_eq!(keys(&shown), ["alpha-demo"], "{name}");
    }
}

/// 链接不跟随：脚本目录是链接时整个停下；脚本文件是链接时只换掉链接本身。两种都不动链接指向的内容。
#[test]
fn a_link_is_never_written_through() {
    policy();
    let dir = installed(json!([]), &[]);
    let root = dir.path();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("alpha-demo.js"), OLD).unwrap();
    fs::remove_dir(root.join("sources")).unwrap();
    if support::symlink(outside.path(), &root.join("sources"), true) {
        let seeded = seed(root, &index(&["alpha-demo"]), |_| Some(ALPHA.into()));
        assert!(matches!(seeded, Err(Error::InvalidJournal)));
        assert!(registry(root).unwrap()["sources"]
            .as_array()
            .unwrap()
            .is_empty());
    } else {
        println!("PROBE linked directory skipped");
    }

    let good = json!({"key":"alpha-demo","origin":"builtin","sha256":digest(ALPHA),"order":0});
    let dir = installed(json!([good]), &[]);
    let file = dir.path().join("sources/alpha-demo.js");
    if support::symlink(&outside.path().join("alpha-demo.js"), &file, false) {
        assert_eq!(
            bundle(dir.path(), &[("alpha-demo", ALPHA)]),
            ["alpha-demo.js"]
        );
        assert!(fs::symlink_metadata(&file).unwrap().is_file());
        assert_eq!(fs::read_to_string(&file).unwrap(), ALPHA);
    } else {
        println!("PROBE linked file skipped");
    }
    assert_eq!(
        fs::read_to_string(outside.path().join("alpha-demo.js")).unwrap(),
        OLD
    );
}

/// 清单与载入共用的读取：站点键不能带着路径，有没做完的安装、脚本不在、不是文件时都读不出来。
#[test]
fn a_script_is_read_only_from_its_own_plain_file() {
    let dir = installed(json!([]), &[("alpha-demo", ALPHA)]);
    let root = dir.path();
    assert_eq!(read_script(root, "alpha-demo").unwrap(), ALPHA.as_bytes());
    assert!(read_script(root, "beta-demo").is_err(), "missing");
    fs::write(root.join("outside.js"), ALPHA).unwrap();
    assert!(
        read_script(root, "../outside").is_err(),
        "outside the directory"
    );
    fs::create_dir(root.join("sources/gamma-demo.js")).unwrap();
    assert!(read_script(root, "gamma-demo").is_err(), "a directory");
    let journal = root.join("source_install_alpha-demo.json");
    fs::write(&journal, "{}").unwrap();
    assert!(
        read_script(root, "alpha-demo").is_err(),
        "unfinished install"
    );
    fs::remove_file(journal).unwrap();

    let moved = root.join("moved");
    fs::rename(root.join("sources"), &moved).unwrap();
    if support::symlink(&moved, &root.join("sources"), true) {
        assert!(read_script(root, "alpha-demo").is_err(), "linked directory");
    } else {
        println!("PROBE linked directory skipped");
    }
}

/// 看不出有哪些名字时不写入，也不当作没有。
#[test]
fn nothing_is_written_when_the_names_cannot_be_read() {
    policy();
    let dir = installed(json!([]), &[]);
    let root = dir.path();
    fs::write(root.join("cookies"), "not a directory").unwrap();
    let before = tree(root);
    let seeded = seed(root, &index(&["alpha-demo"]), |_| Some(ALPHA.into()));
    assert!(matches!(seeded, Err(Error::InvalidJournal)));
    assert!(tree(root) == before);
}

/// 安装做到一半停下时，恢复会把旧脚本和旧登记写回来。随后的启动仍由通过审查的版本取代。
#[test]
fn a_script_brought_back_by_recovery_is_replaced_or_stays_unusable() {
    policy();
    park_storage::privacy::install(vec![7; 32]).unwrap();
    for (key, usable) in [("alpha-demo", true), ("gamma-demo", false)] {
        let dir = installed(json!([]), &[]);
        let root = dir.path();
        let row = json!({"key":key,"origin":"builtin","url":"","version":"0.0.1","sha256":digest(OLD),
            "enabled":true,"order":0});
        fs::write(
            root.join(format!("source_install_{key}.json")),
            json!({"key":key,"source":row,"code":OLD,"state":{"data":{},"settings":{}},"cookies":{},"domains":[]})
                .to_string(),
        )
        .unwrap();
        recover(root, None).unwrap();
        assert_eq!(registry(root).unwrap()["sources"], json!([row]), "{key}");
        assert_eq!(script(root, key).as_deref(), Some(OLD), "{key}");

        bundle(root, &[("alpha-demo", ALPHA), ("gamma-demo", GAMMA)]);
        let mut list = registry(root).unwrap();
        retain_usable(root, &mut list).unwrap();
        assert_eq!(keys(&list), ["alpha-demo"], "{key}");
        assert_eq!(script(root, key).as_deref() == Some(ALPHA), usable, "{key}");
    }
}

#[test]
fn the_first_list_stays_in_force() {
    policy();
    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\ngamma-demo,0.0.2,{},reviewed,demo.md\n",
        digest(GAMMA)
    )));
    reviewed::require(Reviewed::default());
    let list = reviewed::active().unwrap();
    assert!(list.accepts("alpha-demo", ALPHA.as_bytes()));
    assert!(!list.lists("gamma-demo"));
}

/// 传进来的不是登记表的样子时报错，不留下没有核对过的行，也不中断执行。
#[test]
fn rows_that_cannot_be_checked_are_an_error() {
    policy();
    let dir = installed(json!([]), &[]);
    let outside = json!({"key":"alpha-demo","origin":"url","sha256":""});
    for list in [
        json!(null),
        json!([]),
        json!([[outside]]),
        json!("text"),
        json!({}),
        json!({"sources":null,"removedOfficial":[]}),
        json!({"sources":{"alpha-demo":outside},"removedOfficial":[]}),
        json!({"sources":[outside]}),
        json!({"sources":[outside],"removedOfficial":"alpha-demo"}),
    ] {
        let mut shown = list.clone();
        assert!(
            matches!(
                retain_usable(dir.path(), &mut shown),
                Err(Error::InvalidJournal)
            ),
            "{list}"
        );
    }
    let mut shown = json!({"sources":[outside],"removedOfficial":["alpha-demo","nobody-demo"]});
    retain_usable(dir.path(), &mut shown).unwrap();
    assert_eq!(
        shown,
        json!({"sources":[],"removedOfficial":["alpha-demo"]})
    );
}
