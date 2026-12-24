//! 没有开启“只载入通过审查的插件”时，登记安装包里的站点与以前相同。与 reviewed_plugins.rs 对照，
//! 这个测试程序里任何一项都不得开启策略。全部使用演示数据。

mod support;
use park_storage::{
    plugins::{allowed, registry, retain_usable, seed},
    recovery::Error,
    reviewed,
};
use serde_json::{json, Value};
use std::fs;
use support::{
    archive, archive_of, desktop_sites, device, local_switches_survive_a_backup, symlink,
};

const INDEX: &str = r#"{"sources":[{"key":"gamma-demo","version":"0.0.2","file":"gamma-demo.js"},
    {"key":"alpha-demo","version":"0.0.2","file":"alpha-demo.js"}]}"#;

#[test]
fn every_bundled_site_is_registered() {
    assert!(reviewed::active().is_none());
    let dir = tempfile::tempdir().unwrap();
    let index: Value = serde_json::from_str(INDEX).unwrap();
    seed(dir.path(), &index, |name| Some(name.as_bytes().to_vec())).unwrap();
    let list = registry(dir.path()).unwrap();
    assert_eq!(list["sources"].as_array().unwrap().len(), 2);
    for key in ["gamma-demo", "alpha-demo"] {
        assert_eq!(
            fs::read(dir.path().join(format!("sources/{key}.js"))).unwrap(),
            format!("{key}.js").as_bytes()
        );
    }
}

#[test]
fn installed_sites_and_leftover_scripts_are_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("sources")).unwrap();
    // gamma 已经登记，脚本与安装包里的相同；alpha 没有登记，留着另一份脚本。
    let scripts = [("gamma-demo", "gamma-demo.js"), ("alpha-demo", "// old")];
    for (key, script) in scripts {
        fs::write(dir.path().join(format!("sources/{key}.js")), script).unwrap();
    }
    let rows = json!({"sources":[{"key":"gamma-demo","origin":"url","sha256":"","order":0}]});
    fs::write(dir.path().join("sources.json"), rows.to_string()).unwrap();
    let index: Value = serde_json::from_str(INDEX).unwrap();
    seed(dir.path(), &index, |name| Some(name.as_bytes().to_vec())).unwrap();
    let mut list = registry(dir.path()).unwrap();
    assert_eq!(list["sources"], rows["sources"]);
    for (key, script) in scripts {
        assert_eq!(
            fs::read_to_string(dir.path().join(format!("sources/{key}.js"))).unwrap(),
            script
        );
    }
    // 第三方来源和空摘要在没有策略时照常可用。
    assert!(allowed(&list["sources"][0]));
    retain_usable(dir.path(), &mut list).unwrap();
    assert_eq!(list["sources"], rows["sources"]);
    // 没有策略时不看内容，也不报错。
    let mut other = json!([[{"key":"gamma-demo"}]]);
    retain_usable(dir.path(), &mut other).unwrap();
    assert_eq!(other, json!([[{"key":"gamma-demo"}]]));
}

/// 脚本目录是链接时停下，不跟过去写，没有策略时也一样。
#[test]
fn a_linked_script_folder_is_never_written_through() {
    assert!(reviewed::active().is_none());
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    if !symlink(outside.path(), &dir.path().join("sources"), true) {
        println!("PROBE: this account cannot create links");
        return;
    }
    let index: Value = serde_json::from_str(INDEX).unwrap();
    let mut asked = 0;
    let result = seed(dir.path(), &index, |name| {
        asked += 1;
        Some(name.as_bytes().to_vec())
    });
    assert!(matches!(result, Err(Error::InvalidJournal)));
    assert_eq!(asked, 0);
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    assert!(!dir.path().join("sources.json").exists());
}

/// 只差大小写的站点键没有策略时照旧：登记表里有另一种写法不影响安装，备份里的两个都导入。
#[test]
fn names_that_differ_only_in_case_are_handled_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let rows = json!({"sources":[{"key":"Alpha-Demo","origin":"url","sha256":"","order":0}]});
    fs::write(dir.path().join("sources.json"), rows.to_string()).unwrap();
    let index: Value = serde_json::from_str(INDEX).unwrap();
    seed(dir.path(), &index, |name| Some(name.as_bytes().to_vec())).unwrap();
    let list = registry(dir.path()).unwrap();
    let keys: Vec<_> = list["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["Alpha-Demo", "gamma-demo", "alpha-demo"]);

    let plan = archive_of(&["zeta-demo", "Zeta-Demo"])
        .portable(device().path(), |_, _| Ok(Vec::new()))
        .unwrap();
    for key in ["zeta-demo", "Zeta-Demo"] {
        assert!(plan.files.contains_key(&format!("source_state_{key}.json")));
    }
}

/// reviewed_import.rs 用的同一份归档：没有开启策略时五个站点都导入，来自网址的两个交给宿主安装。
#[test]
fn every_site_in_a_backup_is_restored() {
    assert!(reviewed::active().is_none());
    let dir = device();
    let plan = archive()
        .portable(dir.path(), |_, _| Ok(vec!["example.com".into()]))
        .unwrap();
    assert!(plan.skipped_sites.is_empty());
    let keys = [
        "alpha-demo",
        "beta-demo",
        "delta-demo",
        "epsilon-demo",
        "gamma-demo",
    ];
    for key in keys {
        let state = &plan.files[&format!("source_state_{key}.json")];
        assert_eq!(state["settings"]["managedAccount"], true, "{key}");
    }
    assert_eq!(
        plan.missing_urls.keys().collect::<Vec<_>>(),
        ["alpha-demo", "gamma-demo"]
    );
    assert_eq!(
        plan.cookies.keys().collect::<Vec<_>>(),
        ["beta-demo", "delta-demo", "epsilon-demo"]
    );
    assert_eq!(
        plan.files["sources.json"]["removedOfficial"],
        json!(["epsilon-demo", "gamma-demo"])
    );
    for row in plan.files["sources.json"]["sources"].as_array().unwrap() {
        assert_eq!(row["enabled"], true, "{row}");
    }
    let alpha = &plan.files["source_state_alpha-demo.json"]["restoreMetadata"];
    assert_eq!(alpha["url"], "https://example.com/alpha-demo.js");

    let plan = archive().desktop(dir.path(), &desktop_sites()).unwrap();
    assert!(plan.skipped_sites.is_empty());
    for key in keys {
        assert!(
            plan.files.contains_key(&format!("source_state/{key}.json")),
            "{key}"
        );
    }
}

#[test]
fn a_backup_does_not_change_background_checks_or_turn_on_online_games() {
    assert!(reviewed::active().is_none());
    local_switches_survive_a_backup();
}
