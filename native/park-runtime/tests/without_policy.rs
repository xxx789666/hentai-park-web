//! 没有开启“只载入通过审查的插件”时，登记表损坏的几种情形与这项功能加入之前的结果相同。
//! 这个测试程序里任何一项都不得开启策略。全部使用演示数据。

mod support;
use park_runtime::{Error, SourceCatalog};
use park_storage::reviewed;
use serde_json::{json, Value};
use std::fs;
use support::*;

fn title(catalog: &SourceCatalog, key: &str) -> Result<Value, Error> {
    let (_, response) = catalog.invoke(key, "feed", &[json!("f"), json!({})], call())?;
    Ok(response["value"]["items"][0]["id"].clone())
}

/// 同一个站点键有两行时，查找已启用的站点取第一个启用的，管理用的查找取第一行，不论它是否启用。
#[test]
fn the_first_enabled_row_is_used_when_a_key_is_repeated() {
    assert!(reviewed::active().is_none());
    let code = script("alpha-demo");
    let row = |enabled: bool, digest: String, order: i64| json!({"key":"alpha-demo","origin":"builtin","url":"","sha256":digest,"enabled":enabled,"order":order});
    // 停用的那一行登记了另一份脚本的摘要，取错了行就载入不了。
    let off = || row(false, digest("another script"), 0);
    let on = || row(true, digest(&code), 1);
    let dir = root(&[(off(), &code), (on(), &code)]);
    let first = catalog(dir.path());
    assert_eq!(first.installed().unwrap().len(), 1);
    assert_eq!(first.manifest("alpha-demo", call()).map(drop), Ok(()));
    let found = first.manifest_with_digest("alpha-demo", call());
    assert_eq!(found.map(|(_, digest)| digest), Ok(digest(&code)));
    assert_eq!(title(&first, "alpha-demo"), Ok(json!("1")));
    let options = |management: bool| {
        first
            .source_options("alpha-demo", None, management, call())
            .map(drop)
    };
    assert_eq!(options(false), Ok(()));
    assert_eq!(options(true), Err(Error::Config));
    assert_eq!(
        first.management_manifest("alpha-demo", call()).map(drop),
        Err(Error::Config)
    );

    // 两行都停用时与没有登记相同。
    let dir = root(&[(off(), &code), (row(false, digest(&code), 1), &code)]);
    let none = catalog(dir.path());
    assert_eq!(none.installed().unwrap().len(), 0);
    assert_eq!(title(&none, "alpha-demo"), Err(Error::Config));
    let options = none.source_options("alpha-demo", None, false, call());
    assert_eq!(options.map(drop), Err(Error::Config));
    assert_eq!(fs::read_dir(dir.path().join("sources")).unwrap().count(), 1);
}

/// 站点状态里的设置不是对象时，改设置得到储存错误，文件不变。还没有任何设置时照常写入。
#[test]
fn a_damaged_settings_section_is_reported_and_left_alone() {
    let code = script("alpha-demo");
    let dir = root(&[(
        json!({"key":"alpha-demo","origin":"builtin","url":"","sha256":digest(&code),"order":0}),
        &code,
    )]);
    let catalog = catalog(dir.path());
    let file = dir.path().join("source_state_alpha-demo.json");
    let changes = [
        ("siteUserAgent", json!("demo-agent")),
        ("siteRequestHeaders", json!(r#"{"x-demo":"1"}"#)),
        ("mode", json!("b")),
    ];
    for (name, value) in changes {
        let change = || {
            catalog
                .source_options("alpha-demo", Some((name, value.clone())), true, call())
                .map(drop)
        };
        for settings in [json!([]), json!([1]), json!("text"), json!(1), json!(true)] {
            let stored = json!({"data":{"kept":1},"settings":settings}).to_string();
            fs::write(&file, &stored).unwrap();
            assert_eq!(change(), Err(Error::Storage), "{name}: {settings}");
            assert_eq!(fs::read_to_string(&file).unwrap(), stored);
        }
        for stored in [
            json!({}),
            json!({ "settings": null }),
            json!({"settings":{}}),
        ] {
            fs::write(&file, stored.to_string()).unwrap();
            assert_eq!(change(), Ok(()), "{name}: {stored}");
            let written = park_storage::privacy::read(&file).unwrap();
            let written: Value = serde_json::from_slice(&written).unwrap();
            assert_eq!(written["settings"][name], value, "{name}: {stored}");
        }
    }
}

/// 没有策略时每一个登记的站点都在画面上，来源与摘要不合的也一起排序。
#[test]
fn every_registered_site_takes_part_in_the_order() {
    let keys = ["alpha-demo", "beta-demo", "gamma-demo"];
    let rows: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(order, key)| {
            (
                json!({"key":key,"origin":"url","url":"","sha256":"","order":order}),
                "// not read",
            )
        })
        .collect();
    let dir = root(&rows);
    let catalog = catalog(dir.path());
    let order = || {
        let list: Value =
            serde_json::from_slice(&fs::read(dir.path().join("sources.json")).unwrap()).unwrap();
        let mut rows = list["sources"].as_array().unwrap().clone();
        rows.sort_by_key(|row| row["order"].as_i64());
        rows.iter()
            .map(|row| row["key"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    catalog
        .move_site("gamma-demo", "alpha-demo", false, &call())
        .unwrap();
    assert_eq!(order(), ["gamma-demo", "alpha-demo", "beta-demo"]);
    catalog
        .reset_order(&["beta-demo".into(), "alpha-demo".into()], &call())
        .unwrap();
    assert_eq!(order(), ["beta-demo", "alpha-demo", "gamma-demo"]);
}
