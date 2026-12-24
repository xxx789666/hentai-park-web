//! “只载入通过审查的插件”开启之后，内置站点的脚本在磁盘上损坏：两份清单都不再列出它，
//! 但仍有两个不依赖清单的修复入口，内容都只接受通过审查的那一份。全部使用演示数据，不发出任何请求。

mod support;
use park_ffi::{BundledScripts, Request, SourceFailure, SourceService};
use park_storage::reviewed::{self, Reviewed};
use serde_json::{json, Value};
use std::fs;
use support::*;

struct Bundle;
impl BundledScripts for Bundle {
    fn asset(&self, name: String) -> Option<Vec<u8>> {
        Some(script(name.strip_suffix(".js")?).into_bytes())
    }
}

fn listed(service: &SourceService) -> (Value, Value) {
    let registry = service.plugin_registry(Request::new()).unwrap();
    let registry: Value = serde_json::from_str(&registry).unwrap();
    let shown = service.discovery_sources(Request::new()).unwrap();
    (registry, serde_json::from_str(&shown).unwrap())
}

#[test]
fn a_damaged_bundled_site_is_hidden_and_can_still_be_repaired() {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let alpha = script("alpha-demo");
    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\nalpha-demo,0.0.1,{},reviewed,demo.md\n",
        digest(&alpha)
    )));
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("park");
    fs::create_dir_all(&root).unwrap();
    let proxy = Proxy::start();
    let service = service(dir.path(), &proxy);
    let load = || {
        let index = json!({"apiVersion":2,"sources":[{"key":"alpha-demo","version":"0.0.1","file":"alpha-demo.js"}]});
        service.load_bundled_plugins(index.to_string(), Box::new(Bundle), Request::new())
    };
    load().unwrap();
    // 宿主在损坏之前看到的那一行，以及磁盘上原有的移除记录。
    let file = root.join("sources/alpha-demo.js");
    let table = root.join("sources.json");
    let mut stored: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
    stored["removedOfficial"] = json!(["gamma-demo"]);
    fs::write(&table, stored.to_string()).unwrap();
    let (registry, shown) = listed(&service);
    let record = registry["sources"][0].clone();
    assert_eq!(record["key"], "alpha-demo");
    assert_eq!(registry["removedOfficial"], json!([]));
    assert_eq!(shown.as_array().unwrap().len(), 1);

    let restore = |record: &Value, bundled: &str| {
        service.preview_installed_plugin(
            record.to_string(),
            "restore".into(),
            Some(bundled.into()),
            APP.into(),
            Request::new(),
        )
    };
    let repairs = ["load the bundle again", "restore the bundled version"];
    for (index, repair) in repairs.into_iter().cycle().take(4).enumerate() {
        if index < 2 {
            fs::write(&file, "// damaged").unwrap();
        } else {
            fs::remove_file(&file).unwrap();
        }
        let (registry, shown) = listed(&service);
        assert_eq!(registry["sources"], json!([]), "{repair}");
        assert_eq!(shown, json!([]), "{repair}");
        let refused = service.source_manifest("alpha-demo".into(), Request::new());
        if index < 2 {
            assert!(matches!(refused, Err(SourceFailure::Configuration)));
        } else {
            assert!(matches!(refused, Err(SourceFailure::Storage)));
        }
        if repair == "load the bundle again" {
            load().unwrap();
        } else {
            assert!(matches!(
                restore(&record, "// damaged"),
                Err(SourceFailure::Unsupported)
            ));
            let offer = restore(&record, &alpha).unwrap();
            service
                .confirm_plugin(offer, Box::new(Browser), Request::new())
                .unwrap();
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), alpha, "{repair}");
        let (registry, shown) = listed(&service);
        assert_eq!(registry["sources"][0]["key"], "alpha-demo", "{repair}");
        assert_eq!(shown[0]["key"], "alpha-demo", "{repair}");
        // 磁盘上的移除记录仍在，只是不交给画面。
        let kept: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
        assert_eq!(kept["removedOfficial"], json!(["gamma-demo"]), "{repair}");
    }

    // 还原内置版本要先留下磁盘上原有的脚本，才能在中途失败时退回去。内容不是文字、或者那里是一个目录时
    // 留不下来，确认失败而且什么都不改；重新登记安装包不看原有的内容，但换不掉一个目录。
    let record = listed(&service).0["sources"][0].clone();
    let confirm = |record: &Value| {
        let offer = restore(record, &alpha).unwrap();
        service.confirm_plugin(offer, Box::new(Browser), Request::new())
    };
    let unreadable = [0xff, 0xfe, 0x00];
    fs::write(&file, unreadable).unwrap();
    assert_eq!(listed(&service).1, json!([]));
    assert!(matches!(confirm(&record), Err(SourceFailure::Storage)));
    assert_eq!(fs::read(&file).unwrap(), unreadable);
    load().unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), alpha);
    let record = listed(&service).0["sources"][0].clone();
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    assert_eq!(listed(&service).1, json!([]));
    assert!(matches!(confirm(&record), Err(SourceFailure::Storage)));
    assert!(matches!(load(), Err(SourceFailure::Storage)));
    fs::remove_dir(&file).unwrap();
    load().unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), alpha);

    // 登记表写成数组时，画面得到的是错误，不是没有核对过的站点。
    let nested = json!([[{"key":"alpha-demo","sha256":"","origin":"url"}]]).to_string();
    fs::write(&table, &nested).unwrap();
    assert!(matches!(
        service.discovery_sources(Request::new()),
        Err(SourceFailure::Storage)
    ));
    assert_eq!(fs::read_to_string(&table).unwrap(), nested);
    drop(service);
    assert_eq!(proxy.count(), 0);
}
