//! 审查表由测试注入时，宿主接口放行哪些站点、整张表不合格时怎样。与 reviewed_bundled.rs 对照：
//! 那边读的是随核心编译的真实审查表，只确认它读得出来；这里的每一张表都是演示数据，
//! 走的是宿主接口同样的一行：`reviewed::require(Reviewed::from_table(..))`。
//! 清单属于整个进程，每一张表都在自己的子进程里检查。

mod support;
use park_ffi::{BundledScripts, Request, SourceFailure};
use park_storage::reviewed::{self, Reviewed};
use serde_json::{json, Value};
use std::{
    fs,
    sync::{Arc, Mutex},
};
use support::*;

const CHILD: &str = "PARK_TEST_INJECTED_TABLE";

struct Bundle(Arc<Mutex<Vec<String>>>);
impl BundledScripts for Bundle {
    fn asset(&self, name: String) -> Option<Vec<u8>> {
        self.0.lock().unwrap().push(name.clone());
        Some(script(name.strip_suffix(".js")?).into_bytes())
    }
}

/// 名称、审查表、开启之后可以使用的站点。
fn tables() -> Vec<(&'static str, String, Vec<&'static str>)> {
    let row = |key: &str, status: &str| {
        format!(
            "{key},0.0.1,{},{status},reviews/demo.md\n",
            digest(&script(key))
        )
    };
    let head = "key,version,sha256,status,evidence\n";
    let good = format!(
        "{head}{}{}{}",
        row("alpha-demo", "reviewed"),
        row("beta-demo", "pending"),
        row("delta-demo", "reviewed")
    );
    vec![
        ("reviewed", good.clone(), vec!["alpha-demo", "delta-demo"]),
        // 只有最后一行不合格，前面通过审查的站点也一个都不放行。
        ("bad row", good.clone() + "gamma-demo,0.0.1\n", vec![]),
        (
            "same site twice",
            good.clone() + &row("ALPHA-demo", "pending"),
            vec![],
        ),
        ("another header", good.replace("evidence", "notes"), vec![]),
        ("no rows", head.to_owned(), vec![]),
        ("empty file", String::new(), vec![]),
    ]
}

#[test]
fn only_the_sites_in_the_injected_table_can_be_used() {
    if let Ok(name) = std::env::var(CHILD) {
        let table = tables().into_iter().find(|(table, ..)| *table == name);
        let (_, table, usable) = table.unwrap();
        check(&table, &usable);
        println!("child-done");
        return;
    }
    for (name, ..) in tables() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "only_the_sites_in_the_injected_table_can_be_used",
                "--nocapture",
            ])
            .env(CHILD, name)
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && printed.contains("child-done"),
            "{name}: {printed}"
        );
    }
}

fn check(table: &str, usable: &[&str]) {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("park");
    fs::create_dir_all(&root).unwrap();
    let proxy = Proxy::start();
    let service = service(dir.path(), &proxy);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let load = |keys: &[&str]| {
        let rows: Vec<_> = keys
            .iter()
            .map(|key| json!({"key":key,"version":"0.0.1","file":format!("{key}.js")}))
            .collect();
        let index = json!({"apiVersion":2,"sources":rows}).to_string();
        let bundle = Box::new(Bundle(asked.clone()));
        service
            .load_bundled_plugins(index, bundle, Request::new())
            .unwrap();
        std::mem::take(&mut *asked.lock().unwrap())
    };
    let manifest = |key: &str| {
        service
            .source_manifest(key.into(), Request::new())
            .map(drop)
    };

    // 开启之前两个站点都装着、都能用，也都有站点数据。
    assert!(reviewed::active().is_none());
    assert_eq!(
        load(&["alpha-demo", "beta-demo"]),
        ["alpha-demo.js", "beta-demo.js"]
    );
    let files = ["alpha-demo", "beta-demo"].map(|key| {
        assert!(manifest(key).is_ok(), "{key}");
        let state = root.join(format!("source_state_{key}.json"));
        fs::write(&state, r#"{"data":{"kept":1},"settings":{}}"#).unwrap();
        [state, root.join(format!("sources/{key}.js"))]
    });
    let rows = |service: &park_ffi::SourceService| -> Value {
        serde_json::from_str(&service.plugin_registry(Request::new()).unwrap()).unwrap()
    };
    let alpha = rows(&service)["sources"][0].clone();
    assert_eq!(alpha["key"], "alpha-demo");
    let contents = || {
        files
            .each_ref()
            .map(|pair| pair.each_ref().map(fs::read).map(Result::unwrap))
    };
    let before = contents();

    reviewed::require(Reviewed::from_table(table));
    // 已经装好的 alpha 不必再要脚本；只有表里通过审查的 delta 是新登记的。表不合格时一个都不要。
    let expected: &[&str] = if usable.is_empty() {
        &[]
    } else {
        &["delta-demo.js"]
    };
    assert_eq!(
        load(&["alpha-demo", "beta-demo", "delta-demo", "gamma-demo"]),
        expected
    );
    let shown = service.discovery_sources(Request::new()).unwrap();
    let shown: Value = serde_json::from_str(&shown).unwrap();
    for sites in [&rows(&service)["sources"], &shown] {
        let keys: Vec<_> = sites
            .as_array()
            .unwrap()
            .iter()
            .map(|site| site["key"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(keys, usable);
    }
    for key in ["alpha-demo", "beta-demo", "delta-demo", "gamma-demo"] {
        let found = manifest(key);
        if usable.contains(&key) {
            assert!(found.is_ok(), "{key}");
        } else {
            assert!(matches!(found, Err(SourceFailure::Configuration)), "{key}");
        }
    }
    // 还原安装包自带的版本，只在这个站点通过审查时可用。
    let offer = service.preview_installed_plugin(
        alpha.to_string(),
        "restore".into(),
        Some(script("alpha-demo").into()),
        APP.into(),
        Request::new(),
    );
    match offer {
        Ok(offer) => {
            assert!(usable.contains(&"alpha-demo"));
            service
                .confirm_plugin(offer, Box::new(Browser), Request::new())
                .unwrap();
        }
        Err(error) => {
            assert!(usable.is_empty());
            assert!(matches!(error, SourceFailure::Unsupported));
        }
    }
    assert!(matches!(
        service.check_plugin_updates(Request::new()).map(drop),
        Err(SourceFailure::Unsupported)
    ));
    // 不能使用的站点只是不显示，脚本与数据都还在。
    let after = contents();
    assert_eq!(after[1], before[1]);
    assert_eq!(after[0][1], before[0][1]);
    if usable.is_empty() {
        assert_eq!(after, before);
    }
    drop(service);
    assert_eq!(proxy.count(), 0);
}
