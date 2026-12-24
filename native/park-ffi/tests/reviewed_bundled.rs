//! 宿主开启策略的接口本身，用的是随核心编译的真实审查表。这里只确认那份表的格式读得出来、
//! 以及不在表里的演示站点在开启之后不能使用，不依赖表里写了哪些站点。策略不能关闭，所以只有一项测试。

mod support;
use park_ffi::{require_reviewed_plugins, BundledScripts, Request, SourceFailure};
use park_storage::reviewed::{self, Reviewed};
use serde_json::json;
use std::{
    fs,
    sync::atomic::{AtomicUsize, Ordering},
    sync::Arc,
};
use support::*;

/// 安装包：记下被要过几次脚本。
struct Bundle(Arc<AtomicUsize>);
impl BundledScripts for Bundle {
    fn asset(&self, name: String) -> Option<Vec<u8>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Some(script(name.strip_suffix(".js")?).into_bytes())
    }
}

#[test]
fn the_host_can_restrict_plugins_to_the_compiled_ledger() {
    let table = include_str!("../../../docs/ios-private/sources.csv");
    assert!(Reviewed::parse(table).is_some(), "the ledger is malformed");

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("park");
    fs::create_dir_all(&root).unwrap();
    let proxy = Proxy::start();
    let service = service(dir.path(), &proxy);
    let asked = Arc::new(AtomicUsize::new(0));
    let load = |key: &str| {
        let index = json!({"apiVersion":2,"sources":[{"key":key,"version":"0.0.1","file":format!("{key}.js")}]});
        service
            .load_bundled_plugins(
                index.to_string(),
                Box::new(Bundle(asked.clone())),
                Request::new(),
            )
            .unwrap();
    };
    let manifest = |key: &str| {
        service
            .source_manifest(key.into(), Request::new())
            .map(drop)
    };

    // 对照：没有开启时，任何演示站点都登记而且读得出来。
    assert!(reviewed::active().is_none());
    load("alpha-demo");
    assert!(manifest("alpha-demo").is_ok());
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    require_reviewed_plugins();
    require_reviewed_plugins();
    assert_eq!(reviewed::active(), Reviewed::parse(table).as_ref());
    load("alpha-demo");
    load("beta-demo");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "a script was asked for");
    assert!(!root.join("sources/beta-demo.js").exists());
    for key in ["alpha-demo", "beta-demo"] {
        assert!(
            matches!(manifest(key), Err(SourceFailure::Configuration)),
            "{key}"
        );
    }
    assert!(matches!(
        service.check_plugin_updates(Request::new()).map(drop),
        Err(SourceFailure::Unsupported)
    ));
    drop(service);
    assert_eq!(proxy.count(), 0);
}
