//! “只载入通过审查的插件”开启之后，宿主接口不再从仓库、网址或文件取得插件，也不对任何插件仓库送出请求。
//! 出站连线全部指向本机的假代理，由它数连线次数；它一律拒绝转送，所以没有一次请求会离开本机。
//! 前半段是没有开启时的对照：同样的调用确实会连线，计数因此可信。策略不能关闭，所以只有一项测试。

mod support;
use park_ffi::{Request, SourceFailure, SourceService};
use park_storage::reviewed::{self, Reviewed};
use serde_json::{json, Value};
use std::fs;
use support::*;

const REPOSITORY: &str = "https://plugins.example.com/index.json";
const SCRIPT_URL: &str = "https://plugins.example.com/gamma-demo.js";

type Call<'a> = Box<dyn Fn() -> Result<(), SourceFailure> + 'a>;

/// 每一条会连到插件仓库或插件网址的宿主接口，附上名称。
fn outbound<'a>(
    service: &'a SourceService,
    third_party: &'a Value,
) -> Vec<(&'static str, Call<'a>)> {
    let request = Request::new;
    vec![
        (
            "plugin_repository",
            Box::new(move || {
                service
                    .plugin_repository(REPOSITORY.into(), request())
                    .map(drop)
            }),
        ),
        (
            "link_plugin_repository",
            Box::new(move || {
                service.link_plugin_repository(
                    REPOSITORY.into(),
                    vec!["gamma-demo".into()],
                    request(),
                )
            }),
        ),
        (
            "preview_plugin_url",
            Box::new(move || {
                service
                    .preview_plugin_url(SCRIPT_URL.into(), None, APP.into(), request())
                    .map(drop)
            }),
        ),
        (
            "preview_repository_plugin",
            Box::new(move || {
                let (repository, key) = (Some(REPOSITORY.into()), Some("gamma-demo".into()));
                service
                    .preview_repository_plugin(
                        SCRIPT_URL.into(),
                        None,
                        repository,
                        key,
                        APP.into(),
                        request(),
                    )
                    .map(drop)
            }),
        ),
        (
            "check_plugin_updates",
            Box::new(move || service.check_plugin_updates(request()).map(drop)),
        ),
        (
            "check_all_plugin_updates",
            Box::new(move || {
                service
                    .check_all_plugin_updates(APP.into(), request())
                    .map(drop)
            }),
        ),
        (
            "preview_installed_plugin update",
            Box::new(move || {
                service
                    .preview_installed_plugin(
                        third_party.to_string(),
                        "update".into(),
                        None,
                        APP.into(),
                        request(),
                    )
                    .map(drop)
            }),
        ),
    ]
}

#[test]
fn outside_plugins_are_refused_before_any_request() {
    // 还原安装包自带的版本会改写站点状态，需要设备密钥。
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("park");
    fs::create_dir_all(root.join("sources")).unwrap();
    let mut rows = Vec::new();
    for (key, origin, url) in [
        ("alpha-demo", "builtin", ""),
        ("gamma-demo", "url", SCRIPT_URL),
    ] {
        fs::write(root.join(format!("sources/{key}.js")), script(key)).unwrap();
        rows.push(json!({"key":key,"origin":origin,"url":url,"version":"0.0.1","sha256":digest(&script(key)),
            "enabled":true,"order":rows.len()}));
    }
    fs::write(
        root.join("sources.json"),
        json!({"sources": rows}).to_string(),
    )
    .unwrap();
    let proxy = Proxy::start();
    let service = service(dir.path(), &proxy);
    let request = Request::new;
    let count = || proxy.count();

    // 对照：没有开启时每一条都会连线，读文件与卸载第三方站点照常可用。
    assert!(reviewed::active().is_none());
    for (name, call) in outbound(&service, &rows[1]) {
        let before = count();
        let _ = call();
        assert!(count() > before, "{name} did not connect");
    }
    let file = |code: &str| service.preview_plugin_file(code.into(), APP.into(), request());
    let early = file(&script("late-demo")).unwrap();
    let removal = || {
        service.preview_installed_plugin(
            rows[1].to_string(),
            "uninstall".into(),
            None,
            APP.into(),
            request(),
        )
    };
    assert!(removal().is_ok());

    let alpha = script("alpha-demo");
    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\nalpha-demo,0.0.1,{},reviewed,demo.md\n",
        digest(&alpha)
    )));
    let before = count();
    for (name, call) in outbound(&service, &rows[1]) {
        assert!(matches!(call(), Err(SourceFailure::Unsupported)), "{name}");
        assert_eq!(count(), before, "{name} connected");
    }
    // 文件里的内容即使与通过审查的相同，也不接受。
    for code in [script("gamma-demo"), alpha.clone()] {
        assert!(matches!(file(&code), Err(SourceFailure::Unsupported)));
    }
    assert!(matches!(removal(), Err(SourceFailure::Unsupported)));
    // 开启之前取得的预览也不能再确认。
    assert!(matches!(
        service.confirm_plugin(early, Box::new(Browser), request()),
        Err(SourceFailure::Unsupported)
    ));
    // 还原安装包自带的版本仍然可用，而且只接受通过审查的内容。
    let restore = |code: &str| {
        service.preview_installed_plugin(
            rows[0].to_string(),
            "restore".into(),
            Some(code.into()),
            APP.into(),
            request(),
        )
    };
    assert!(matches!(
        restore(&alpha.replace("演示", "改过")),
        Err(SourceFailure::Unsupported)
    ));
    let offer = restore(&alpha).unwrap();
    service
        .confirm_plugin(offer, Box::new(Browser), request())
        .unwrap();
    // 交给画面的两份清单都只剩通过审查的站点。
    let listed: Value = serde_json::from_str(&service.plugin_registry(request()).unwrap()).unwrap();
    let shown: Value =
        serde_json::from_str(&service.discovery_sources(request()).unwrap()).unwrap();
    for sites in [&listed["sources"], &shown] {
        assert_eq!(sites.as_array().unwrap().len(), 1);
        assert_eq!(sites[0]["key"], "alpha-demo");
    }
    drop(service);
    assert_eq!(count(), before, "a request was sent");
}
