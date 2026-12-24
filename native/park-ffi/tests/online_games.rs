//! 宿主接口上的在线游戏开关：默认关闭，用户在设置里打开之后才能取得游戏地址。
//! 没有开启与开启“只载入通过审查的插件”时各走一遍，两项限制互不放宽。全部使用演示数据，不发出任何请求。

mod support;
use park_ffi::{ProgressStore, Request, SourceFailure, SourceService};
use park_storage::reviewed::{self, Reviewed};
use serde_json::{json, Value};
use std::fs;
use support::*;

#[test]
fn a_game_opens_only_after_the_setting_is_turned_on() {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("park");
    let store = ProgressStore::open_library(dir.path().to_str().unwrap().into()).unwrap();
    fs::create_dir(root.join("sources")).unwrap();
    let mut rows = Vec::new();
    for key in ["game-demo", "other-demo"] {
        fs::write(root.join(format!("sources/{key}.js")), game(key)).unwrap();
        rows.push(
            json!({"key":key,"origin":"builtin","url":"","version":"0.0.1",
            "sha256":digest(&game(key)),"order":rows.len()}),
        );
    }
    fs::write(
        root.join("sources.json"),
        json!({"sources":rows}).to_string(),
    )
    .unwrap();
    let proxy = Proxy::start();
    let service = service(dir.path(), &proxy);
    let turn = |on: bool| {
        store
            .save_preference("onlineGames".into(), on.to_string())
            .unwrap();
    };
    let other = || service.online_game("other-demo".into(), "w".into(), Request::new());

    assert!(reviewed::active().is_none());
    follow_the_switch(&service, &store);
    turn(true);
    assert!(other().is_ok());
    turn(false);

    // 只有 game 通过审查。开关打开也不会让另一个站点可用。
    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\ngame-demo,0.0.1,{},reviewed,demo.md\n",
        digest(&game("game-demo"))
    )));
    follow_the_switch(&service, &store);
    turn(true);
    assert!(matches!(
        other().map(drop),
        Err(SourceFailure::Configuration)
    ));
    // 开关关着时先按开关拒绝，不去查这个站点。
    turn(false);
    assert!(matches!(other().map(drop), Err(SourceFailure::Unsupported)));
    drop(service);
    assert_eq!(proxy.count(), 0);
}

fn game(key: &str) -> String {
    script(key).replace(
        "settings:[]",
        "settings:[],category:'onlineGame',async onlineGame(){return {kind:'html',url:'https://example.com/game',navigationDomains:[]};}",
    )
}

/// 从关闭开始，打开，再关闭；结束时开关是关着的。
fn follow_the_switch(service: &SourceService, store: &ProgressStore) {
    let open = || service.online_game("game-demo".into(), "w".into(), Request::new());
    let offered = || {
        let sites = service.discovery_sources(Request::new()).unwrap();
        let sites: Value = serde_json::from_str(&sites).unwrap();
        let manifest = service
            .source_manifest("game-demo".into(), Request::new())
            .unwrap();
        let manifest: Value = serde_json::from_str(&manifest).unwrap();
        (
            sites[0]["onlineGame"].clone(),
            manifest["capabilities"]["onlineGame"].clone(),
        )
    };

    assert!(matches!(open(), Err(SourceFailure::Unsupported)));
    assert_eq!(offered(), (json!(false), json!(false)));
    store
        .save_preference("onlineGames".into(), "true".into())
        .unwrap();
    assert_eq!(open().unwrap().url(), "https://example.com/game");
    assert_eq!(offered(), (json!(true), json!(true)));
    // 这个设置只接受布尔值，写坏的值不会留下来。
    assert!(store
        .save_preference("onlineGames".into(), "\"yes\"".into())
        .is_err());
    store
        .save_preference("onlineGames".into(), "false".into())
        .unwrap();
    assert!(matches!(open(), Err(SourceFailure::Unsupported)));

    // 还原安装包自带的版本时，预览里的能力也照查询当时的开关回报。安装时比对的是脚本声明的原件，
    // 所以开关在预览之后改变、或者关着的时候，都不影响安装。
    let registry = service.plugin_registry(Request::new()).unwrap();
    let registry: Value = serde_json::from_str(&registry).unwrap();
    let offer = service
        .preview_installed_plugin(
            registry["sources"][0].to_string(),
            "restore".into(),
            Some(game("game-demo").into_bytes()),
            APP.into(),
            Request::new(),
        )
        .unwrap();
    for on in [false, true, false] {
        store
            .save_preference("onlineGames".into(), on.to_string())
            .unwrap();
        let shown: Value = serde_json::from_str(&offer.description()).unwrap();
        assert_eq!(shown["manifest"]["key"], "game-demo");
        assert_eq!(shown["manifest"]["capabilities"]["onlineGame"], on);
    }
    service
        .confirm_plugin(offer, Box::new(Browser), Request::new())
        .unwrap();
    assert_eq!(offered(), (json!(false), json!(false)));
}
