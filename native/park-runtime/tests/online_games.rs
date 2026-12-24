//! 在线游戏的开关。默认关闭：核心在执行插件之前拒绝，能力清单也不回报这项能力。
//! 这个开关与“只载入通过审查的插件”互不影响，没有开启与开启那项策略时各查一遍。全部使用演示数据。

mod support;
use park_runtime::Error;
use park_storage::reviewed::{self, Reviewed};
use serde_json::json;
use std::{cell::Cell, fs};
use support::*;

#[test]
fn online_games_are_refused_until_the_user_turns_them_on() {
    // 游戏方法把调用次数记进私有数据，用来证明被拒绝时插件没有执行。
    let code = script("game-demo").replace(
        "calls: 0,",
        "calls: 0,\n    async onlineGame() { this.store.set('ran', (this.store.get('ran') || 0) + 1); return {}; },",
    );
    let dir = root(&[(
        json!({"key":"game-demo","origin":"builtin","url":"","version":"0.0.2","sha256":digest(&code),"order":0}),
        &code,
    )]);
    let catalog = catalog(dir.path());
    let expected = Cell::new(0);
    let check = |settings: Option<&str>, on: bool| {
        let file = dir.path().join("settings.json");
        if let Some(text) = settings {
            fs::write(&file, text).unwrap();
        }
        let name = settings.unwrap_or("no settings file");
        let reply = catalog.invoke("game-demo", "onlineGame", &[json!("w")], call());
        if on {
            expected.set(expected.get() + 1);
            let (manifest, reply) = reply.unwrap();
            assert_eq!(reply["ok"], true, "{name}");
            assert_eq!(manifest["capabilities"]["onlineGame"], true, "{name}");
        } else {
            assert_eq!(reply.map(drop), Err(Error::Unsupported), "{name}");
        }
        let state = park_runtime::SourceState::open(dir.path(), "game-demo").unwrap();
        let ran = state.snapshot()["data"]["ran"].as_i64().unwrap_or(0);
        assert_eq!(ran, expected.get(), "{name}");
        for manifest in [
            catalog.manifest("game-demo", call()),
            catalog.management_manifest("game-demo", call()),
            catalog
                .manifest_with_digest("game-demo", call())
                .map(|(manifest, _)| manifest),
        ] {
            assert_eq!(
                manifest.unwrap()["capabilities"]["onlineGame"],
                on,
                "{name}"
            );
        }
        // 其余功能不受影响。
        let feed = catalog.invoke("game-demo", "feed", &[json!("f"), json!({})], call());
        assert!(feed.is_ok(), "{name}");
    };
    check(None, false);
    for enforced in [false, true] {
        if enforced {
            reviewed::require(Reviewed::from_table(&table(&[(
                "game-demo",
                &code,
                "reviewed",
            )])));
        }
        assert_eq!(reviewed::active().is_some(), enforced);
        check(Some(r#"{"onlineGames":false}"#), false);
        check(Some(r#"{"onlineGames":"true"}"#), false);
        check(Some(r#"{"onlineGames":1}"#), false);
        check(Some("not json"), false);
        check(Some(r#"{"onlineGames":true}"#), true);
        check(Some(r#"{"onlineGames":true,"gridColumns":3}"#), true);
        // 关掉之后立即生效，常驻的运行环境和内存里的清单信息都不能继续用。
        check(Some(r#"{"onlineGames":false}"#), false);
    }
}
