//! 同一个进程里先不开启策略、再开启。前半段是对照：没有开启时，没有通过审查的站点照旧载入与安装。
//! 后半段确认开启之后立即生效，包括已经打开的目录、常驻的运行环境和开启之前取得的安装预览。
//! 顺序就是要测的内容，所以这个测试程序只有一项测试。全部使用演示数据。

mod support;
use park_runtime::Error;
use park_storage::reviewed::{self, Reviewed};
use serde_json::json;
use std::collections::BTreeSet;
use support::*;

#[test]
fn the_policy_takes_effect_for_a_catalog_that_is_already_open() {
    let gamma = script("gamma-demo");
    let delta = script("delta-demo");
    // gamma 是第三方来源，delta 登记的是空摘要：两者都是没有策略时可以用、有策略时不能用的站点。
    let dir = root(&[
        (
            json!({"key":"gamma-demo","origin":"url","url":"https://example.com/gamma-demo.js","version":"0.0.2",
            "sha256":digest(&gamma),"order":0}),
            &gamma,
        ),
        (
            json!({"key":"delta-demo","origin":"builtin","url":"","version":"0.0.2","sha256":"","order":1}),
            &delta,
        ),
    ]);
    let catalog = catalog(dir.path());
    let feed = |key: &str| catalog.invoke(key, "feed", &[json!("f"), json!({})], call());

    assert!(reviewed::active().is_none());
    for key in ["gamma-demo", "delta-demo"] {
        assert_eq!(
            feed(key).unwrap().1["value"]["items"][0]["id"],
            "1",
            "{key}"
        );
        assert_eq!(
            feed(key).unwrap().1["value"]["items"][0]["id"],
            "2",
            "{key}"
        );
    }
    assert_eq!(catalog.installed().unwrap().len(), 2);
    assert_eq!(
        catalog.management(&call()).unwrap()["sources"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let other = script("other-demo");
    let preview = |code: &str| {
        catalog.preview(
            code.as_bytes().to_vec(),
            String::new(),
            None,
            2,
            "9.9.9",
            call(),
        )
    };
    assert_eq!(
        catalog.install(&preview(&other).unwrap(), "url", None, call()),
        Ok(())
    );
    assert!(feed("other-demo").is_ok());
    let rows = catalog.management(&call()).unwrap()["sources"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        catalog.link_repository(&rows[..1], "https://example.com/index.json", &call()),
        Ok(())
    );
    for enabled in [false, true] {
        assert_eq!(catalog.set_enabled("gamma-demo", enabled, &call()), Ok(()));
    }
    assert_eq!(
        catalog.edit_sites(&["gamma-demo".into()], "category", Some("comic"), &call()),
        Ok(())
    );
    let pending = preview(&script("late-demo")).unwrap();
    // alpha 的专用账号已经启用，用浏览器会话授权登录的站点也登录得了。
    let alpha = script("alpha-demo");
    let session = script("session-demo").replace("type: 'password'", "type: 'session'");
    for code in [&alpha, &session] {
        assert_eq!(
            catalog.install(&preview(code).unwrap(), "builtin", None, call()),
            Ok(())
        );
    }
    let seen = || {
        let item = feed("alpha-demo").unwrap().1["value"]["items"][0].clone();
        (
            item["id"].as_str().unwrap().to_owned(),
            item["title"].as_str().unwrap().to_owned(),
        )
    };
    let login = || {
        catalog
            .invoke("session-demo", "account.login", &[json!({})], call())
            .map(drop)
    };
    assert_eq!(
        catalog
            .set_managed_account("alpha-demo", true, call())
            .unwrap()["ok"],
        true
    );
    assert_eq!(seen(), ("1".into(), "true".into()));
    assert_eq!(seen(), ("2".into(), "true".into()));
    assert_eq!(login(), Ok(()));

    reviewed::require(Reviewed::from_table(&table(&[
        ("gamma-demo", &gamma, "pending"),
        ("late-demo", "// another script", "reviewed"),
        ("alpha-demo", &alpha, "reviewed"),
        ("session-demo", &session, "reviewed"),
    ])));
    for key in ["gamma-demo", "delta-demo", "other-demo"] {
        assert_eq!(feed(key).map(drop), Err(Error::Config), "{key}");
    }
    // 通过审查的站点照常可用，但开启之前打开的运行环境不再沿用，专用账号也看不到了。
    assert_eq!(seen(), ("1".into(), "undefined".into()));
    assert_eq!(login(), Err(Error::Unsupported));
    let usable = BTreeSet::from(["alpha-demo".to_owned(), "session-demo".to_owned()]);
    let installed = catalog.installed().unwrap();
    assert_eq!(
        installed
            .into_iter()
            .map(|site| site.key)
            .collect::<BTreeSet<_>>(),
        usable
    );
    let managed = catalog.management(&call()).unwrap();
    let managed = managed["sources"].as_array().unwrap().iter();
    assert_eq!(
        managed
            .map(|row| row["key"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>(),
        usable
    );
    assert_eq!(
        catalog.install(&pending, "builtin", None, call()),
        Err(Error::Unsupported)
    );
    assert!(!dir.path().join("sources/late-demo.js").exists());
}
