//! “只载入通过审查的插件”开启之后的载入、安装与清单。策略属于整个进程且不能关闭，
//! 所以单独成一个测试程序；没有开启时的对照在 late_policy.rs。清单与站点全部是演示数据。

mod support;
use park_runtime::{installed_manifest, Error, SourceCatalog};
use park_storage::reviewed::{self, Reviewed};
use serde_json::{json, Value};
use std::{fs, path::Path};
use support::*;
use url::Url;

/// 一执行就丢出错误的脚本。被拒绝时得到的错误若不是 `Script`，表示脚本没有执行过。
const TRAP: &str = "throw new Error('this script must not run');";
/// 通过了审查的同一类脚本，内容不同：登记正确时才会执行，然后出错。
const REVIEWED_TRAP: &str = "throw new Error('this reviewed script ran');";

struct Browser;
impl park_storage::recovery::RecoveryBrowser for Browser {
    fn set_cookie(&self, _: &str, _: String, _: String) -> bool {
        true
    }
    fn flush(&self) -> bool {
        true
    }
}

/// 用浏览器会话的授权登录的站点。
fn session_script() -> String {
    script("session-demo").replace("type: 'password'", "type: 'session'")
}

/// 初始化时把看到的专用账号开关记进私有数据的站点。
fn init_script() -> String {
    script("init-demo").replace(
        "calls: 0,",
        "calls: 0,\n    init() { this.store.set('seen', String(this.config.managedAccount)); },",
    )
}

/// alpha 与 beta 通过审查，gamma 待审查，delta 被拒绝。
fn policy() {
    reviewed::require(Reviewed::from_table(&table(&[
        ("alpha-demo", &script("alpha-demo"), "reviewed"),
        ("beta-demo", &script("beta-demo"), "reviewed"),
        ("session-demo", &session_script(), "reviewed"),
        ("init-demo", &init_script(), "reviewed"),
        // 审查时记错了站点键：脚本声明的是 renamed-demo。
        ("listed-demo", &script("renamed-demo"), "reviewed"),
        ("trap-demo", REVIEWED_TRAP, "reviewed"),
        ("gamma-demo", TRAP, "pending"),
        ("delta-demo", TRAP, "blocked"),
    ])));
}

fn row(key: &str, origin: &str, digest: &str) -> Value {
    json!({"key":key,"origin":origin,"url":"","version":"0.0.2","sha256":digest,"enabled":true,"order":0})
}

/// 每一条会读取脚本、执行脚本或替站点开出网络授权的路径，附上名称。
fn loads(
    catalog: &SourceCatalog,
    root: &Path,
    key: &str,
    digest: &str,
) -> Vec<(&'static str, Result<(), Error>)> {
    let page = Url::parse("https://example.com/").unwrap();
    vec![
        ("manifest", catalog.manifest(key, call()).map(drop)),
        (
            "manifest_with_digest",
            catalog.manifest_with_digest(key, call()).map(drop),
        ),
        (
            "management_manifest",
            catalog.management_manifest(key, call()).map(drop),
        ),
        (
            "invoke",
            catalog
                .invoke(key, "feed", &[json!("f"), json!({})], call())
                .map(drop),
        ),
        (
            "invoke_installed",
            catalog
                .invoke_installed(key, "feed", &[json!("f"), json!({})], call(), Some(digest))
                .map(drop),
        ),
        (
            "source_options",
            catalog.source_options(key, None, false, call()).map(drop),
        ),
        (
            "management options",
            catalog.source_options(key, None, true, call()).map(drop),
        ),
        (
            "change an option",
            catalog
                .source_options(key, Some(("mode", json!("b"))), true, call())
                .map(drop),
        ),
        (
            "disable the managed account",
            catalog.set_managed_account(key, false, call()).map(drop),
        ),
        (
            "site_window",
            catalog.site_window(key, &page, false, call()).map(drop),
        ),
        (
            "manual_read_window",
            catalog
                .manual_read_window(key, digest, &page, &call())
                .map(drop),
        ),
        (
            "clear_site_cookies",
            catalog.clear_site_cookies(key, &Browser, call()),
        ),
        (
            "installed_manifest",
            installed_manifest(root, key, digest, "", call()).map(drop),
        ),
    ]
}

#[test]
fn a_reviewed_site_loads_as_usual() {
    policy();
    let code = script("alpha-demo");
    for origin in ["builtin", "official"] {
        let dir = root(&[(row("alpha-demo", origin, &digest(&code)), &code)]);
        for (name, result) in loads(
            &catalog(dir.path()),
            dir.path(),
            "alpha-demo",
            &digest(&code),
        ) {
            // 演示目录里没有书库，清除 Cookie 通过脚本的核对之后才因此失败。
            let expected = match name {
                "clear_site_cookies" => Err(Error::Storage),
                _ => Ok(()),
            };
            assert_eq!(result, expected, "{origin}: {name}");
        }
    }
}

#[test]
fn a_site_that_is_not_the_reviewed_one_is_refused_before_its_script_runs() {
    policy();
    let code = script("alpha-demo");
    let good = digest(&code);
    let trap = digest(TRAP);
    // 说明、站点键、来源、登记的摘要、磁盘上的脚本。
    let cases = [
        ("pending", "gamma-demo", "builtin", trap.as_str(), TRAP),
        ("blocked", "delta-demo", "official", trap.as_str(), TRAP),
        (
            "not in the table",
            "other-demo",
            "builtin",
            trap.as_str(),
            TRAP,
        ),
        ("old build", "alpha-demo", "builtin", trap.as_str(), TRAP),
        (
            "changed on disk",
            "alpha-demo",
            "builtin",
            good.as_str(),
            TRAP,
        ),
        ("empty digest", "alpha-demo", "builtin", "", TRAP),
        (
            "empty digest over the reviewed script",
            "alpha-demo",
            "builtin",
            "",
            code.as_str(),
        ),
        (
            "old digest over the reviewed script",
            "alpha-demo",
            "builtin",
            trap.as_str(),
            code.as_str(),
        ),
        (
            "third party",
            "alpha-demo",
            "url",
            good.as_str(),
            code.as_str(),
        ),
        (
            "another site's reviewed script",
            "beta-demo",
            "builtin",
            good.as_str(),
            code.as_str(),
        ),
        (
            "reviewed script under another key",
            "other-demo",
            "builtin",
            good.as_str(),
            code.as_str(),
        ),
    ];
    for (name, key, origin, registered, on_disk) in cases {
        let dir = root(&[(row(key, origin, registered), on_disk)]);
        let catalog = catalog(dir.path());
        // 调用方自己带来的摘要不能放宽要求，所以另外用磁盘内容真正的摘要再试一次。
        for claimed in [registered, &digest(on_disk)] {
            for (path, result) in loads(&catalog, dir.path(), key, claimed) {
                assert_eq!(result, Err(Error::Config), "{name}: {path}");
            }
        }
        assert!(
            catalog
                .library_source_kinds(&[key.into()], call())
                .map_or(true, |kinds| kinds.is_empty()),
            "{name}"
        );
    }
}

#[test]
fn a_script_without_its_own_registration_and_digest_is_refused() {
    policy();
    let code = script("alpha-demo");
    let beta = script("beta-demo");
    // 登记表里有另一个可以使用的站点，alpha 只有脚本，没有登记。
    let dir = root(&[(row("beta-demo", "builtin", &digest(&beta)), &beta)]);
    fs::write(dir.path().join("sources/alpha-demo.js"), &code).unwrap();
    let load =
        |key: &str, digest: &str| installed_manifest(dir.path(), key, digest, "", call()).map(drop);
    assert_eq!(load("beta-demo", &digest(&beta)), Ok(()));
    assert_eq!(load("alpha-demo", &digest(&code)), Err(Error::Config));
    // 登记正确，但调用方没有给出摘要：没有策略时会跳过比对，这里不行。
    assert_eq!(load("beta-demo", ""), Err(Error::Config));
}

#[test]
fn a_site_changed_while_the_app_runs_is_refused_on_the_next_call() {
    policy();
    let code = script("alpha-demo");
    let dir = root(&[(row("alpha-demo", "builtin", &digest(&code)), &code)]);
    let catalog = catalog(dir.path());
    let feed = || catalog.invoke("alpha-demo", "feed", &[json!("f"), json!({})], call());
    // 第二次由常驻的运行环境应答，清单信息也已经在内存里。
    assert_eq!(feed().unwrap().1["value"]["items"][0]["id"], "1");
    assert_eq!(feed().unwrap().1["value"]["items"][0]["id"], "2");
    let file = dir.path().join("sources/alpha-demo.js");
    fs::write(&file, code.replace("演示", "改过")).unwrap();
    assert_eq!(feed().map(drop), Err(Error::Config));
    fs::write(&file, &code).unwrap();
    assert!(feed().is_ok());
    fs::write(
        dir.path().join("sources.json"),
        json!({"sources":[row("alpha-demo", "url", &digest(&code))]}).to_string(),
    )
    .unwrap();
    assert_eq!(feed().map(drop), Err(Error::Config));
}

#[test]
fn lists_for_the_host_leave_out_sites_that_cannot_be_used() {
    policy();
    let code = script("alpha-demo");
    let dir = root(&[
        (row("gamma-demo", "builtin", &digest(TRAP)), TRAP),
        (row("alpha-demo", "builtin", &digest(&code)), &code),
        (
            row("beta-demo", "url", &digest(&script("beta-demo"))),
            &script("beta-demo"),
        ),
    ]);
    let before = fs::read(dir.path().join("sources.json")).unwrap();
    let catalog = catalog(dir.path());
    let installed: Vec<_> = catalog
        .installed()
        .unwrap()
        .into_iter()
        .map(|site| site.key)
        .collect();
    assert_eq!(installed, ["alpha-demo"]);
    let managed = catalog.management(&call()).unwrap();
    assert_eq!(managed["sources"].as_array().unwrap().len(), 1);
    assert_eq!(managed["sources"][0]["key"], "alpha-demo");
    let kinds = catalog
        .library_source_kinds(
            &["alpha-demo".into(), "beta-demo".into(), "gamma-demo".into()],
            call(),
        )
        .unwrap();
    assert_eq!(kinds.into_keys().collect::<Vec<_>>(), ["alpha-demo"]);
    // 只是不显示，磁盘上的登记没有被删掉。
    assert_eq!(fs::read(dir.path().join("sources.json")).unwrap(), before);
}

/// 登记正确不代表脚本还在：清单也要核对磁盘上的内容。beta 始终完好，用来确认只少了有问题的那一个。
#[test]
fn lists_check_the_script_on_disk() {
    policy();
    let alpha = script("alpha-demo");
    let beta = script("beta-demo");
    let good = digest(&alpha);
    // 名称、登记的摘要、是否启用、对磁盘做的改动、管理清单里有没有、已启用清单里有没有。
    type Damage = fn(&Path) -> bool;
    let file = "sources/alpha-demo.js";
    let cases: [(&str, &str, bool, Damage, bool, bool); 9] = [
        ("reviewed", &good, true, |_| true, true, true),
        ("turned off", &good, false, |_| true, true, false),
        (
            "missing",
            &good,
            true,
            |root| fs::remove_file(root.join("sources/alpha-demo.js")).is_ok(),
            false,
            false,
        ),
        (
            "changed",
            &good,
            true,
            |root| fs::write(root.join("sources/alpha-demo.js"), TRAP).is_ok(),
            false,
            false,
        ),
        (
            "not text",
            &good,
            true,
            |root| fs::write(root.join("sources/alpha-demo.js"), [0xff, 0xfe, 0]).is_ok(),
            false,
            false,
        ),
        (
            "a directory",
            &good,
            true,
            |root| {
                let file = root.join("sources/alpha-demo.js");
                fs::remove_file(&file).is_ok() && fs::create_dir(file).is_ok()
            },
            false,
            false,
        ),
        (
            "a link to the same content",
            &good,
            true,
            |root| {
                let file = root.join("sources/alpha-demo.js");
                fs::rename(&file, root.join("elsewhere.js")).unwrap();
                symlink(&root.join("elsewhere.js"), &file, false)
            },
            false,
            false,
        ),
        ("empty digest", "", true, |_| true, false, false),
        (
            "missing and turned off",
            &good,
            false,
            |root| fs::remove_file(root.join("sources/alpha-demo.js")).is_ok(),
            false,
            false,
        ),
    ];
    let mut skipped = Vec::new();
    for (name, registered, enabled, damage, managed, installed) in cases {
        let mut site = row("alpha-demo", "builtin", registered);
        site["enabled"] = json!(enabled);
        let dir = root(&[
            (site, &alpha),
            (row("beta-demo", "builtin", &digest(&beta)), &beta),
        ]);
        let rows: Value =
            serde_json::from_slice(&fs::read(dir.path().join("sources.json")).unwrap()).unwrap();
        // 移除记录里 alpha 通过审查，gamma 没有。
        let stored =
            json!({"sources":rows["sources"],"removedOfficial":["gamma-demo","session-demo"]});
        fs::write(dir.path().join("sources.json"), stored.to_string()).unwrap();
        if !damage(dir.path()) {
            skipped.push(name);
            continue;
        }
        let catalog = catalog(dir.path());
        let expect = |shown: bool| match shown {
            true => vec!["alpha-demo".to_owned(), "beta-demo".to_owned()],
            false => vec!["beta-demo".to_owned()],
        };
        let list = catalog.management(&call()).unwrap();
        let keys = list["sources"].as_array().unwrap().iter();
        let keys: Vec<_> = keys
            .map(|row| row["key"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(keys, expect(managed), "{name}");
        assert_eq!(list["removedOfficial"], json!(["session-demo"]), "{name}");
        let keys = catalog.installed().unwrap().into_iter();
        let keys: Vec<_> = keys.map(|site| site.key).collect();
        assert_eq!(keys, expect(installed), "{name}");
        // 一个站点的脚本坏了，不影响查询其余站点的类型。
        let mut kinds: Vec<_> = catalog
            .library_source_kinds(&["alpha-demo".into(), "beta-demo".into()], call())
            .unwrap()
            .into_keys()
            .collect();
        kinds.sort();
        assert_eq!(kinds, expect(managed), "{name}");
        // 磁盘上的登记表没有被改动，通过审查的脚本重新登记之后站点就回来。
        assert_eq!(
            fs::read(dir.path().join("sources.json")).unwrap(),
            stored.to_string().into_bytes(),
            "{name}"
        );
        if name == "a directory" {
            fs::remove_dir(dir.path().join(file)).unwrap();
        }
        let index =
            json!({"sources":[{"key":"alpha-demo","version":"0.0.2","file":"alpha-demo.js"}]});
        catalog
            .seed(&index, |_| Some(alpha.clone().into_bytes()), &call())
            .unwrap();
        let list = catalog.management(&call()).unwrap();
        assert_eq!(list["sources"][0]["key"], "alpha-demo", "{name}");
        assert_eq!(list["sources"][0]["enabled"], enabled, "{name}");
        assert!(
            catalog.management_manifest("alpha-demo", call()).is_ok(),
            "{name}"
        );
    }
    println!("PROBE link cases skipped: {skipped:?}");
}

/// 登记表读不出来时不猜，也不重写它：清单和载入都报错，启动时的登记同样停下。磁盘上的脚本始终是
/// 通过审查的那一份，而它一执行就出错，所以得到 `Storage` 表示没有执行过。
#[test]
fn a_damaged_registry_is_reported_and_left_alone() {
    policy();
    let good = row("trap-demo", "builtin", &digest(REVIEWED_TRAP));
    let third_party = json!({"key":"trap-demo","sha256":"","origin":"url"});
    let dir = root(&[(good.clone(), REVIEWED_TRAP)]);
    let table = dir.path().join("sources.json");
    let catalog = catalog(dir.path());
    let index = json!({"sources":[{"key":"trap-demo","version":"0.0.2","file":"trap-demo.js"}]});
    let refused = |name: &str| {
        let installed = catalog.installed().map(|list| list.len());
        assert_eq!(installed, Err(Error::Storage), "{name}");
        assert_eq!(catalog.management(&call()), Err(Error::Storage), "{name}");
        let kinds = catalog.library_source_kinds(&["trap-demo".into()], call());
        assert_eq!(kinds, Err(Error::Storage), "{name}");
        for (path, result) in loads(&catalog, dir.path(), "trap-demo", &digest(REVIEWED_TRAP)) {
            assert_eq!(result, Err(Error::Storage), "{name}: {path}");
        }
        let seeded = catalog.seed(&index, |_| Some(REVIEWED_TRAP.into()), &call());
        assert_eq!(seeded, Err(Error::Storage), "{name}");
    };
    let mut other_enabled = good.clone();
    other_enabled["enabled"] = json!(false);
    for text in [
        "not json".to_owned(),
        "null".into(),
        "1".into(),
        "[]".into(),
        // 数组按字段的先后也能解成登记表，第一个元素会被当成站点清单。
        json!([[]]).to_string(),
        json!([[third_party]]).to_string(),
        json!([[good]]).to_string(),
        json!({ "sources": null }).to_string(),
        json!({"sources":{"trap-demo":good}}).to_string(),
        json!({"sources":[["trap-demo", 0, digest(REVIEWED_TRAP)]]}).to_string(),
        json!({"sources":[{"key":"../trap-demo"}]}).to_string(),
        json!({"sources":[good, {"key":1}]}).to_string(),
        // 重复的站点键：一模一样的，以及只有其中一个能用或启用的。
        json!({"sources":[good, good]}).to_string(),
        json!({"sources":[good, third_party]}).to_string(),
        json!({"sources":[other_enabled, good]}).to_string(),
        json!({"sources":[good],"removedOfficial":{}}).to_string(),
    ] {
        fs::write(&table, &text).unwrap();
        refused(&text);
        assert_eq!(fs::read_to_string(&table).unwrap(), text);
    }

    // 登记表自己是链接时不跟过去，即使那一头的内容完好；这个位置上是目录时也一样。
    let elsewhere = dir.path().join("elsewhere.json");
    fs::write(&elsewhere, json!({ "sources": [good] }).to_string()).unwrap();
    fs::remove_file(&table).unwrap();
    if symlink(&elsewhere, &table, false) {
        refused("a link");
        fs::remove_file(&table).unwrap();
    } else {
        println!("PROBE linked registry skipped");
    }
    fs::create_dir(&table).unwrap();
    refused("a directory");
    fs::remove_dir(&table).unwrap();

    // 对照：登记表完好时，登记不合的站点只是不列出，不算错误；脚本登记正确就会执行。
    for (row, listed) in [(&third_party, 0), (&good, 1)] {
        fs::write(&table, json!({ "sources": [row] }).to_string()).unwrap();
        assert_eq!(catalog.installed().map(|list| list.len()), Ok(listed));
        let shown = catalog.management(&call()).unwrap();
        assert_eq!(shown["sources"].as_array().unwrap().len(), listed);
        assert_eq!(
            catalog.manifest("trap-demo", call()).map(drop),
            Err(if listed == 0 {
                Error::Config
            } else {
                Error::Script
            })
        );
    }
    // 没有登记表与空的登记表相同。
    fs::remove_file(&table).unwrap();
    assert_eq!(catalog.installed().map(|list| list.len()), Ok(0));
}

/// 键与清单的形状都合格、只是某一列的其他字段类型不对时，两份清单有意不同：已安装清单报错，
/// 管理清单仍能打开，因为它是用户修复的入口。管理清单列出的仍然只有通过审查而且完好的站点。
#[test]
fn a_field_of_the_wrong_type_leaves_the_management_list_open() {
    policy();
    let code = script("alpha-demo");
    type Repair = fn(&SourceCatalog) -> Result<(), Error>;
    let reorder: Repair = |catalog| catalog.reset_order(&["alpha-demo".into()], &call());
    let cases: [(&str, Value, Repair); 7] = [
        ("order", json!(1.5), reorder),
        ("order", json!("1"), reorder),
        ("order", json!(i64::MAX as u64 + 1), reorder),
        ("order", Value::Null, reorder),
        ("enabled", json!("yes"), |catalog| {
            catalog.edit_sites(&["alpha-demo".into()], "enable", None, &call())
        }),
        ("categoryOverride", json!(5), |catalog| {
            catalog.edit_sites(&["alpha-demo".into()], "category", None, &call())
        }),
        // 安装代号只有重新安装才会换掉。
        ("installGeneration", json!(5), |catalog| {
            let code = script("alpha-demo").into_bytes();
            let preview = catalog.preview(code, String::new(), None, 2, "9.9.9", call())?;
            catalog.install(&preview, "builtin", None, call())
        }),
    ];
    for (field, bad, repair) in cases {
        let name = format!("{field}: {bad}");
        let spoiled = |key: &str, script: &str| {
            let mut row = row(key, "builtin", &digest(script));
            row[field] = bad.clone();
            row
        };
        // gamma 没有通过审查，同样写坏；beta 的脚本在磁盘上被改过。两个都不列出。
        let dir = root(&[
            (spoiled("alpha-demo", &code), &code),
            (spoiled("gamma-demo", TRAP), TRAP),
            (
                row("beta-demo", "builtin", &digest(&script("beta-demo"))),
                TRAP,
            ),
        ]);
        let table = || fs::read(dir.path().join("sources.json")).unwrap();
        let before = table();
        let catalog = catalog(dir.path());
        let installed = || {
            let list = catalog.installed()?;
            Ok(list.into_iter().map(|site| site.key).collect::<Vec<_>>())
        };
        let managed = || {
            let list = catalog.management(&call()).unwrap();
            let rows = list["sources"].as_array().unwrap().iter();
            rows.map(|row| row["key"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(installed(), Err(Error::Storage), "{name}");
        assert_eq!(managed(), ["alpha-demo"], "{name}");
        let invoked = catalog.invoke("alpha-demo", "feed", &[json!("f"), json!({})], call());
        assert_eq!(invoked.map(drop), Err(Error::Storage), "{name}");
        assert_eq!(table(), before, "{name}");
        // 从管理画面修好之后，两份清单又相同。gamma 那一列没有人修，不影响它们。
        assert_eq!(repair(&catalog), Ok(()), "{name}");
        assert_eq!(installed(), Ok(vec!["alpha-demo".to_owned()]), "{name}");
        assert_eq!(managed(), ["alpha-demo"], "{name}");
    }
}

#[test]
fn a_linked_script_directory_hides_every_site() {
    policy();
    let code = script("alpha-demo");
    let dir = root(&[(row("alpha-demo", "builtin", &digest(&code)), &code)]);
    let catalog = catalog(dir.path());
    assert_eq!(catalog.installed().unwrap().len(), 1);
    fs::rename(
        dir.path().join("sources"),
        dir.path().join("moved-elsewhere"),
    )
    .unwrap();
    if !symlink(
        &dir.path().join("moved-elsewhere"),
        &dir.path().join("sources"),
        true,
    ) {
        println!("PROBE linked directory skipped");
        return;
    }
    assert!(catalog.installed().unwrap().is_empty());
    assert_eq!(catalog.management(&call()).unwrap()["sources"], json!([]));
    assert_eq!(
        catalog.manifest("alpha-demo", call()).map(drop),
        Err(Error::Storage)
    );
}

#[test]
fn previewing_a_script_that_is_not_reviewed_does_not_run_it() {
    policy();
    let dir = root(&[]);
    let catalog = catalog(dir.path());
    let preview = |code: &str| {
        catalog
            .preview(
                code.as_bytes().to_vec(),
                String::new(),
                None,
                2,
                "9.9.9",
                call(),
            )
            .map(|preview| preview.manifest["key"].clone())
    };
    assert_eq!(preview(TRAP), Err(Error::Unsupported));
    let code = script("alpha-demo");
    assert_eq!(preview(&format!("{code}\n")), Err(Error::Unsupported));
    assert_eq!(preview(&code), Ok(json!("alpha-demo")));
}

#[test]
fn previewing_a_script_listed_under_another_site_is_refused() {
    policy();
    let dir = root(&[]);
    let preview = |key: &str| {
        let code = script(key).into_bytes();
        let catalog = catalog(dir.path());
        catalog
            .preview(code, String::new(), None, 2, "9.9.9", call())
            .map(drop)
    };
    assert_eq!(preview("alpha-demo"), Ok(()));
    assert_eq!(preview("renamed-demo"), Err(Error::Unsupported));
}

/// 画面上没有的站点也不能直接按站点键改动，登记留在磁盘上原样不动。
#[test]
fn a_site_that_is_not_shown_cannot_be_edited() {
    policy();
    let alpha = script("alpha-demo");
    let beta = script("beta-demo");
    let dir = root(&[
        (row("gamma-demo", "builtin", &digest(TRAP)), TRAP),
        (row("alpha-demo", "builtin", &digest(&alpha)), TRAP),
        (row("beta-demo", "builtin", &digest(&beta)), &beta),
    ]);
    let table = || fs::read(dir.path().join("sources.json")).unwrap();
    let before = table();
    let catalog = catalog(dir.path());
    let edit = |keys: &[&str], action: &str| {
        let keys: Vec<_> = keys.iter().map(|key| (*key).to_owned()).collect();
        catalog.edit_sites(&keys, action, Some("comic"), &call())
    };
    // gamma 没有通过审查，alpha 的脚本在磁盘上被改过。与没有登记的站点得到同样的错误。
    for key in ["gamma-demo", "alpha-demo", "missing-demo"] {
        for enabled in [true, false] {
            assert_eq!(
                catalog.set_enabled(key, enabled, &call()),
                Err(Error::Storage),
                "{key}"
            );
        }
        for action in ["enable", "disable", "category", "first", "last"] {
            assert_eq!(edit(&[key], action), Err(Error::Storage), "{key} {action}");
            assert_eq!(
                edit(&["beta-demo", key], action),
                Err(Error::Storage),
                "{key} {action}"
            );
        }
        assert_eq!(table(), before, "{key}");
    }
    // 对照：画面上的站点照常可以改动，也不影响其余登记的内容。
    assert_eq!(catalog.set_enabled("beta-demo", false, &call()), Ok(()));
    assert_eq!(edit(&["beta-demo"], "category"), Ok(()));
    let list: Value = serde_json::from_slice(&table()).unwrap();
    let rows = list["sources"].as_array().unwrap();
    let find = |key: &str| rows.iter().find(|row| row["key"] == key).unwrap();
    assert_eq!(find("beta-demo")["enabled"], false);
    assert_eq!(find("beta-demo")["categoryOverride"], "comic");
    for key in ["gamma-demo", "alpha-demo"] {
        assert_eq!(find(key)["enabled"], true, "{key}");
        assert!(find(key).get("categoryOverride").is_none(), "{key}");
    }
}

/// 调整画面上的顺序时，看不到的站点留在原来的名次上，登记的内容也不变。
#[test]
fn reordering_leaves_hidden_sites_where_they_are() {
    policy();
    let code = |key: &str| match key {
        "session-demo" => session_script(),
        "gamma-demo" | "delta-demo" => TRAP.to_owned(),
        key => script(key),
    };
    // 画面上依次是 alpha、beta、session；gamma 排在最前，delta 夹在 alpha 与 beta 之间。
    let keys = [
        "gamma-demo",
        "alpha-demo",
        "delta-demo",
        "beta-demo",
        "session-demo",
    ];
    let sites: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(order, key)| {
            let mut site = row(key, "builtin", &digest(&code(key)));
            site["order"] = json!(order);
            (site, code(key))
        })
        .collect();
    let sites: Vec<_> = sites
        .iter()
        .map(|(site, code)| (site.clone(), code.as_str()))
        .collect();
    type Change = fn(&SourceCatalog) -> Result<(), Error>;
    let cases: [(&str, Change, [&str; 3]); 6] = [
        (
            "move to the front",
            |catalog| catalog.move_site("session-demo", "alpha-demo", false, &call()),
            ["session-demo", "alpha-demo", "beta-demo"],
        ),
        (
            "move to the end",
            |catalog| catalog.move_site("alpha-demo", "session-demo", true, &call()),
            ["beta-demo", "session-demo", "alpha-demo"],
        ),
        (
            "move past a hidden site",
            |catalog| catalog.move_site("alpha-demo", "beta-demo", true, &call()),
            ["beta-demo", "alpha-demo", "session-demo"],
        ),
        (
            "reset",
            |catalog| {
                let bundled = [
                    "session-demo",
                    "delta-demo",
                    "beta-demo",
                    "gamma-demo",
                    "alpha-demo",
                ];
                catalog.reset_order(&bundled.map(str::to_owned), &call())
            },
            ["session-demo", "beta-demo", "alpha-demo"],
        ),
        (
            "first",
            |catalog| catalog.edit_sites(&["beta-demo".into()], "first", None, &call()),
            ["beta-demo", "alpha-demo", "session-demo"],
        ),
        (
            "last",
            |catalog| catalog.edit_sites(&["alpha-demo".into()], "last", None, &call()),
            ["beta-demo", "session-demo", "alpha-demo"],
        ),
    ];
    for (name, change, shown) in cases {
        let dir = root(&sites);
        let table = || -> Value {
            serde_json::from_slice(&fs::read(dir.path().join("sources.json")).unwrap()).unwrap()
        };
        let before = table();
        let catalog = catalog(dir.path());
        assert_eq!(change(&catalog), Ok(()), "{name}");
        let after = table();
        let mut rows = after["sources"].as_array().unwrap().clone();
        rows.sort_by_key(|row| row["order"].as_i64());
        let order: Vec<_> = rows
            .iter()
            .map(|row| row["key"].as_str().unwrap())
            .collect();
        let [first, second, third] = shown;
        assert_eq!(
            order,
            ["gamma-demo", first, "delta-demo", second, third],
            "{name}"
        );
        // 看不到的两行一字不差，包括顺序号。
        for (index, key) in [(0, "gamma-demo"), (2, "delta-demo")] {
            assert_eq!(rows[index], before["sources"][index], "{name}: {key}");
        }
        let listed = catalog.management(&call()).unwrap();
        assert_eq!(listed["sources"].as_array().unwrap().len(), 3, "{name}");
    }
    // 看不到的站点不能移动，也不能当作位置的参照。
    let dir = root(&sites);
    let table = || fs::read(dir.path().join("sources.json")).unwrap();
    let before = table();
    let catalog = catalog(dir.path());
    for (key, anchor) in [
        ("gamma-demo", "beta-demo"),
        ("beta-demo", "gamma-demo"),
        ("beta-demo", "missing-demo"),
    ] {
        assert_eq!(
            catalog.move_site(key, anchor, false, &call()),
            Err(Error::Storage),
            "{key} {anchor}"
        );
        assert_eq!(table(), before);
    }
}

#[test]
fn only_the_bundled_reviewed_script_can_be_installed() {
    policy();
    let code = script("alpha-demo");
    let mut old = row("alpha-demo", "builtin", &digest(&code));
    old["version"] = json!("0.0.1");
    let dir = root(&[(old, &code)]);
    let catalog = catalog(dir.path());
    let before = fs::read(dir.path().join("sources.json")).unwrap();
    let preview = |code: &str| {
        catalog
            .preview(
                code.as_bytes().to_vec(),
                String::new(),
                None,
                2,
                "9.9.9",
                call(),
            )
            .unwrap()
    };
    let offer = preview(&code);
    // 从网址、文件与官方更新来的安装都不接受，即使内容与通过审查的相同。
    for origin in ["url", "official"] {
        assert_eq!(
            catalog.install(&offer, origin, None, call()),
            Err(Error::Unsupported),
            "{origin}"
        );
    }
    assert_eq!(fs::read(dir.path().join("sources.json")).unwrap(), before);
    // 还原安装包自带的版本仍然可用。
    assert_eq!(catalog.install(&offer, "builtin", None, call()), Ok(()));
    assert!(catalog.manifest("alpha-demo", call()).is_ok());
}

/// 已经装着只差大小写的另一个站点时，两者在不区分大小写的文件系统上是同一个文件，安装不写入。
#[test]
fn a_site_whose_name_differs_only_in_case_from_another_is_not_installed() {
    policy();
    let other = row("Alpha-Demo", "url", &digest(TRAP));
    let dir = root(&[(other, TRAP)]);
    let before = fs::read(dir.path().join("sources.json")).unwrap();
    let catalog = catalog(dir.path());
    let offer = catalog
        .preview(
            script("alpha-demo").into_bytes(),
            String::new(),
            None,
            2,
            "9.9.9",
            call(),
        )
        .unwrap();
    assert_eq!(
        catalog.install(&offer, "builtin", None, call()),
        Err(Error::Storage)
    );
    assert_eq!(fs::read(dir.path().join("sources.json")).unwrap(), before);
    let files: Vec<_> = fs::read_dir(dir.path().join("sources"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(files, [dir.path().join("sources").join("Alpha-Demo.js")]);
    assert_eq!(fs::read_to_string(&files[0]).unwrap(), TRAP);
}

/// 另一种写法只留在“已移除”记录里时不占用名字，还原内置版本照常写入，记录不变。
#[test]
fn a_removal_record_with_another_spelling_does_not_stop_an_install() {
    policy();
    let dir = root(&[(row("alpha-demo", "builtin", ""), TRAP)]);
    let table = dir.path().join("sources.json");
    let mut list: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
    list["removedOfficial"] = json!(["Alpha-Demo"]);
    fs::write(&table, list.to_string()).unwrap();
    let catalog = catalog(dir.path());
    let offer = catalog
        .preview(
            script("alpha-demo").into_bytes(),
            String::new(),
            None,
            2,
            "9.9.9",
            call(),
        )
        .unwrap();
    assert_eq!(catalog.install(&offer, "builtin", None, call()), Ok(()));
    assert!(catalog.manifest("alpha-demo", call()).is_ok());
    let after: Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
    assert_eq!(after["removedOfficial"], json!(["Alpha-Demo"]));
}

/// 移除会删掉站点的状态与 Cookie。官方撤回属于外来的更新，第三方站点只保留不使用，两种都不执行；
/// 拒绝与登记是不是完好无关。
#[test]
fn no_site_can_be_removed() {
    policy();
    let code = script("alpha-demo");
    let official = row("alpha-demo", "official", &digest(&code));
    let personal = row("gamma-demo", "url", &digest(TRAP));
    let dir = root(&[(official.clone(), &code), (personal.clone(), TRAP)]);
    let state = dir.path().join("source_state_alpha-demo.json");
    fs::write(&state, r#"{"data":{"kept":1},"settings":{}}"#).unwrap();
    let before = fs::read(dir.path().join("sources.json")).unwrap();
    let catalog = catalog(dir.path());
    assert_eq!(
        catalog.withdraw(&official, Some(&Browser), call()),
        Err(Error::Unsupported)
    );
    assert_eq!(
        catalog.uninstall_personal(&personal, Some(&Browser), call()),
        Err(Error::Unsupported)
    );
    assert_eq!(fs::read(dir.path().join("sources.json")).unwrap(), before);
    for file in ["sources/alpha-demo.js", "sources/gamma-demo.js"] {
        assert!(dir.path().join(file).exists(), "{file}");
    }
    assert_eq!(
        fs::read_to_string(state).unwrap(),
        r#"{"data":{"kept":1},"settings":{}}"#
    );
}

#[test]
fn a_repository_cannot_be_linked() {
    policy();
    let code = script("alpha-demo");
    let installed = row("alpha-demo", "builtin", &digest(&code));
    let dir = root(&[(installed.clone(), &code)]);
    let before = fs::read(dir.path().join("sources.json")).unwrap();
    assert_eq!(
        catalog(dir.path()).link_repository(
            &[installed],
            "https://example.com/index.json",
            &call()
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(fs::read(dir.path().join("sources.json")).unwrap(), before);
}

/// 站点状态里专用账号的开关原来是打开的。
fn with_managed_account(root: &Path, key: &str) {
    fs::write(
        root.join(format!("source_state_{key}.json")),
        r#"{"data":{},"settings":{"managedAccount":true}}"#,
    )
    .unwrap();
}

fn stored(root: &Path, key: &str) -> Value {
    park_runtime::SourceState::open(root, key)
        .unwrap()
        .snapshot()
        .clone()
}

#[test]
fn a_managed_account_cannot_be_enabled_but_can_be_disabled() {
    policy();
    let code = script("alpha-demo");
    let dir = root(&[(row("alpha-demo", "builtin", &digest(&code)), &code)]);
    let catalog = catalog(dir.path());
    assert_eq!(
        catalog.set_managed_account("alpha-demo", true, call()),
        Err(Error::Unsupported)
    );
    assert!(!dir.path().join("source_state_alpha-demo.json").exists());
    assert!(catalog
        .set_managed_account("alpha-demo", false, call())
        .is_ok());
}

#[test]
fn a_managed_account_enabled_earlier_is_no_longer_visible_to_the_script() {
    policy();
    let code = script("alpha-demo");
    let dir = root(&[(row("alpha-demo", "builtin", &digest(&code)), &code)]);
    with_managed_account(dir.path(), "alpha-demo");
    let (_, reply) = catalog(dir.path())
        .invoke("alpha-demo", "feed", &[json!("f"), json!({})], call())
        .unwrap();
    assert_eq!(reply["value"]["items"][0]["title"], "undefined");
    // 只是不给脚本看，用户原来的选择没有被改写。
    assert_eq!(
        stored(dir.path(), "alpha-demo")["settings"]["managedAccount"],
        true
    );
}

#[test]
fn reinstalling_the_bundled_script_does_not_show_it_the_managed_account() {
    policy();
    let code = init_script();
    let dir = root(&[(row("init-demo", "builtin", &digest(&code)), &code)]);
    with_managed_account(dir.path(), "init-demo");
    let catalog = catalog(dir.path());
    let offer = catalog
        .preview(code.into_bytes(), String::new(), None, 2, "9.9.9", call())
        .unwrap();
    assert_eq!(catalog.install(&offer, "builtin", None, call()), Ok(()));
    assert_eq!(stored(dir.path(), "init-demo")["data"]["seen"], "undefined");
}

#[test]
fn a_login_with_an_exported_browser_session_is_refused() {
    policy();
    let form = script("alpha-demo");
    let session = session_script();
    let dir = root(&[
        (row("alpha-demo", "builtin", &digest(&form)), &form),
        (row("session-demo", "builtin", &digest(&session)), &session),
    ]);
    let catalog = catalog(dir.path());
    let login = |key: &str| catalog.invoke(key, "account.login", &[json!({})], call());
    assert_eq!(login("session-demo").map(drop), Err(Error::Unsupported));
    // 对照：用表单登录的站点、以及这个站点的其余功能不受影响。
    assert_eq!(login("alpha-demo").unwrap().1["ok"], true);
    assert!(catalog
        .invoke("session-demo", "feed", &[json!("f"), json!({})], call())
        .is_ok());
}
