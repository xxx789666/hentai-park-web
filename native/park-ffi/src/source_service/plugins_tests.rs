//! 开启“只载入通过审查的插件”之前取得的更新项目与确认，在开启之后都不能用来移除或更换站点。
//! 更新项目只能由检查更新得到，外面的测试程序做不出来，所以这里直接在模块里组出同样的内容。
//! 策略属于整个进程且不能关闭，检查都在子进程里做，不影响同一个测试程序里的其他测试。
//! 全部使用演示数据，出站连线指向本机的假代理。

use super::*;
use park_storage::reviewed::{self, Reviewed};
use std::{collections::BTreeMap, fs, path::Path};

#[path = "../../tests/support/mod.rs"]
mod support;
use support::{digest, script, service, Browser as NoBrowser, Proxy, APP};

const CHILD_DIR: &str = "PARK_TEST_EARLIER_OFFERS_DIR";
const ALPHA: &str = "alpha-demo";
const GAMMA: &str = "gamma-demo";
const GAMMA_URL: &str = "https://plugins.example.com/gamma-demo.js";

#[test]
fn offers_made_before_the_policy_cannot_remove_or_replace_a_site() {
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        earlier_offers(Path::new(&dir));
        println!("child-done");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "source_service::plugins::tests::offers_made_before_the_policy_cannot_remove_or_replace_a_site",
            "--nocapture",
        ])
        .env(CHILD_DIR, dir.path())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && printed.contains("child-done"),
        "{printed}"
    );
}

/// 装着一个官方来源的 alpha 和一个第三方的 gamma，两者都有站点状态、Cookie 和标签词包。
fn device(support: &Path, proxy: &Proxy) -> (Arc<SourceService>, Vec<Value>) {
    let root = support.join("park");
    fs::create_dir_all(root.join("sources")).unwrap();
    let mut rows = Vec::new();
    for (key, origin, url) in [(ALPHA, "official", ""), (GAMMA, "url", GAMMA_URL)] {
        fs::write(root.join(format!("sources/{key}.js")), script(key)).unwrap();
        fs::write(
            root.join(format!("source_state_{key}.json")),
            r#"{"data":{"kept":1},"settings":{"mode":"b"}}"#,
        )
        .unwrap();
        fs::create_dir_all(tags(&root, key)).unwrap();
        fs::write(tags(&root, key).join("demo.json"), "{}").unwrap();
        rows.push(
            json!({"key":key,"origin":origin,"url":url,"version":"0.0.1","sha256":digest(&script(key)),
            "enabled":true,"order":rows.len()}),
        );
    }
    fs::write(
        root.join("sources.json"),
        json!({"sources": rows}).to_string(),
    )
    .unwrap();
    let service = service(support, proxy);
    for key in [ALPHA, GAMMA] {
        let page = Url::parse("https://example.com/").unwrap();
        let partition = service.routes.sessions.partition(key, Purpose::Source);
        partition
            .unwrap()
            .import_cookie_header(&page, &["example.com".to_owned()], "demo=1")
            .unwrap();
    }
    (service, rows)
}

fn hex(key: &str) -> String {
    key.bytes().map(|b| format!("{b:02x}")).collect()
}
fn tags(root: &Path, key: &str) -> std::path::PathBuf {
    root.join("tag_translations").join(hex(key))
}
fn cookies(root: &Path, key: &str) -> std::path::PathBuf {
    root.join("cookie_jars").join(hex(key)).join("ie0_ps1")
}

/// 数据目录里的每一个文件与内容。
fn tree(root: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(tree(&path));
        } else {
            files.insert(path.clone(), fs::read(&path).unwrap());
        }
    }
    files
}

fn earlier_offers(dir: &Path) {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let request = Request::new;
    let proxy = Proxy::start();
    let change = |service: &SourceService, old: &Value, entry: Option<Value>| {
        Arc::new(PluginChange {
            old: old.clone(),
            entry,
            catalog: service.catalog.clone(),
        })
    };
    let confirm = |service: &SourceService, offer: &Arc<PluginOffer>| {
        service.confirm_plugin(offer.clone(), Box::new(NoBrowser), request())
    };

    // 对照：没有开启时确认官方撤回，脚本、状态、Cookie 与标签词包都会删掉。
    let (control, rows) = device(&dir.join("control"), &proxy);
    let root = dir.join("control/park");
    let withdrawn = change(&control, &rows[0], None);
    let offer = control
        .preview_plugin_change(withdrawn, APP.into(), request())
        .unwrap();
    let gone = [
        root.join("sources/alpha-demo.js"),
        root.join("source_state_alpha-demo.json"),
        tags(&root, ALPHA).join("demo.json"),
    ];
    assert!(gone.iter().all(|path| path.exists()));
    assert!(fs::read_dir(cookies(&root, ALPHA))
        .unwrap()
        .next()
        .is_some());
    confirm(&control, &offer).unwrap();
    assert!(gone.iter().all(|path| !path.exists()));
    assert!(
        !cookies(&root, ALPHA).exists()
            || fs::read_dir(cookies(&root, ALPHA))
                .unwrap()
                .next()
                .is_none()
    );

    // 同样的一台设备，项目与确认都在开启之前取得。
    let (service, rows) = device(&dir.join("device"), &proxy);
    let root = dir.join("device/park");
    let withdrawn = change(&service, &rows[0], None);
    let newer =
        json!({"key":ALPHA,"version":"0.0.2","url":"https://plugins.example.com/alpha-demo.js"});
    let updated = change(&service, &rows[0], Some(newer));
    let withdrawal = service
        .preview_plugin_change(withdrawn.clone(), APP.into(), request())
        .unwrap();
    let installed = |old: &Value, action: &str, bundled: Option<Vec<u8>>| {
        service.preview_installed_plugin(
            old.to_string(),
            action.into(),
            bundled,
            APP.into(),
            request(),
        )
    };
    let removal = installed(&rows[1], "uninstall", None).unwrap();
    let file = || {
        let code = script("other-demo").into();
        service.preview_plugin_file(code, APP.into(), request())
    };
    let outside = file().unwrap();
    let unnamed = file().unwrap();
    let restore = installed(&rows[0], "restore", Some(script(ALPHA).into())).unwrap();
    // 更新项目里可能是脚本声明的整份清单信息，在线游戏关闭时同样不回报这项能力。
    let declared = json!({"key":GAMMA,"capabilities":{"onlineGame":true,"search":true}});
    let direct = change(&service, &rows[1], Some(declared));
    let described: Value = serde_json::from_str(&direct.description()).unwrap();
    assert_eq!(
        described["entry"]["capabilities"],
        json!({"onlineGame":false,"search":true})
    );

    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\n{ALPHA},0.0.1,{},reviewed,demo.md\n",
        digest(&script(ALPHA))
    )));
    let before = tree(&root);
    for change in [&withdrawn, &updated] {
        assert!(matches!(
            service.preview_plugin_change(change.clone(), APP.into(), request()),
            Err(SourceFailure::Unsupported)
        ));
    }
    for offer in [&withdrawal, &removal, &outside] {
        assert!(matches!(
            confirm(&service, offer),
            Err(SourceFailure::Unsupported)
        ));
    }
    // 不经过宿主接口，直接要求执行层移除，同样不执行。
    let browser = Browser(&NoBrowser);
    assert_eq!(
        service
            .catalog
            .withdraw(&rows[0], Some(&browser), budget(&request())),
        Err(park_runtime::Error::Unsupported)
    );
    assert_eq!(
        service
            .catalog
            .uninstall_personal(&rows[1], Some(&browser), budget(&request())),
        Err(park_runtime::Error::Unsupported)
    );
    assert!(tree(&root) == before, "a file was changed");

    // 有一笔没有做完的安装时，执行层会先回报存储错误。宿主接口在那之前就拒绝，不去等锁。
    let journal = root.join("source_install_other-demo.json");
    fs::write(&journal, "{}").unwrap();
    // 来源写成内置的移除同样不接受：能确认的内置操作只有还原。
    let disguised = Arc::new(PluginOffer {
        preview: None,
        removed: Some(rows[0].clone()),
        origin: "builtin".into(),
        catalog: service.catalog.clone(),
    });
    // 不是安装包自带的，连内容都不看：清单里没有站点键时，执行层会先回报设置错误。
    let mut unnamed = Arc::into_inner(unnamed).unwrap();
    unnamed.preview.as_mut().unwrap().manifest["key"] = Value::Null;
    let unnamed = Arc::new(unnamed);
    for offer in [&withdrawal, &removal, &disguised, &unnamed] {
        assert!(matches!(
            confirm(&service, offer),
            Err(SourceFailure::Unsupported)
        ));
    }
    assert!(matches!(
        service.preview_plugin_change(withdrawn, APP.into(), request()),
        Err(SourceFailure::Unsupported)
    ));
    fs::remove_file(journal).unwrap();

    // 开启之前取得的内建还原仍可确认，站点照常可用。
    confirm(&service, &restore).unwrap();
    assert!(service.source_manifest(ALPHA.into(), request()).is_ok());
    assert!(root.join("sources/gamma-demo.js").exists());
    drop((control, service));
    assert_eq!(proxy.count(), 0);
}
