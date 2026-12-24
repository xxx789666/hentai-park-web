//! “只载入通过审查的插件”开启之后还原备份：一个站点的选项、私有数据和 Cookie 是同一次登录，要么一起换成
//! 备份里的，要么都留着本机的。这里走真正的还原事务，再重新建立服务、登记安装包，看补回脚本的站点用的是谁的登录。
//! 全部使用演示数据，不发出任何请求。策略不能关闭，所以单独成一个测试程序。

#[path = "support/old_backup.rs"]
mod old_backup;
mod support;
use park_ffi::{
    BackupScope, BundledScripts, ProgressStore, RecoveryBrowser, Request, StorageError,
};
use park_net::{Purpose, Sessions};
use park_storage::reviewed::{self, Reviewed};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use support::*;

const KEYS: [&str; 2] = ["alpha-demo", "beta-demo"];
const OLD: &str = "// an older script";

/// `mode` 声明为普通选项，不含凭据的备份也会带上它。
fn code(key: &str) -> String {
    script(key).replace(
        "settings:[]",
        "settings:[{key:'mode',label:'Mode',type:'text'}]",
    )
}

fn policy() {
    park_storage::privacy::install(vec![7; 32]).unwrap();
    let rows: String = KEYS
        .iter()
        .map(|key| format!("{key},0.0.1,{},reviewed,demo.md\n", digest(&code(key))))
        .collect();
    reviewed::require(Reviewed::from_table(&format!(
        "key,version,sha256,status,evidence\n{rows}"
    )));
}

struct Bundle;
impl BundledScripts for Bundle {
    fn asset(&self, name: String) -> Option<Vec<u8>> {
        Some(code(name.strip_suffix(".js")?).into_bytes())
    }
}

/// 一次启动：建立服务并登记安装包。
fn start(support: &Path, proxy: &Proxy) -> Vec<String> {
    let service = service(support, proxy);
    let rows: Vec<_> = KEYS
        .iter()
        .map(|key| json!({"key":key,"version":"0.0.1","file":format!("{key}.js")}))
        .collect();
    let index = json!({"apiVersion":2,"sources":rows}).to_string();
    service
        .load_bundled_plugins(index, Box::new(Bundle), Request::new())
        .unwrap();
    let list = service.plugin_registry(Request::new()).unwrap();
    let list: Value = serde_json::from_str(&list).unwrap();
    let rows = list["sources"].as_array().unwrap();
    rows.iter()
        .map(|row| row["key"].as_str().unwrap().to_owned())
        .collect()
}

/// 两个站点都装着通过审查的版本，选项、私有数据和 Cookie 都属于 `who`。
fn device(who: &str, proxy: &Proxy) -> (tempfile::TempDir, Arc<ProgressStore>) {
    let dir = tempfile::tempdir().unwrap();
    let store = ProgressStore::open_library(dir.path().to_str().unwrap().into()).unwrap();
    assert_eq!(start(dir.path(), proxy), KEYS);
    let root = dir.path().join("park");
    for key in KEYS {
        let state = json!({"settings":{"mode":who},"data":{"account":who}});
        fs::write(
            root.join(format!("source_state_{key}.json")),
            state.to_string(),
        )
        .unwrap();
        Sessions::new(&root)
            .partition(key, Purpose::Source)
            .unwrap()
            .import_cookie_header(
                &"https://example.com/".parse().unwrap(),
                &["example.com".into()],
                &format!("login={who}"),
            )
            .unwrap();
    }
    (dir, store)
}

/// 选项、私有数据、Cookie 各属于谁。
fn login(support: &Path, key: &str) -> [String; 3] {
    let root = support.join("park");
    let state = park_storage::privacy::read(&root.join(format!("source_state_{key}.json")));
    let state: Value = serde_json::from_slice(&state.unwrap()).unwrap();
    // 整组跳过的站点不会多出待恢复的内容。
    assert!(state.get("restoreCookies").is_none());
    let cookies = Sessions::new(&root)
        .partition(key, Purpose::Source)
        .unwrap()
        .cookies(
            &"https://example.com/".parse().unwrap(),
            &["example.com".into()],
        )
        .unwrap();
    let text = |value: &Value| value.as_str().unwrap_or("none").to_owned();
    [
        text(&state["settings"]["mode"]),
        text(&state["data"]["account"]),
        cookies.get("login").cloned().unwrap_or("none".into()),
    ]
}

/// 前几次写入系统网页的 Cookie 失败。
struct Unreliable(Arc<AtomicUsize>);
impl RecoveryBrowser for Unreliable {
    fn set_cookie(&self, _: String, _: String, _: String) -> bool {
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_err()
    }
    fn flush(&self) -> bool {
        true
    }
}

fn restore(store: &ProgressStore, file: &str, failures: usize) -> Result<(), StorageError> {
    let left = Arc::new(AtomicUsize::new(failures));
    let result = store.restore_backup(
        file.to_owned(),
        String::new(),
        Box::new(Unreliable(left.clone())),
        Some("demo-password".into()),
        Request::new(),
    );
    assert_eq!(
        left.load(Ordering::SeqCst),
        0,
        "every planned failure happened"
    );
    result.map(|missing| assert!(missing.is_empty()))
}

/// 站点的登记、脚本、状态文件和 Cookie 分区，比对的是解开之后的内容：回退会重新加密写回，密文不会相同。
/// 书库的数据库文件另外由事务保证，不在这里比对。
fn files(support: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut folders = vec![support.join("park")];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if path.is_dir() {
                folders.push(path);
            } else if !name.starts_with("library.db") {
                let content = park_storage::privacy::read(&path).unwrap();
                found.insert(path, content);
            }
        }
    }
    found
}

#[test]
fn a_restored_login_is_never_mixed_with_the_one_on_the_device() {
    policy();
    let proxy = Proxy::start();
    let (archived, source) = device("archive", &proxy);
    let backup = |name: &str| {
        let folder = archived.path().join(name);
        let file = source
            .create_backup(
                folder.to_str().unwrap().into(),
                "20260101_000000".into(),
                BackupScope::Manual,
                false,
                false,
                true,
                Some("demo-password".into()),
                Request::new(),
            )
            .unwrap();
        folder.join(file).to_str().unwrap().to_owned()
    };
    // 第一份是停用之前写出的含凭据备份。第二份不含凭据：只有声明为普通选项的 `mode`，没有私有数据和 Cookie。
    let full = backup("full");
    old_backup::add_credentials(
        Path::new(&full),
        "demo-password",
        &archived.path().join("park"),
    );
    let plain = backup("plain");

    let ours = ["device"; 3].map(str::to_owned);
    let theirs = ["archive"; 3].map(str::to_owned);
    type Damage = fn(&Path);
    let damage: [(&str, Damage); 3] = [
        ("an older copy", |root| {
            fs::write(root.join("sources/beta-demo.js"), OLD).unwrap();
            let table = root.join("sources.json");
            let list = park_storage::privacy::read(&table).unwrap();
            let mut list: Value = serde_json::from_slice(&list).unwrap();
            let rows = list["sources"].as_array_mut().unwrap();
            let row = rows.iter_mut().find(|row| row["key"] == "beta-demo");
            row.unwrap()["sha256"] = digest(OLD).into();
            fs::write(table, list.to_string()).unwrap();
        }),
        ("no script", |root| {
            fs::remove_file(root.join("sources/beta-demo.js")).unwrap()
        }),
        ("a changed script", |root| {
            fs::write(root.join("sources/beta-demo.js"), "// changed").unwrap()
        }),
    ];
    for (name, damage) in damage {
        for file in [&full, &plain] {
            let (dir, store) = device("device", &proxy);
            damage(&dir.path().join("park"));
            restore(&store, file, 0).unwrap();
            let alpha = if file == &full {
                theirs.clone()
            } else {
                ["archive", "device", "device"].map(str::to_owned)
            };
            assert_eq!(login(dir.path(), "alpha-demo"), alpha, "{name}");
            assert_eq!(login(dir.path(), "beta-demo"), ours, "{name}");
            drop(store);
            // 下一次启动由安装包补回 beta，它用的仍是本机原来的登录。
            assert_eq!(start(dir.path(), &proxy), KEYS, "{name}");
            assert_eq!(login(dir.path(), "alpha-demo"), alpha, "{name}");
            assert_eq!(login(dir.path(), "beta-demo"), ours, "{name}");
        }
    }

    // 还原中途失败：系统网页的 Cookie 写不进去时全部回到还原之前。回退本身也失败时留下恢复记录，
    // 下一次还原先做完它。两种都可以重试，结果与一次成功相同。
    for failures in [1, 2] {
        let (dir, store) = device("device", &proxy);
        fs::write(dir.path().join("park/sources/beta-demo.js"), "// changed").unwrap();
        let before = files(dir.path());
        assert!(restore(&store, &full, failures).is_err());
        if failures == 1 {
            let after = files(dir.path());
            for path in before.keys().chain(after.keys()) {
                assert!(before.get(path) == after.get(path), "{}", path.display());
            }
            for key in KEYS {
                assert_eq!(login(dir.path(), key), ours);
            }
        } else {
            assert!(dir.path().join("park/backup_restore.json").exists());
        }
        restore(&store, &full, 0).unwrap();
        assert_eq!(login(dir.path(), "alpha-demo"), theirs);
        assert_eq!(login(dir.path(), "beta-demo"), ours);
        assert_eq!(start(dir.path(), &proxy), KEYS);
        assert_eq!(login(dir.path(), "beta-demo"), ours);
    }
    assert_eq!(proxy.count(), 0);
}
